/* Copyright r2ai - 2026 - pancake */

#include "r2ai_priv.h"

#if R2__UNIX__ && !defined(__wasi__)
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#if __APPLE__
#include <crt_externs.h>
#define ACP_ENVIRON (*_NSGetEnviron ())
#else
extern char **environ;
#define ACP_ENVIRON environ
#endif

struct r2ai_acp_t {
	pid_t pid;
	int fd;
	ut64 next_id;
	char *command;
	char *cwd;
	char *session_id;
	RStrBuf line;
	char buffer[8192];
	size_t start;
	size_t end;
};

typedef struct {
	ut64 deadline;
	R2AIACPCancel cancel;
	void *user;
	bool cancelling;
} ACPWait;

R_IPI void r2ai_acp_free(R2AIACP *acp) {
	if (!acp) {
		return;
	}
	close (acp->fd);
	kill (-acp->pid, SIGTERM);
	int i;
	for (i = 0; i < 10; i++) {
		siginfo_t info = { 0 };
		int status = waitid (P_PID, acp->pid, &info, WEXITED | WNOHANG | WNOWAIT);
		if (info.si_pid || (status < 0 && errno != EINTR)) {
			break;
		}
		r_sys_usleep (10000);
	}
	/* Keep the process leader unreaped until its process group has been signaled. */
	kill (-acp->pid, SIGKILL);
	while (waitpid (acp->pid, NULL, 0) < 0 && errno == EINTR) {
	}
	free (acp->command);
	free (acp->cwd);
	free (acp->session_id);
	r_strbuf_fini (&acp->line);
	free (acp);
}

static int spawn_agent(pid_t *pid, int fd, char **argv) {
	posix_spawn_file_actions_t actions;
	int err = posix_spawn_file_actions_init (&actions);
	if (err) {
		return err;
	}
	posix_spawnattr_t attr;
	err = posix_spawnattr_init (&attr);
	if (!err) {
		short flags = POSIX_SPAWN_SETPGROUP;
		err = posix_spawn_file_actions_adddup2 (&actions, fd, STDIN_FILENO);
		if (!err) {
			err = posix_spawn_file_actions_adddup2 (&actions, fd, STDOUT_FILENO);
		}
#ifdef POSIX_SPAWN_CLOEXEC_DEFAULT
		flags |= POSIX_SPAWN_CLOEXEC_DEFAULT;
		if (!err && fcntl (STDERR_FILENO, F_GETFD) >= 0) {
			err = posix_spawn_file_actions_addinherit_np (&actions, STDERR_FILENO);
		}
#endif
		if (!err) {
			err = posix_spawnattr_setpgroup (&attr, 0);
		}
		if (!err) {
			err = posix_spawnattr_setflags (&attr, flags);
		}
		if (!err) {
			err = posix_spawnp (pid, argv[0], &actions, &attr, argv, ACP_ENVIRON);
		}
		posix_spawnattr_destroy (&attr);
	}
	posix_spawn_file_actions_destroy (&actions);
	return err;
}

static R2AIACP *acp_start(const char *command, const char *cwd, char **error) {
	int argc = 0;
	char **argv = r_str_argv (command, &argc);
	if (!argv || !argc || R_STR_ISEMPTY (argv[0])) {
		*error = strdup ("Set r2ai.acp.command to an ACP agent command");
		r_str_argv_free (argv);
		return NULL;
	}
	int fds[2];
	int type = SOCK_STREAM;
#ifdef SOCK_CLOEXEC
	type |= SOCK_CLOEXEC;
#endif
	int err = socketpair (AF_UNIX, type, 0, fds) < 0? errno: 0;
	pid_t pid;
	if (!err) {
		int i;
		for (i = 0; i < 2; i++) {
			if (fds[i] <= STDERR_FILENO) {
				const int fd = fcntl (fds[i], F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
				if (fd < 0) {
					err = errno;
					break;
				}
				close (fds[i]);
				fds[i] = fd;
			} else if (fcntl (fds[i], F_SETFD, FD_CLOEXEC) < 0) {
				err = errno;
				break;
			}
		}
		if (!err && fcntl (fds[0], F_SETFL, O_NONBLOCK) < 0) {
			err = errno;
		}
#ifdef SO_NOSIGPIPE
		int opt = 1;
		if (!err && setsockopt (fds[0], SOL_SOCKET, SO_NOSIGPIPE, &opt, sizeof (opt)) < 0) {
			err = errno;
		}
#endif
		if (!err) {
			err = spawn_agent (&pid, fds[1], argv);
		}
		close (fds[1]);
		if (err) {
			close (fds[0]);
		}
	}
	if (err) {
		*error = r_str_newf ("Cannot start ACP agent '%s': %s", argv[0], strerror (err));
		r_str_argv_free (argv);
		return NULL;
	}
	r_str_argv_free (argv);
	R2AIACP *acp = R_NEW0 (R2AIACP);
	acp->pid = pid;
	acp->fd = fds[0];
	acp->command = strdup (command);
	acp->cwd = strdup (cwd);
	r_strbuf_init (&acp->line);
	return acp;
}

static bool wait_io(R2AIACP *acp, short events, const ACPWait *wait) {
	struct pollfd fd = { .fd = acp->fd, .events = events };
	for (;;) {
		ut64 now = r_time_now_mono ();
		if (now >= wait->deadline || (wait->cancel && wait->cancel (wait->user))) {
			return false;
		}
		int ms = (int)R_MIN (100, (wait->deadline - now + 999) / 1000);
		int n = poll (&fd, 1, ms);
		if (n > 0) {
			return true;
		}
		if (n < 0 && errno != EINTR) {
			return false;
		}
	}
}

static bool send_json(R2AIACP *acp, PJ *pj, const ACPWait *wait) {
	char *wire = r_str_newf ("%s\n", pj_string (pj));
	size_t sent = 0;
	const size_t length = strlen (wire);
#ifdef MSG_NOSIGNAL
	const int flags = MSG_NOSIGNAL;
#else
	const int flags = 0;
#endif
	while (sent < length && wait_io (acp, POLLOUT, wait)) {
		ssize_t n = send (acp->fd, wire + sent, length - sent, flags);
		if (n > 0) {
			sent += n;
		} else if (n == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
			break;
		}
	}
	free (wire);
	pj_free (pj);
	return sent == length;
}

static bool read_line(R2AIACP *acp, RStrBuf *line, const ACPWait *wait) {
	for (;;) {
		if (acp->start == acp->end) {
			if (!wait_io (acp, POLLIN, wait)) {
				return false;
			}
			ssize_t n = recv (acp->fd, acp->buffer, sizeof (acp->buffer), 0);
			if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
				continue;
			}
			if (n <= 0) {
				return false;
			}
			acp->start = 0;
			acp->end = n;
		}
		const char *start = acp->buffer + acp->start;
		const char *nl = memchr (start, '\n', acp->end - acp->start);
		size_t len = nl? (size_t) (nl - start): acp->end - acp->start;
		if (r_strbuf_length (line) + len > 16 * 1024 * 1024 || !r_strbuf_append_n (line, start, len)) {
			return false;
		}
		acp->start += len;
		if (nl) {
			acp->start++;
			return true;
		}
	}
}

static PJ *rpc_message(const char *method, ut64 id) {
	PJ *pj = pj_new ();
	pj_o (pj);
	pj_ks (pj, "jsonrpc", "2.0");
	if (id) {
		pj_kn (pj, "id", id);
	}
	pj_ks (pj, "method", method);
	pj_ko (pj, "params");
	return pj;
}

static const RJson *acp_get(const RJson *object, const char *key) {
	return object && object->type == R_JSON_OBJECT? r_json_get (object, key): NULL;
}

static const char *acp_str(const RJson *object, const char *key) {
	const RJson *value = acp_get (object, key);
	return value && value->type == R_JSON_STRING? value->str_value: NULL;
}

static bool acp_in_session(const R2AIACP *acp, const RJson *params) {
	return acp->session_id && !strcmp (acp->session_id, r_str_get (acp_str (params, "sessionId")));
}

static bool answer_agent(R2AIACP *acp, const RJson *id, const char *method, const RJson *params, const ACPWait *wait) {
	bool permission = !strcmp (method, "session/request_permission") && acp_in_session (acp, params);
	const char *decline = NULL;
	const RJson *options = acp_get (params, "options");
	if (permission && options && options->type == R_JSON_ARRAY && !wait->cancelling) {
		const RJson *option;
		for (option = options->children.first; option; option = option->next) {
			if (!strcmp (r_str_get (acp_str (option, "kind")), "reject_once")) {
				decline = acp_str (option, "optionId");
				break;
			}
		}
	}
	PJ *pj = pj_new ();
	pj_o (pj);
	pj_ks (pj, "jsonrpc", "2.0");
	if (id->type == R_JSON_STRING) {
		pj_ks (pj, "id", id->str_value);
	} else if (id->type == R_JSON_INTEGER) {
		pj_kN (pj, "id", id->num.s_value);
	} else {
		pj_knull (pj, "id");
	}
	if (permission && (wait->cancelling || R_STR_ISNOTEMPTY (decline))) {
		pj_ko (pj, "result");
		pj_ko (pj, "outcome");
		pj_ks (pj, "outcome", wait->cancelling? "cancelled": "selected");
		if (!wait->cancelling) {
			pj_ks (pj, "optionId", decline);
		}
		pj_end (pj);
		pj_end (pj);
	} else {
		pj_ko (pj, "error");
		pj_ki (pj, "code", permission? -32602: -32601);
		pj_ks (pj, "message", permission? "Client permission denied": "Unsupported client method");
		pj_end (pj);
	}
	pj_end (pj);
	return send_json (acp, pj, wait);
}

static void collect_text(RStrBuf *answer, const RJson *params) {
	const RJson *update = acp_get (params, "update");
	const RJson *content = acp_get (update, "content");
	if (!strcmp (r_str_get (acp_str (update, "sessionUpdate")), "agent_message_chunk") && !strcmp (r_str_get (acp_str (content, "type")), "text")) {
		r_strbuf_append (answer, r_str_get (acp_str (content, "text")));
	}
}

static RJson *receive_reply(R2AIACP *acp, RStrBuf *answer, const ACPWait *wait, char **error) {
	RStrBuf *line = &acp->line;
	while (read_line (acp, line, wait)) {
		RJson *msg = r_json_parse (r_strbuf_get (line));
		if (strcmp (r_str_get (acp_str (msg, "jsonrpc")), "2.0")) {
			r_json_free (msg);
			*error = strdup ("Invalid JSON-RPC message from ACP agent");
			return NULL;
		}
		const char *method = acp_str (msg, "method");
		const RJson *id = acp_get (msg, "id");
		const RJson *params = acp_get (msg, "params");
		if (!method && id && id->type == R_JSON_INTEGER && id->num.u_value == acp->next_id) {
			return msg;
		}
		bool handled = true;
		if (method && id) {
			handled = answer_agent (acp, id, method, params, wait);
		} else if (method && answer && !strcmp (method, "session/update") && acp_in_session (acp, params)) {
			collect_text (answer, params);
		}
		r_json_free (msg);
		r_strbuf_set (line, "");
		if (!handled) {
			break;
		}
	}
	return NULL;
}

static RJson *exchange(R2AIACP *acp, PJ *request, const char *method, RStrBuf *answer, ACPWait wait, char **error) {
	pj_end (request);
	pj_end (request);
	r_strbuf_set (&acp->line, "");
	bool sent = send_json (acp, request, &wait);
	RJson *reply = sent? receive_reply (acp, answer, &wait, error): NULL;
	if (!reply && !*error) {
		bool cancelled = wait.cancel && wait.cancel (wait.user);
		bool timed_out = r_time_now_mono () >= wait.deadline;
		if (sent && answer && (cancelled || timed_out)) {
			ACPWait grace = { .deadline = r_time_now_mono () + 300000, .cancelling = true };
			PJ *notice = rpc_message ("session/cancel", 0);
			pj_ks (notice, "sessionId", acp->session_id);
			pj_end (notice);
			pj_end (notice);
			if (send_json (acp, notice, &grace)) {
				r_json_free (receive_reply (acp, NULL, &grace, error));
			}
			R_FREE (*error);
		}
		const char *reason = timed_out? "timed out": "lost connection to the agent";
		*error = r_str_newf ("ACP %s: %s", method, cancelled? "interrupted": reason);
	} else if (reply && acp_get (reply, "error")) {
		const RJson *rpc_error = acp_get (reply, "error");
		const RJson *code = acp_get (rpc_error, "code");
		const char *message = acp_str (rpc_error, "message");
		const bool auth = code && code->type == R_JSON_INTEGER && code->num.s_value == -32000;
		*error = r_str_newf ("ACP %s: %s%s", method, message? message: "agent error", auth? " (sign in with the agent's CLI first)": "");
		r_json_free (reply);
		reply = NULL;
	}
	return reply;
}

static bool acp_initialize(R2AIACP *acp, ACPWait wait, char **error) {
	PJ *pj = rpc_message ("initialize", ++acp->next_id);
	pj_ki (pj, "protocolVersion", 1);
	pj_ko (pj, "clientCapabilities");
	pj_end (pj);
	pj_ko (pj, "clientInfo");
	pj_ks (pj, "name", "r2ai");
	pj_ks (pj, "version", R2AI_VERSION);
	pj_end (pj);
	RJson *reply = exchange (acp, pj, "initialize", NULL, wait, error);
	if (!reply) {
		return false;
	}
	const RJson *version = acp_get (acp_get (reply, "result"), "protocolVersion");
	bool supported = version && version->type == R_JSON_INTEGER && version->num.u_value == 1;
	r_json_free (reply);
	if (!supported) {
		*error = strdup ("The agent must support ACP protocol version 1");
		return false;
	}
	pj = rpc_message ("session/new", ++acp->next_id);
	pj_ks (pj, "cwd", acp->cwd);
	pj_ka (pj, "mcpServers");
	pj_end (pj);
	reply = exchange (acp, pj, "session/new", NULL, wait, error);
	if (!reply) {
		return false;
	}
	acp->session_id = r_str_new (acp_str (acp_get (reply, "result"), "sessionId"));
	r_json_free (reply);
	if (R_STR_ISEMPTY (acp->session_id)) {
		*error = strdup ("ACP session/new returned no session ID");
		return false;
	}
	return true;
}

R_IPI char *r2ai_acp_prompt(RConfig *config, R2AIACP **session, const char *cwd, const char *input, R2AIACPCancel cancel, void *user, char **error) {
	const char *command = r_str_get (r_config_get (config, "r2ai.acp.command"));
	if (r_sandbox_enable (false)) {
		*error = strdup ("ACP agent execution is unavailable in the radare2 sandbox");
		return NULL;
	}
	if (R_STR_ISEMPTY (cwd) || R_STR_ISEMPTY (input)) {
		*error = strdup ("ACP requires a working directory and a prompt");
		return NULL;
	}
	R2AIACP *acp = *session;
	if (acp && (strcmp (command, acp->command) || strcmp (cwd, acp->cwd))) {
		r2ai_acp_free (acp);
		acp = *session = NULL;
	}
	const ut64 timeout = (ut64)R_MAX (1, r_config_get_i (config, "r2ai.acp.timeout")) * 1000000;
	ACPWait wait = { .deadline = r_time_now_mono () + timeout, .cancel = cancel, .user = user };
	if (!acp) {
		acp = *session = acp_start (command, cwd, error);
		if (!acp) {
			return NULL;
		}
		if (!acp_initialize (acp, wait, error)) {
			goto fail;
		}
	}
	wait.deadline = r_time_now_mono () + timeout;
	PJ *pj = rpc_message ("session/prompt", ++acp->next_id);
	pj_ks (pj, "sessionId", acp->session_id);
	pj_ka (pj, "prompt");
	pj_o (pj);
	pj_ks (pj, "type", "text");
	pj_ks (pj, "text", input);
	pj_end (pj);
	pj_end (pj);
	RStrBuf *answer = r_strbuf_new (NULL);
	RJson *reply = exchange (acp, pj, "session/prompt", answer, wait, error);
	if (!reply) {
		r_strbuf_free (answer);
		goto fail;
	}
	const char *stop = acp_str (acp_get (reply, "result"), "stopReason");
	if (!stop || !strcmp (stop, "cancelled") || !*r_str_trim_head_ro (r_strbuf_get (answer))) {
		*error = r_str_newf ("ACP agent finished without a reply (%s)", stop? stop: "missing stop reason");
	}
	r_json_free (reply);
	if (*error) {
		r_strbuf_free (answer);
		goto fail;
	}
	return r_strbuf_drain (answer);

fail:
	r2ai_acp_free (acp);
	*session = NULL;
	return NULL;
}
#else
R_IPI void r2ai_acp_free(R2AIACP *acp R_UNUSED) {
}

R_IPI char *r2ai_acp_prompt(RConfig *config R_UNUSED, R2AIACP **session R_UNUSED, const char *cwd R_UNUSED, const char *input R_UNUSED, R2AIACPCancel cancel R_UNUSED, void *user R_UNUSED, char **error) {
	*error = strdup ("The ACP provider requires a Unix host");
	return NULL;
}
#endif

static bool console_interrupted(void *user) {
	return r_cons_is_breaked (user);
}

R_IPI char *r2ai_acp_query(RCore *core, R2AIACP **session, const char *input, char **error) {
	R2AIACP *one_shot = NULL;
	char *cwd = r_sys_getdir ();
	r_cons_break_push (core->cons, NULL, NULL);
	char *answer = r2ai_acp_prompt (core->config, session? session: &one_shot, cwd, input, console_interrupted, core->cons, error);
	r_cons_break_pop (core->cons);
	r2ai_acp_free (one_shot);
	free (cwd);
	return answer;
}
