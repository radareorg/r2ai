/* Copyright r2ai - 2023-2026 - pancake */

#define R_LOG_ORIGIN "r2ai.async"

#include "r2ai.h"
#include "r2ai_priv.h"
#include <errno.h>
#include <limits.h>
#include <r_th.h>

#define TOOL_DECLINED "<user declined to run tool>"

static const char *state_name(R2AITaskState s) {
	switch (s) {
	case R2AI_TASK_PENDING: return "pending";
	case R2AI_TASK_RUNNING: return "running";
	case R2AI_TASK_WAIT_APPROVE: return "wait-approve";
	case R2AI_TASK_WAIT_INPUT: return "wait-input";
	case R2AI_TASK_WAIT_FRONTEND: return "wait-frontend";
	case R2AI_TASK_RUN_TOOL: return "run-tool";
	case R2AI_TASK_COMPLETE: return "complete";
	case R2AI_TASK_ERROR: return "error";
	case R2AI_TASK_CANCELLED: return "cancelled";
	}
	return "?";
}

static const char *kind_name(R2AITaskKind k) {
	return k == R2AI_TASK_AUTO? "auto": "query";
}

static void task_lock(R2AITask *t) {
	r_th_lock_enter (t->lock);
}
static void task_unlock(R2AITask *t) {
	r_th_lock_leave (t->lock);
}

static bool is_done(R2AITaskState st) {
	return st == R2AI_TASK_COMPLETE || st == R2AI_TASK_ERROR || st == R2AI_TASK_CANCELLED;
}

static bool task_needs_force_kill_locked(const R2AITask *t) {
	return !r2ai_is_acp (t->provider) && !is_done (t->state) && t->state != R2AI_TASK_WAIT_FRONTEND
		&& t->state != R2AI_TASK_WAIT_INPUT;
}

static int task_age(const R2AITask *t) {
	time_t end = t->finished? t->finished: time (NULL);
	return (int)R_MAX (0, end - t->created);
}

static R2AITaskQueue *queue(RCorePluginSession *cps) {
	return ((R2AI_State *)cps->data)->async;
}

static void print_block(RCore *core, const char *hdr, const char *text) {
	if (R_STR_ISEMPTY (text)) {
		return;
	}
	r_cons_print (core->cons, hdr);
	r2ai_print_response (core, text);
}

/* Append text to task->output. Takes task lock. */
static void task_append_output(R2AITask *t, const char *text) {
	if (R_STR_ISEMPTY (text)) {
		return;
	}
	task_lock (t);
	r_strbuf_append (t->output, text);
	task_unlock (t);
}

static void task_append_outputf(R2AITask *t, const char *fmt, ...) {
	va_list ap;
	va_start (ap, fmt);
	char *s = r_str_newvf (fmt, ap);
	va_end (ap);
	task_append_output (t, s);
	free (s);
}

static void pending_clear(R2AITask *t) {
	r2ai_questions_free (t->questions);
	t->questions = NULL;
	R_FREE (t->pending_tool_name);
	R_FREE (t->pending_tool_args);
	R_FREE (t->pending_tool_call_id);
}

static void task_free(R2AITask *t) {
	if (!t) {
		return;
	}
	if (t->thread) {
		r_th_wait (t->thread);
		r_th_free (t->thread);
	}
	if (t->gate) {
		r_th_sem_free (t->gate);
	}
	if (t->lock) {
		r_th_lock_free (t->lock);
	}
	if (t->messages) {
		r2ai_msgs_free (t->messages);
	}
	r_list_free (t->tools);
	r2ai_tools_free (t->frontend_tools);
	r_config_free (t->llm_core->config);
	free (t->llm_core);
	free (t->worker_state.vertex_token);
	free (t->worker_state.cache_prefix);
	free (t->title);
	free (t->chat);
	free (t->offset_source);
	free (t->context);
	free (t->system_prompt);
	free (t->model);
	free (t->provider);
	free (t->acp_cwd);
	r2ai_acp_free (t->acp);
	r_strbuf_free (t->output);
	free (t->error);
	pending_clear (t);
	free (t->tool_result);
	free (t);
}

static void queue_lock(R2AITaskQueue *q) {
	r_th_lock_enter (q->lock);
}
static void queue_unlock(R2AITaskQueue *q) {
	r_th_lock_leave (q->lock);
}

static void task_start(R2AITask *t) {
	task_lock (t);
	t->state = R2AI_TASK_RUNNING;
	t->started = time (NULL);
	task_unlock (t);
}

static bool cancelled(R2AITask *t) {
	task_lock (t);
	bool res = t->cancel_req;
	task_unlock (t);
	return res;
}

// terminate the worker, an earlier error reported by the llm call takes precedence
static RThreadFunctionRet finish(R2AITask *t, R2AITaskState st, char *err) {
	task_lock (t);
	if (err && !t->error) {
		t->error = err;
	} else {
		free (err);
	}
	t->state = st;
	t->finished = time (NULL);
	task_unlock (t);
	return R_TH_STOP;
}

/* Providers read core->config throughout a request. The HTTP server swaps
 * that pointer between its web and shell contexts, so use the task snapshot.
 * Tool execution still uses the original session on the main thread. */
static R2AI_ChatResponse *run_llm_once(R2AITask *t) {
	char *error = NULL;
	R2AIArgs args = {
		.messages = t->messages,
		.input = t->context,
		.system_prompt = t->system_prompt,
		.model = t->model,
		.provider = t->provider,
		.tools = t->tools,
		.error = &error,
	};
	RCorePluginSession worker_session = { .core = t->llm_core, .data = &t->worker_state };
	if (r_config_get_b (t->llm_core->config, "r2ai.auto.trace")) {
		R_LOG_INFO ("r2ai async task %d | request %d", t->id, R_MAX (1, t->steps));
	}
	R2AI_ChatResponse *res = r2ai_llmcall (&worker_session, args);
	if (error) {
		task_lock (t);
		free (t->error);
		t->error = error;
		task_unlock (t);
	}
	return res;
}

static void record_message(R2AITask *t, const R2AI_Message *m) {
	if (m->reasoning_content) {
		task_append_outputf (t, "<thinking>\n%s\n</thinking>\n", m->reasoning_content);
	}
	R2AI_Message reply = *m;
	char *mapped = NULL;
	if (t->offset_source && m->content && r_list_empty (m->tool_calls)) {
		mapped = r2ai_apply_offsets (t->offset_source, m->content);
		reply.content = mapped;
	}
	if (reply.content) {
		task_append_outputf (t, "%s\n", reply.content);
	}
	task_lock (t);
	r2ai_msgs_add (t->messages, &reply);
	task_unlock (t);
	free (mapped);
}

static bool cancel_acp(void *user) {
	return cancelled (user);
}

static char *run_acp_command(void *user, const char *args, ut64 deadline, bool *failed);

static RThreadFunctionRet run_acp_task(R2AITask *t) {
	if (cancelled (t)) {
		return finish (t, R2AI_TASK_CANCELLED, NULL);
	}
	if (t->sandboxed) {
		return finish (t, R2AI_TASK_ERROR, strdup ("ACP agent execution is unavailable in the radare2 sandbox"));
	}
	task_lock (t);
	t->steps = 1;
	task_unlock (t);
	const R2AI_Message *message = r_list_last (t->messages);
	char *error = NULL;
	char *answer = r2ai_acp_prompt (t->llm_core->config, &t->acp, t->acp_cwd, t->context? t->context: message->content,
		cancel_acp, r_list_empty (t->tools)? NULL: run_acp_command, t, &error);
	if (cancelled (t)) {
		free (answer);
		free (error);
		return finish (t, R2AI_TASK_CANCELLED, NULL);
	}
	if (!answer) {
		return finish (t, R2AI_TASK_ERROR, error);
	}
	R2AI_Message reply = { .role = "assistant", .content = answer };
	record_message (t, &reply);
	free (answer);
	return finish (t, R2AI_TASK_COMPLETE, NULL);
}

static bool valid_tool_calls(const RList *calls) {
	RListIter *iter;
	R2AI_ToolCall *tc;
	r_list_foreach (calls, iter, tc) {
		if (R_STR_ISEMPTY (tc->name) || R_STR_ISEMPTY (tc->arguments) || R_STR_ISEMPTY (tc->id)) {
			return false;
		}
	}
	return true;
}

/* Some models return a tool envelope as text even with native tools enabled. */
static void parse_text_tool_call(R2AITask *t, R2AI_Message *message) {
	if (r_list_empty (t->tools) || !r_list_empty (message->tool_calls) || !message->content) {
		return;
	}
	const char *opening = "<tool_call>";
	const char *closing = "</tool_call>";
	char *tag = strstr (message->content, opening);
	if (!tag) {
		return;
	}
	char *line = tag;
	while (line > message->content && (line[-1] == ' ' || line[-1] == '\t')) {
		line--;
	}
	if (line > message->content && line[-1] != '\n') {
		return;
	}
	const char *start = tag + strlen (opening);
	const char *end = strstr (start, closing);
	if (!end || end - start > 4096 || *r_str_trim_head_ro (end + strlen (closing))) {
		return;
	}

	char *payload = r_str_ndup (start, end - start);
	RJson *envelope = r_json_parse (payload);
	if (!envelope || envelope->type != R_JSON_OBJECT) {
		r_json_free (envelope);
		free (payload);
		return;
	}
	const char *name = r_json_get_str (envelope, "name");
	const RJson *arguments = r_json_get (envelope, "arguments");
	if (name && r2ai_tool_find (t->tools, name) && arguments && arguments->type == R_JSON_OBJECT) {
		R2AI_ToolCall *call = R_NEW0 (R2AI_ToolCall);
		call->name = strdup (name);
		call->arguments = r_json_to_string (arguments);
		call->id = r_str_newf ("text_%d_%d", t->id, t->steps);
		if (!message->tool_calls) {
			message->tool_calls = r_list_newf ((RListFree)r2ai_tool_call_free);
		}
		if (message->tool_calls && call->arguments && call->id) {
			r_list_append (message->tool_calls, call);
			*line = '\0';
			r_str_trim (message->content);
		} else {
			r2ai_tool_call_free (call);
		}
	}
	r_json_free (envelope);
	free (payload);
}

static bool publish_tool(R2AITask *t, const R2AI_ToolCall *tc) {
	bool frontend = r2ai_tool_find (t->frontend_tools, tc->name);
	task_lock (t);
	if (t->cancel_req) {
		task_unlock (t);
		return false;
	}
	pending_clear (t);
	R_FREE (t->tool_result);
	t->pending_tool_name = strdup (tc->name);
	t->pending_tool_args = strdup (tc->arguments);
	t->pending_tool_call_id = strdup (tc->id);
	t->tool_sequence++;
	if (!strcmp (tc->name, "ask_user")) {
		t->questions = r2ai_questions_new (tc->arguments);
		if (t->questions) {
			t->state = R2AI_TASK_WAIT_INPUT;
		} else {
			t->tool_result = strdup (R2AI_INVALID_QUESTIONS);
			r_th_sem_post (t->gate);
		}
		task_unlock (t);
		return true;
	}
	t->state = frontend? R2AI_TASK_WAIT_FRONTEND: R2AI_TASK_WAIT_APPROVE;
	task_unlock (t);

	/* The interactive command loop can service this on its next pass. */
	RConfig *config = t->llm_core->config;
	if (!frontend && !t->sandboxed && r_config_get_b (config, "scr.interactive")
			&& r_config_get_b (config, "r2ai.auto.yolo")) {
		r_core_cmd_queue (t->cps->core, "r2ai -sA");
	}
	return true;
}

static char *run_acp_command(void *user, const char *args, ut64 deadline, bool *failed) {
	R2AITask *t = user;
	R2AI_ToolCall tc = { .name = "r2cmd", .arguments = (char *)args, .id = "mcp" };
	if (!publish_tool (t, &tc)) {
		return NULL;
	}
	for (;;) {
		task_lock (t);
		if (t->cancel_req || r_time_now_mono () >= deadline) {
			pending_clear (t);
			R_FREE (t->tool_result);
			t->state = R2AI_TASK_RUNNING;
			task_unlock (t);
			return NULL;
		}
		if (t->state == R2AI_TASK_RUNNING) {
			char *output = t->tool_result;
			t->tool_result = NULL;
			pending_clear (t);
			*failed = t->tool_failed;
			task_unlock (t);
			return output;
		}
		task_unlock (t);
		r_sys_usleep (20000);
	}
}

// Publish the tool call and wait for its result or cancellation.
static bool wait_tool(R2AITask *t, const R2AI_ToolCall *tc) {
	if (!r2ai_tool_find (t->tools, tc->name)) {
		R2AI_Message msg = {
			.role = "tool",
			.tool_call_id = (char *)tc->id,
			.content = "<tool is unavailable for this task>",
		};
		task_lock (t);
		r2ai_msgs_add (t->messages, &msg);
		task_unlock (t);
		return true;
	}
	if (!publish_tool (t, tc)) {
		return false;
	}
	r_th_sem_wait (t->gate);

	task_lock (t);
	if (t->cancel_req) {
		task_unlock (t);
		return false;
	}
	R2AI_Message msg = {
		.role = "tool",
		.tool_call_id = t->pending_tool_call_id,
		.content = t->tool_result? t->tool_result: "<no output>",
	};
	r2ai_msgs_add (t->messages, &msg);
	R_FREE (t->tool_result);
	pending_clear (t);
	task_unlock (t);
	return true;
}

static RThreadFunctionRet worker_task(RThread *th) {
	R2AITask *t = (R2AITask *)th->user;
	task_start (t);
	if (r2ai_is_acp (t->provider)) {
		return run_acp_task (t);
	}
	bool tool_loop = t->kind == R2AI_TASK_AUTO || !r_list_empty (t->tools);
	for (;;) {
		if (cancelled (t)) {
			return finish (t, R2AI_TASK_CANCELLED, NULL);
		}
		if (tool_loop) {
			if (t->steps >= t->max_runs) {
				return finish (t, R2AI_TASK_ERROR, r_str_newf (
					"Max runs reached (r2ai.auto.max_runs=%d). Increase this setting to allow more model requests.", t->max_runs));
			}
			task_lock (t);
			t->steps++;
			task_unlock (t);
		}

		R2AI_ChatResponse *res = run_llm_once (t);
		if (cancelled (t)) {
			r2ai_chat_response_free (res);
			return finish (t, R2AI_TASK_CANCELLED, NULL);
		}
		if (!res || !res->message) {
			r2ai_chat_response_free (res);
			return finish (t, R2AI_TASK_ERROR, strdup ("llm call returned no response"));
		}
		const R2AI_Message *m = res->message;
		parse_text_tool_call (t, (R2AI_Message *)m);
		if (tool_loop && !valid_tool_calls (m->tool_calls)) {
			r2ai_chat_response_free (res);
			return finish (t, R2AI_TASK_ERROR, strdup ("llm returned an invalid tool call"));
		}
		record_message (t, m);
		if (r_list_empty (m->tool_calls)) {
			r2ai_chat_response_free (res);
			return finish (t, R2AI_TASK_COMPLETE, NULL);
		}
		RListIter *iter;
		R2AI_ToolCall *tc;
		r_list_foreach (m->tool_calls, iter, tc) {
			if (!wait_tool (t, tc)) {
				r2ai_chat_response_free (res);
				return finish (t, R2AI_TASK_CANCELLED, NULL);
			}
		}
		r2ai_chat_response_free (res);
	}
}

R_IPI void r2ai_async_init(R2AI_State *state) {
	if (!state || state->async) {
		return;
	}
	R2AITaskQueue *q = R_NEW0 (R2AITaskQueue);
	q->tasks = r_list_newf ((RListFree)task_free);
	q->lock = r_th_lock_new (true);
	q->next_id = 1;
	q->visual_id = -1;
	state->async = q;
}

static void chat_panel_free(struct chat_view_t *v);

R_IPI void r2ai_async_fini(R2AI_State *state) {
	if (!state || !state->async) {
		return;
	}
	R2AITaskQueue *q = state->async;
	int killed = 0;
	/* Interrupt in-flight HTTP requests. Frontend waits wake on the gate. */
	queue_lock (q);
	RListIter *it;
	R2AITask *t;
	r_list_foreach (q->tasks, it, t) {
		task_lock (t);
		bool force = task_needs_force_kill_locked (t);
		t->cancel_req = true;
		/* take ownership of the thread while holding the task lock */
		RThread *th = force? t->thread: NULL;
		if (th) {
			t->thread = NULL;
		}
		task_unlock (t);
		if (t->gate) {
			r_th_sem_post (t->gate);
		}
		if (th) {
			/* kill_free joins the thread: never do it under the task lock */
			r_th_kill_free (th);
			killed++;
		}
	}
	queue_unlock (q);
	if (killed > 0) {
		R_LOG_INFO ("killed %d pending async task%s", killed, killed == 1? "": "s");
	}
	chat_panel_free (q->panel);
	r_list_free (q->tasks);
	r_th_lock_free (q->lock);
	free (q);
	state->async = NULL;
}

static R2AITask *task_new(RCorePluginSession *cps, R2AITaskKind kind, const char *title, const char *query, bool offsets, RList *history, bool visual) {
	RCore *core = cps->core;
	R2AITask *t = R_NEW0 (R2AITask);
	const bool auto_mode = kind == R2AI_TASK_AUTO;
	const bool command_tool = r_config_get_b (core->config, "r2ai.async.r2cmd");
	t->provider = r_str_new (r_config_get (core->config, "r2ai.api"));
	const bool acp = r2ai_is_acp (t->provider);
	t->messages = history? history: r2ai_msgs_new ();
	/* Keep generated context out of the user's chat history. */
	char *context = auto_mode? r2ai_auto_query (cps, query): NULL;
	t->context = r2ai_query_context (cps, context? context: query);
	if (!t->context) {
		t->context = context;
	} else {
		free (context);
	}
	R2AI_Message message = { .role = "user", .content = (char *)query };
	r2ai_msgs_add (t->messages, &message);
	t->prompt = r_list_last (t->messages);
	t->cps = cps;
	t->submit_config = core->config;
	t->sandboxed = r_sandbox_enable (false);
	// Workers never borrow a mutable provider cache or the console break stack.
	t->llm_core = R_NEW0 (RCore);
	t->llm_core->config = r_config_clone (core->config);
	R2AI_State *state = cps->data;
	if (r_str_startswith (t->provider, "vertex") && state->vertex_token_expiry > r_time_now_mono ()) {
		t->worker_state.vertex_token = r_str_new (state->vertex_token);
		t->worker_state.vertex_token_expiry = state->vertex_token_expiry;
	}
	t->kind = kind;
	t->state = R2AI_TASK_PENDING;
	t->title = strdup (title? title: "");
	t->offset_source = offsets? strdup (query): NULL;
	t->lock = r_th_lock_new (false);
	t->gate = r_th_sem_new (0);
	t->output = r_strbuf_new (NULL);
	t->created = time (NULL);
	if (acp) {
		t->acp_cwd = r_sys_getdir ();
		if (auto_mode || command_tool) {
			t->tools = r_list_new ();
			r_list_append (t->tools, (void *)r2ai_r2cmd_tool ());
		}
		return t;
	}
	// resolve the system prompt here, workers must not read the config
	if (auto_mode) {
		t->system_prompt = r2ai_auto_system_prompt (cps);
	} else {
		const char *base = r2ai_system_prompt (core, NULL);
		t->system_prompt = command_tool
			? r_str_newf ("%s\n\nUse r2cmd for requested radare2 commands when no other tool covers them. "
				"For changes to the current session, apply the requested change with an available tool and verify the result.",
				r_str_get (base))
			: r_str_new (base);
	}
	t->model = strdup (r2ai_model (core->config, t->provider));
	t->max_runs = r_config_get_i (core->config, "r2ai.auto.max_runs");
	if (auto_mode || command_tool || visual) {
		RList *tools = r2ai_builtin_tools (core, cps->data, visual);
		if (auto_mode) {
			t->tools = tools? r_list_clone (tools, NULL): NULL;
		} else {
			t->tools = r_list_new ();
			RListIter *it;
			R2AI_Tool *tool;
			r_list_foreach (tools, it, tool) {
				if (!strcmp (tool->name, "ask_user") || (command_tool && !strcmp (tool->name, "r2cmd"))) {
					r_list_append (t->tools, tool);
				}
			}
		}
	}
	const char *frontend = r_config_get (core->config, "r2ai.async.tools");
	frontend = r_str_trim_head_ro (r_str_get (frontend));
	if (*frontend) {
		t->frontend_tools = r2ai_frontend_tools_parse (frontend);
	}
	if (!r_list_empty (t->frontend_tools)) {
		if (!t->tools) {
			t->tools = r_list_new ();
		}
		RListIter *iter;
		R2AI_Tool *tool;
		r_list_foreach (t->frontend_tools, iter, tool) {
			r_list_append (t->tools, tool);
		}
	}
	return t;
}

static void launch(R2AITask *t) {
	t->thread = r_th_new (worker_task, t, 0);
	if (t->thread) {
		r_th_start (t->thread);
	} else {
		finish (t, R2AI_TASK_ERROR, strdup ("failed to spawn worker"));
	}
}

static int submit(RCorePluginSession *cps, R2AITask *t) {
	R2AITaskQueue *q = queue (cps);
	queue_lock (q);
	int id = t->id = q->next_id++;
	r_list_append (q->tasks, t);
	launch (t);
	if (t->chat) {
		q->visual_id = id;
	} else {
		r_cons_printf (cps->core->cons, "[async] task %d queued (%s)\n", id, t->title);
	}
	queue_unlock (q);
	return id;
}

R_IPI int r2ai_async_query(RCorePluginSession *cps, const char *title, const char *query, bool offsets) {
	return submit (cps, task_new (cps, R2AI_TASK_QUERY, title, query, offsets, NULL, false));
}

R_IPI int r2ai_async_auto(RCorePluginSession *cps, const char *title, const char *query) {
	return submit (cps, task_new (cps, R2AI_TASK_AUTO, title, query, false, NULL, false));
}

static void drop_task_locked(R2AITaskQueue *q, R2AITask *t);

typedef enum {
	R2AI_SHOW_TASKS,
	R2AI_SHOW_JSON,
	R2AI_SHOW_OUTPUT,
	R2AI_SHOW_FINAL,
} R2AITaskView;

/* A completed task has finished writing its conversation. */
static const char *final_response_locked(const R2AITask *t) {
	if (t->state != R2AI_TASK_COMPLETE) {
		return NULL;
	}
	const R2AI_Message *reply = r_list_last (t->messages);
	return reply && !strcmp (r_str_get (reply->role), "assistant") && r_list_empty (reply->tool_calls)
		? reply->content: NULL;
}

static void show_task_list(RCorePluginSession *cps, R2AITaskView mode) {
	RCore *core = cps->core;
	R2AITaskQueue *q = queue (cps);
	bool purge = r_config_get_b (core->config, "r2ai.async.purge");
	queue_lock (q);
	if (mode == R2AI_SHOW_JSON) {
		PJ *pj = r_core_pj_new (cps->core);
		pj_o (pj);
		pj_ka (pj, "tasks");
		RListIter *it, *next;
		R2AITask *t;
		r_list_foreach_safe (q->tasks, it, next, t) {
			task_lock (t);
			bool drop = purge && !t->chat && is_done (t->state);
			pj_o (pj);
			pj_ki (pj, "id", t->id);
			pj_ks (pj, "kind", kind_name (t->kind));
			pj_ks (pj, "state", state_name (t->state));
			pj_ks (pj, "title", t->title? t->title: "");
			pj_ki (pj, "steps", t->steps);
			pj_ki (pj, "age", task_age (t));
			if (t->pending_tool_name) {
				pj_ks (pj, "pending_tool", t->pending_tool_name);
			}
			if (t->pending_tool_args) {
				pj_ks (pj, "pending_tool_args", t->pending_tool_args);
			}
			if (t->pending_tool_call_id) {
				pj_ks (pj, "pending_tool_call_id", t->pending_tool_call_id);
			}
			if (t->state == R2AI_TASK_WAIT_INPUT || t->state == R2AI_TASK_WAIT_FRONTEND || t->state == R2AI_TASK_WAIT_APPROVE) {
				pj_kn (pj, "pending_tool_sequence", t->tool_sequence);
			}
			const char *out = r_strbuf_get (t->output);
			if (R_STR_ISNOTEMPTY (out)) {
				pj_ks (pj, "output", out);
			}
			const char *response = final_response_locked (t);
			if (response) {
				pj_ks (pj, "response", response);
			}
			if (t->error) {
				pj_ks (pj, "error", t->error);
			}
			pj_end (pj);
			task_unlock (t);
			if (drop) {
				drop_task_locked (q, t);
			}
		}
		pj_end (pj);
		pj_end (pj);
		char *s = pj_drain (pj);
		r_cons_println (core->cons, s);
		free (s);
	} else if (r_list_empty (q->tasks)) {
		if (mode == R2AI_SHOW_TASKS) {
			r_cons_println (core->cons, "No async tasks");
		}
	} else {
		bool show_status = mode == R2AI_SHOW_TASKS;
		if (show_status) {
			r_cons_printf (core->cons, "%-4s %-6s %-13s %-4s  %s\n", "id", "kind", "state", "age", "title");
		}
		RListIter *it, *next;
		R2AITask *t;
		r_list_foreach_safe (q->tasks, it, next, t) {
			task_lock (t);
			bool drop = purge && !t->chat && is_done (t->state);
			if (show_status) {
				int age = task_age (t);
				r_cons_printf (core->cons, "%-4d %-6s %-13s %-4d  %s", t->id, kind_name (t->kind), state_name (t->state), age, r_str_get (t->title));
				if ((t->state == R2AI_TASK_WAIT_INPUT || t->state == R2AI_TASK_WAIT_APPROVE || t->state == R2AI_TASK_WAIT_FRONTEND) && t->pending_tool_name) {
					r_cons_printf (core->cons, " [awaiting tool: %s]", t->pending_tool_name);
				} else if (t->state == R2AI_TASK_ERROR && t->error) {
					r_cons_printf (core->cons, " [err: %s]", t->error);
				}
				r_cons_newline (core->cons);
			}
			const char *output = mode == R2AI_SHOW_FINAL? final_response_locked (t): r_strbuf_get (t->output);
			print_block (core, show_status? "output:\n": "", output);
			task_unlock (t);
			if (drop) {
				drop_task_locked (q, t);
			}
		}
	}
	queue_unlock (q);
}

static bool task_is_actionable_locked(const R2AITask *t) {
	switch (t->state) {
	case R2AI_TASK_COMPLETE:
	case R2AI_TASK_ERROR:
	case R2AI_TASK_WAIT_APPROVE:
	case R2AI_TASK_WAIT_INPUT:
		return true;
	default:
		return false;
	}
}

/* Find first actionable task (id == 0) or the task with the given id if
 * actionable. Returns with queue lock held; caller must release via
 * queue_unlock. Returns NULL if none found (lock released). */
static R2AITask *find_actionable(R2AITaskQueue *q, int id) {
	queue_lock (q);
	RListIter *it;
	R2AITask *t;
	r_list_foreach (q->tasks, it, t) {
		if (id > 0 && t->id != id) {
			continue;
		}
		task_lock (t);
		bool actionable = (id || !t->inspected) && task_is_actionable_locked (t);
		task_unlock (t);
		if (actionable) {
			return t;
		}
	}
	queue_unlock (q);
	return NULL;
}

static void task_unlink_disk(const R2AITask *t) {
	char *path = r_file_homef (".config/r2ai/tasks/%d.json", t->id);
	if (path) {
		r_file_rm (path);
		free (path);
	}
}

static void drop_task_locked(R2AITaskQueue *q, R2AITask *t) {
	task_unlink_disk (t);
	r_list_delete_data (q->tasks, t);
}

static R2AITask *find_task_locked(R2AITaskQueue *q, int id) {
	RListIter *it;
	R2AITask *t;
	r_list_foreach (q->tasks, it, t) {
		if (t->id == id) {
			return t;
		}
	}
	return NULL;
}

static void resume_tool_locked(R2AITask *t, char *output) {
	t->tool_result = output;
	t->state = R2AI_TASK_RUNNING;
	if (!r2ai_is_acp (t->provider)) {
		r_th_sem_post (t->gate);
	}
}

typedef enum {
	R2AI_TOOL_DECLINE,
	R2AI_TOOL_APPROVE,
	R2AI_TOOL_VISUAL_APPROVE,
	R2AI_TOOL_AUTO_APPROVE,
} ToolDecision;

static bool answer_wait_approve(RCorePluginSession *cps, int id, ut64 sequence, ToolDecision decision, bool interactive) {
	RCore *core = cps->core;
	R2AITaskQueue *q = queue (cps);
	queue_lock (q);
	R2AITask *t = find_task_locked (q, id);
	if (!t) {
		queue_unlock (q);
		return false;
	}
	task_lock (t);
	if (t->state != R2AI_TASK_WAIT_APPROVE || t->tool_sequence != sequence
			|| (r2ai_is_acp (t->provider) && (t->submit_config != core->config
				|| t->sandboxed != r_sandbox_enable (false)))) {
		task_unlock (t);
		queue_unlock (q);
		return false;
	}
	char *tool_name = t->pending_tool_name? strdup (t->pending_tool_name): NULL;
	char *tool_args = t->pending_tool_args? strdup (t->pending_tool_args): NULL;
	t->state = R2AI_TASK_RUN_TOOL;
	task_unlock (t);
	queue_unlock (q);

	bool approve = decision != R2AI_TOOL_DECLINE;
	if (r_config_get_b (core->config, "r2ai.auto.trace")) {
		const char *approval = decision == R2AI_TOOL_AUTO_APPROVE? "automatic": approve? "granted": "declined";
		R_LOG_INFO ("r2ai async task %d | approval: %s", id, approval);
	}
	char *tool_output = NULL;
	bool success = false;
	if (approve) {
		R2AI_ToolResult tool_result = r2ai_execute_approved_tool (cps, tool_name, tool_args, decision != R2AI_TOOL_APPROVE);
		success = tool_result.success;
		tool_output = tool_result.output;
		tool_result.output = NULL;
		r2ai_tool_result_fini (&tool_result);
		if (!tool_output) {
			tool_output = strdup ("<no output>");
		}
		if (interactive) {
			r_cons_printf (core->cons, Color_GREEN "tool result:" Color_RESET " %s\n", tool_output);
		}
	} else {
		tool_output = strdup (TOOL_DECLINED);
		if (interactive) {
			r_cons_printf (core->cons, "declined.\n");
		}
	}

	/* A tool can run another r2ai command, including one that kills this task. */
	queue_lock (q);
	t = find_task_locked (q, id);
	if (t) {
		task_lock (t);
		if (t->state != R2AI_TASK_RUN_TOOL || t->tool_sequence != sequence) {
			task_unlock (t);
			t = NULL;
		}
	}
	if (t) {
		if (approve) {
			r_strbuf_appendf (t->output, "\nTool result (%s):\n%s\n", tool_name? tool_name: "?", tool_output);
		} else if (!interactive) {
			r_strbuf_append (t->output, "\nTool declined by user.\n");
		}
		t->tool_failed = !success;
		resume_tool_locked (t, tool_output);
		task_unlock (t);
	} else {
		free (tool_output);
	}
	queue_unlock (q);
	free (tool_name);
	free (tool_args);
	return true;
}

/* Interactive handler: act on first actionable task (or the given id). */
static void interact_once(RCorePluginSession *cps, int id) {
	RCore *core = cps->core;
	R2AITaskQueue *q = queue (cps);
	R2AITask *t = find_actionable (q, id);
	if (!t) {
		/* Nothing to do - silent by default so cmd.prompt stays clean. */
		return;
	}
	/* queue lock still held */
	task_lock (t);
	R2AITaskState st = t->state;
	int tid = t->id;
	ut64 sequence = t->tool_sequence;
	bool retain = is_done (st) && (t->chat || !r_config_get_b (core->config, "r2ai.async.purge"));
	t->inspected = retain;
	char *output = retain? strdup (r_strbuf_get (t->output)): r_strbuf_drain_nofree (t->output);
	char *err = r_str_new (t->error);
	char *tool_name = t->pending_tool_name? strdup (t->pending_tool_name): NULL;
	char *tool_args = t->pending_tool_args? strdup (t->pending_tool_args): NULL;
	R2AITaskKind kind = t->kind;
	bool yolo = t->submit_config == core->config && t->sandboxed == r_sandbox_enable (false)
		&& r_config_get_b (t->llm_core->config, "r2ai.auto.yolo")
		&& r_config_get_b (core->config, "r2ai.auto.yolo");
	task_unlock (t);
	if (is_done (st) && !retain) {
		drop_task_locked (q, t);
	}
	queue_unlock (q);

	r_cons_printf (core->cons, "\n" Color_BLUE "[async task %d | %s | %s]" Color_RESET "\n", tid, kind_name (kind), state_name (st));
	print_block (core, "", output);
	free (output);
	if (err) {
		r_cons_printf (core->cons, Color_RED "error: %s" Color_RESET "\n", err);
		free (err);
	}

	if (st == R2AI_TASK_WAIT_INPUT) {
		r_cons_println (core->cons, "Waiting for your answer in r2ai -V");
	}
	if (st == R2AI_TASK_WAIT_APPROVE) {
		r_cons_printf (core->cons, Color_YELLOW "pending tool:" Color_RESET " %s\n", tool_name? tool_name: "?");
		if (tool_args) {
			r_cons_printf (core->cons, "args: %s\n", tool_args);
		}
		r_cons_flush (core->cons);

		if (yolo || r_cons_is_interactive (core->cons)) {
			bool approve = yolo || r_cons_yesno (core->cons, 'y', "Run tool %s? (Y/n)", tool_name? tool_name: "?");
			ToolDecision decision = yolo? R2AI_TOOL_AUTO_APPROVE: approve? R2AI_TOOL_APPROVE: R2AI_TOOL_DECLINE;
			answer_wait_approve (cps, tid, sequence, decision, true);
		}
	}
	free (tool_name);
	free (tool_args);
}

// lock the queue and find the task, reports and unlocks when it does not exist
static R2AITask *lookup(RCorePluginSession *cps, int id) {
	R2AITaskQueue *q = queue (cps);
	queue_lock (q);
	R2AITask *t = find_task_locked (q, id);
	if (t) {
		return t;
	}
	queue_unlock (q);
	r_cons_printf (cps->core->cons, "No task with id %d\n", id);
	return NULL;
}

static ut64 read_positive_number(const char **input) {
	const char *start = *input;
	if (*start < '0' || *start > '9') {
		return 0;
	}
	char *end;
	errno = 0;
	ut64 n = strtoull (start, &end, 10);
	if (errno || (*end && !IS_WHITESPACE (*end))) {
		return 0;
	}
	*input = r_str_trim_head_ro (end);
	return n;
}

static void answer_by_id(RCorePluginSession *cps, const char *args, bool approve) {
	RCore *core = cps->core;
	const char *tail = args;
	ut64 task_id = read_positive_number (&tail);
	ut64 expected_sequence = 0;
	if (tail != args && *tail >= '0' && *tail <= '9') {
		expected_sequence = read_positive_number (&tail);
		if (!expected_sequence || *tail || !task_id || task_id > INT_MAX) {
			r_cons_printf (core->cons, "Usage: r2ai -s%c <id> [<sequence>]\n", approve? 'y': 'n');
			return;
		}
	}
	int id = expected_sequence? (int)task_id: (int)r_num_math (core->num, args);
	if (id <= 0) {
		r_cons_printf (core->cons, "Missing task id\n");
		return;
	}
	R2AITaskQueue *q = queue (cps);
	R2AITask *t = lookup (cps, id);
	if (!t) {
		return;
	}
	task_lock (t);
	bool wait_approve = t->state == R2AI_TASK_WAIT_APPROVE;
	ut64 sequence = t->tool_sequence;
	task_unlock (t);
	queue_unlock (q);

	if (!wait_approve) {
		r_cons_printf (core->cons, "Task %d is not waiting for approval\n", id);
		return;
	}
	if (expected_sequence && sequence != expected_sequence) {
		r_cons_printf (core->cons, "No matching pending tool for task %d\n", id);
		return;
	}
	if (answer_wait_approve (cps, id, sequence, approve? R2AI_TOOL_APPROVE: R2AI_TOOL_DECLINE, false)) {
		r_cons_printf (core->cons, "%s task %d\n", approve? "Approved": "Declined", id);
	}
}

/* A visual follow-up stays in its tab. -sc still creates a separate task. */
static const char *continue_task(RCorePluginSession *cps, int id, const char *query, bool visual) {
	RCore *core = cps->core;
	R2AITaskQueue *q = queue (cps);
	R2AITask *t = lookup (cps, id);
	if (!t) {
		return NULL;
	}
	task_lock (t);
	RList *history = NULL;
	R2AIACP *acp = NULL;
	bool needs_tools = false;
	R2AITaskKind kind = t->kind;
	RConfig *config = core->config;
	if (final_response_locked (t)
			&& t->submit_config == config && t->sandboxed == r_sandbox_enable (false)
			&& !strcmp (r_str_get (t->provider), r_str_get (r_config_get (config, "r2ai.api")))) {
		if (r2ai_is_acp (t->provider)) {
			const char *command = r_config_get (config, "r2ai.acp.command");
			const char *previous = r_config_get (t->llm_core->config, "r2ai.acp.command");
			char *cwd = r_sys_getdir ();
			if (t->acp && cwd && !strcmp (cwd, t->acp_cwd) && !strcmp (r_str_get (command), r_str_get (previous))) {
				needs_tools = r_config_get_b (config, "r2ai.async.r2cmd") && !r2ai_acp_tools_requested (t->acp);
				if (!needs_tools) {
					acp = t->acp;
					t->acp = NULL;
				}
			}
			free (cwd);
		}
		bool same_model = !r2ai_is_acp (t->provider) && !strcmp (r_str_get (t->model), r2ai_model (config, t->provider));
		if ((acp && visual) || (same_model && (visual || kind == R2AI_TASK_QUERY))) {
			history = r2ai_msgs_new ();
			RListIter *iter;
			R2AI_Message *message;
			r_list_foreach (t->messages, iter, message) {
				r2ai_msgs_add (history, message);
			}
		}
	}
	task_unlock (t);
	queue_unlock (q);
	if (needs_tools) {
		return "This ACP session started without tools. Set async.r2cmd=false to continue it or start a new task.";
	}
	if (!history && !acp) {
		if (!visual) {
			r_cons_printf (core->cons, "Cannot continue task %d with the current session and provider settings\n", id);
			return NULL;
		}
		return "Restore the original provider and session or press ^N for a new chat";
	}
	R2AITask *next = task_new (cps, kind, query, query, false, history, visual);
	next->acp = acp;
	if (!visual) {
		submit (cps, next);
		return NULL;
	}
	queue_lock (q);
	RListIter *it;
	r_list_foreach (q->tasks, it, t) {
		if (t->id == id) {
			next->id = id;
			next->tool_sequence = t->tool_sequence;
			next->chat = t->chat;
			t->chat = NULL;
			it->data = next;
			task_free (t);
			launch (next);
			queue_unlock (q);
			return NULL;
		}
	}
	queue_unlock (q);
	task_free (next);
	return "Conversation closed";
}

static void continue_query(RCorePluginSession *cps, const char *args) {
	ut64 id = read_positive_number (&args);
	char *query = r2ai_base64_decode_text (args);
	if (!id || id > INT_MAX || R_STR_ISEMPTY (query)) {
		r_cons_println (cps->core->cons, "Usage: r2ai -sc <id> <base64-query>");
	} else {
		const char *error = continue_task (cps, id, query, false);
		if (error) {
			r_cons_println (cps->core->cons, error);
		}
	}
	free (query);
}

static void submit_frontend_result(RCorePluginSession *cps, const char *args) {
	RCore *core = cps->core;
	ut64 id = read_positive_number (&args);
	ut64 sequence = read_positive_number (&args);
	if (!id || id > INT_MAX || !sequence) {
		r_cons_println (core->cons, "Usage: r2ai -sr <id> <sequence> [<base64-output>]");
		return;
	}
	char *output = r2ai_base64_decode_text (args);
	if (!output) {
		r_cons_println (core->cons, "Invalid base64 tool output");
		return;
	}

	R2AITaskQueue *q = queue (cps);
	R2AITask *t = lookup (cps, (int)id);
	if (!t) {
		free (output);
		return;
	}
	task_lock (t);
	bool waiting = t->state == R2AI_TASK_WAIT_FRONTEND && t->tool_sequence == sequence
		&& t->submit_config == core->config && t->sandboxed == r_sandbox_enable (false);
	if (waiting) {
		r_strbuf_appendf (t->output, "\nTool result (%s):\n%s\n", t->pending_tool_name, output);
		resume_tool_locked (t, output);
	}
	task_unlock (t);
	queue_unlock (q);
	if (waiting) {
		r_cons_printf (core->cons, "Accepted tool result for task %d\n", (int)id);
	} else {
		free (output);
		r_cons_printf (core->cons, "No matching pending frontend tool for task %d\n", (int)id);
	}
}

static void kill_task_locked(R2AITaskQueue *q, R2AITask *t) {
	task_lock (t);
	t->cancel_req = true;
	bool force = task_needs_force_kill_locked (t);
	task_unlock (t);
	if (t->gate) {
		r_th_sem_post (t->gate);
	}
	if (force && t->thread) {
		r_th_kill_free (t->thread);
		t->thread = NULL;
	}
	drop_task_locked (q, t);
}

static void kill_by_id(RCorePluginSession *cps, int id) {
	RCore *core = cps->core;
	R2AITaskQueue *q = queue (cps);
	R2AITask *t = lookup (cps, id);
	if (!t) {
		return;
	}
	kill_task_locked (q, t);
	queue_unlock (q);
	r_cons_printf (core->cons, "Killed task %d\n", id);
}

static void kill_all(RCorePluginSession *cps) {
	RCore *core = cps->core;
	R2AITaskQueue *q = queue (cps);
	queue_lock (q);
	int n = 0;
	while (!r_list_empty (q->tasks)) {
		R2AITask *t = r_list_first (q->tasks);
		kill_task_locked (q, t);
		n++;
	}
	queue_unlock (q);
	r_cons_printf (core->cons, "Killed %d task%s\n", n, n == 1? "": "s");
}

static void show_task_by_id(RCorePluginSession *cps, int id) {
	RCore *core = cps->core;
	R2AITaskQueue *q = queue (cps);
	R2AITask *t = lookup (cps, id);
	if (!t) {
		return;
	}
	task_lock (t);
	r_cons_printf (core->cons, "id:     %d\nkind:   %s\nstate:  %s\ntitle:  %s\nmodel:  %s\nprov:   %s\nsteps:  %d\nage:    %ds\n",
		t->id, kind_name (t->kind), state_name (t->state), t->title, r_str_get (t->model),
		r_str_get (t->provider), t->steps, task_age (t));
	if (t->pending_tool_name) {
		r_cons_printf (core->cons, "tool:   %s %s\n", t->pending_tool_name, t->pending_tool_args? t->pending_tool_args: "");
	}
	if (t->error) {
		r_cons_printf (core->cons, "error:  %s\n", t->error);
	}
	print_block (core, "output:\n", r_strbuf_get (t->output));
	task_unlock (t);
	queue_unlock (q);
}

static void show_last_task(RCorePluginSession *cps) {
	RCore *core = cps->core;
	R2AITaskQueue *q = queue (cps);
	queue_lock (q);
	R2AITask *t = r_list_last (q->tasks);
	int id = t? t->id: 0;
	queue_unlock (q);
	if (!id) {
		r_cons_printf (core->cons, "No async tasks\n");
		return;
	}
	show_task_by_id (cps, id);
}

// clang-format off
static RCoreHelpMessage help_msg_r2ai_s = {
	"Usage:", "r2ai", " -s[subcmd]",
	"r2ai", " -s", "list async tasks and completed output",
	"r2ai", " -s?", "show this help",
	"r2ai", " -sj", "list tasks as json, including completed output",
	"r2ai", " -sc <id> <base64-query>", "continue a completed async query in a new task",
	"r2ai", " -sq", "show only async task output",
	"r2ai", " -sqq", "show only final replies from completed async tasks",
	"r2ai", " -ss", "show details of the last created task",
	"r2ai", " -si", "interactive: handle first actionable task",
	"r2ai", " -si <id>", "interactive: handle only task <id>",
	"r2ai", " -sy <id> [<sequence>]", "approve pending tool call for task <id>",
	"r2ai", " -sn <id> [<sequence>]", "decline pending tool call for task <id>",
	"r2ai", " -sr <id> <sequence> [<base64-output>]", "submit a frontend tool result and resume the task",
	"r2ai", " -sa", "wait for tasks and run approved tools until finished or blocked on input",
	"r2ai", " -sp", "purge finished/errored/cancelled tasks",
	"r2ai", " -s <id>", "show details of task <id>",
	"r2ai", " -sk", "kill all tasks",
	"r2ai", " -sk <id>", "kill task <id>",
	NULL
};

static RCoreHelpMessage help_msg_r2ai_s_kill = {
	"r2ai", " -sk", "kill all tasks",
	"r2ai", " -sk <id>", "kill task <id>",
	NULL
};
// clang-format on

static void show_help(RCorePluginSession *cps) {
	RCore *core = cps->core;
	r2ai_cmd_help (core, help_msg_r2ai_s);
}

static void purge_finished(RCorePluginSession *cps) {
	R2AITaskQueue *q = queue (cps);
	queue_lock (q);
	RListIter *it, *tmp;
	R2AITask *t;
	r_list_foreach_safe (q->tasks, it, tmp, t) {
		task_lock (t);
		bool drop = is_done (t->state);
		task_unlock (t);
		if (drop) {
			drop_task_locked (q, t);
		}
	}
	queue_unlock (q);
}

/* Run tools in the command context that owns the task. The worker only makes LLM requests. */
static void service_tools(RCorePluginSession *cps, bool wait) {
	RCore *core = cps->core;
	R2AITaskQueue *q = queue (cps);
	bool sandboxed = r_sandbox_enable (false);
	int last_id = 0;
	for (;;) {
		bool yolo = r_config_get_b (core->config, "r2ai.auto.yolo");
		if (!yolo && !wait) {
			break;
		}
		bool busy = false;
		int id = 0;
		ut64 sequence = 0;
		queue_lock (q);
		RListIter *it;
		R2AITask *t;
		r_list_foreach (q->tasks, it, t) {
			task_lock (t);
			busy |= t->state == R2AI_TASK_PENDING || t->state == R2AI_TASK_RUNNING;
			if (yolo && t->id > last_id && t->state == R2AI_TASK_WAIT_APPROVE
					&& r_config_get_b (t->llm_core->config, "r2ai.auto.yolo")
					&& t->submit_config == core->config && t->sandboxed == sandboxed) {
				id = t->id;
				sequence = t->tool_sequence;
			}
			task_unlock (t);
			if (id) {
				break;
			}
		}
		queue_unlock (q);
		if (id) {
			answer_wait_approve (cps, id, sequence, R2AI_TOOL_AUTO_APPROVE, false);
			if (!wait) {
				last_id = id;
			}
		} else if (wait && busy) {
			r_sys_usleep (100 * 1000); /* 100ms */
		} else {
			break;
		}
	}
}

#include "visual.inc.c"

R_IPI void r2ai_async_cmd(RCorePluginSession *cps, const char *input) {
	RCore *core = cps->core;
	const char *a = input? input: "";
	const char *arg = *a? r_str_trim_head_ro (a + 1): "";
	int id = *arg && strchr ("ik ", *a)? r_num_math (core->num, arg): 0;
	switch (*a) {
	case '?':
		show_help (cps);
		break;
	case 'j':
		service_tools (cps, false);
		show_task_list (cps, R2AI_SHOW_JSON);
		break;
	case 'c':
		continue_query (cps, arg);
		break;
	case 'q':
		service_tools (cps, false);
		show_task_list (cps, a[1] == 'q'? R2AI_SHOW_FINAL: R2AI_SHOW_OUTPUT);
		break;
	case 's':
		show_last_task (cps);
		break;
	case 'i':
		interact_once (cps, id);
		break;
	case 'y':
		answer_by_id (cps, arg, true);
		break;
	case 'n':
		answer_by_id (cps, arg, false);
		break;
	case 'r':
		submit_frontend_result (cps, arg);
		break;
	case 'a':
		service_tools (cps, true);
		break;
	case 'A': /* dispatched by the radare2 command queue */
		service_tools (cps, false);
		break;
	case 'p':
		purge_finished (cps);
		break;
	case 'k':
		if (R_STR_ISEMPTY (arg)) {
			kill_all (cps);
		} else {
			if (id > 0) {
				kill_by_id (cps, id);
			} else {
				r2ai_cmd_help (core, help_msg_r2ai_s_kill);
			}
		}
		break;
	case ' ':
		if (id > 0) {
			show_task_by_id (cps, id);
			break;
		}
		/* fall through */
	case 0:
		service_tools (cps, false);
		show_task_list (cps, R2AI_SHOW_TASKS);
		break;
	default:
		r_core_return_invalid_command (core, "-s", *a);
		break;
	}
}
