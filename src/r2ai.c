/* r2ai - Copyright 2023-2026 pancake */

#define R_LOG_ORIGIN "r2ai"

#include "r2ai.h"
#include "r2ai_priv.h"
#include <ctype.h>
#include <limits.h>

// clang-format off
static RCoreHelpMessage help_msg_r2ai = {
	"Usage:", "r2ai", " [-args] [...]",
	"r2ai", " -v", "Show the plugin version",
	"r2ai", " -Vp?", "Panel chat snapshot, polling and key input",
	"r2ai", " -V", "Open tabbed visual chat (Esc returns to radare2)",
	"r2ai", " -w", "Launch the interactive setup wizard",
	"r2ai", " -d", "Decompile current function",
	"r2ai", " -d [query]", "Ask a question on the current function",
	"r2ai", " -do", "Decompile current function with source offsets",
	"r2ai", " -dr", "Decompile current function (+ 1 level of recursivity)",
	"r2ai", " -a [query]", "Resolve question using auto mode",
	"r2ai", " -b [url]", "set/show base URL for provider API",
	"r2ai", " -e (k(=v))", "Same as '-e r2ai.'",
	"r2ai", " -e data=true", "Include matching local documentation in questions",
	"r2ai", " -e data.path=<dir>", "Choose the Markdown and text directory (~/.config/r2ai/docs)",
	"r2ai", " -E", "Create or edit the r2ai rc file",
	"r2ai", " -E?", "Show help for editing and resetting r2ai files",
	"r2ai", " -K", "Edit the API keys file",
	"r2ai", " -h", "Show this help message",
	"r2ai", " -i [file] [query]", "read file and ask the llm with the given query",
	"r2ai", " -id [hint]", "generate missing SOUL.md and IDENTITY.md files (optional hint)",
	"r2ai", " -ide", "edit SOUL.md and IDENTITY.md personality files",
	"r2ai", " -id-", "delete SOUL.md and IDENTITY.md personality files",
	"r2ai", " -m [model]", "show selected model, list suggested ones, choose one",
	"r2ai", " -p [provider]", "set provider (acp, openai, anthropic, gemini, etc.)",
	"r2ai", " -q", "list available query prompts",
	"r2ai", " -qj", "list available query prompts in JSON",
	"r2ai", " -q [name] (inst)", "run predefined prompt with optional instructions",
	"r2ai", " -r", "enter the chat repl",
	"r2ai", " -s[?ijqynrak*]", "async task queue and tool results (see r2ai -s?)",
	"r2ai", " -L", "show chat logs (See -Lj for json)",
	"r2ai", " -C", "compact conversation history",
	"r2ai", " -LR", "create a log report",
	"r2ai", " -L-[N]", "delete the last (or N last messages from the chat history)",
	"r2ai", " -R", "reset the chat conversation context",
	"r2ai", " -S [text]", "Show the local index or search it without calling the model",
	"r2ai", " -Rq ([text])", "Rebuild the local index and optionally search it",
	"r2ai", " [query]", "query the selected model+provider with the given query",
	NULL
};

static RCoreHelpMessage help_msg_r2ai_E = {
	"Usage:", "r2ai", " -E[?IS][-]",
	"r2ai", " -E?", "Show this help message",
	"r2ai", " -E", "Create or edit the r2ai rc file",
	"r2ai", " -E-", "Reset the r2ai rc file",
	"r2ai", " -EI", "Create or edit IDENTITY.md (also -Ei)",
	"r2ai", " -EI-", "Reset IDENTITY.md (also -Ei-)",
	"r2ai", " -ES", "Create or edit SOUL.md (also -Es)",
	"r2ai", " -ES-", "Reset SOUL.md (also -Es-)",
	NULL
};
// clang-format on

static char *r2ai_default_auto_prompt(void) {
	return strdup (
		"You are working in the current radare2 session. "
		"References such as `this` and `here` can refer to the current address or the loaded binary. "
		"Use session data, earlier analysis, and tools only when they help answer the current request. "
		"Having a binary open does not imply a request to inspect or summarize it.\n\n"
		"Tool use\n"
		"- If the user asks you to inspect this binary or the current address, gather missing evidence from the live session. "
		"Use r2cmd first for direct radare2 commands. Use execute_js only when the inspection needs scripting and that tool is available.\n"
		"- If the user asks you to make a change in the current session, use the available tools to apply the change and verify the result.\n"
		"- If the user only asks how to inspect a binary, explain the commands they can run without calling tools. "
		"If they also ask you to inspect the live session, perform that inspection and explain what you ran.\n"
		"- For example, to check this binary's architecture and bitness, call r2cmd with `iI~arch,bits` if those facts are missing. "
		"For a question about how to check those fields, explain what `iI~arch,bits` shows. Use `iI` to inspect other metadata such as file format.\n\n"
		"Use only the tools available in this request. Inspect each tool result before deciding the next step. "
		"Use the identity and soul for tone and style. "
		"Once you have enough evidence, answer the user's question directly.\n"
		"When asked to decompile a function, infer the original source language and rewrite the code for readability with descriptive names and useful comments.\n");
}

R_API char *r2ai(RCorePluginSession *cps, R2AIArgs args) {
	if (R_STR_ISEMPTY (args.input) && !args.messages) {
		if (args.error) {
			*args.error = r_str_newf ("Usage: r2ai [-h] [prompt]");
		}
		return NULL;
	}

	RList *msgs = args.messages;
	bool own_msgs = false;
	if (args.input || !msgs) {
		msgs = r2ai_msgs_new ();
		own_msgs = true;
		if (args.messages) {
			RListIter *iter;
			R2AI_Message *m;
			r_list_foreach (args.messages, iter, m) {
				r2ai_msgs_add (msgs, m);
			}
		}
		if (args.input) {
			R2AI_Message m = { .role = "user", .content = (char *)args.input };
			r2ai_msgs_add (msgs, &m);
		}
		args.messages = msgs;
	}

	char *content = NULL;
	R2AI_ChatResponse *res = r2ai_llmcall (cps, args);
	if (res) {
		if (res->message && res->message->content) {
			content = strdup (res->message->content);
		}
		r2ai_chat_response_free (res);
	}
	if (own_msgs) {
		r2ai_msgs_free (msgs);
	}
	return content;
}

static bool r2ai_cmd_is_word(const char *cmd, const char *word) {
	const size_t len = strlen (word);
	return !strncmp (cmd, word, len) && (!cmd[len] || IS_WHITESPACE (cmd[len]));
}

static char *r2ai_offset_cmd(const char *cmd) {
	char *trimmed = strdup (cmd);
	r_str_trim (trimmed);
	const char *replacement = NULL;
	if (r2ai_cmd_is_word (trimmed, "pdc")) {
		replacement = "pdco";
	} else if (r2ai_cmd_is_word (trimmed, "pdg")) {
		replacement = "pdgo";
	} else if (r2ai_cmd_is_word (trimmed, "pdd")) {
		replacement = "pddo";
	}
	if (replacement) {
		char *res = r_str_newf ("%s%s", replacement, trimmed + 3);
		free (trimmed);
		return res;
	}
	return trimmed;
}

// Split an address from a source line or an explicit "0x... | code" reply.
static char *split_offset(char *line, bool require_bar) {
	if (!r_str_startswith (line, "0x")) {
		return NULL;
	}
	char *end = line + 2;
	while (IS_HEXCHAR (*end)) {
		end++;
	}
	if (end == line + 2 || !IS_WHITESPACE (*end)) {
		return NULL;
	}
	char *code = (char *)r_str_trim_head_ro (end);
	if (*code == '|') {
		code++;
		if (*code == ' ') {
			code++;
		}
	} else if (require_bar) {
		return NULL;
	}
	*end = 0;
	return code;
}

R_IPI char *r2ai_apply_offsets(const char *source, const char *answer) {
	const char *start = strstr (source, "\n[BEGIN]\n");
	RList *lines = r_str_split_duplist (start? start: source, "\n", true);
	RList *reply = r_str_split_duplist (answer, "\n", false);
	RStrBuf *sb = r_strbuf_new ("");
	RListIter *it, *next;
	char *line;
	int width = 10;
	r_list_foreach_safe (lines, it, next, line) {
		char *code = split_offset (line, false);
		if (code) {
			memmove (line + strlen (line) + 1, code, strlen (code) + 1);
			width = R_MAX (width, (int)strlen (line));
		} else {
			r_list_delete (lines, it);
		}
	}
	r_list_foreach (reply, it, line) {
		char *head = (char *)r_str_trim_head_ro (line);
		char *code = split_offset (head, true);
		const char *offset = NULL;
		const char *addr;
		// A rewritten line needs an explicit source address. Never guess by position.
		r_list_foreach (lines, next, addr) {
			const char *original = addr + strlen (addr) + 1;
			size_t len = strlen (original);
			if (code? !strcmp (head, addr): len && !strncmp (head, original, len)
					&& (!head[len] || !strcmp (head + len, ";"))) {
				if (offset && strcmp (offset, addr)) {
					offset = NULL;
					break;
				}
				offset = addr;
			}
		}
		if (it != reply->head) {
			r_strbuf_append (sb, "\n");
		}
		r_strbuf_appendf (sb, "%*s | %s", width, r_str_get (offset), code? code: line);
	}
	r_list_free (lines);
	r_list_free (reply);
	return r_strbuf_drain (sb);
}

R_IPI char *r2ai_chat(RCorePluginSession *cps, const char *input, bool keep, bool tools) {
	R2AI_State *state = cps->data;
	RList *history = keep? state->conversation: NULL;
	char *answer;
	if (r2ai_is_acp (r_config_get (cps->core->config, "r2ai.api"))) {
		char *error = NULL;
		char *context = r2ai_query_context (cps, input);
		const char *query = context? context: input;
		answer = tools
			? r2ai_acp_auto (cps, &state->acp, query, &error)
			: r2ai_acp_query (cps->core, keep? &state->acp: NULL, query, &error);
		free (context);
		if (error) {
			R_LOG_ERROR ("%s", error);
			free (error);
		}
	} else {
		answer = r2ai (cps, (R2AIArgs){ .input = input, .messages = history, .dorag = true });
	}
	if (history && answer) {
		R2AI_Message user = { .role = "user", .content = (char *)input };
		R2AI_Message assistant = { .role = "assistant", .content = answer };
		r2ai_msgs_add (history, &user);
		r2ai_msgs_add (history, &assistant);
	}
	return answer;
}

static char *ask(RCorePluginSession *cps, const char *input) {
	return r2ai_chat (cps, input, r_config_get_b (cps->core->config, "r2ai.history"), false);
}

static void add_block(RStrBuf *sb, char *dec) {
	r_strbuf_appendf (sb, "\n[BEGIN]\n%s\n[END]\n", r_str_get (dec));
	free (dec);
}

R_IPI bool cmd_r2ai_d(RCorePluginSession *cps, const char *input, const bool recursive, const bool offsets) {
	RCore *core = cps->core;
	const char *lang = r_config_get (core->config, "r2ai.lang");
	RStrBuf *sb = r_strbuf_new (R_STR_ISNOTEMPTY (input)? input: r_config_get (core->config, "r2ai.prompt"));
	if (R_STR_ISEMPTY (input) && R_STR_ISNOTEMPTY (lang)) {
		r_strbuf_appendf (sb, ". Translate the code into %s programming language.", lang);
	}
	char *cmds = strdup (r_config_get (core->config, "r2ai.cmds"));
	RList *cmdslist = r_str_split_list (cmds, ",", -1);
	RListIter *iter;
	const char *cmd;
	RList *refslist = NULL;
	char *refs = NULL;
	if (offsets) {
		r_strbuf_append (sb, "\nPrefix each mapped statement with its exact source address followed by ' | '. "
			"Leave comments and lines without a known address unprefixed.");
	}
	if (recursive) {
		refs = r_core_cmd_str (core, "axff~^C[2]~$$");
		refslist = r_str_split_list (refs, ",", 0);
	}
	RConfigHold *hold = r_config_hold_new (core->config);
	r_config_hold (hold, "scr.color", "scr.utf8", NULL);
	r_config_set_i (core->config, "scr.color", 0);
	r_config_set_b (core->config, "scr.utf8", false);
	r_list_foreach (cmdslist, iter, cmd) {
		char *ocmd = offsets? r2ai_offset_cmd (cmd): NULL;
		const char *dcmd = ocmd? ocmd: cmd;
		add_block (sb, r_core_cmd_str (core, dcmd));
		if (recursive) {
			RListIter *iter2;
			char *at;
			r_list_foreach (refslist, iter2, at) {
				ut64 n = r_num_get (core->num, at);
				if (core->num->nc.errors) {
					continue;
				}
				add_block (sb, r_core_cmd_str_at (core, n, dcmd));
			}
		}
		free (ocmd);
	}
	r_config_hold_restore (hold);
	r_config_hold_free (hold);
	r_list_free (refslist);
	free (refs);
	char *s = r_strbuf_drain (sb);
	bool ok;
	if (r_config_get_b (core->config, "r2ai.async")) {
		const char *q = r_str_get (input);
		char *title = r_str_newf ("-d%s%s%s%s", recursive? "r": "", offsets? "o": "", *q? " ": "", q);
		ok = r2ai_async_query (cps, title, s, offsets) > 0;
		free (title);
	} else {
		char *res = ask (cps, s);
		ok = res != NULL;
		if (res) {
			char *mapped = offsets? r2ai_apply_offsets (s, res): NULL;
			r_cons_printf (core->cons, "%s\n", mapped? mapped: res);
			free (mapped);
		}
		free (res);
	}
	free (s);
	r_list_free (cmdslist);
	free (cmds);
	return ok;
}

R_IPI char *r2ai_render_markdown(RCore *core, const char *text) {
#if R2_VERSION_NUMBER >= 60106
	if (r_config_get_b (core->config, "r2ai.markdown")) {
		return r_core_md2txt (core, text, false);
	}
#endif
	return NULL;
}

R_IPI void r2ai_print_response(RCore *core, const char *text) {
	if (!text) {
		return;
	}
	char *md = r2ai_render_markdown (core, text);
	const char *out = md? md: text;
	r_cons_print (core->cons, out);
	if (!r_str_endswith (out, "\n")) {
		r_cons_newline (core->cons);
	}
	free (md);
}

static void cmd_r2ai_repl(RCorePluginSession *cps) {
	RCore *core = cps->core;
	bool acp = r2ai_is_acp (r_config_get (core->config, "r2ai.api"));
	R2AIACP *session = NULL;
	RConfigHold *hold = r_config_hold_new (core->config);
	r_config_hold (hold, "r2ai.clippy", NULL);
	r_config_set_b (core->config, "r2ai.clippy", true);
	r2ai_wizard_run (cps, true);
	RStrBuf *sb = r_strbuf_new ("");
	while (true) {
		r_line_set_prompt (core->cons->line, "[r2ai]> ");
		const char *ptr = r_line_readline (core->cons);
		if (R_STR_ISEMPTY (ptr)) {
			break;
		}
		if (*ptr == '/') {
			if (ptr[1] == '?' || r_str_startswith (ptr, "/help")) {
				r_cons_println (core->cons, "/help    show this help");
				r_cons_println (core->cons, "/reset   reset conversation");
				r_cons_println (core->cons, "/quit    same as ^D, leave the repl");
			} else if (r_str_startswith (ptr, "/reset")) {
				r2ai_acp_free (session);
				session = NULL;
				r_strbuf_free (sb);
				sb = r_strbuf_new ("");
				continue;
			} else if (r_str_startswith (ptr, "/quit")) {
				break;
			}
		}
		if (acp) {
			char *error = NULL;
			char *context = r2ai_query_context (cps, ptr);
			char *answer = r2ai_acp_query (core, &session, context? context: ptr, &error);
			free (context);
			if (error) {
				R_LOG_ERROR ("%s", error);
			}
			r2ai_print_response (core, answer);
			r_cons_flush (core->cons);
			free (error);
			free (answer);
			continue;
		}
		r_strbuf_appendf (sb, "User: %s\n", ptr);
		char *res = r2ai_chat (cps, r_strbuf_get (sb), false, false);
		if (res) {
			r_strbuf_appendf (sb, "Assistant: %s\n", res);
			if (r_config_get_b (core->config, "r2ai.clippy")) {
				char *cmd = r_str_newf ("?E %s", res);
				r_core_call (core, cmd);
				free (cmd);
			} else {
				r2ai_print_response (core, res);
			}
			r_cons_flush (core->cons);
		}
		free (res);
	}
	r2ai_acp_free (session);
	r_strbuf_free (sb);
	r_config_hold_restore (hold);
	r_config_hold_free (hold);
}

static void cmd_r2ai_i(RCorePluginSession *cps, const char *arg) {
	RCore *core = cps->core;
	char *fname = strdup (arg);
	char *query = strchr (fname, ' ');
	if (query) {
		*query++ = 0;
	}
	char *s = r_file_slurp (fname, NULL);
	if (!s) {
		R_LOG_ERROR ("Cannot open %s", fname);
		free (fname);
		return;
	}
	const char *prompt = R_STR_ISNOTEMPTY (query)? query: "Analyze the contents of the following file:";
	char *q = r_str_newf ("%s\n```\n%s\n```\n", prompt, s);
	free (s);
	char *res = ask (cps, q);
	free (q);
	r2ai_print_response (core, res);
	free (fname);
	free (res);
}

static void cmd_r2ai_m(RCorePluginSession *cps, const char *input) {
	RCore *core = cps->core;
	if (r2ai_is_acp (r_config_get (core->config, "r2ai.api"))) {
		r_cons_println (core->cons, "Select the model in the ACP agent's configuration.");
		return;
	}
	if (R_STR_ISEMPTY (input)) {
		r_cons_printf (core->cons, "%s\n", r2ai_model (core->config, NULL));
	} else {
		r_config_set (core->config, "r2ai.model", input);
	}
}

static bool load_r2airc(RCorePluginSession *cps) {
	char *rc_path = r_file_home (".config/r2ai/rc");
	if (rc_path && r_file_exists (rc_path)) {
		char *content = r_file_slurp (rc_path, NULL);
		if (content) {
			RList *lines = r_str_split_list (content, "\n", -1);
			RListIter *iter;
			char *line;
			r_list_foreach (lines, iter, line) {
				const char *trimmed = r_str_trim_head_ro (line);
				if (R_STR_ISEMPTY (trimmed) || *trimmed == '#') {
					continue;
				}
				if (r_str_startswith (trimmed, "r2ai -")) {
					trimmed += strlen ("r2ai ");
				}
				if (*trimmed == '-') {
					cmd_r2ai (cps, trimmed);
				} else {
					R_LOG_ERROR ("Invalid line in r2ai rc: %s", trimmed);
				}
			}
			r_list_free (lines);
			free (content);
		}
	}
	free (rc_path);
	return true;
}

R_IPI bool r2ai_ensure_config_dir(void) {
	char *dir = r_file_home (".config/r2ai");
	bool ok = dir && r_sys_mkdirp (dir) && r_file_is_directory (dir);
	if (!ok) {
		R_LOG_ERROR ("Cannot create configuration directory %s", dir? dir: "~/.config/r2ai");
	}
	free (dir);
	return ok;
}

R_IPI bool r2ai_edit_config_file(RCons *cons, const char *path, const char *defaults) {
	if (!path) {
		R_LOG_ERROR ("Cannot resolve configuration file path");
		return false;
	}
	if (r_file_exists (path)) {
		defaults = NULL;
	} else if (r_file_is_directory (path)) {
		R_LOG_ERROR ("Cannot edit %s because it is a directory", path);
		return false;
	} else if (!r2ai_ensure_config_dir ()) {
		return false;
	}
	bool canceled = false;
	char *edited = r2ai_cons_editor_cancelable (cons, path, defaults, &canceled);
	bool saved = edited && !canceled;
	free (edited);
	return saved;
}

R_IPI bool r2ai_cmd_edit(RCorePluginSession *cps, const char *suffix, bool reload) {
	RCore *core = cps->core;
	const bool reset_rc = *suffix == '-' && !*r_str_trim_head_ro (suffix + 1);
	if (reset_rc || !*suffix || IS_WHITESPACE (*suffix)) {
		char *path = r_file_home (".config/r2ai/rc");
		bool ok = true;
		if (!reset_rc) {
			ok = r2ai_edit_config_file (core->cons, path, "");
			if (ok && reload) {
				load_r2airc (cps);
			}
		} else if (!path || !r_file_exists (path)) {
			r_cons_println (core->cons, "No r2ai rc file to reset.");
		} else if (r_file_rm (path)) {
			r_cons_printf (core->cons, "Deleted %s\n", path);
		} else {
			R_LOG_ERROR ("Cannot delete %s", path);
			ok = false;
		}
		free (path);
		return ok;
	}
	char selector = tolower ((unsigned char)*suffix);
	if (selector == 'i' || selector == 's') {
		const bool reset = suffix[1] == '-';
		const char *tail = r_str_trim_head_ro (suffix + (reset? 2: 1));
		if (!*tail) {
			return r2ai_claw_update_file (cps, selector, reset);
		}
	}
	r2ai_cmd_help (core, help_msg_r2ai_E);
	return *suffix == '?';
}

static bool cmd_r2ai_id(RCorePluginSession *cps, const char *input) {
	if (r_str_startswith (input, "-id-")) {
		r2ai_claw_delete (cps);
	} else if (r_str_startswith (input, "-ide")) {
		r2ai_claw_edit (cps);
	} else if (r_str_startswith (input, "-id")) {
		r2ai_claw_create (cps, r_str_trim_head_ro (input + 3));
	} else {
		return false;
	}
	return true;
}

R_API void cmd_r2ai(RCorePluginSession *cps, const char *input) {
	RCore *core = cps->core;
	R2AI_State *state = cps->data;
	if (state->running_tool) {
		R_LOG_ERROR ("Cannot invoke r2ai from an active tool call");
		return;
	}
	if (!*input || *input == '?' || r_str_startswith (input, "-h")) {
		r2ai_cmd_help (core, help_msg_r2ai);
	} else if (!strcmp (input, "-v")) {
		r_cons_println (core->cons, "r2ai " R2AI_VERSION);
	} else if (!strcmp (input, "-V")) {
		r2ai_visual (cps);
	} else if (r_str_startswith (input, "-Vp")) {
		r2ai_panel (cps, input + 3);
	} else if (r_str_startswith (input, "-w")) {
		r2ai_wizard_run (cps, false);
	} else if (r_str_startswith (input, "-K")) {
		r2ai_apikeys_edit (cps);
	} else if (r_str_startswith (input, "-E")) {
		r2ai_cmd_edit (cps, input + 2, true);
	} else if (r_str_startswith (input, "-e")) {
		const char *arg = r_str_trim_head_ro (input + 2);
		// Avoid parsing settings such as data.path=~/docs as shell filters.
		r_core_callf (core, "e %s%s", r_str_startswith (arg, "r2ai")? "": "r2ai.", arg);
	} else if (r_str_startswith (input, "-a") || (*input && *input != '-' && r_config_get_b (core->config, "r2ai.auto.query"))) {
		const bool explicit_auto = *input == '-';
		const char *q = explicit_auto? r_str_trim_head_ro (input + 2): input;
		if (r_config_get_b (core->config, "r2ai.async")) {
			char *title = explicit_auto? r_str_newf ("-a %s", q): NULL;
			r2ai_async_auto (cps, title? title: q, q);
			free (title);
		} else {
			cmd_r2ai_a (cps, q);
		}
	} else if (r_str_startswith (input, "-b")) {
		const char *baseurl = r_str_trim_head_ro (input + 2);
		if (R_STR_ISEMPTY (baseurl)) {
			r_cons_printf (core->cons, "%s\n", r_config_get (core->config, "r2ai.baseurl"));
		} else {
			r_config_set (core->config, "r2ai.baseurl", baseurl);
		}
	} else if (r_str_startswith (input, "-L-")) {
		if (r2ai_is_acp (r_config_get (core->config, "r2ai.api"))) {
			r_cons_println (core->cons, "The ACP agent owns chat history. Use r2ai -R to start a new session.");
			return;
		}
		const char *arg = r_str_trim_head_ro (input + 3);
		const int N = atoi (arg);
		RList *messages = r2ai_conversation_get (state);
		if (!messages || r_list_empty (messages)) {
			r_cons_printf (core->cons, "No conversation history available\n");
		} else {
			int count = r2ai_delete_last_messages (messages, N);
			if (count) {
				r_cons_printf (core->cons, "Deleted %d message%s from chat history\n", count, count == 1? "": "s");
			}
		}
	} else if (r_str_startswith (input, "-C")) {
		cmd_r2ai_c (cps);
	} else if (r_str_startswith (input, "-s")) {
		r2ai_async_cmd (cps, input + 2);
	} else if (r_str_startswith (input, "-LR")) {
		cmd_r2ai_lr (cps);
	} else if (r_str_startswith (input, "-L")) {
		cmd_r2ai_logs (cps, input + 2);
	} else if (r_str_startswith (input, "-do")) {
		cmd_r2ai_d (cps, r_str_trim_head_ro (input + 3), false, true);
	} else if (r_str_startswith (input, "-dr")) {
		cmd_r2ai_d (cps, r_str_trim_head_ro (input + 3), true, false);
	} else if (r_str_startswith (input, "-d")) {
		cmd_r2ai_d (cps, r_str_trim_head_ro (input + 2), false, false);
	} else if (r_str_startswith (input, "-S")) {
		r2ai_cmd_search (cps, r_str_trim_head_ro (input + 2), false);
	} else if (cmd_r2ai_id (cps, input)) {
	} else if (r_str_startswith (input, "-i")) {
		cmd_r2ai_i (cps, r_str_trim_head_ro (input + 2));
	} else if (r_str_startswith (input, "-r")) {
		cmd_r2ai_repl (cps);
	} else if (r_str_startswith (input, "-Rq")) {
		r2ai_cmd_search (cps, r_str_trim_head_ro (input + 3), true);
	} else if (r_str_startswith (input, "-R")) {
		RList *messages = r2ai_conversation_get (state);
		if (!state->acp && r_list_empty (messages)) {
			r_cons_printf (core->cons, "No conversation history to reset\n");
		} else {
			r2ai_acp_free (state->acp);
			state->acp = NULL;
			r2ai_msgs_clear (messages);
			R_FREE (state->cache_prefix);
			r_cons_printf (core->cons, "Chat conversation context has been reset\n");
		}
	} else if (r_str_startswith (input, "-m")) {
		cmd_r2ai_m (cps, r_str_trim_head_ro (input + 2));
	} else if (r_str_startswith (input, "-p")) {
		const char *provider = r_str_trim_head_ro (input + 2);
		if (R_STR_ISEMPTY (provider)) {
			r_cons_printf (core->cons, "%s\n", r_config_get (core->config, "r2ai.api"));
		} else {
			r_config_set (core->config, "r2ai.api", provider);
		}
	} else if (r_str_startswith (input, "-qj")) {
		r2ai_cmd_qj (cps, r_str_trim_head_ro (input + 3));
	} else if (r_str_startswith (input, "-q")) {
		r2ai_cmd_q (cps, r_str_trim_head_ro (input + 2));
	} else if (r_str_startswith (input, "-")) {
		r2ai_cmd_help (core, help_msg_r2ai);
	} else {
		if (r_config_get_b (core->config, "r2ai.async")) {
			r2ai_async_query (cps, input, input, false);
		} else {
			char *res = ask (cps, input);
			r2ai_print_response (core, res);
			free (res);
		}
	}
}

static bool cb_r2ai_async_tools(void *user, void *data) {
	const RConfigNode *node = data;
	const char *value = r_str_trim_head_ro (node->value);
	if (!*value) {
		return true;
	}
	RList *tools = r2ai_frontend_tools_parse (value);
	if (!tools) {
		return false;
	}
	r2ai_tools_free (tools);
	return true;
}

static bool cb_r2ai_api(void *user, void *data) {
	RCore *core = (RCore *)user;
	RConfigNode *node = (RConfigNode *)data;
	if (*node->value == '?') {
		r2ai_list_providers (core, NULL);
		return false;
	}
	// Validate the provider name
	const R2AIProvider *p = r2ai_get_provider (node->value);
	if (p) {
		return true;
	}
	R_LOG_ERROR ("Invalid provider '%s'. Use '?' to list valid providers.", node->value);
	return false;
}

static bool cb_r2ai_model(void *user, void *data) {
	RConfigNode *node = (RConfigNode *)data;
	RCore *core = (RCore *)user;
	const char *api = r_config_get (core->config, "r2ai.api");
	if (R_STR_ISEMPTY (api)) {
		api = R2AI_DEFAULT_PROVIDER;
	}
	if (*node->value == '?') {
		// Try to fetch models dynamically first
		RList *models = r2ai_fetch_available_models (core, api);
		if (models && !r_list_empty (models)) {
			RListIter *iter;
			char *model;
			r_list_foreach (models, iter, model) {
				r_cons_println (core->cons, model);
			}
			r_list_free (models);
		} else {
			// Fallback to static lists if dynamic fetching fails
			const R2AIProvider *p = r2ai_get_provider (api);
			if (p) {
				if (p->api_type == R2AI_API_OLLAMA) {
					char *s = r_sys_cmd_str ("ollama ls", NULL, NULL);
					if (s) {
						RList *items = r_str_split_list (s, "\n", 0);
						RListIter *iter;
						char *item;
						r_list_foreach (items, iter, item) {
							if (R_STR_ISEMPTY (item) || r_str_startswith (item, "NAME")) {
								continue;
							}
							char *s = strchr (item, ' ');
							if (s) {
								*s = 0;
							}
							r_cons_println (core->cons, item);
						}
						r_list_free (items);
						free (s);
					}
				} else {
					R_LOG_ERROR ("Cannot list models for this provider");
				}
			} else {
				R_LOG_ERROR ("Invalid provider");
			}
		}
		return false;
	}
	return true;
}

static bool cb_r2ai_http_backend(void *user, void *data) {
	RCore *core = (RCore *)user;
	RConfigNode *node = (RConfigNode *)data;
	if (*node->value == '?') {
		r_cons_println (core->cons, "auto");
		r_cons_println (core->cons, "libcurl");
		r_cons_println (core->cons, "socket");
		r_cons_println (core->cons, "system");
		r_cons_println (core->cons, "curl");
		r_cons_println (core->cons, "pwsh");
		r_cons_println (core->cons, "powershell");
		r_cons_println (core->cons, "r2curl");
		return false;
	}
	// Validate the backend
	if (!strcmp (node->value, "auto") ||
		!strcmp (node->value, "libcurl") ||
		!strcmp (node->value, "socket") ||
		!strcmp (node->value, "system") ||
		!strcmp (node->value, "curl") ||
		!strcmp (node->value, "pwsh") ||
		!strcmp (node->value, "powershell") ||
		!strcmp (node->value, "r2curl")) {
		return true;
	}
	R_LOG_ERROR ("Invalid backend '%s'. Use '?' to list valid backends.", node->value);
	return false;
	// return false; // always return false to test
}

static bool cb_r2ai_effort(void *user, void *data) {
	RCore *core = user;
	RConfigNode *node = data;
	const char *effort;
	if (*node->value == '?') {
		r_cons_println (core->cons, "default\ndisabled\nminimal\nlow\nmedium\nhigh\nxhigh\nmax");
	} else if (r2ai_parse_effort (node->value, &effort)) {
		return true;
	} else {
		R_LOG_ERROR ("Invalid effort '%s'. See e r2ai.effort=?", node->value);
	}
	return false;
}

static bool cb_thinking_budget(void *user, void *data) {
	RConfigNode *node = data;
	const char *s = node->value;
	if (!strcmp (s, "-1") || (*s && !s[strspn (s, "0123456789")] && strtoull (s, NULL, 10) <= INT_MAX)) {
		return true;
	}
	R_LOG_ERROR ("Use -1 for no budget, 0 to disable thinking or a positive token count");
	return false;
}

static bool cb_r2ai_apitype(void *user, void *data) {
	RCore *core = (RCore *)user;
	RConfigNode *node = (RConfigNode *)data;
	if (*node->value == '?') {
		r_cons_println (core->cons, "chat");
		r_cons_println (core->cons, "generate");
		return false;
	}
	if (!strcmp (node->value, "chat") || !strcmp (node->value, "generate")) {
		return true;
	}
	R_LOG_ERROR ("Invalid apitype '%s'. Use chat or generate.", node->value);
	return false;
}

R_IPI bool r2ai_init(RCorePluginSession *cps) {
	RCore *core = cps->core;
	// Initialize state
	R2AI_State *state = R_NEW0 (R2AI_State);
	cps->data = state;
	state->prompt_auto = r2ai_default_auto_prompt ();
	r2ai_markdown_init (&state->markdown);

	// Initialize conversation container
	r2ai_conversation_init (state);

	RListIter *tail = core->config->nodes->tail;
	r_config_lock (core->config, false);
	r_config_set_cb (core->config, "r2ai.api", R2AI_DEFAULT_PROVIDER, &cb_r2ai_api);
	{
		RStrBuf *sb = r_strbuf_new ("LLM provider to use (");
		r2ai_list_providers (core, sb);
		r_strbuf_append (sb, ")");
		char *desc = r_strbuf_drain (sb);
		r_config_desc (core->config, "r2ai.api", desc);
		free (desc);
	}
	r_config_set_cb (core->config, "r2ai.http.backend", "auto", &cb_r2ai_http_backend); // Options: auto, libcurl, socket, system, curl, pwsh, powershell, r2curl
	r_config_desc (core->config, "r2ai.http.backend", "HTTP backend to use (auto, libcurl, socket, system, curl, pwsh, powershell, r2curl)");
	r_config_set_cb (core->config, "r2ai.model", "", &cb_r2ai_model);
	r_config_desc (core->config, "r2ai.model", "Model override (empty selects the provider default, see r2ai -m)");
	r_config_set (core->config, "r2ai.baseurl", "");
	r_config_desc (core->config, "r2ai.baseurl", "Full provider API root, including the scheme and any required path");
	r_config_set (core->config, "r2ai.acp.command", "pmai --acp");
	r_config_desc (core->config, "r2ai.acp.command", "ACP stdio agent command and arguments");
	r_config_set_i (core->config, "r2ai.acp.timeout", 300);
	r_config_desc (core->config, "r2ai.acp.timeout", "ACP setup and prompt timeout in seconds (each)");
	r_config_set_cb (core->config, "r2ai.apitype", "chat", &cb_r2ai_apitype);
	r_config_desc (core->config, "r2ai.apitype", "Chat completions (default) or native Ollama generate operation");
	r_config_set_b (core->config, "r2ai.cacheck", false);
	r_config_desc (core->config, "r2ai.cacheck", "Warn when chat requests are not append-only and may miss provider prompt-cache hits");
	r_config_set_i (core->config, "r2ai.max_tokens", 4096); // max output tokens, or max total tokens
	r_config_desc (core->config, "r2ai.max_tokens", "Maximum tokens for LLM responses (output/total depending on provider)");
	r_config_set_cb (core->config, "r2ai.effort", "default", &cb_r2ai_effort);
	r_config_desc (core->config, "r2ai.effort", "Reasoning effort (default, disabled, minimal, low, medium, high, xhigh, max)");
	r_config_set_cb (core->config, "r2ai.thinking_budget", "-1", &cb_thinking_budget);
	r_config_desc (core->config, "r2ai.thinking_budget", "Thinking tokens (-1 unset, 0 disable thinking, positive budget where supported)");
	r_config_set_i (core->config, "r2ai.thinking_tokens", 0);
	r_config_desc (core->config, "r2ai.thinking_tokens", "Deprecated: use r2ai.thinking_budget instead");
	r_config_set (core->config, "r2ai.temperature", "");
	r_config_desc (core->config, "r2ai.temperature", "Sampling temperature for HTTP requests (empty uses the provider default)");
	r_config_set_b (core->config, "r2ai.deterministic", false);
	r_config_desc (core->config, "r2ai.deterministic", "Remove randomness from responses by forcing greedy sampling parameters (overrides r2ai.temperature)");
	r_config_set (core->config, "r2ai.cmds", "pdc");
	r_config_desc (core->config, "r2ai.cmds", "Default command sequence used by automation (e.g. 'pdc')");
	r_config_set (core->config, "r2ai.hlang", "english");
	r_config_desc (core->config, "r2ai.hlang", "Response language for templates such as -q explain");
	r_config_set (core->config, "r2ai.lang", "C");
	r_config_desc (core->config, "r2ai.lang", "Programming language hint used in prompts (e.g. C, C++, Rust)");
	r_config_set_b (core->config, "r2ai.data", false);
	r_config_desc (core->config, "r2ai.data", "Send matching documentation from r2ai.data.path with questions");
	r_config_set (core->config, "r2ai.data.path", "~/.config/r2ai/docs");
	r_config_desc (core->config, "r2ai.data.path", "Directory of Markdown (.md, .markdown) and .txt documentation for r2ai.data");
	r_config_set_i (core->config, "r2ai.data.nth", 10);
	r_config_desc (core->config, "r2ai.data.nth", "Number of top-matching documents to include from local data for context");
	r_config_set (
		core->config, "r2ai.system", "You are an assistant in radare2. "
			"Answer the user's current request directly and match the level of detail to it. "
			"Keep greetings and small talk brief. "
			"Skip unsolicited session recaps, command suggestions, and offers of further help. "
			"Base answers about the binary on relevant context and tool results. "
			"State what cannot be determined when the evidence is insufficient. "
			"When the user asks how to inspect a binary, explain which radare2 commands they can run.");
	r_config_set (
		core->config, "r2ai.prompt", "Rewrite this function and respond ONLY with code, replace goto/labels "
			"with if/else/for, use NO explanations, NO markdown, Simplify as much as "
			"possible, use better variable names, take function arguments and "
			"strings from comments like 'string:'");
	r_config_set (core->config, "r2ai.promptdir", "~/.config/r2ai/prompts");
	r_config_desc (core->config, "r2ai.promptdir", "Directory containing .r2ai.md prompt files");
	r_config_set_b (core->config, "r2ai.clippy", false);
	r_config_desc (core->config, "r2ai.clippy", "Responses from the llm will be displayed by clippy");
	r_config_set_b (core->config, "r2ai.wizard", true);
	r_config_desc (core->config, "r2ai.wizard", "Run the setup wizard automatically on the first interactive chat session");
	r_config_set_b (core->config, "r2ai.markdown", true);
	r_config_desc (core->config, "r2ai.markdown", "Render LLM responses using the radare2 markdown colorizer");
	r_config_set_i (core->config, "r2ai.auto.max_runs", 500);
	r_config_desc (core->config, "r2ai.auto.max_runs", "Maximum model requests per auto-mode or async tool loop");
	r_config_set_b (core->config, "r2ai.auto.verbose", true);
	r_config_desc (core->config, "r2ai.auto.verbose", "Show tool output when running automated actions");
	r_config_set (core->config, "r2ai.auto.init_commands", "i"); // "aaa;iI;afl~[3]"
	r_config_desc (core->config, "r2ai.auto.init_commands", "Commands used to collect initial auto-mode context (empty disables it)");
	r_config_set_b (core->config, "r2ai.auto.query", false);
	r_config_desc (core->config, "r2ai.auto.query", "Use auto mode for bare r2ai queries");
	r_config_set_b (core->config, "r2ai.auto.trace", false);
	r_config_desc (core->config, "r2ai.auto.trace", "Log tool negotiation and approval without request or response contents");
	r_config_set_b (core->config, "r2ai.auto.yolo", false);
	r_config_desc (core->config, "r2ai.auto.yolo", "Execute potentially dangerous commands in auto mode without asking");
	r_config_set_b (core->config, "r2ai.quiet", true);
	r_config_desc (core->config, "r2ai.quiet", "Hide intermediate replies, tool output, and usage statistics in synchronous auto mode");
	r_config_set_b (core->config, "r2ai.history", false);
	r_config_desc (core->config, "r2ai.history", "Keep direct queries (r2ai [query], -d, -i) in the conversation context (see -L, -R)");
	r_config_set_b (core->config, "r2ai.auto.reset_on_query", false);
	r_config_desc (core->config, "r2ai.auto.reset_on_query", "Reset auto-mode conversation state on new user queries");
	r_config_set_b (core->config, "r2ai.auto.think", true);
	r_config_desc (core->config, "r2ai.auto.think", "Enable thinking/reasoning in auto mode prompts (true/false)");

	r_config_set_i (core->config, "r2ai.http.timeout", 240);
	r_config_desc (core->config, "r2ai.http.timeout", "HTTP client timeout (seconds) for provider API calls");
	r_config_set_i (core->config, "r2ai.http.max_retries", 3);
	r_config_desc (core->config, "r2ai.http.max_retries", "Maximum number of HTTP retries for failed requests");
	r_config_set_i (core->config, "r2ai.http.max_backoff", 30);
	r_config_desc (core->config, "r2ai.http.max_backoff", "Maximum backoff time (seconds) between HTTP retries");
	char *http_headers = r_sys_getenv ("R2AI_HEADERS");
	r_config_set (core->config, "r2ai.http.headers", r_str_get (http_headers));
	free (http_headers);
	r_config_desc (core->config, "r2ai.http.headers", "Extra HTTP headers ('\\n' separated 'Name: value'; defaults to R2AI_HEADERS env)");
	r_config_set_b (core->config, "r2ai.auto.raw", false);
	r_config_desc (core->config, "r2ai.auto.raw", "Use prompt engineering for tool calling instead of native API support (true/false)");
	r_config_set_b (core->config, "r2ai.auto.ask", true);
	r_config_desc (core->config, "r2ai.auto.ask", "Allow ask_user to pause interactive chats for decisions");
	r_config_set_b (core->config, "r2ai.auto.usejs", true);
	r_config_desc (core->config, "r2ai.auto.usejs", "Enable/disable the execute_js tool for auto mode (true/false)");
	r_config_set_b (core->config, "r2ai.auto.slim", true);
	r_config_desc (core->config, "r2ai.auto.slim", "Use slim mode for auto commands (temporarily disable asm.lines.fcn and scr.utf8)");
	r_config_set_b (core->config, "r2ai.debug", false);
	r_config_desc (core->config, "r2ai.debug", "Log HTTP methods, redacted endpoints, and response status codes");
	r_config_set_b (core->config, "r2ai.async", false);
	r_config_desc (core->config, "r2ai.async", "Run LLM calls in background threads (see r2ai -s, -si)");
	r_config_set_b (core->config, "r2ai.async.purge", true);
	r_config_desc (core->config, "r2ai.async.purge", "Drop completed/errored/cancelled async tasks after status listings");
	r_config_set_b (core->config, "r2ai.async.r2cmd", false);
	r_config_desc (core->config, "r2ai.async.r2cmd", "Offer the built-in r2cmd tool in async queries outside auto mode");
	r_config_set_cb (core->config, "r2ai.async.tools", "", cb_r2ai_async_tools);
	r_config_desc (core->config, "r2ai.async.tools", "Frontend-owned functions for async tasks (OpenAI tools JSON array or base64: encoded JSON)");
	// New nodes are appended until r_config_lock sorts the list.
	state->config_keys = r_list_newf (free);
	RListIter *it = tail? tail->n: core->config->nodes->head;
	for (; it; it = it->n) {
		RConfigNode *node = it->data;
		r_list_append (state->config_keys, strdup (node->name));
	}
	r_config_lock (core->config, true);

	r2ai_async_init (state);

	return load_r2airc (cps);
}

R_API bool r2ai_fini(RCorePluginSession *cps) {
	RCore *core = cps->core;
	R2AI_State *state = cps->data;
	if (!state) {
		return true;
	}
	r2ai_async_fini (state);
	RListIter *it;
	char *name;
	r_list_foreach (state->config_keys, it, name) {
		r_config_rm (core->config, name);
	}
	r_list_free (state->config_keys);
	r2ai_conversation_free (state);
	r2ai_acp_free (state->acp);
	r2ai_tools_free (state->tools);
	r_vdb_free (state->db);
	free (state->db_path);
	free (state->prompt_auto);
	free (state->vertex_token);
	free (state->cache_prefix);
	free (state);
	cps->data = NULL;
	return true;
}

static bool r_cmd_r2ai_client(RCorePluginSession *cps, const char *input) {
	if (r_str_startswith (input, "r2ai")) {
		cmd_r2ai (cps, r_str_trim_head_ro (input + 4));
		return true;
	}
	return false;
}

// PLUGIN Definition Info
RCorePlugin r_core_plugin_r2ai = {
	.meta = {
		.name = "r2ai",
		.desc = "r2ai plugin in plain C",
		.author = "pancake",
		.version = R2AI_VERSION,
		.license = "MIT",
	},
	.init = r2ai_init,
	.fini = r2ai_fini,
	.call = r_cmd_r2ai_client,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_CORE,
	.data = &r_core_plugin_r2ai,
	.abiversion = R2_ABIVERSION,
	.pkgname = "r2ai",
	.version = R2_VERSION
};
#endif
