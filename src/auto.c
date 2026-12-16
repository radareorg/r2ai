/* Copyright r2ai - 2023-2026 - pancake */

#include "r2ai_priv.h"

// Stats are now stored in R2AI_State->stats, no longer need global variable

// Helper function to format time duration
static char *format_time_duration(time_t seconds) {
	if (seconds < 60) {
		return r_str_newf ("%" PFMT64d "s", (ut64)seconds);
	}
	if (seconds < 3600) {
		return r_str_newf ("%" PFMT64d "m%" PFMT64d "s", (ut64) (seconds / 60), (ut64) (seconds % 60));
	}
	return r_str_newf ("%" PFMT64d "h%" PFMT64d "m%" PFMT64d "s",
		(ut64) (seconds / 3600),
		(ut64) ((seconds % 3600) / 60),
		(ut64) (seconds % 60));
}

// Initialize timing tracking for a run
static void r2ai_stats_init_run(R2AI_State *state, int n_run) {
	time_t run_start = time (NULL);
	if (n_run == 1) {
		// First run, initialize total timing
		state->stats.total_start_time = run_start;
		state->stats.total_tokens = 0;
		state->stats.run_tokens = 0;
		state->stats.total_prompt_tokens = 0;
		state->stats.run_prompt_tokens = 0;
		state->stats.total_completion_tokens = 0;
		state->stats.run_completion_tokens = 0;
	}
	state->stats.start_time = run_start;
}

static void r2ai_print_run_end(RCorePluginSession *cps, const R2AI_Usage *usage, bool quiet) {
	RCore *core = cps->core;
	R2AI_State *state = cps->data;
	if (usage) {
		state->stats.run_tokens = usage->total_tokens;
		state->stats.run_prompt_tokens = usage->prompt_tokens;
		state->stats.run_completion_tokens = usage->completion_tokens;
		state->stats.total_tokens += usage->total_tokens;
		state->stats.total_prompt_tokens += usage->prompt_tokens;
		state->stats.total_completion_tokens += usage->completion_tokens;
	}
	if (quiet) {
		return;
	}

	// Format times for display
	time_t run_time = time (NULL) - state->stats.start_time;
	time_t total_time = time (NULL) - state->stats.total_start_time;
	char *run_time_str = format_time_duration (run_time);
	char *total_time_str = format_time_duration (total_time);

	// Print detailed stats
	r_cons_printf (core->cons, Color_BOLD Color_BLUE "%s | total: %d in: %d out: %d | run: %d in: %d out: %d | %s / %s" Color_RESET "\n", r_config_get (core->config, "r2ai.model"), state->stats.total_tokens, state->stats.total_prompt_tokens, state->stats.total_completion_tokens, state->stats.run_tokens, state->stats.run_prompt_tokens, state->stats.run_completion_tokens, run_time_str, total_time_str);
	r_cons_newline (core->cons);
	r_cons_flush (core->cons);

	free (run_time_str);
	free (total_time_str);
}

static void print_assistant_response(RCore *core, const R2AI_Message *message, bool quiet) {
	if (!quiet) {
		r_cons_printf (core->cons, Color_RED "[Assistant]" Color_RESET);
		if (message->reasoning_content) {
			r_cons_printf (core->cons, Color_GRAY "<thinking>\n%s\n</thinking>" Color_RESET "\n", message->reasoning_content);
			r_cons_newline (core->cons);
			r_cons_flush (core->cons);
		}
	}
	if (message->content && (!quiet || *message->content)) {
		r2ai_print_response (core, message->content);
		r_cons_flush (core->cons);
	}
}

// Helper function to handle final response attempt without tools
static bool handle_final_response_attempt(RCorePluginSession *cps, RList *messages, const char *effective_prompt, bool quiet) {
	RCore *core = cps->core;
	if (r_cons_yesno (core->cons, 1, "Try to produce response without tool calling with collected information? (Y/n)")) {
		char *final_system_prompt = r_str_newf ("%s\n\nIMPORTANT: Do not use any tools. Provide a direct answer based on the collected information.", effective_prompt);
		R2AIArgs args_final = {
			.messages = messages,
			.dorag = true,
			.tools = NULL, // No tools for final response
			.system_prompt = final_system_prompt
		};

		R2AI_ChatResponse *final_response = r2ai_llmcall (cps, args_final);
		if (final_response && final_response->message) {
			const R2AI_Message *final_msg = final_response->message;
			if (!quiet || r_list_empty (final_msg->tool_calls)) {
				print_assistant_response (core, final_msg, quiet);
			}
			// Add final response to messages for completeness
			r2ai_msgs_add (messages, final_msg);
		}
		bool ok = final_response != NULL;
		r2ai_chat_response_free (final_response);
		free (final_system_prompt);
		return ok;
	} else {
		r_cons_printf (core->cons, "Auto mode interrupted without final response.\n");
		r_cons_flush (core->cons);
		return false;
	}
}

// Only built-in tools can be edited. Keep signed provider blocks intact.
static void record_command(R2AI_Message *assistant, R2AI_ToolCall *call, R2AI_ToolResult *result) {
	const char *field = !strcmp (call->name, "r2cmd")? "command": "script";
	PJ *pj = pj_new ();
	pj_o (pj);
	pj_ks (pj, field, result->edited_command);
	pj_end (pj);
	free ((char *)call->arguments);
	call->arguments = pj_drain (pj);
	if (assistant->content_blocks) {
		char *output = r_str_newf ("Executed: %s\n%s", result->edited_command, r_str_get (result->output));
		free (result->output);
		result->output = output;
	}
}

static const char *auto_prompt_get(R2AI_State *state) {
	return (state && R_STR_ISNOTEMPTY (state->prompt_auto))? state->prompt_auto: "";
}

R_IPI char *r2ai_auto_system_prompt(RCorePluginSession *cps) {
	RCore *core = cps->core;
	R2AI_State *state = cps->data;
	const char *base_system = r_config_get (core->config, "r2ai.system");
	const char *prompt_auto = auto_prompt_get (state);
	const char *think_prefix = r_config_get_b (core->config, "r2ai.auto.think")
		? ""
		: "/no_think\nReasoning: Low\n";
	return R_STR_ISNOTEMPTY (base_system)
		? r_str_newf ("%s%s\n\n%s", think_prefix, base_system, prompt_auto)
		: r_str_newf ("%s%s", think_prefix, prompt_auto);
}

R_IPI void r2ai_auto_add_query(RCorePluginSession *cps, RList *messages, const char *query) {
	RCore *core = cps->core;
	const char *commands = r_config_get (core->config, "r2ai.auto.init_commands");
	char *context = NULL;
	if (R_STR_ISNOTEMPTY (commands) && r_config_get_i (core->config, "r2ai.auto.max_runs") > 0) {
		if (!strcmp (commands, "i")) {
			// The built-in initializer collects read-only binary metadata.
			if (r_bin_cur (core->bin)) {
				context = r2ai_cmdstr (core, "i");
			}
		} else {
			PJ *pj = pj_new ();
			pj_o (pj);
			pj_ks (pj, "command", commands);
			pj_end (pj);
			char *args = pj_drain (pj);
			R2AI_ToolResult result = execute_tool (cps, "r2cmd", args);
			free (args);
			if (result.edited_command && R_STR_ISNOTEMPTY (result.output)) {
				context = result.output;
				result.output = NULL;
			}
			r2ai_tool_result_fini (&result);
		}
	}
	char *input = R_STR_ISNOTEMPTY (context)
		? r_str_newf ("Current radare2 session data:\n%s\n\nUser request:\n%s", context, r_str_get (query))
		: NULL;
	R2AI_Message message = { .role = "user", .content = input? input: (char *)query };
	r2ai_msgs_add (messages, &message);
	free (input);
	free (context);
}

static bool run_tools(RCorePluginSession *cps, RList *messages, bool quiet) {
	R2AI_Message *assistant = r_list_last (messages);
	bool interrupted = false;
	RListIter *iter;
	R2AI_ToolCall *call;
	r_list_foreach (assistant->tool_calls, iter, call) {
		R2AI_ToolResult result = { 0 };
		if (!interrupted) {
			char *args = r_str_new (call->arguments);
			result = execute_tool (cps, call->name, args);
			free (args);
			if (result.edited_command) {
				record_command (assistant, call, &result);
			}
			interrupted = !strcmp (r_str_get (result.output), "R2AI_SIGINT");
		}
		const char *output = interrupted? "<user interrupted>": r_str_get_fail (result.output, "<no output>");
		char *hint = result.comment? r_str_newf ("HINT: %s\n%s", result.comment, output): NULL;
		R2AI_Message reply = {
			.role = "tool",
			.tool_call_id = (char *)call->id,
			.content = hint? hint: (char *)output
		};
		r2ai_msgs_add (messages, &reply);
		if (!quiet) {
			r_cons_printf (cps->core->cons, Color_GREEN "Tool result: %s" Color_RESET, reply.content);
		}
		free (hint);
		r2ai_tool_result_fini (&result);
	}
	return !interrupted;
}

R_API bool process_messages(RCorePluginSession *cps, RList *messages, const char *system_prompt, int n_run) {
	RCore *core = cps->core;
	R2AI_State *state = cps->data;
	const bool quiet = r2ai_auto_is_quiet (core);
	const int max_runs = r_config_get_i (core->config, "r2ai.auto.max_runs");
	R2AIArgs args = {
		.messages = messages,
		.dorag = true,
		.system_prompt = system_prompt? system_prompt: auto_prompt_get (state)
	};
	for (; n_run <= max_runs; n_run++) {
		r2ai_stats_init_run (state, n_run);
		args.tools = r2ai_get_tools (core, state);
		R2AI_ChatResponse *response = r2ai_llmcall (cps, args);
		if (!response) {
			return false;
		}
		const R2AI_Message *message = response->message;
		bool done = r_list_empty (message->tool_calls);
		if (!quiet || done) {
			print_assistant_response (core, message, quiet);
		}
		r2ai_msgs_add (messages, message);
		bool interrupted = !done && !run_tools (cps, messages, quiet);
		r2ai_print_run_end (cps, response->usage, quiet);
		r2ai_chat_response_free (response);
		if (interrupted) {
			return handle_final_response_attempt (cps, messages, args.system_prompt, quiet);
		}
		if (done) {
			return true;
		}
	}
	R_LOG_WARN ("Max runs reached (r2ai.auto.max_runs=%d). Increase this setting to allow more model requests.", max_runs);
	return false;
}

R_IPI char *r2ai_acp_auto_query(RCore *core, const char *query) {
	if (!r_bin_cur (core->bin)) {
		return strdup (query);
	}
	char *info = r2ai_cmdstr (core, "i");
	char *input = r_str_newf ("Current radare2 address: 0x%" PFMT64x "\n%s\nUser request:\n%s",
		r_num_get (core->num, "$$"), r_str_get (info), query);
	free (info);
	return input;
}

R_IPI bool cmd_r2ai_a(RCorePluginSession *cps, const char *user_query) {
	RCore *core = cps->core;
	R2AI_State *state = cps->data;
	if (r2ai_is_acp (r_config_get (core->config, "r2ai.api"))) {
		if (r_config_get_b (core->config, "r2ai.auto.reset_on_query")) {
			r2ai_acp_free (state->acp);
			state->acp = NULL;
			r2ai_msgs_clear (r2ai_conversation_get (state));
		}
		char *query = r2ai_acp_auto_query (core, user_query);
		char *answer = r2ai_acp_chat (cps, query, true, true);
		r2ai_print_response (core, answer);
		bool ok = answer != NULL;
		free (answer);
		free (query);
		return ok;
	}
	R_LOG_DEBUG ("cmd_r2ai_a called with query: %s", user_query);
	// Get conversation
	RList *messages = r2ai_conversation_get (state);
	if (!messages) {
		R_LOG_ERROR ("Conversation not initialized");
		return false;
	}

	// Add user query to the conversation (no system prompt)
	// If this is the first message in a new conversation, clear previous history
	if (r_list_empty (messages) || r_config_get_b (core->config, "r2ai.auto.reset_on_query")) {
		r2ai_msgs_clear (messages);
		R_FREE (state->cache_prefix);
	}

	r2ai_auto_add_query (cps, messages, user_query);

	char *system_prompt = r2ai_auto_system_prompt (cps);
	bool ok = process_messages (cps, messages, system_prompt, 1);
	free (system_prompt);
	return ok;
}

static char *log_tostring(const RList *messages, bool color) {
	const char *bold = color? Color_BOLD: "";
	const char *reset = color? Color_RESET: "";
	RStrBuf *sb = r_strbuf_new ("");
	RListIter *iter, *iter2;
	const R2AI_Message *msg;
	R2AI_ToolCall *tc;
	r_list_foreach (messages, iter, msg) {
		const char *role = r_str_get (msg->role);
		bool tool = !strcmp (role, "tool");
		const char *clr = !color? "": !strcmp (role, "user")? Color_GREEN: !strcmp (role, "assistant")? Color_CYAN: tool? Color_MAGENTA: Color_WHITE;
		const char *text = R_STR_ISNOTEMPTY (msg->content)? msg->content: tool? "<no result>": "<no content>";
		r_strbuf_appendf (sb, "%s%s[%s]:%s %s\n", bold, clr, role, reset, text);
		r_list_foreach (msg->tool_calls, iter2, tc) {
			r_strbuf_appendf (sb, "  %s%s[tool call]:%s %s\n", bold, color? Color_MAGENTA: "", reset, tc->name? tc->name: "<unnamed>");
			if (tc->arguments) {
				r_strbuf_appendf (sb, "    %s\n", tc->arguments);
			}
		}
		if (color) {
			r_strbuf_append (sb, "\n");
		}
	}
	return r_strbuf_drain (sb);
}

R_IPI void cmd_r2ai_logs(RCorePluginSession *cps, const char *flags) {
	RCore *core = cps->core;
	RList *messages = r2ai_conversation_get (cps->data);
	if (r_list_empty (messages)) {
		r_cons_printf (core->cons, "No conversation history available\n");
		return;
	}
	if (flags && strchr (flags, 'j')) {
		PJ *pj = pj_new ();
		pj_a (pj);
		RListIter *iter, *iter2;
		const R2AI_Message *msg;
		R2AI_ToolCall *tc;
		r_list_foreach (messages, iter, msg) {
			pj_o (pj);
			pj_ks (pj, "role", r_str_get_fail (msg->role, "unknown"));
			pj_ks (pj, "content", r_str_get (msg->content));
			if (!r_list_empty (msg->tool_calls)) {
				pj_ka (pj, "tool_calls");
				r_list_foreach (msg->tool_calls, iter2, tc) {
					pj_o (pj);
					if (tc->name) {
						pj_ks (pj, "name", tc->name);
					}
					if (tc->arguments) {
						pj_ks (pj, "arguments", tc->arguments);
					}
					pj_end (pj);
				}
				pj_end (pj);
			}
			pj_end (pj);
		}
		pj_end (pj);
		char *json_str = pj_drain (pj);
		r_cons_println (core->cons, json_str);
		free (json_str);
		return;
	}
	char *log = log_tostring (messages, true);
	r_cons_printf (core->cons, Color_BOLD Color_BLUE "[r2ai] Chat Logs (%d messages)" Color_RESET "\n"
		Color_BOLD Color_YELLOW "Note: System prompt is applied automatically but not stored in history" Color_RESET "\n\n%s",
		r_list_length (messages), log);
	free (log);
}

// Helper function to process conversation with LLM and handle result
static void process_conversation_with_llm(RCorePluginSession *cps, bool compact) {
	RCore *core = cps->core;
	R2AI_State *state = cps->data;
	// Get conversation
	RList *messages = r2ai_conversation_get (state);
	if (!messages || r_list_empty (messages)) {
		r_cons_printf (core->cons, "No conversation history available\n");
		return;
	}

	// Format conversation as string
	char *log = log_tostring (messages, false);
	char *log_str = r_str_newf ("Conversation Log:\n%s", log);
	free (log);

	// Load the compact prompt from file
	char *prompt_text = r2ai_load_prompt_text (core, "compact");
	if (!prompt_text) {
		// Fallback to hardcoded prompt
		prompt_text = strdup (compact
				? "Create a compact summary of this conversation that preserves all key information, insights, and context for future reference."
					"Focus on essential details about the binary analysis, tools used, findings, and any important conclusions."
				: "mai create a summary of all the information retrieved from the binary that is relevant for future work");
	}

	// Combine log and prompt
	char *full_input = r_str_newf ("%s\n\n%s", log_str, prompt_text);

	char *error = NULL;
	char *res = r2ai (cps, (R2AIArgs){ .input = full_input, .error = &error, .dorag = false });

	free (log_str);
	free (full_input);
	free (prompt_text);

	if (error) {
		R_LOG_ERROR ("%s", error);
		free (error);
		return;
	}

	if (compact && R_STR_ISEMPTY (r_str_trim_head_ro (r_str_get (res)))) {
		R_LOG_ERROR ("Empty summary, keeping the original conversation");
		free (res);
		return;
	}
	if (res) {
		if (compact) {
			// Clear the conversation and add summary as system message
			r2ai_msgs_clear (messages);
			R_FREE (state->cache_prefix);
			R2AI_Message summary_msg = {
				.role = "system",
				.content = res
			};
			r2ai_msgs_add (messages, &summary_msg);
			r_cons_printf (core->cons, "Conversation compacted. Summary added to history.\n");
		} else {
			// Just print the result
			r_cons_printf (core->cons, "%s\n", res);
		}
		free (res);
	}
}

R_IPI void cmd_r2ai_c(RCorePluginSession *cps) {
	if (r2ai_is_acp (r_config_get (cps->core->config, "r2ai.api"))) {
		r_cons_println (cps->core->cons, "The ACP agent manages conversation context.");
		return;
	}
	process_conversation_with_llm (cps, true);
}

R_IPI void cmd_r2ai_lr(RCorePluginSession *cps) {
	process_conversation_with_llm (cps, false);
}
