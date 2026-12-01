/* r2ai - Copyright 2023-2026 pancake */

#define R_LOG_ORIGIN "rawtools"
#include "r2ai.h"
#include "r2ai_priv.h"

static const char *R2CMD_PROMPT =
	"Common radare2 commands you can use with r2cmd:\n"
	"- i: Show binary information\n"
	"- iI: Show detailed binary info\n"
	"- iz: Show strings\n"
	"- afl: List functions\n"
	"- pdf @ function: Disassemble function\n"
	"- px @ address: Show hexdump\n"
	"- aaa: Analyze all\n"
	"- s address: Seek to address\n"
	"- ? command: Get help\n\n"
	"To run radare2 commands, use the r2cmd tool with JSON arguments.\n\n"
	"TOOL: r2cmd\n"
	"USAGE: TOOL: r2cmd {\"command\": \"your_command_here\"}\n\n"
	"Example: TOOL: r2cmd {\"command\": \"i\"}\n";

// Function to parse raw tool call from response text
static bool parse_raw_tool_call(const char *response, char **tool_name, char **tool_args) {
	if (!response || !tool_name || !tool_args) {
		return false;
	}

	*tool_name = NULL;
	*tool_args = NULL;

	// First try to parse "TOOL: " format
	const char *tool_prefix = "TOOL: ";
	const char *line_start = response;

	while ((line_start = strstr (line_start, tool_prefix))) {
		// Check if it's at the beginning of a line
		if (line_start == response || *(line_start - 1) == '\n') {
			// Found a tool call
			const char *tool_start = line_start + strlen (tool_prefix);
			const char *space_pos = strchr (tool_start, ' ');

			if (space_pos) {
				// Extract tool name
				size_t name_len = space_pos - tool_start;
				*tool_name = r_str_ndup (tool_start, name_len);

				// Extract arguments (rest of the line)
				*tool_args = strdup (space_pos + 1);

				// Trim whitespace from arguments (simple implementation)
				if (*tool_args) {
					char *start = *tool_args;
					while (*start && (*start == ' ' || *start == '\t')) {
						start++;
					}
					char *end = start + strlen (start) - 1;
					while (end > start && (*end == ' ' || *end == '\t' || *end == '\n' || *end == '\r')) {
						end--;
					}
					*(end + 1) = '\0';
					if (start != *tool_args) {
						memmove (*tool_args, start, strlen (start) + 1);
					}
				}

				return true;
			}
		}
		line_start += strlen (tool_prefix);
	}

	return false;
}

// Function to handle rawtools mode in LLM call
R_IPI R2AI_ChatResponse *r2ai_rawtools_llmcall(RCorePluginSession *cps, const R2AIProvider *p, R2AIArgs args) {
	const char *user_system = args.system_prompt;
	if (R_STR_ISEMPTY (user_system)) {
		user_system = "You are a reverse engineer using radare2. The binary is loaded. Use r2cmd tool for analysis.";
	}

	// Check for initial command output in messages
	char *init_output = NULL;
	if (args.messages) {
		RList *msgs = args.messages;
		int n_msgs = r_list_length (msgs);
		for (int i = 0; i < n_msgs; i++) {
			R2AI_Message *msg = r_list_get_n (msgs, i);
			if (msg && msg->role && !strcmp (msg->role, "system") && msg->content &&
				strstr (msg->content, "Here is some information about the binary")) {
				init_output = strdup (msg->content);
				break;
			}
		}
	}

	RStrBuf *prompt = r_strbuf_new (user_system);
	if (init_output) {
		r_strbuf_appendf (prompt, "\n\n%s", init_output);
	}
	free (init_output);
	r_strbuf_append (prompt, "\n\nTo call a tool, write TOOL: <name> <JSON arguments> on its own line. "
		"If you do not need a tool, answer directly.\n");
	RListIter *iter;
	const R2AI_Tool *tool;
	r_list_foreach (args.tools, iter, tool) {
		if (!strcmp (tool->name, "r2cmd")) {
			r_strbuf_appendf (prompt, "\n%s", R2CMD_PROMPT);
		} else {
			r_strbuf_appendf (prompt, "\nTool %s: %s\nParameter schema: %s\n",
				tool->name, r_str_get (tool->description), r_str_get (tool->parameters));
		}
	}
	char *base_prompt = r_strbuf_drain (prompt);
	char *enhanced_system_prompt = r2ai_claw_system_prompt (base_prompt);
	free (base_prompt);

	R2AIArgs rawtools_args = args;
	rawtools_args.system_prompt = enhanced_system_prompt;
	rawtools_args.tools = NULL;

	R2AI_ChatResponse *response = r2ai_send (cps, p, rawtools_args);
	free (enhanced_system_prompt);

	if (!response || !response->message || !response->message->content) {
		return response;
	}

	R_LOG_DEBUG ("[RAWTOOLS] Raw model response: %s", response->message->content);

	char *tool_name = NULL;
	char *tool_args = NULL;

	if (parse_raw_tool_call (response->message->content, &tool_name, &tool_args)) {
		R_LOG_DEBUG ("Raw tool call detected: %s with args: %s", tool_name, tool_args);

		R2AI_Message *modified_message = R_NEW0 (R2AI_Message);
		if (!modified_message) {
			free (tool_name);
			free (tool_args);
			return response;
		}
		modified_message->role = strdup ("assistant");

		if (r2ai_tool_find (args.tools, tool_name)) {
			char *content = strdup (response->message->content? response->message->content: "");
			if (content) {
				char *tool_line = strstr (content, "TOOL: ");
				if (tool_line) {
					char *line_end = strchr (tool_line, '\n');
					if (line_end) {
						memmove (tool_line, line_end + 1, strlen (line_end + 1) + 1);
					} else {
						*tool_line = '\0';
					}
				}
				modified_message->content = content;
			}

			modified_message->tool_calls = r_list_new ();
			if (modified_message->tool_calls) {
				modified_message->tool_calls->free = (RListFree)r2ai_tool_call_free;
				R2AI_ToolCall *tc = R_NEW0 (R2AI_ToolCall);
				if (tc) {
					char id_buf[32];
					snprintf (id_buf, sizeof (id_buf), "rawtool_%d", (int)time (NULL));
					tc->name = tool_name;
					tc->arguments = tool_args;
					tc->id = strdup (id_buf);
					r_list_append (modified_message->tool_calls, tc);
					tool_name = NULL;
					tool_args = NULL;
				}
			}
		} else {
			char *errmsg = r_str_newf ("Unknown tool: %s", tool_name);
			modified_message->content = errmsg;
		}

		if (response->message) {
			r2ai_message_free ((R2AI_Message *)response->message);
		}
		*(R2AI_Message **)&response->message = modified_message;
		free (tool_name);
		free (tool_args);
		return response;
	}

	// No tool call found
	free (tool_name);
	free (tool_args);

	if (!response->message || !response->message->content || !*response->message->content) {
		R_LOG_DEBUG ("No tool call found and no content, falling back to normal mode");

		r2ai_chat_response_free (response);

		R2AI_ChatResponse *fallback_response = r2ai_send (cps, p, args);

		if (fallback_response && fallback_response->message && fallback_response->message->content && *fallback_response->message->content) {
			return fallback_response;
		}

		r2ai_chat_response_free (fallback_response);

		R2AI_ChatResponse *warning_response = R_NEW0 (R2AI_ChatResponse);
		R2AI_Message *msg = R_NEW0 (R2AI_Message);
		if (msg) {
			msg->role = strdup ("assistant");
			msg->content = strdup ("Warning: LLM provided no response content");
			*((R2AI_Message **)&warning_response->message) = msg;
		}
		R_LOG_WARN ("LLM provided no response content");
		return warning_response;
	}

	return response;
}
