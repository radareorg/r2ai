#include "r2ai_priv.h"
#include <assert.h>

typedef enum {
	PLAIN_QUERY,
	AUTO_ANSWER,
	OPENAI_CHAT,
	OLLAMA_CHAT,
	ANTHROPIC_CHAT,
	GEMINI_CHAT,
	GEMINI_RAW,
	FRONTEND_CHAT,
	FRONTEND_RAW,
	CONTINUATION,
	TEXT_FRONTEND,
	QUERY_R2CMD,
	TEXT_R2CMD,
	EMPTY_QUERY,
} Fixture;

static Fixture fixture;
static int requests;
static bool decline_first;
static const char *expected_context;
static const char *frontend_output = "{\"answer\":\"a; @ | `b` # café\"}\nnext line";
static const char *followup = "Follow up; keep \"quotes\", `pdc` and café.\nSecond line.";

char *r_file_home(const char *path) {
	return NULL;
}

char *r2ai_http_get(RCore *core, const char *url, const char **headers, int *code, int *length) {
	assert (false);
	return NULL;
}

static void check_string(const RJson *node, const char *key, const char *expected) {
	const char *actual = r_json_get_str (node, key);
	assert (actual && !strcmp (actual, expected));
}

static const char *tool_reply(void) {
	switch (fixture) {
	case OPENAI_CHAT:
		return "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"tool_calls\":["
			"{\"id\":\"first\",\"function\":{\"name\":\"r2cmd\",\"arguments\":\"{\\\"command\\\":\\\"?e fixture_a\\\"}\"}},"
			"{\"id\":\"second\",\"function\":{\"name\":\"r2cmd\",\"arguments\":\"{\\\"command\\\":\\\"?e fixture_b\\\"}\"}}]}}]}";
	case FRONTEND_CHAT:
		return "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"tool_calls\":["
			"{\"id\":\"lookup_a\",\"function\":{\"name\":\"lookup_note\",\"arguments\":\"{\\\"title\\\":\\\"a\\\"}\"}},"
			"{\"id\":\"local\",\"function\":{\"name\":\"r2cmd\",\"arguments\":\"{\\\"command\\\":\\\"?e fixture_builtin\\\"}\"}},"
			"{\"id\":\"lookup_b\",\"function\":{\"name\":\"lookup_note\",\"arguments\":\"{\\\"title\\\":\\\"b\\\"}\"}}]}}]}";
	case OLLAMA_CHAT:
		return "{\"message\":{\"role\":\"assistant\",\"tool_calls\":["
			"{\"function\":{\"name\":\"r2cmd\",\"arguments\":{\"command\":\"?e fixture_a\"}}},"
			"{\"function\":{\"name\":\"r2cmd\",\"arguments\":{\"command\":\"?e fixture_b\"}}}]}}";
	case ANTHROPIC_CHAT:
		return "{\"content\":["
			"{\"type\":\"tool_use\",\"id\":\"first\",\"name\":\"r2cmd\",\"input\":{\"command\":\"?e fixture_a\"}},"
			"{\"type\":\"tool_use\",\"id\":\"second\",\"name\":\"r2cmd\",\"input\":{\"command\":\"?e fixture_b\"}}]}";
	case GEMINI_RAW:
		return "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"TOOL: r2cmd {\\\"command\\\":\\\"?e fixture_a\\\"}\"}]}}]}";
	case FRONTEND_RAW:
		return "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"TOOL: lookup_note {\\\"title\\\":\\\"a\\\"}\"}]}}]}";
	default:
		return NULL;
	}
}

static const char *final_reply(void) {
	switch (fixture) {
	case AUTO_ANSWER:
		return "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"/bin/ls\","
			"\"reasoning_content\":\"fixture reasoning\"}}],"
			"\"usage\":{\"prompt_tokens\":1031,\"completion_tokens\":4,\"total_tokens\":1035}}";
	case OLLAMA_CHAT:
		return "{\"message\":{\"role\":\"assistant\",\"content\":\"fixture answer\"}}";
	case ANTHROPIC_CHAT:
		return "{\"content\":[{\"type\":\"thinking\",\"thinking\":\"fixture reasoning\",\"signature\":\"sig\"},"
			"{\"type\":\"text\",\"text\":\"fixture answer\"}]}";
	case GEMINI_CHAT:
		return "{\"candidates\":[{\"content\":{\"parts\":["
			"{\"text\":\"fixture reasoning\",\"thought\":true},{\"text\":\"fixture \"},{\"text\":\"answer\"}]}}]}";
	case GEMINI_RAW:
	case FRONTEND_RAW:
		return "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"fixture answer\"}]}}]}";
	default:
		return "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"fixture answer\"}}]}";
	}
}

static void check_gemini_results(const RJson *messages, bool vertex) {
	assert (messages->children.count == 3);
	const RJson *model = r_json_item (messages, 1);
	check_string (model, "role", "model");
	const RJson *parts = r_json_get (model, "parts");
	const size_t first_index = vertex? 0: 1;
	assert (parts && parts->children.count == first_index + 2);
	if (!vertex) {
		check_string (r_json_item (parts, 0), "text", "fixture introduction");
	}
	const RJson *first_part = r_json_item (parts, first_index);
	check_string (first_part, "thoughtSignature", "c2lnbmF0dXJl");
	const RJson *first_call = r_json_get (first_part, "functionCall");
	const RJson *second_call = r_json_get (r_json_item (parts, first_index + 1), "functionCall");
	check_string (r_json_get (first_call, "args"), "command", "?e fixture_a");
	check_string (r_json_get (second_call, "args"), "command", "?e fixture_b");

	const RJson *user = r_json_item (messages, 2);
	check_string (user, "role", "user");
	parts = r_json_get (user, "parts");
	assert (parts && parts->children.count == 2);
	const RJson *first = r_json_get (r_json_item (parts, 0), "functionResponse");
	const RJson *second = r_json_get (r_json_item (parts, 1), "functionResponse");
	check_string (first, "name", "r2cmd");
	check_string (second, "name", "r2cmd");
	if (vertex) {
		assert (!r_json_get (first_call, "id") && !r_json_get (first, "id"));
	} else {
		check_string (first_call, "id", "provider_first");
		check_string (first, "id", "provider_first");
	}
	assert (!r_json_get (second_call, "id") && !r_json_get (second, "id"));
	assert (strstr (r_str_get (r_json_get_str (r_json_get (first, "response"), "output")), "fixture_a"));
	assert (strstr (r_str_get (r_json_get_str (r_json_get (second, "response"), "output")), "fixture_b"));
}

static void check_results(const RJson *messages) {
	const RJson *last = r_json_item (messages, messages->children.count - 1);
	if (fixture == FRONTEND_CHAT) {
		const RJson *first = r_json_item (messages, messages->children.count - 3);
		const RJson *builtin = r_json_item (messages, messages->children.count - 2);
		check_string (first, "role", "tool");
		check_string (first, "tool_call_id", "lookup_a");
		check_string (first, "content", frontend_output);
		check_string (builtin, "tool_call_id", "local");
		assert (strstr (r_str_get (r_json_get_str (builtin, "content")), "fixture_builtin"));
		check_string (last, "role", "tool");
		check_string (last, "tool_call_id", "lookup_b");
		check_string (last, "content", "");
		return;
	}
	if (fixture == FRONTEND_RAW) {
		check_string (last, "role", "user");
		check_string (r_json_item (r_json_get (last, "parts"), 0), "text", frontend_output);
		return;
	}
	if (fixture == GEMINI_RAW) {
		check_string (last, "role", "user");
		const RJson *part = r_json_item (r_json_get (last, "parts"), 0);
		assert (strstr (r_str_get (r_json_get_str (part, "text")), "fixture_a"));
		return;
	}
	const RJson *first = NULL;
	const RJson *second = NULL;
	if (fixture == ANTHROPIC_CHAT) {
		check_string (last, "role", "user");
		const RJson *content = r_json_get (last, "content");
		assert (content && content->children.count == 2);
		first = r_json_item (content, 0);
		second = r_json_item (content, 1);
		check_string (first, "tool_use_id", "first");
		check_string (second, "tool_use_id", "second");
	} else {
		first = r_json_item (messages, messages->children.count - 2);
		second = last;
		check_string (first, "role", "tool");
		check_string (second, "role", "tool");
		if (fixture == OLLAMA_CHAT) {
			check_string (first, "tool_name", "r2cmd");
			check_string (second, "tool_name", "r2cmd");
		} else {
			check_string (first, "tool_call_id", "first");
			check_string (second, "tool_call_id", "second");
		}
	}
	assert (strstr (r_str_get (r_json_get_str (first, "content")), decline_first? "user declined": "fixture_a"));
	assert (strstr (r_str_get (r_json_get_str (second, "content")), "fixture_b"));
}

char *r2ai_post(RCore *core, const char *name, const char *url, const char **headers, const char *data, int *code, char **error) {
	char *copy = strdup (data);
	RJson *request = r_json_parse (copy);
	assert (request);
	if (fixture == OLLAMA_CHAT) {
		check_string (request, "think", "medium");
		assert (!r_json_get (request, "thinking_token_budget"));
		assert (!r_json_get (request, "reasoning_effort"));
	} else if (fixture == ANTHROPIC_CHAT) {
		const RJson *thinking = r_json_get (request, "thinking");
		if (!strcmp (r_config_get (core->config, "r2ai.api"), "vertex-anthropic")) {
			check_string (thinking, "type", "adaptive");
			assert (!r_json_get (thinking, "budget_tokens"));
			check_string (r_json_get (request, "output_config"), "effort", "medium");
		} else {
			check_string (thinking, "type", "enabled");
			assert (r_json_get_num (thinking, "budget_tokens") == 3001);
			assert (!r_json_get (request, "output_config"));
		}
	} else if (fixture == GEMINI_CHAT) {
		const RJson *config = r_json_get (request, "generationConfig");
		const RJson *thinking = r_json_get (config, "thinkingConfig");
		if (!strcmp (name, "vertex_gemini")) {
			assert (strstr (url, "/models/" R2AI_GEMINI_DEFAULT_MODEL ":generateContent"));
			check_string (thinking, "thinkingLevel", "MEDIUM");
			assert (!r_json_get (thinking, "thinkingBudget"));
		} else {
			assert (strstr (url, "/models/gemini-2.5-flash:generateContent"));
			assert (r_json_get_num (thinking, "thinkingBudget") == 3001);
			assert (!r_json_get (thinking, "thinkingLevel"));
		}
	}
	const bool gemini = fixture == GEMINI_CHAT || fixture == GEMINI_RAW || fixture == FRONTEND_RAW;
	const bool vertex = !strcmp (name, "vertex_gemini");
	const RJson *messages = r_json_get (request, gemini? "contents": "messages");
	assert (messages && messages->children.count);
	if (fixture == QUERY_R2CMD || fixture == TEXT_R2CMD) {
		const RJson *tools = r_json_get (request, "tools");
		assert (tools && tools->children.count == 1);
		check_string (r_json_get (r_json_item (tools, 0), "function"), "name", "r2cmd");
		const char *reply;
		if (!requests) {
			check_string (messages->children.last, "content", "rename all the functions");
			reply = fixture == TEXT_R2CMD
				? "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":"
					"\"<tool_call>{\\\"name\\\":\\\"r2cmd\\\",\\\"arguments\\\":{\\\"command\\\":\\\"afn fixture_renamed 0x1000\\\"}}</tool_call>\"}}]}"
				: "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"tool_calls\":["
					"{\"id\":\"rename\",\"function\":{\"name\":\"r2cmd\","
					"\"arguments\":\"{\\\"command\\\":\\\"afn fixture_renamed 0x1000\\\"}\"}}]}}]}";
		} else {
			check_string (r_json_item (messages, 3), "role", "tool");
			if (requests == 2) {
				check_string (messages->children.last, "content", followup);
			}
			reply = final_reply ();
		}
		requests++;
		r_json_free (request);
		free (copy);
		*code = 200;
		return strdup (reply);
	}
	if (fixture == TEXT_FRONTEND || fixture == EMPTY_QUERY) {
		const char *reply;
		if (fixture == EMPTY_QUERY) {
			reply = "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"  \","
				"\"reasoning_content\":\"thinking only\"}}]}";
		} else if (!requests) {
			reply = "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":"
				"\"Checking.\\n<tool_call>{\\\"name\\\":\\\"lookup_note\\\","
				"\\\"arguments\\\":{}}</tool_call>\"}}]}";
		} else {
			const RJson *tool = messages->children.last;
			check_string (tool, "role", "tool");
			check_string (tool, "content", frontend_output);
			reply = final_reply ();
		}
		requests++;
		r_json_free (request);
		free (copy);
		*code = 200;
		return strdup (reply);
	}
	if (fixture == CONTINUATION) {
		const char *reply = final_reply ();
		const RJson *user = r_json_item (messages, 1);
		check_string (user, "role", "user");
		check_string (user, "content", "fixture query");
		if (!requests) {
			assert (messages->children.count == 2);
			reply = "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"tool_calls\":["
				"{\"id\":\"note\",\"function\":{\"name\":\"lookup_note\",\"arguments\":\"{}\"}}]}}]}";
		} else {
			const RJson *tool = r_json_item (messages, 3);
			check_string (tool, "role", "tool");
			check_string (tool, "content", frontend_output);
			if (requests == 2) {
				assert (messages->children.count == 6);
				const RJson *assistant = r_json_item (messages, 4);
				check_string (assistant, "role", "assistant");
				check_string (assistant, "content", "fixture answer");
				const RJson *next = r_json_item (messages, 5);
				check_string (next, "role", "user");
				check_string (next, "content", followup);
			} else {
				assert (requests == 1 && messages->children.count == 4);
			}
		}
		requests++;
		r_json_free (request);
		free (copy);
		*code = 200;
		return strdup (reply);
	}
	if (!requests) {
		const char *prompt;
		if (gemini) {
			const RJson *system = r_json_get (request, "systemInstruction");
			prompt = r_json_get_str (r_json_item (r_json_get (system, "parts"), 0), "text");
		} else if (fixture == ANTHROPIC_CHAT) {
			prompt = r_json_get_str (request, "system");
		} else {
			const RJson *system = r_json_item (messages, 0);
			check_string (system, "role", "system");
			prompt = r_json_get_str (system, "content");
		}
		assert (prompt);
		assert (strstr (prompt, "Keep greetings and small talk brief"));
		assert (strstr (prompt, "Skip unsolicited session recaps, command suggestions"));
		if (fixture == FRONTEND_RAW) {
			assert (strstr (prompt, "Tool lookup_note: Look up a note; preserve its text"));
			assert (strstr (prompt, "\"title\":{\"type\":\"string\"}"));
			assert (!strstr (prompt, "TOOL: r2cmd"));
		} else if (fixture != PLAIN_QUERY) {
			assert (strstr (prompt, "Use session data, earlier analysis, and tools only when they help answer the current request"));
			assert (strstr (prompt, "Use r2cmd first for direct radare2 commands"));
			assert (strstr (prompt, "explain the commands they can run without calling tools"));
		}
	}
	const RJson *tools = r_json_get (request, "tools");
	if (fixture == PLAIN_QUERY || fixture == GEMINI_RAW || fixture == FRONTEND_RAW) {
		assert (!tools);
	} else {
		const RJson *tool = tools? r_json_item (tools, 0): NULL;
		if (fixture == GEMINI_CHAT) {
			const RJson *declarations = r_json_get (tool, "functionDeclarations");
			assert (declarations && declarations->children.count == 2);
			check_string (r_json_item (declarations, 1), "name", "execute_js");
			tool = r_json_item (declarations, 0);
			const RJson *parameters = r_json_get (tool, "parametersJsonSchema");
			check_string (parameters, "type", "object");
			const RJson *properties = r_json_get (parameters, "properties");
			check_string (r_json_get (properties, "command"), "type", "string");
		} else if (fixture != ANTHROPIC_CHAT) {
			tool = r_json_get (tool, "function");
		}
		check_string (tool, "name", "r2cmd");
		assert (strstr (r_str_get (r_json_get_str (tool, "description")), "First choice for direct inspection"));
		if (fixture == FRONTEND_CHAT) {
			assert (tools->children.count == 3);
			const RJson *frontend = r_json_get (r_json_item (tools, 2), "function");
			check_string (frontend, "name", "lookup_note");
			check_string (frontend, "description", "Look up a note; preserve its text");
			const RJson *parameters = r_json_get (frontend, "parameters");
			const RJson *properties = r_json_get (parameters, "properties");
			check_string (r_json_get (properties, "title"), "type", "string");
		}
	}
	if (expected_context && !requests) {
		const RJson *user = r_json_item (messages, messages->children.count - 1);
		const char *content = r_json_get_str (user, "content");
		assert (content && strstr (content, "Current radare2 session data:\n") && strstr (content, expected_context));
		assert (strstr (content, "User request:\nfixture query"));
	}
	if (requests) {
		assert (requests == 1 && fixture != PLAIN_QUERY);
		if (fixture == GEMINI_CHAT) {
			check_gemini_results (messages, vertex);
		} else {
			check_results (messages);
		}
	}
	const bool send_call = !requests++ && fixture != PLAIN_QUERY && fixture != AUTO_ANSWER;
	r_json_free (request);
	free (copy);
	*code = 200;
	if (send_call && fixture == GEMINI_CHAT) {
		return r_str_newf ("{\"candidates\":[{\"content\":{\"parts\":[%s"
			"{\"thoughtSignature\":\"c2lnbmF0dXJl\",\"functionCall\":{%s\"name\":\"r2cmd\",\"args\":{\"command\":\"?e fixture_a\"}}},"
			"{\"functionCall\":{\"name\":\"r2cmd\",\"args\":{\"command\":\"?e fixture_b\"}}}]}}]}",
			vertex? "": "{\"text\":\"fixture introduction\"},",
			vertex? "": "\"id\":\"provider_first\",");
	}
	return strdup (send_call? tool_reply (): final_reply ());
}

static int queue_frontend_task(RCorePluginSession *cps, const char *query) {
	RCons *cons = cps->core->cons;
	r_cons_reset (cons);
	cmd_r2ai (cps, query);
	int id = 0;
	const char *output = r_cons_get_buffer (cons, NULL);
	assert (output && sscanf (output, "[async] task %d queued", &id) == 1);
	cmd_r2ai (cps, "-sa");
	return id;
}

static void check_frontend_wait(RCorePluginSession *cps, int id, int sequence, const char *args, const char *call_id) {
	RCons *cons = cps->core->cons;
	r_cons_reset (cons);
	cmd_r2ai (cps, "-sj");
	char *output = strdup (r_cons_get_buffer (cons, NULL));
	RJson *status = r_json_parse (output);
	assert (status);
	const RJson *tasks = r_json_get (status, "tasks");
	assert (tasks && tasks->children.last);
	const RJson *task = tasks->children.last;
	assert (r_json_get_num (task, "id") == id);
	check_string (task, "state", "wait-frontend");
	check_string (task, "pending_tool", "lookup_note");
	check_string (task, "pending_tool_args", args);
	assert (r_json_get_num (task, "pending_tool_sequence") == sequence);
	if (call_id) {
		check_string (task, "pending_tool_call_id", call_id);
	}
	r_json_free (status);
	free (output);
}

static void frontend_result(RCorePluginSession *cps, int id, int sequence, const char *encoded) {
	char *cmd = r_str_newf ("-sr %d %d %s", id, sequence, encoded);
	cmd_r2ai (cps, cmd);
	free (cmd);
}

static void check_frontend_tools(RCorePluginSession *cps) {
	RConfig *cfg = cps->core->config;
	const char *key = "r2ai.async.tools";
	const char *definitions = "[{\"type\":\"function\",\"function\":{\"name\":\"lookup_note\","
		"\"description\":\"Look up a note; preserve its text\","
		"\"parameters\":{\"type\":\"object\",\"properties\":{\"title\":{\"type\":\"string\"}}}}}]";
	assert (r_config_set (cfg, key, definitions));
	r_config_set (cfg, key, "[{\"type\":\"function\",\"function\":{\"name\":\"r2cmd\"}}]");
	assert (!strcmp (r_config_get (cfg, key), definitions));

	requests = 0;
	fixture = PLAIN_QUERY;
	r_config_set_b (cfg, "r2ai.auto.query", false);
	r_config_set (cfg, "r2ai.api", "ollama");
	r_config_set (cfg, "r2ai.baseurl", "http://fixture.invalid/v1");
	cmd_r2ai (cps, "fixture query");
	assert (requests == 1);

	requests = 0;
	fixture = FRONTEND_CHAT;
	r_config_set_b (cfg, "r2ai.async", true);
	r_config_set_b (cfg, "r2ai.auto.raw", false);
	int id = queue_frontend_task (cps, "-a fixture query");
	check_frontend_wait (cps, id, 1, "{\"title\":\"a\"}", "lookup_a");
	assert (requests == 1);
	char *approve = r_str_newf ("-sy %d", id);
	cmd_r2ai (cps, approve);
	free (approve);
	frontend_result (cps, id, 1, "AA=="); // embedded NUL
	check_frontend_wait (cps, id, 1, "{\"title\":\"a\"}", "lookup_a");

	// Clearing the catalog affects future tasks while this task owns its snapshot.
	assert (r_config_set (cfg, key, "[]"));
	char *encoded = r_base64_encode_dyn ((const ut8 *)frontend_output, -1);
	frontend_result (cps, id, 1, encoded);
	cmd_r2ai (cps, "-sa");
	check_frontend_wait (cps, id, 3, "{\"title\":\"b\"}", "lookup_b");
	frontend_result (cps, id, 1, encoded);
	check_frontend_wait (cps, id, 3, "{\"title\":\"b\"}", "lookup_b");
	frontend_result (cps, id, 3, "");
	cmd_r2ai (cps, "-sa");
	assert (requests == 2);

	requests = 0;
	fixture = FRONTEND_RAW;
	r_config_set (cfg, "r2ai.api", "gemini");
	r_config_set (cfg, "r2ai.baseurl", "");
	r_config_set_b (cfg, "r2ai.auto.raw", true);
	char *catalog = r_base64_encode_dyn ((const ut8 *)definitions, -1);
	char *register_cmd = r_str_newf ("-e async.tools=base64:%s", catalog);
	cmd_r2ai (cps, register_cmd);
	free (catalog);
	free (register_cmd);
	id = queue_frontend_task (cps, "fixture query");
	check_frontend_wait (cps, id, 1, "{\"title\":\"a\"}", NULL);
	frontend_result (cps, id, 1, encoded);
	free (encoded);
	cmd_r2ai (cps, "-sa");
	assert (requests == 2);

	requests = 0;
	id = queue_frontend_task (cps, "fixture query");
	check_frontend_wait (cps, id, 1, "{\"title\":\"a\"}", NULL);
	char *kill = r_str_newf ("-sk %d", id);
	cmd_r2ai (cps, kill);
	free (kill);
	cmd_r2ai (cps, "-sa");
	assert (requests == 1);
}

static void check_query_continuation(RCorePluginSession *cps) {
	RConfig *cfg = cps->core->config;
	RCons *cons = cps->core->cons;
	r_config_set_b (cfg, "r2ai.async", true);
	r_config_set_b (cfg, "r2ai.auto.raw", false);
	r_config_set_b (cfg, "r2ai.auto.query", false);
	r_config_set (cfg, "r2ai.api", "ollama");
	r_config_set (cfg, "r2ai.baseurl", "http://fixture.invalid/v1");
	requests = 0;
	fixture = CONTINUATION;
	const int id = queue_frontend_task (cps, "fixture query");
	check_frontend_wait (cps, id, 1, "{}", "note");
	char *encoded = r_base64_encode_dyn ((const ut8 *)followup, -1);
	char *command = r_str_newf ("-sc %d %s", id, encoded);
	free (encoded);
	r_cons_reset (cons);
	cmd_r2ai (cps, command);
	assert (strstr (r_cons_get_buffer (cons, NULL), "Cannot continue task"));
	assert (requests == 1);
	encoded = r_base64_encode_dyn ((const ut8 *)frontend_output, -1);
	frontend_result (cps, id, 1, encoded);
	free (encoded);
	cmd_r2ai (cps, "-sa");
	assert (requests == 2);

	const char *previous_model = r_config_get (cfg, "r2ai.model");
	char *model = strdup (r_str_get (previous_model));
	r_config_set (cfg, "r2ai.model", "different-fixture-model");
	r_cons_reset (cons);
	cmd_r2ai (cps, command);
	assert (strstr (r_cons_get_buffer (cons, NULL), "Cannot continue task"));
	assert (requests == 2);
	r_config_set (cfg, "r2ai.model", model);
	free (model);

	const int next = queue_frontend_task (cps, command);
	free (command);
	assert (next != id && requests == 3);
	r_cons_reset (cons);
	cmd_r2ai (cps, "-sj");
	char *output = strdup (r_cons_get_buffer (cons, NULL));
	RJson *status = r_json_parse (output);
	const RJson *task = r_json_get (status, "tasks")->children.last;
	assert (r_json_get_num (task, "id") == next);
	check_string (task, "response", "fixture answer");
	r_json_free (status);
	free (output);
}

static int check_finished_task(RCorePluginSession *cps, int id, const char *state, const char *key, const char *value) {
	RCons *cons = cps->core->cons;
	r_cons_reset (cons);
	cmd_r2ai (cps, "-sj");
	char *output = strdup (r_cons_get_buffer (cons, NULL));
	RJson *status = r_json_parse (output);
	const RJson *task = r_json_get (status, "tasks")->children.last;
	assert (r_json_get_num (task, "id") == id);
	check_string (task, "state", state);
	check_string (task, key, value);
	int age = r_json_get_num (task, "age");
	r_json_free (status);
	free (output);
	return age;
}

static void check_empty_and_text_replies(RCorePluginSession *cps) {
	requests = 0;
	fixture = TEXT_FRONTEND;
	int id = queue_frontend_task (cps, "fixture query");
	check_frontend_wait (cps, id, 1, "{}", NULL);
	char *encoded = r_base64_encode_dyn ((const ut8 *)frontend_output, -1);
	frontend_result (cps, id, 1, encoded);
	free (encoded);
	cmd_r2ai (cps, "-sa");
	assert (requests == 2);
	check_finished_task (cps, id, "complete", "response", "fixture answer");

	fixture = EMPTY_QUERY;
	r_config_set (cps->core->config, "r2ai.async.tools", "[]");
	id = queue_frontend_task (cps, "fixture query");
	int age = check_finished_task (cps, id, "error", "error", "model finished without a reply");
	r_sys_sleep (1);
	assert (age == check_finished_task (cps, id, "error", "error", "model finished without a reply"));
}

static void check_query_command_tool(RCorePluginSession *cps, Fixture format) {
	RCore *core = cps->core;
	RConfig *cfg = core->config;
	r_config_set_b (cfg, "r2ai.auto.query", false);
	r_config_set_b (cfg, "r2ai.auto.yolo", false);
	r_config_set_b (cfg, "r2ai.async.r2cmd", true);
	r_config_set_b (cfg, "r2ai.auto.raw", false);
	r_config_set (cfg, "r2ai.async.tools", "[]");
	r_core_cmd0 (core, "af+ 0x1000 fixture_original");
	fixture = format;
	requests = 0;
	const int id = queue_frontend_task (cps, "rename all the functions");
	assert (requests == 1);
	check_finished_task (cps, id, "wait-approve", "kind", "query");
	char *command = r_str_newf ("-sy %d 2", id);
	cmd_r2ai (cps, command);
	free (command);
	cmd_r2ai (cps, "-sa");
	assert (requests == 1);
	char *functions = r_core_cmd_str (core, "afl~fixture_original");
	assert (R_STR_ISNOTEMPTY (functions));
	free (functions);

	command = r_str_newf ("-sy %d 1", id);
	cmd_r2ai (cps, command);
	free (command);
	cmd_r2ai (cps, "-sa");
	assert (requests == 2);
	check_finished_task (cps, id, "complete", "response", "fixture answer");
	functions = r_core_cmd_str (core, "afl~fixture_renamed");
	assert (R_STR_ISNOTEMPTY (functions));
	free (functions);
	r_core_cmd0 (core, "af- 0x1000");

	char *encoded = r_base64_encode_dyn ((const ut8 *)followup, -1);
	command = r_str_newf ("-sc %d %s", id, encoded);
	free (encoded);
	const int next = queue_frontend_task (cps, command);
	free (command);
	assert (requests == 3 && next != id);
	check_finished_task (cps, next, "complete", "response", "fixture answer");
}

static void check_sync_auto_output(RCorePluginSession *cps) {
	RConfig *cfg = cps->core->config;
	RCons *cons = cps->core->cons;
	fixture = AUTO_ANSWER;
	r_config_set_b (cfg, "r2ai.auto.query", true);
	r_config_set_b (cfg, "r2ai.markdown", false);
	r_cons_push (cons);
	cons->context->noflush = true;
	requests = 0;
	cmd_r2ai (cps, "filepath of this file?");
	assert (requests == 1);
	assert (!strcmp (r_str_get (r_cons_get_buffer (cons, NULL)), "/bin/ls\n"));

	r_cons_reset (cons);
	r_config_set_b (cfg, "r2ai.quiet", false);
	requests = 0;
	cmd_r2ai (cps, "filepath of this file?");
	assert (requests == 1);
	const char *output = r_str_get (r_cons_get_buffer (cons, NULL));
	assert (strstr (output, "[Assistant]") && strstr (output, "fixture reasoning"));
	assert (strstr (output, "/bin/ls") && strstr (output, "total: 1035"));
	r_cons_pop (cons);

	r_config_set_b (cfg, "r2ai.quiet", true);
	r_config_set_b (cfg, "r2ai.markdown", true);
	r_config_set_b (cfg, "r2ai.auto.query", false);
	fixture = PLAIN_QUERY;
}

int main(int argc, char **argv) {
	RCore *core = r_core_new ();
	RCorePluginSession cps = { .core = core };
	int original_keys = r_list_length (core->config->nodes);
	assert (r2ai_init (&cps));
	RConfig *cfg = core->config;
	r_cons_set_interactive (core->cons, false);
	r_config_set_b (cfg, "r2ai.auto.verbose", false);
	r_config_set_b (cfg, "r2ai.auto.reset_on_query", true);
	r_config_set_b (cfg, "r2ai.async.purge", false);
	r_config_set (cfg, "r2ai.auto.init_commands", "");
	r_config_set_b (cfg, "r2ai.cacheck", true);
	r_config_set_b (cfg, "r2ai.history", true);
	cmd_r2ai (&cps, "fixture query");
	assert (requests == 1);
	R2AI_State *state = cps.data;
	char *prefix = strdup (state->cache_prefix);
	requests = 0;
	cmd_r2ai (&cps, "next query");
	assert (r_str_startswith (state->cache_prefix, prefix));
	free (prefix);
	cmd_r2ai (&cps, "-R");
	r_config_set_b (cfg, "r2ai.history", false);
	r_config_set_b (cfg, "r2ai.cacheck", false);
	check_sync_auto_output (&cps);
	requests = 0;
	r_config_set_b (cfg, "r2ai.async", true);
	r_config_set_b (cfg, "r2ai.auto.yolo", true);
	r_config_set_b (cfg, "r2ai.cacheck", true);
	cmd_r2ai (&cps, "fixture query");
	cmd_r2ai (&cps, "-sa");
	assert (requests == 1);
	assert (!((R2AI_State *)cps.data)->cache_prefix);
	r_config_set_b (cfg, "r2ai.cacheck", false);

	requests = 0;
	fixture = OPENAI_CHAT;
	expected_context = "fixture_context";
	r_config_set_b (cfg, "r2ai.auto.query", true);
	r_config_set (cfg, "r2ai.auto.init_commands", "?e fixture_context");
	cmd_r2ai (&cps, "fixture query");
	cmd_r2ai (&cps, "-sa");
	assert (requests == 2);

	requests = 0;
	expected_context = NULL;
	decline_first = true;
	r_config_set (cfg, "r2ai.auto.init_commands", "");
	r_config_set_b (cfg, "r2ai.auto.yolo", false);
	cmd_r2ai (&cps, "-a fixture query");
	cmd_r2ai (&cps, "-sa");
	assert (requests == 1);
	r_config_set_b (cfg, "r2ai.auto.yolo", true);
	cmd_r2ai (&cps, "-sa");
	assert (requests == 1);
	r_config_set_b (cfg, "r2ai.auto.yolo", false);
	cmd_r2ai (&cps, "-si 3");
	cmd_r2ai (&cps, "-sn 3");
	cmd_r2ai (&cps, "-sa");
	assert (requests == 1);
	cmd_r2ai (&cps, "-sy 3");
	cmd_r2ai (&cps, "-sa");
	assert (requests == 2);

	requests = 0;
	decline_first = false;
	fixture = OLLAMA_CHAT;
	r_config_set (cfg, "r2ai.effort", "medium");
	r_config_set (cfg, "r2ai.thinking_budget", "3001");
	r_config_set (cfg, "r2ai.model", "gpt-oss:20b");
	r_config_set_b (cfg, "r2ai.async", false);
	r_config_set_b (cfg, "r2ai.auto.yolo", true);
	r_config_set_b (cfg, "r2ai.quiet", true);
	r_config_set (cfg, "r2ai.baseurl", "http://fixture.invalid/api");
	assert (r_core_file_open (core, argv[0], R_PERM_R, 0));
	assert (r_core_bin_load (core, argv[0], UT64_MAX));
	r_config_set (cfg, "r2ai.auto.init_commands", "i");
	expected_context = "arch";
	cmd_r2ai (&cps, "-a fixture query");
	assert (requests == 2);

	requests = 0;
	expected_context = NULL;
	r_config_set (cfg, "r2ai.auto.init_commands", "");
	r_config_set (cfg, "r2ai.model", "claude-sonnet-4-5");
	fixture = ANTHROPIC_CHAT;
	r_sys_setenv ("ANTHROPIC_API_KEY", "fixture");
	r_config_set (cfg, "r2ai.api", "anthropic");
	cmd_r2ai (&cps, "-a fixture query");
	assert (requests == 2);

	requests = 0;
	const R2AI_Message *anthropic = r_list_last (state->conversation);
	assert (!strcmp (anthropic->content, "fixture answer"));
	assert (!strcmp (anthropic->reasoning_content, "fixture reasoning"));
	assert (r_list_length (anthropic->content_blocks) == 2);
	state->vertex_token = strdup ("fixture");
	state->vertex_token_expiry = UT64_MAX;
	r_sys_setenv ("GOOGLE_CLOUD_PROJECT", "fixture");
	r_sys_setenv ("GOOGLE_CLOUD_REGION", "fixture");
	r_config_set (cfg, "r2ai.model", "claude-opus-4-7");
	r_config_set (cfg, "r2ai.api", "vertex-anthropic");
	cmd_r2ai (&cps, "-a fixture query");
	assert (requests == 2);

	requests = 0;
	r_config_set (cfg, "r2ai.model", "gemini-2.5-flash");
	fixture = GEMINI_CHAT;
	r_sys_setenv ("GEMINI_API_KEY", "fixture");
	r_config_set (cfg, "r2ai.api", "gemini");
	cmd_r2ai (&cps, "-a fixture query");
	assert (requests == 2);
	const R2AI_Message *answer = r_list_last (state->conversation);
	assert (!strcmp (answer->content, "fixture answer"));
	assert (!strcmp (answer->reasoning_content, "fixture reasoning"));

	requests = 0;
	r_config_set (cfg, "r2ai.model", "");
	r_config_set (cfg, "r2ai.api", "vertex");
	r_config_set_b (cfg, "r2ai.async", true);
	cmd_r2ai (&cps, "-a fixture query");
	cmd_r2ai (&cps, "-sa");
	assert (requests == 2);

	requests = 0;
	fixture = GEMINI_RAW;
	r_config_set (cfg, "r2ai.api", "gemini");
	r_config_set_b (cfg, "r2ai.async", false);
	r_config_set_b (cfg, "r2ai.auto.raw", true);
	cmd_r2ai (&cps, "-a fixture query");
	assert (requests == 2);
	requests = 0;
	r_config_set (cfg, "r2ai.api", "vertex");
	cmd_r2ai (&cps, "-a fixture query");
	assert (requests == 2);

	char malformed[] = "{\"candidates\":[{\"content\":{\"parts\":[{\"functionCall\":42}]}}]}";
	char *error = NULL;
	assert (!r2ai_gemini_parse (malformed, &error));
	assert (error && strstr (error, "function call"));
	free (error);

	check_frontend_tools (&cps);
	check_query_continuation (&cps);
	check_empty_and_text_replies (&cps);
	check_query_command_tool (&cps, QUERY_R2CMD);
	check_query_command_tool (&cps, TEXT_R2CMD);
	r2ai_fini (&cps);
	assert (r_list_length (cfg->nodes) == original_keys);
	assert (!r_config_node_get (cfg, "r2ai.auto.init_commands"));
	assert (!r_config_node_get (cfg, "r2ai.temperature"));
	r_core_free (core);
	puts ("Tool round-trip fixtures passed");
	return 0;
}
