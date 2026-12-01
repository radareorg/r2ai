#include "r2ai_priv.h"
#include <assert.h>

typedef enum {
	PLAIN_QUERY,
	OPENAI_CHAT,
	OLLAMA_CHAT,
	ANTHROPIC_CHAT,
	GEMINI_CHAT,
	GEMINI_RAW,
} Fixture;

static Fixture fixture;
static int requests;
static bool decline_first;
static const char *expected_context;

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
	default:
		return NULL;
	}
}

static const char *final_reply(void) {
	switch (fixture) {
	case OLLAMA_CHAT:
		return "{\"message\":{\"role\":\"assistant\",\"content\":\"fixture answer\"}}";
	case ANTHROPIC_CHAT:
		return "{\"content\":[{\"type\":\"text\",\"text\":\"fixture answer\"}]}";
	case GEMINI_CHAT:
		return "{\"candidates\":[{\"content\":{\"parts\":["
			"{\"text\":\"fixture reasoning\",\"thought\":true},{\"text\":\"fixture \"},{\"text\":\"answer\"}]}}]}";
	case GEMINI_RAW:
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
	const bool gemini = fixture == GEMINI_CHAT || fixture == GEMINI_RAW;
	const bool vertex = !strcmp (name, "vertex_gemini");
	const RJson *messages = r_json_get (request, gemini? "contents": "messages");
	assert (messages && messages->children.count);
	if (!requests && fixture != PLAIN_QUERY) {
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
		assert (prompt && strstr (prompt, "Use r2cmd first for direct radare2 commands"));
		assert (strstr (prompt, "explain the commands they can run without calling tools"));
	}
	const RJson *tools = r_json_get (request, "tools");
	if (fixture == PLAIN_QUERY || fixture == GEMINI_RAW) {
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
			assert (strstr (url, "/models/" R2AI_GEMINI_DEFAULT_MODEL ":generateContent"));
		} else if (fixture != ANTHROPIC_CHAT) {
			tool = r_json_get (tool, "function");
		}
		check_string (tool, "name", "r2cmd");
		assert (strstr (r_str_get (r_json_get_str (tool, "description")), "First choice for direct inspection"));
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
	const bool send_call = !requests++ && fixture != PLAIN_QUERY;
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

int main(int argc, char **argv) {
	RCore *core = r_core_new ();
	RCorePluginSession cps = { .core = core };
	assert (r2ai_init (&cps));
	RConfig *cfg = core->config;
	r_cons_set_interactive (core->cons, false);
	r_config_set_b (cfg, "r2ai.auto.verbose", false);
	r_config_set_b (cfg, "r2ai.auto.reset_on_query", true);
	r_config_set_b (cfg, "r2ai.async.purge", false);
	r_config_set (cfg, "r2ai.auto.init_commands", "");
	cmd_r2ai (&cps, "fixture query");
	assert (requests == 1);
	requests = 0;
	r_config_set_b (cfg, "r2ai.async", true);
	r_config_set_b (cfg, "r2ai.auto.yolo", true);
	cmd_r2ai (&cps, "fixture query");
	cmd_r2ai (&cps, "-sa");
	assert (requests == 1);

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
	fixture = ANTHROPIC_CHAT;
	r_sys_setenv ("ANTHROPIC_API_KEY", "fixture");
	r_config_set (cfg, "r2ai.api", "anthropic");
	cmd_r2ai (&cps, "-a fixture query");
	assert (requests == 2);

	requests = 0;
	R2AI_State *state = cps.data;
	state->vertex_token = strdup ("fixture");
	state->vertex_token_expiry = UT64_MAX;
	r_sys_setenv ("GOOGLE_CLOUD_PROJECT", "fixture");
	r_sys_setenv ("GOOGLE_CLOUD_REGION", "fixture");
	r_config_set (cfg, "r2ai.api", "vertex-anthropic");
	cmd_r2ai (&cps, "-a fixture query");
	assert (requests == 2);

	requests = 0;
	fixture = GEMINI_CHAT;
	r_sys_setenv ("GEMINI_API_KEY", "fixture");
	r_config_set (cfg, "r2ai.api", "gemini");
	cmd_r2ai (&cps, "-a fixture query");
	assert (requests == 2);
	const R2AI_Message *answer = r_list_last (state->conversation);
	assert (!strcmp (answer->content, "fixture answer"));
	assert (!strcmp (answer->reasoning_content, "fixture reasoning"));

	requests = 0;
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

	r2ai_fini (&cps);
	r_core_free (core);
	puts ("Tool round-trip fixtures passed");
	return 0;
}
