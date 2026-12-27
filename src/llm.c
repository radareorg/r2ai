/* Copyright r2ai - 2023-2026 - pancake */

#define R_LOG_ORIGIN "llm"

#include "r2ai.h"
#include "r2ai_priv.h"
#include <string.h>
#include <limits.h>

static const R2AIProvider r2ai_providers[] = {
	{ "openai", "https://api.openai.com/v1", R2AI_API_OPENAI_COMPATIBLE, true, true },
	{ "gemini", "https://generativelanguage.googleapis.com/v1beta", R2AI_API_GEMINI, true, false },
	{ "anthropic", "https://api.anthropic.com/v1", R2AI_API_ANTHROPIC, true, false },
	{ "claude", "https://api.anthropic.com/v1", R2AI_API_ANTHROPIC, true, false },
	{ "ollama", "http://localhost:11434/v1", R2AI_API_OLLAMA, false, true },
	{ "ollamacloud", "https://ollama.com/api", R2AI_API_OLLAMA, true, true },
	{ "openapi", "http://127.0.0.1:11434", R2AI_API_OPENAI_COMPATIBLE, false, false },
	{ "opencode", "https://opencode.ai/zen/v1", R2AI_API_OPENAI_COMPATIBLE, true, true },
	{ "zen", "https://opencode.ai/zen/v1", R2AI_API_OPENAI_COMPATIBLE, true, true },
	{ "xai", "https://api.x.ai/v1", R2AI_API_OPENAI_COMPATIBLE, true, true },
	{ "openrouter", "https://openrouter.ai/api/v1", R2AI_API_OPENAI_COMPATIBLE, true, true },
	{ "groq", "https://api.groq.com/openai/v1", R2AI_API_OPENAI_COMPATIBLE, true, true },
	{ "mistral", "https://api.mistral.ai/v1", R2AI_API_OPENAI_COMPATIBLE, true, true },
	{ "lmstudio", "http://127.0.0.1:1234/v1", R2AI_API_OPENAI_COMPATIBLE, false, true },
	{ "deepseek", "https://api.deepseek.com/v1", R2AI_API_OPENAI_COMPATIBLE, true, true },
	{ "vertex", NULL, R2AI_API_VERTEX_GEMINI, false, false },
	{ "vertex-anthropic", NULL, R2AI_API_VERTEX_ANTHROPIC, false, false },
	{ "acp", NULL, R2AI_API_ACP, false, false },
	{ NULL, NULL, R2AI_API_OPENAI_COMPATIBLE, false, false } // sentinel
};

R_IPI const R2AIProvider *r2ai_get_provider(const char *name) {
	if (R_STR_ISEMPTY (name)) {
		return NULL;
	}
	for (int i = 0; r2ai_providers[i].name; i++) {
		if (!strcmp (name, r2ai_providers[i].name)) {
			return &r2ai_providers[i];
		}
	}
	return NULL;
}

R_IPI const char *r2ai_model(RConfig *config, const char *provider) {
	const char *chosen = r_config_get (config, "r2ai.model");
	if (R_STR_ISNOTEMPTY (chosen)) {
		return chosen;
	}
	const R2AIProvider *p = r2ai_get_provider (provider? provider: r_config_get (config, "r2ai.api"));
	if (!p) {
		return "";
	}
	switch (p->api_type) {
	case R2AI_API_OLLAMA:
		return R2AI_DEFAULT_MODEL;
	case R2AI_API_GEMINI:
	case R2AI_API_VERTEX_GEMINI:
		return R2AI_GEMINI_DEFAULT_MODEL;
	case R2AI_API_ANTHROPIC:
	case R2AI_API_VERTEX_ANTHROPIC:
		return "claude-sonnet-5-5";
	default:
		return !strcmp (p->name, "openai")? "gpt-4o-mini": "";
	}
}

static bool is_vertex(const R2AIProvider *p) {
	return p->api_type == R2AI_API_VERTEX_GEMINI || p->api_type == R2AI_API_VERTEX_ANTHROPIC;
}

static R2AI_ChatResponse *send_acp(RCore *core, R2AIArgs args) {
	const R2AI_Message *message = r_list_last (args.messages);
	const char *input = args.input? args.input: message? message->content: NULL;
	char *prompt = R_STR_ISNOTEMPTY (input) && R_STR_ISNOTEMPTY (args.system_prompt)
		? r_str_newf ("%s\n\n%s", args.system_prompt, input): NULL;
	char *error = NULL;
	char *answer = r2ai_acp_query (core, NULL, prompt? prompt: input, &error);
	free (prompt);
	if (error) {
		if (args.error) {
			*args.error = error;
		} else {
			R_LOG_ERROR ("%s", error);
			free (error);
		}
	}
	if (!answer) {
		return NULL;
	}
	R2AI_Message *reply = R_NEW0 (R2AI_Message);
	reply->role = strdup ("assistant");
	reply->content = answer;
	R2AI_ChatResponse *response = R_NEW0 (R2AI_ChatResponse);
	response->message = reply;
	return response;
}

R_IPI R2AI_ChatResponse *r2ai_send(RCorePluginSession *cps, const R2AIProvider *p, R2AIArgs args) {
	switch (p->api_type) {
	case R2AI_API_ACP:
		return send_acp (cps->core, args);
	case R2AI_API_ANTHROPIC:
		return r2ai_anthropic (cps, args);
	case R2AI_API_GEMINI:
		return r2ai_gemini (cps, args);
	case R2AI_API_VERTEX_GEMINI:
		return r2ai_vertex_gemini (cps, args);
	case R2AI_API_VERTEX_ANTHROPIC:
		return r2ai_vertex_anthropic (cps, args);
	default:
		return r2ai_openai (cps, args);
	}
}

R_IPI bool r2ai_is_generate_api(RCore *core) {
	const char *apitype = r_config_get (core->config, "r2ai.apitype");
	return R_STR_ISNOTEMPTY (apitype) && !strcmp (apitype, "generate");
}

static bool use_rawtools(RCore *core, const R2AIProvider *provider, const R2AIArgs *args) {
	if (!args || !args->tools || r_list_empty (args->tools)) {
		return false;
	}
	if (r_config_get_b (core->config, "r2ai.auto.raw")) {
		return true;
	}
	return provider && provider->api_type == R2AI_API_OLLAMA && r2ai_is_generate_api (core);
}

static void trace_request(const R2AIProvider *provider, const R2AIArgs *args, bool raw_tools) {
	RStrBuf *names = r_strbuf_new ("");
	RListIter *tool_iter;
	R2AI_Tool *tool;
	r_list_foreach (args->tools, tool_iter, tool) {
		if (r_strbuf_length (names)) {
			r_strbuf_append (names, ", ");
		}
		r_strbuf_append (names, r_str_get (tool->name));
	}
	int results = 0;
	RListIter *iter = args->messages? args->messages->tail: NULL;
	for (; iter; iter = iter->p) {
		const R2AI_Message *message = iter->data;
		if (strcmp (r_str_get (message->role), "tool")) {
			break;
		}
		results++;
	}
	const char *mode = raw_tools? "auto (raw)": r_list_empty (args->tools)? "query": "auto (native)";
	R_LOG_INFO ("r2ai %s request to %s | tools: %s | tool results: %d", mode, provider->name,
		r_strbuf_length (names)? r_strbuf_get (names): "none", results);
	r_strbuf_free (names);
}

// the given system prompt, or r2ai.system when it is empty
R_IPI const char *r2ai_system_prompt(RCore *core, const char *sysp) {
	return R_STR_ISNOTEMPTY (sysp)? sysp: r_config_get (core->config, "r2ai.system");
}

// Keep the exact budget for token APIs and the nearest preset for named APIs.
R_IPI bool r2ai_parse_effort(const char *value, R2AIArgs *args) {
	static const struct {
		const char *name;
		int tokens;
		const char *aliases[5];
	} levels[] = {
		{ "disabled", 0, { "off", "none", "nothink" } },
		{ "minimal", 256, { "min" } },
		{ "low", 1024, { "l" } },
		{ "medium", 4096, { "med", "m" } },
		{ "high", 8192, { "h" } },
		{ "xhigh", 32768, { "extrahigh", "veryhigh", "xh" } },
		{ "max", 65536, { "maximum", "ultra" } },
	};
	if (R_STR_ISEMPTY (value)) {
		return false;
	}
	int i, j;
	args->numeric_effort = *value >= '0' && *value <= '9';
	if (args->numeric_effort) {
		int tokens = 0;
		while (*value) {
			int digit = *value++ - '0';
			if (digit < 0 || digit > 9 || tokens > (INT_MAX - digit) / 10) {
				return false;
			}
			tokens = tokens * 10 + digit;
		}
		i = tokens? 1: 0;
		while (i + 1 < R_ARRAY_SIZE (levels) && tokens > (levels[i].tokens + levels[i + 1].tokens) / 2) {
			i++;
		}
		args->thinking_tokens = tokens;
		args->effort = levels[i].name;
		return true;
	}
	char key[16];
	i = 0;
	while (*value) {
		if (*value != '-' && *value != '_') {
			if (i >= sizeof (key) - 1) {
				return false;
			}
			key[i++] = *value;
		}
		value++;
	}
	key[i] = 0;
	r_str_case (key, false);
	if (!strcmp (key, "automatic") || !strcmp (key, "auto") || !strcmp (key, "default") || !strcmp (key, "clear")) {
		args->effort = NULL;
		args->thinking_tokens = 0;
		return true;
	}
	for (i = 0; i < R_ARRAY_SIZE (levels); i++) {
		for (j = 0; levels[i].aliases[j] && strcmp (key, levels[i].aliases[j]); j++) {
			// Look for an alias.
		}
		if (levels[i].aliases[j] || !strcmp (key, levels[i].name)) {
			args->effort = levels[i].name;
			args->thinking_tokens = levels[i].tokens;
			return true;
		}
	}
	return false;
}

static R2AI_ChatResponse *request_reply(RCorePluginSession *cps, R2AIArgs args) {
	RCore *core = cps->core;
	char *owned_system_prompt = NULL;
	char *api_key = NULL;
	R2AI_ChatResponse *res = NULL;

	char *local_error = NULL;
	if (!args.error) {
		args.error = &local_error;
	}
	const char *provider = args.provider? args.provider: r_config_get (core->config, "r2ai.api");
	if (!provider) {
		provider = "gemini";
	}
	const R2AIProvider *prov = r2ai_get_provider (provider);
	if (!prov) {
		*args.error = r_str_newf ("Unknown provider: %s", provider);
		goto cleanup;
	}
	if (prov->api_type == R2AI_API_ACP) {
		res = r2ai_send (cps, prov, args);
		goto cleanup;
	}
	R2AI_State *state = cps->data;
	args.provider = prov->name;
	if (R_STR_ISEMPTY (args.model)) {
		args.model = r2ai_model (core->config, provider);
	}
	if (R_STR_ISEMPTY (args.model)) {
		*args.error = r_str_newf ("Select a model for %s with -m", provider);
		goto cleanup;
	}

	if (!args.max_tokens) {
		args.max_tokens = r_config_get_i (core->config, "r2ai.max_tokens");
	}
	if (!args.temperature) {
		const char *configtemp = r_config_get (core->config, "r2ai.temperature");
		args.temperature = R_STR_ISNOTEMPTY (configtemp)? atof (configtemp): -1;
	}
	args.deterministic = r_config_get_b (core->config, "r2ai.deterministic");

	const char *effort = r_config_get (core->config, "r2ai.effort");
	if (!r2ai_parse_effort (effort, &args)) {
		*args.error = r_str_newf ("Invalid reasoning effort: %s", effort);
		goto cleanup;
	}
	if (!args.effort) {
		args.thinking_tokens = r_config_get_i (core->config, "r2ai.thinking_tokens");
	}
	if (args.numeric_effort && args.thinking_tokens && (prov->api_type == R2AI_API_ANTHROPIC || prov->api_type == R2AI_API_VERTEX_ANTHROPIC)) {
		const int limit = args.max_tokens? args.max_tokens: 4096;
		if (args.thinking_tokens < 1024 || args.thinking_tokens >= limit) {
			*args.error = r_str_newf ("Anthropic effort must be 0 or at least 1024 and below max_tokens (%d)", limit);
			goto cleanup;
		}
	}

	const bool raw_tools = use_rawtools (core, prov, &args);

	if (is_vertex (prov)) {
		const char *vtoken = r2ai_vertex_get_token (state);
		if (!vtoken) {
			goto cleanup;
		}
		args.api_key = vtoken;
	} else if (prov->requires_api_key) {
		api_key = r2ai_apikeys_get (provider);
		if (api_key) {
			args.api_key = api_key;
		}
	}
	// Make sure we have an API key before proceeding
	if (prov->requires_api_key && R_STR_ISEMPTY (args.api_key)) {
		*args.error = r_str_newf ("No API key found for the %s provider. Use r2ai -K", provider);
		goto cleanup;
	}

	args.system_prompt = r2ai_system_prompt (core, args.system_prompt);
	const bool trace = r_config_get_b (core->config, "r2ai.auto.trace");
	if (trace) {
		trace_request (prov, &args, raw_tools);
	}
	if (raw_tools) {
		res = r2ai_rawtools_llmcall (cps, prov, args);
		goto finish;
	}

	owned_system_prompt = r2ai_claw_system_prompt (args.system_prompt);
	args.system_prompt = owned_system_prompt;

	res = r2ai_send (cps, prov, args);
finish:
	if (res) {
		const R2AI_Message *m = res->message;
		const char *error = NULL;
		if (!m || strcmp (r_str_get (m->role), "assistant")) {
			error = "Missing assistant message";
		} else if (!r_list_empty (m->tool_calls)) {
			if (r_list_empty (args.tools)) {
				error = "model requested a tool for a query without tools";
			}
		} else if (R_STR_ISEMPTY (r_str_trim_head_ro (r_str_get (m->content)))) {
			error = "model finished without a reply";
		}
		if (error) {
			r2ai_chat_response_free (res);
			res = NULL;
			*args.error = strdup (error);
		}
	}
	if (trace) {
		const R2AI_Message *message = res? res->message: NULL;
		if (message) {
			R_LOG_INFO ("r2ai reply from %s | tool calls: %d | answer text: %s", prov->name,
				r_list_length (message->tool_calls), R_STR_ISNOTEMPTY (message->content)? "yes": "no");
		} else {
			R_LOG_INFO ("r2ai request to %s returned no message", prov->name);
		}
	}

cleanup:
	if (!res && !*args.error) {
		*args.error = r_str_newf ("%s returned no response", provider);
	}
	if (local_error) {
		R_LOG_ERROR ("%s", local_error);
		free (local_error);
	}
	free (api_key);
	free (owned_system_prompt);
	return res;
}

R_IPI R2AI_ChatResponse *r2ai_llmcall(RCorePluginSession *cps, R2AIArgs args) {
	// Keep the conversation clean, including when a tool loop continues the same turn.
	RListIter *it;
	R2AI_Message *user;
	r_list_foreach_prev (args.messages, it, user) {
		if (!strcmp (r_str_get (user->role), "user")) {
			char *original = user->content;
			char *context = args.dorag? r2ai_query_context (cps, original): NULL;
			user->content = context? context: (char *)r_str_get_fail (args.input, original);
			args.input = user->content;
			R2AI_ChatResponse *res = request_reply (cps, args);
			user->content = original;
			free (context);
			return res;
		}
	}
	return request_reply (cps, args);
}

R_IPI char *r2ai_get_provider_url(RCore *core, const char *provider) {
	const R2AIProvider *p = r2ai_get_provider (provider);
	if (!p || is_vertex (p) || p->api_type == R2AI_API_ACP) {
		return NULL;
	}

	if (p->supports_custom_baseurl) {
		const char *base_url = r_config_get (core->config, "r2ai.baseurl");
		if (R_STR_ISNOTEMPTY (base_url)) {
			char *url = strdup (base_url);
			if (url) {
				r_str_trim (url);
				size_t len = strlen (url);
				while (len > 0 && url[len - 1] == '/') {
					url[--len] = 0;
				}
			}
			return url;
		}
	}
	if (!strcmp (provider, "ollama") && r2ai_is_generate_api (core)) {
		return strdup (R2AI_OLLAMA_NATIVE_URL);
	}

	return p->url? strdup (p->url): NULL;
}
R_IPI RList *r2ai_fetch_available_models(RCore *core, const char *provider) {
	if (!provider) {
		return NULL;
	}
	const R2AIProvider *p = r2ai_get_provider (provider);
	if (!p) {
		return NULL;
	}
	if (is_vertex (p)) {
		R_LOG_ERROR ("Model listing is not supported for Vertex AI providers");
		return NULL;
	}
	char *purl = r2ai_get_provider_url (core, provider);
	if (!purl) {
		return NULL;
	}
	const bool gemini = p->api_type == R2AI_API_GEMINI;
	const bool usetags = p->api_type == R2AI_API_OLLAMA
		&& (r2ai_is_generate_api (core) || r_str_endswith (purl, "/api"));
	char *api_key = p->requires_api_key? r2ai_apikeys_get (provider): NULL;
	if (gemini && !api_key) {
		free (purl);
		return NULL;
	}
	char *models_url = r_str_newf ("%s/%s", purl, usetags? "tags": "models");
	char *auth_header = NULL;
	const char *headers[4] = { "Content-Type: application/json", NULL, NULL, NULL };
	if (api_key) {
		if (p->api_type == R2AI_API_ANTHROPIC) {
			auth_header = r_str_newf ("x-api-key: %s", api_key);
			headers[2] = "anthropic-version: 2023-06-01";
		} else if (gemini) {
			auth_header = r_str_newf ("x-goog-api-key: %s", api_key);
		} else {
			auth_header = r_str_newf ("Authorization: Bearer %s", api_key);
		}
		headers[1] = auth_header;
	}
	int code = 0;
	char *response = r2ai_http_get (core, models_url, headers, &code, NULL);
	free (auth_header);
	free (models_url);
	free (api_key);
	free (purl);

	if (!response || code != 200) {
		R_LOG_DEBUG ("Failed to fetch models from %s (code: %d)", provider, code);
		free (response);
		return NULL;
	}

	RList *models = r_list_newf (free);
	RJson *json = r_json_parse (response);
	const RJson *data = json? r_json_get (json, (gemini || usetags)? "models": "data"): NULL;
	const char *key = gemini? "name": usetags? "model": "id";
	const RJson *item;
	for (item = (data && data->type == R_JSON_ARRAY)? data->children.first: NULL; item; item = item->next) {
		const char *id = r_json_get_str (item, key);
		if (R_STR_ISEMPTY (id)) {
			continue;
		}
		if (gemini) {
			// "models/gemini-1.5-flash" -> "gemini-1.5-flash", skipping non gemini models
			const char *slash = strrchr (id, '/');
			id = slash? slash + 1: id;
			if (!strstr (id, "gemini")) {
				continue;
			}
		}
		r_list_append (models, strdup (id));
	}
	r_json_free (json);
	free (response);
	return models;
}

R_IPI void r2ai_list_providers(RCore *core, RStrBuf *sb) {
	for (size_t i = 0; r2ai_providers[i].name; i++) {
		if (sb) {
			if (i > 0) {
				r_strbuf_append (sb, ", ");
			}
			r_strbuf_append (sb, r2ai_providers[i].name);
		} else {
			r_cons_println (core->cons, r2ai_providers[i].name);
		}
	}
}
