/* r2ai - Copyright 2023-2026 pancake, dnakov */

#include "r2ai.h"
#include "r2ai_priv.h"

static const char *json_string(const RJson *json) {
	return (json && json->type == R_JSON_STRING)? json->str_value: NULL;
}

static uint64_t json_integer(const RJson *json) {
	return (json && json->type == R_JSON_INTEGER)? json->num.u_value: 0;
}

typedef enum {
	R2AI_CHAT_OPENAI,
	R2AI_CHAT_OLLAMA,
	R2AI_GENERATE_OLLAMA
} R2AIChatAPI;

static char *ollama_generate_prompt_from_messages(const RList *msgs, char **system_prompt) {
	if (system_prompt) {
		*system_prompt = NULL;
	}
	if (!msgs || r_list_empty (msgs)) {
		return NULL;
	}

	RStrBuf *sb = r_strbuf_new ("");
	if (!sb) {
		return NULL;
	}

	RListIter *iter;
	const R2AI_Message *msg;
	r_list_foreach (msgs, iter, msg) {
		const char *role = msg->role? msg->role: "user";
		const char *content = msg->content;
		if (R_STR_ISEMPTY (content)) {
			continue;
		}
		if (!strcmp (role, "system") || !strcmp (role, "developer")) {
			if (system_prompt && !*system_prompt) {
				*system_prompt = strdup (content);
				continue;
			}
		}
		r_strbuf_appendf (sb, "%s: %s\n\n", role, content);
	}

	char *prompt = r_strbuf_drain (sb);
	if (R_STR_ISEMPTY (prompt) && system_prompt && *system_prompt) {
		free (prompt);
		prompt = strdup (*system_prompt);
	}
	return prompt;
}

static void cache_part(RStrBuf *sb, const char *s) {
	const char *v = r_str_get (s);
	r_strbuf_appendf (sb, "%zu:%s\n", strlen (v), v);
}

static char *cache_prefix(const char *provider, const char *model, const char *tools_json, const char *messages_json) {
	RStrBuf *sb = r_strbuf_new ("");
	cache_part (sb, provider);
	cache_part (sb, model);
	cache_part (sb, tools_json);
	const char *messages = r_str_get (messages_json);
	size_t len = strlen (messages);
	if (len > 0 && messages[len - 1] == ']') {
		len--;
	}
	// Only the last component grows when a conversation is extended.
	r_strbuf_append_n (sb, messages, len);
	return r_strbuf_drain (sb);
}

static size_t prefix_len(const char *a, const char *b) {
	size_t i = 0;
	while (a[i] && b[i] && a[i] == b[i]) {
		i++;
	}
	return i;
}

static void check_chat_cache(RCorePluginSession *cps, const char *provider, const char *model, const char *tools_json, const char *messages_json) {
	RCore *core = cps->core;
	R2AI_State *state = cps->data;
	if (!state || !r_config_get_b (core->config, "r2ai.cacheck")) {
		return;
	}
	char *prefix = cache_prefix (provider, model, tools_json, messages_json);
	if (state->cache_prefix) {
		const size_t old_len = strlen (state->cache_prefix);
		if (!r_str_startswith (prefix, state->cache_prefix)) {
			const size_t kept = prefix_len (state->cache_prefix, prefix);
			R_LOG_WARN ("Chat cache prefix changed: preserved %zu/%zu bytes from previous request. Keep system prompt, tool catalog, and previous messages append-only to maximize provider cache hits.", kept, old_len);
		} else {
			R_LOG_DEBUG ("Chat cache prefix preserved: %zu bytes", old_len);
		}
		R_FREE (state->cache_prefix);
	}
	state->cache_prefix = prefix;
}

static char *chat_request_json(RCorePluginSession *cps, const R2AIArgs *args, const char *provider, const char *model, const RList *messages, R2AIChatAPI api, bool check_cache) {
	const bool use_generate = api == R2AI_GENERATE_OLLAMA;
	const bool use_ollama = api != R2AI_CHAT_OPENAI;
	const R2AIProvider *provider_info = r2ai_get_provider (provider);
	const bool is_ollama_provider = provider_info && provider_info->api_type == R2AI_API_OLLAMA;
	char *messages_json = NULL;
	char *generate_prompt = NULL;
	char *generate_system = NULL;
	if (use_generate) {
		generate_prompt = ollama_generate_prompt_from_messages (messages, &generate_system);
	} else {
		messages_json = r2ai_msgs_to_json (messages, use_ollama);
	}
	if (!messages_json && !generate_prompt) {
		return NULL;
	}

	char *tools_json = NULL;
	if (args->tools && !r_list_empty (args->tools)) {
		if (use_generate) {
			R_LOG_DEBUG ("Skipping native tool definitions for /api/generate payload");
		} else {
			tools_json = r2ai_tools_to_openai_json (args->tools);
		}
	}

	PJ *pj = pj_new ();
	if (!pj) {
		free (messages_json);
		free (generate_prompt);
		free (generate_system);
		free (tools_json);
		return NULL;
	}
	pj_o (pj);
	pj_ks (pj, "model", model);
	pj_kb (pj, "stream", false);
	const bool enabled = args->effort && strcmp (args->effort, "disabled");
	const char *level = enabled? args->effort: "none";
	if (args->effort && is_ollama_provider) {
		if (!strcmp (level, "xhigh") || !strcmp (level, "max")) {
			level = "high";
		} else if (!strcmp (level, "minimal") || (!enabled && strstr (model, "gpt-oss"))) {
			level = "low";
		}
	}
	if (use_ollama) {
		if (args->effort && strstr (model, "gpt-oss")) {
			pj_ks (pj, "think", level);
		} else {
			const bool legacy_think = !args->effort && r_config_get_i (cps->core->config, "r2ai.thinking_tokens") > 0;
			pj_kb (pj, "think", enabled || legacy_think);
		}
		pj_ko (pj, "options");
		if (args->max_tokens) {
			pj_kn (pj, "num_predict", args->max_tokens);
		}
		if (args->deterministic) {
			pj_kn (pj, "temperature", 0);
			pj_kn (pj, "top_p", 1);
			pj_kn (pj, "top_k", 1);
			pj_kn (pj, "repeat_last_n", 0);
			pj_kn (pj, "repeat_penalty", 1);
			pj_kn (pj, "seed", 123);
		} else if (args->temperature >= 0) {
			pj_kd (pj, "temperature", args->temperature);
		}
		pj_end (pj);
	} else {
		const bool legacy = is_ollama_provider || !strcmp (provider, "mistral");
		pj_kn (pj, legacy? "max_tokens": "max_completion_tokens", args->max_tokens? args->max_tokens: 5128);
		if (args->deterministic || args->temperature >= 0) {
			pj_kd (pj, "temperature", args->deterministic? 0: args->temperature);
		}
	}
	if (!strcmp (provider, "vllm") && args->thinking_budget > 0) {
		pj_kn (pj, "thinking_token_budget", args->thinking_budget);
	}
	if (!strcmp (provider, "openrouter") && (args->thinking_budget > 0 || args->effort)) {
		pj_ko (pj, "reasoning");
		if (args->thinking_budget > 0) {
			pj_kn (pj, "max_tokens", args->thinking_budget);
		} else {
			pj_ks (pj, "effort", level);
		}
		pj_end (pj);
	} else if (args->effort && !use_ollama) {
		if (!strcmp (provider, "deepseek")) {
			pj_ko (pj, "thinking");
			pj_ks (pj, "type", enabled? "enabled": "disabled");
			pj_end (pj);
			if (enabled) {
				if (strcmp (level, "max")) {
					level = !strcmp (level, "minimal") || !strcmp (level, "low")? "low": "high";
				}
				pj_ks (pj, "reasoning_effort", level);
			}
		} else {
			pj_ks (pj, "reasoning_effort", level);
		}
	}
	if (use_generate) {
		pj_ks (pj, "prompt", generate_prompt);
		if (R_STR_ISNOTEMPTY (generate_system)) {
			pj_ks (pj, "system", generate_system);
		}
	} else {
		pj_k (pj, "messages");
		pj_raw (pj, messages_json);
		if (tools_json) {
			pj_k (pj, "tools");
			pj_raw (pj, tools_json);
		}
	}
	pj_end (pj);

	if (!use_generate && check_cache) {
		check_chat_cache (cps, provider, model, tools_json, messages_json);
	}
	free (messages_json);
	free (generate_prompt);
	free (generate_system);
	free (tools_json);
	return pj_drain (pj);
}

static char *chat_api_url(const char *base_url, R2AIChatAPI api) {
	const char *path = api == R2AI_CHAT_OPENAI
		? "/chat/completions"
		: (api == R2AI_GENERATE_OLLAMA? "/generate": "/chat");
	return r_str_newf ("%s%s", base_url, path);
}

R_IPI R2AI_ChatResponse *r2ai_openai(RCorePluginSession *cps, R2AIArgs args) {
	RCore *core = cps->core;
	const char *provider_name = args.provider;
	const char *model_name = args.model;

	const R2AIProvider *provider_info = r2ai_get_provider (provider_name);
	const bool is_ollama_provider = provider_info && provider_info->api_type == R2AI_API_OLLAMA;
	const bool use_generate = is_ollama_provider && r2ai_is_generate_api (core);
	char *base_url = r2ai_get_provider_url (core, provider_name);
	if (!base_url) {
		*args.error = strdup ("Failed to resolve provider URL");
		return NULL;
	}
	R2AIChatAPI chat_api = use_generate
		? R2AI_GENERATE_OLLAMA
		: (is_ollama_provider && r_str_endswith (base_url, "/api")? R2AI_CHAT_OLLAMA: R2AI_CHAT_OPENAI);
	char **error = args.error;
	// the system prompt goes first, o1 and o3 models call it "developer"
	RList *temp_msgs = r2ai_msgs_new ();
	if (R_STR_ISNOTEMPTY (args.system_prompt)) {
		const bool dev = strstr (model_name, "o1") || strstr (model_name, "o3");
		R2AI_Message system_msg = { .role = dev? "developer": "system", .content = (char *)args.system_prompt };
		r2ai_msgs_add (temp_msgs, &system_msg);
	}
	RListIter *iter;
	R2AI_Message *msg;
	r_list_foreach (args.messages, iter, msg) {
		r2ai_msgs_add (temp_msgs, msg);
	}
	if (r_list_empty (args.messages)) {
		*error = strdup ("No messages provided");
		free (base_url);
		r2ai_msgs_free (temp_msgs);
		return NULL;
	}
	char *auth_header = NULL;
	const char *headers[] = { "Content-Type: application/json", NULL, NULL };
	if (R_STR_ISNOTEMPTY (args.api_key)) {
		auth_header = r_str_newf ("Authorization: Bearer %s", args.api_key);
		headers[1] = auth_header;
	}

	char *res = NULL;
	int code = 0;
	const bool allow_fallback = !strcmp (provider_name, "ollama")
		&& R_STR_ISEMPTY (r_config_get (core->config, "r2ai.baseurl"));
	const char *request_base = base_url;
	bool first_request = true;
	for (;;) {
		char *request_json = chat_request_json (cps, &args, provider_name, model_name, temp_msgs, chat_api, first_request);
		if (!request_json) {
			*error = strdup ("Failed to create request JSON");
			free (auth_header);
			free (base_url);
			r2ai_msgs_free (temp_msgs);
			return NULL;
		}
		char *api_url = chat_api_url (request_base, chat_api);
		res = r2ai_post (core, provider_name, api_url, headers, request_json, &code, error);
		free (request_json);
		free (api_url);
		if (chat_api != R2AI_CHAT_OPENAI || (code != 404 && code != 405) || !allow_fallback) {
			break;
		}
		R_LOG_INFO ("OpenAI-compatible Ollama endpoint unavailable; falling back to /api/chat");
		R_FREE (*error);
		request_base = R2AI_OLLAMA_NATIVE_URL;
		chat_api = R2AI_CHAT_OLLAMA;
		first_request = false;
	}
	free (base_url);

	free (auth_header);
	if (!res) {
		r2ai_msgs_free (temp_msgs);
		return NULL;
	}
	RJson *jres = r_json_parse (res);
	if (jres) {
		const bool is_native_ollama = chat_api != R2AI_CHAT_OPENAI;
		R2AI_Message *message = R_NEW0 (R2AI_Message);
		R2AI_Usage *usage = R_NEW0 (R2AI_Usage);
		const RJson *usage_json = is_native_ollama? jres: r_json_get (jres, "usage");
		if (usage_json && usage_json->type == R_JSON_OBJECT) {
			usage->prompt_tokens = json_integer (r_json_get (usage_json, is_native_ollama? "prompt_eval_count": "prompt_tokens"));
			usage->completion_tokens = json_integer (r_json_get (usage_json, is_native_ollama? "eval_count": "completion_tokens"));
			usage->total_tokens = is_native_ollama
				? usage->prompt_tokens + usage->completion_tokens
				: json_integer (r_json_get (usage_json, "total_tokens"));
		}

		const RJson *message_json = NULL;
		if (use_generate) {
			const char *content = json_string (r_json_get (jres, "response"));
			const char *thinking = json_string (r_json_get (jres, "thinking"));
			message->role = strdup ("assistant");
			if (content) {
				message->content = strdup (content);
			}
			if (R_STR_ISNOTEMPTY (thinking)) {
				message->reasoning_content = strdup (thinking);
			}
		} else if (is_native_ollama) {
			message_json = r_json_get (jres, "message");
		} else {
			const RJson *choices = r_json_get (jres, "choices");
			if (choices && choices->type == R_JSON_ARRAY) {
				const RJson *choice = r_json_item (choices, 0);
				message_json = choice? r_json_get (choice, "message"): NULL;
			}
		}

		if (message_json) {
			const char *role = json_string (r_json_get (message_json, "role"));
			const char *content = json_string (r_json_get (message_json, "content"));
			const char *reasoning_content = json_string (r_json_get (message_json, "reasoning_content"));
			const char *thinking = json_string (r_json_get (message_json, "thinking"));
			const char *tool_call_id = json_string (r_json_get (message_json, "tool_call_id"));
			const RJson *tool_calls = r_json_get (message_json, "tool_calls");

			message->role = strdup (role? role: "assistant");
			if (content) {
				message->content = strdup (content);
			}
			if (R_STR_ISNOTEMPTY (reasoning_content)) {
				message->reasoning_content = strdup (reasoning_content);
			} else if (R_STR_ISNOTEMPTY (thinking)) {
				message->reasoning_content = strdup (thinking);
			}
			if (R_STR_ISNOTEMPTY (tool_call_id)) {
				message->tool_call_id = strdup (tool_call_id);
			}

			if (tool_calls && tool_calls->type == R_JSON_ARRAY && tool_calls->children.count > 0) {
				message->tool_calls = r_list_newf ((RListFree)r2ai_tool_call_free);
				if (message->tool_calls) {
					size_t i;
					for (i = 0; i < tool_calls->children.count; i++) {
						const RJson *tool_call = r_json_item (tool_calls, i);
						if (!tool_call || tool_call->type != R_JSON_OBJECT) {
							continue;
						}
						const RJson *function = r_json_get (tool_call, "function");
						const RJson *source = (function && function->type == R_JSON_OBJECT)? function: tool_call;
						const char *name = json_string (r_json_get (source, "name"));
						const RJson *arguments = r_json_get (source, "arguments");
						if (R_STR_ISEMPTY (name) || !arguments) {
							continue;
						}
						R2AI_ToolCall *tc = R_NEW0 (R2AI_ToolCall);
						const char *tc_id = json_string (r_json_get (tool_call, "id"));
						if (R_STR_ISNOTEMPTY (tc_id)) {
							tc->id = strdup (tc_id);
						}
						if (!tc->id) {
							tc->id = r_str_newf ("call_%zu", i);
						}
						tc->name = strdup (name);
						if (arguments->type == R_JSON_STRING && R_STR_ISNOTEMPTY (arguments->str_value)) {
							tc->arguments = strdup (arguments->str_value);
						} else {
							tc->arguments = r_json_to_string (arguments);
						}
						if (!tc->name || !tc->arguments) {
							r2ai_tool_call_free (tc);
							continue;
						}
						r_list_append (message->tool_calls, tc);
					}
					if (r_list_empty (message->tool_calls)) {
						r_list_free (message->tool_calls);
						message->tool_calls = NULL;
					}
				}
			}
		}
		r_json_free (jres);
		R2AI_ChatResponse *result = R_NEW0 (R2AI_ChatResponse);
		result->message = message;
		result->usage = usage;
		r2ai_msgs_free (temp_msgs);
		free (res);
		return result;
	}
	free (res);
	r2ai_msgs_free (temp_msgs);
	return NULL;
}
