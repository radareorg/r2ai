/* r2ai - Copyright 2023-2026 pancake, dnakov */

#include "r2ai.h"
#include "r2ai_priv.h"

static void text_parts(PJ *pj, const char *text) {
	pj_ka (pj, "parts");
	pj_o (pj);
	pj_ks (pj, "text", text);
	pj_end (pj);
	pj_end (pj);
}

static void function_declarations(PJ *pj, const RList *tools) {
	if (r_list_empty (tools)) {
		return;
	}
	pj_ka (pj, "tools");
	pj_o (pj);
	pj_ka (pj, "functionDeclarations");
	RListIter *iter;
	R2AI_Tool *tool;
	r_list_foreach (tools, iter, tool) {
		if (R_STR_ISEMPTY (tool->name)) {
			continue;
		}
		pj_o (pj);
		pj_ks (pj, "name", tool->name);
		if (tool->description) {
			pj_ks (pj, "description", tool->description);
		}
		if (tool->parameters) {
			pj_k (pj, "parametersJsonSchema");
			pj_j (pj, tool->parameters);
		}
		pj_end (pj);
	}
	pj_end (pj);
	pj_end (pj);
	pj_end (pj);
}

static bool function_responses(PJ *pj, RListIter **iter, const R2AI_Message *model) {
	pj_ka (pj, "parts");
	// Keep the results from one model turn together and in call order.
	RListIter *result_iter = *iter;
	RListIter *call_iter = model->tool_calls->head;
	RListIter *part_iter;
	R2AI_ContentBlock *part;
	r_list_foreach (model->content_blocks, part_iter, part) {
		if (!part->name) {
			continue;
		}
		if (!call_iter || !result_iter) {
			return false;
		}
		const R2AI_ToolCall *call = call_iter->data;
		const R2AI_Message *message = result_iter->data;
		if (strcmp (r_str_get (message->role), "tool") || strcmp (r_str_get (call->id), r_str_get (message->tool_call_id))) {
			return false;
		}
		pj_o (pj);
		pj_ko (pj, "functionResponse");
		pj_ks (pj, "name", part->name);
		if (part->id) {
			pj_ks (pj, "id", part->id);
		}
		pj_ko (pj, "response");
		pj_ks (pj, "output", r_str_get (message->content));
		pj_end (pj);
		pj_end (pj);
		pj_end (pj);
		*iter = result_iter;
		result_iter = result_iter->n;
		call_iter = call_iter->n;
	}
	pj_end (pj);
	const R2AI_Message *next = result_iter? result_iter->data: NULL;
	return !call_iter && (!next || strcmp (r_str_get (next->role), "tool"));
}

// request body shared by the gemini and vertex-gemini providers
R_IPI char *r2ai_gemini_request(const R2AIArgs *args) {
	PJ *pj = pj_new ();
	pj_o (pj);
	if (R_STR_ISNOTEMPTY (args->system_prompt)) {
		pj_ko (pj, "systemInstruction");
		text_parts (pj, args->system_prompt);
		pj_end (pj);
	}
	pj_ka (pj, "contents");
	RListIter *iter;
	R2AI_Message *msg;
	const R2AI_Message *model = NULL;
	r_list_foreach (args->messages, iter, msg) {
		const char *role = r_str_get (msg->role);
		const bool is_model = !strcmp (role, "assistant");
		pj_o (pj);
		pj_ks (pj, "role", is_model? "model": "user");
		if (model && !r_list_empty (model->tool_calls)) {
			if (!function_responses (pj, &iter, model)) {
				pj_free (pj);
				*args->error = strdup ("Gemini tool result does not match a function call");
				return NULL;
			}
			model = NULL;
		} else if (is_model && r2ai_message_has_gemini_parts (msg)) {
			model = msg;
			pj_ka (pj, "parts");
			RListIter *part_iter;
			R2AI_ContentBlock *part;
			r_list_foreach (msg->content_blocks, part_iter, part) {
				pj_j (pj, part->data);
			}
			pj_end (pj);
		} else {
			model = NULL;
			text_parts (pj, r_str_get (msg->content));
		}
		pj_end (pj);
	}
	if (model && !r_list_empty (model->tool_calls)) {
		pj_free (pj);
		*args->error = strdup ("Gemini tool call is missing its result");
		return NULL;
	}
	pj_end (pj);
	function_declarations (pj, args->tools);
	pj_ko (pj, "generationConfig");
	const bool budget_model = strstr (args->model, "gemini-2.5");
	const bool pro = strstr (args->model, "-pro");
	if (budget_model && args->thinking_budget >= 0 && (args->thinking_budget || !pro)) {
		pj_ko (pj, "thinkingConfig");
		pj_kn (pj, "thinkingBudget", args->thinking_budget);
		pj_end (pj);
	} else if (!budget_model && args->effort && strcmp (args->effort, "disabled")) {
		const char *level = args->effort;
		if (!strcmp (level, "max") || !strcmp (level, "xhigh")) {
			level = "high";
		} else if (pro && !strcmp (level, "minimal")) {
			level = "low";
		}
		char *upper = strdup (level);
		r_str_case (upper, true);
		pj_ko (pj, "thinkingConfig");
		pj_ks (pj, "thinkingLevel", upper);
		free (upper);
		pj_end (pj);
	}
	if (args->max_tokens > 0) {
		pj_kn (pj, "maxOutputTokens", args->max_tokens);
	}
	if (args->deterministic) {
		pj_kn (pj, "temperature", 0);
		pj_kn (pj, "topP", 1);
		pj_kn (pj, "topK", 1);
	} else if (args->temperature >= 0) {
		pj_kd (pj, "temperature", args->temperature);
	}
	pj_end (pj);
	pj_end (pj);
	return pj_drain (pj);
}

static bool parse_parts(R2AI_Message *message, const RJson *parts) {
	RStrBuf *text = r_strbuf_new ("");
	RStrBuf *thoughts = r_strbuf_new ("");
	message->content_blocks = r2ai_content_blocks_new ();
	message->tool_calls = r_list_newf ((RListFree)r2ai_tool_call_free);
	bool valid = true;
	const RJson *part;
	size_t index = 0;
	for (part = parts->children.first; part; part = part->next, index++) {
		if (part->type != R_JSON_OBJECT) {
			valid = false;
			break;
		}
		// Replay the original part, including any thought signature and its position.
		R2AI_ContentBlock *block = R_NEW0 (R2AI_ContentBlock);
		block->type = strdup (R2AI_GEMINI_PART);
		block->data = r_json_to_string (part);
		r_list_append (message->content_blocks, block);

		const RJson *function = r_json_get (part, "functionCall");
		if (function) {
			if (function->type != R_JSON_OBJECT) {
				valid = false;
				break;
			}
			const char *name = r_json_get_str (function, "name");
			const RJson *arguments = r_json_get (function, "args");
			if (R_STR_ISEMPTY (name) || (arguments && arguments->type != R_JSON_OBJECT)) {
				valid = false;
				break;
			}
			block->name = strdup (name);
			const char *id = r_json_get_str (function, "id");
			block->id = R_STR_ISNOTEMPTY (id)? strdup (id): NULL;
			R2AI_ToolCall *call = R_NEW0 (R2AI_ToolCall);
			call->name = strdup (name);
			call->arguments = arguments? r_json_to_string (arguments): strdup ("{}");
			// Use a local correlation key even when the API omits a call ID.
			call->id = r_str_newf ("gemini_%zu", index);
			r_list_append (message->tool_calls, call);
		}
		const char *content = r_json_get_str (part, "text");
		if (content) {
			const RJson *thought = r_json_get (part, "thought");
			const bool is_thought = thought && thought->type == R_JSON_BOOLEAN && thought->num.u_value;
			r_strbuf_append (is_thought? thoughts: text, content);
		}
	}
	if (r_strbuf_length (text)) {
		message->content = r_strbuf_drain (text);
	} else {
		r_strbuf_free (text);
	}
	if (r_strbuf_length (thoughts)) {
		message->reasoning_content = r_strbuf_drain (thoughts);
	} else {
		r_strbuf_free (thoughts);
	}
	return valid;
}

// parses (and modifies) the json response of the gemini and vertex-gemini providers
R_IPI R2AI_ChatResponse *r2ai_gemini_parse(char *json, char **error) {
	RJson *j = r_json_parse (json);
	if (!j) {
		*error = strdup ("Failed to parse Gemini response JSON");
		return NULL;
	}
	const RJson *candidates = j->type == R_JSON_OBJECT? r_json_get (j, "candidates"): NULL;
	const RJson *candidate = candidates && candidates->type == R_JSON_ARRAY? r_json_item (candidates, 0): NULL;
	const RJson *content = candidate && candidate->type == R_JSON_OBJECT? r_json_get (candidate, "content"): NULL;
	const RJson *parts = content && content->type == R_JSON_OBJECT? r_json_get (content, "parts"): NULL;
	if (!parts || parts->type != R_JSON_ARRAY || !parts->children.count) {
		*error = strdup ("Gemini response has no content parts");
		r_json_free (j);
		return NULL;
	}
	R2AI_Message *message = R_NEW0 (R2AI_Message);
	message->role = strdup ("assistant");
	if (!parse_parts (message, parts)) {
		*error = strdup ("Invalid Gemini response part or function call");
		r2ai_message_free (message);
		r_json_free (j);
		return NULL;
	}
	if (!message->content && r_list_empty (message->tool_calls)) {
		*error = strdup ("Gemini response has no answer text or function calls");
		r2ai_message_free (message);
		r_json_free (j);
		return NULL;
	}
	R2AI_Usage *usage = R_NEW0 (R2AI_Usage);
	const RJson *u = r_json_get (j, "usageMetadata");
	if (u && u->type == R_JSON_OBJECT) {
		usage->prompt_tokens = r_json_get_num (u, "promptTokenCount");
		usage->completion_tokens = r_json_get_num (u, "candidatesTokenCount");
		usage->total_tokens = r_json_get_num (u, "totalTokenCount");
	}
	r_json_free (j);
	R2AI_ChatResponse *res = R_NEW0 (R2AI_ChatResponse);
	res->message = message;
	res->usage = usage;
	return res;
}

R_IPI R2AI_ChatResponse *r2ai_gemini(RCorePluginSession *cps, R2AIArgs args) {
	RCore *core = cps->core;
	char *data = r2ai_gemini_request (&args);
	if (!data) {
		return NULL;
	}
	char *base_url = r2ai_get_provider_url (core, args.provider);
	char *url = r_str_newf ("%s/models/%s:generateContent", base_url, args.model);
	free (base_url);
	// OAuth tokens start with "ya29.", the key travels in the headers and never in the url
	const bool oauth = r_str_startswith (args.api_key, "ya29.");
	char *auth = r_str_newf (oauth? "Authorization: Bearer %s": "x-goog-api-key: %s", args.api_key);
	const char *headers[] = { "Content-Type: application/json", auth, NULL };
	int code = 0;
	char *res = r2ai_post (core, "gemini", url, headers, data, &code, args.error);
	free (data);
	free (url);
	free (auth);
	R2AI_ChatResponse *result = res? r2ai_gemini_parse (res, args.error): NULL;
	free (res);
	return result;
}
