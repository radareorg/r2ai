/* r2ai - Copyright 2026 - pancake */

#include <unistd.h>

static R2AI_Tool ask_tool = {
	.name = "ask_user",
	.description = "Ask only for unresolved user decisions. Group 1-5 questions. Never use for permissions.",
	.parameters = "{\"type\":\"object\",\"required\":[\"questions\"],\"properties\":{\"questions\":{"
		"\"type\":\"array\",\"items\":{\"type\":\"object\",\"required\":[\"question\",\"type\"],\"properties\":{"
		"\"title\":{\"type\":\"string\"},\"question\":{\"type\":\"string\"},"
		"\"type\":{\"type\":\"string\",\"enum\":[\"confirm\",\"select\",\"multi\",\"text\"]},"
		"\"recommended\":{\"type\":\"integer\",\"description\":\"Zero-based option index\"},"
		"\"options\":{\"type\":\"array\",\"description\":\"2-12 choices for select or multi only\","
		"\"items\":{\"type\":\"object\",\"required\":[\"label\"],\"properties\":{"
		"\"label\":{\"type\":\"string\"},\"description\":{\"type\":\"string\"}}}}}}}}}"
};

static bool ask_enabled(RCore *core) {
	return r_config_get_b (core->config, "r2ai.auto.ask") && r_cons_is_interactive (core->cons)
		&& isatty (STDIN_FILENO) && isatty (STDOUT_FILENO);
}

static bool question_text(const char *text, size_t limit) {
	if (R_STR_ISEMPTY (text) || !*r_str_trim_head_ro (text) || strlen (text) > limit) {
		return false;
	}
	for (; *text; text++) {
		if ((ut8)*text < 32 || *text == 127) {
			return false;
		}
	}
	return true;
}

static bool read_question(R2AIQuestion *q, const RJson *item) {
	if (item->type != R_JSON_OBJECT) {
		return false;
	}
	q->title = r_json_get_str (item, "title");
	q->text = r_json_get_str (item, "question");
	if (!question_text (q->text, 1024) || (r_json_get (item, "title") && !question_text (q->title, 128))) {
		return false;
	}
	const char *type = r_str_get (r_json_get_str (item, "type"));
	const RJson *options = r_json_get (item, "options");
	q->multi = !strcmp (type, "multi");
	if (q->multi || !strcmp (type, "select")) {
		if (!options || options->type != R_JSON_ARRAY || options->children.count < 2 || options->children.count > 12) {
			return false;
		}
		const RJson *opt;
		for (opt = options->children.first; opt; opt = opt->next) {
			if (opt->type != R_JSON_OBJECT) {
				return false;
			}
			const char *label = r_json_get_str (opt, "label");
			const char *desc = r_json_get_str (opt, "description");
			if (!question_text (label, 128) || (r_json_get (opt, "description") && !question_text (desc, 512))) {
				return false;
			}
			int i;
			for (i = 0; i < q->count; i++) {
				if (!r_str_casecmp (q->labels[i], label)) {
					return false;
				}
			}
			q->labels[q->count] = label;
			q->details[q->count++] = desc;
		}
	} else if (options) {
		return false;
	} else if (!strcmp (type, "confirm")) {
		q->confirm = true;
		q->labels[0] = "Yes";
		q->labels[1] = "No";
		q->count = 2;
	} else if (strcmp (type, "text")) {
		return false;
	}
	const RJson *rec = r_json_get (item, "recommended");
	if (rec && (rec->type != R_JSON_INTEGER || rec->num.u_value >= q->count)) {
		return false;
	}
	q->recommended = rec? (int)rec->num.u_value: -1;
	return true;
}

R_IPI void r2ai_questions_free(R2AIQuestions *qs) {
	if (qs) {
		pj_free (qs->answers);
		r_json_free (qs->root);
		free (qs->args);
		free (qs);
	}
}

R_IPI R2AIQuestions *r2ai_questions_new(const char *args) {
	R2AIQuestions *qs = R_NEW0 (R2AIQuestions);
	qs->args = strdup (args);
	qs->root = qs->args? r_json_parse (qs->args): NULL;
	const RJson *items = qs->root? r_json_get (qs->root, "questions"): NULL;
	qs->answers = pj_new ();
	if (!qs->answers || !items || items->type != R_JSON_ARRAY || !items->children.count || items->children.count > 5) {
		r2ai_questions_free (qs);
		return NULL;
	}
	const RJson *item;
	for (item = items->children.first; item; item = item->next) {
		if (!read_question (&qs->items[qs->count++], item)) {
			r2ai_questions_free (qs);
			return NULL;
		}
	}
	pj_o (qs->answers);
	pj_ka (qs->answers, "answers");
	return qs;
}

R_IPI char *r2ai_question_display(const R2AIQuestions *qs, int cursor, unsigned checked) {
	const R2AIQuestion *q = &qs->items[qs->index];
	RStrBuf *sb = r_strbuf_new ("");
	r_strbuf_appendf (sb, "[%d/%d] %s%s%s", qs->index + 1, qs->count, r_str_get (q->title), q->title? " - ": "", q->text);
	int i;
	for (i = 0; i < q->count; i++) {
		const char *mark = q->multi? (checked & (1U << i)? "[x] ": "[ ] "): "";
		r_strbuf_appendf (sb, "\n%s%s%d. %s%s%s%s", cursor == i? "> ": "  ", mark, i + 1, q->labels[i],
			q->recommended == i? " (recommended)": "", q->details[i]? " - ": "", r_str_get (q->details[i]));
	}
	return r_strbuf_drain (sb);
}

static unsigned question_selection(const R2AIQuestion *q, const char *input) {
	if (q->confirm) {
		if (!r_str_casecmp (input, "yes") || !r_str_casecmp (input, "y")) {
			return 1;
		}
		if (!r_str_casecmp (input, "no") || !r_str_casecmp (input, "n")) {
			return 2;
		}
	}
	unsigned mask = 0;
	while (*input) {
		char *end;
		long n = strtol (input, &end, 10);
		if (n < 1 || n > q->count || (mask & (1U << (n - 1)))) {
			return 0;
		}
		mask |= 1U << (n - 1);
		input = r_str_trim_head_ro (end);
		if (!*input) {
			break;
		}
		if (!q->multi || *input != ',' || !*++input) {
			return 0;
		}
	}
	return mask;
}

/* Return false for invalid input. A complete batch produces one tool result. */
R_IPI bool r2ai_question_answer(R2AIQuestions *qs, const char *input, unsigned mask, char **result) {
	const R2AIQuestion *q = &qs->items[qs->index];
	bool skip = !strcmp (input, "/skip");
	if (!skip && *input) {
		if (q->count && *input != '=' && (q->confirm || input[strspn (input, "0123456789, ")] == 0)) {
			mask = question_selection (q, input);
			if (!mask) {
				return false;
			}
		} else {
			if (*input == '=') {
				input++;
			}
			if (q->confirm || !*r_str_trim_head_ro (input)) {
				return false;
			}
			mask = 0;
		}
	} else if (!skip && !mask) {
		return false;
	}
	PJ *pj = qs->answers;
	pj_o (pj);
	if (skip) {
		pj_kb (pj, "skipped", true);
	} else if (mask) {
		pj_ka (pj, "selected");
		int i;
		for (i = 0; i < q->count; i++) {
			if (mask & (1U << i)) {
				pj_s (pj, q->labels[i]);
			}
		}
		pj_end (pj);
	} else {
		pj_ks (pj, "text", input);
	}
	pj_end (pj);
	if (++qs->index == qs->count) {
		pj_end (pj);
		pj_end (pj);
		*result = pj_drain (pj);
		qs->answers = NULL;
	}
	return true;
}

static R2AI_ToolResult ask_user(RCore *core, const char *args) {
	R2AIQuestions *qs = r2ai_questions_new (args);
	if (!qs) {
		return (R2AI_ToolResult){ .output = strdup (R2AI_INVALID_QUESTIONS) };
	}
	RCons *cons = core->cons;
	char *prompt = r_line_get_prompt (cons->line);
	char *result = NULL;
	while (!result) {
		char *display = r2ai_question_display (qs, -1, 0);
		r_cons_println (cons, display);
		free (display);
		r_cons_flush (cons);
		const R2AIQuestion *q = &qs->items[qs->index];
		r_line_set_prompt (cons->line, q->confirm? "yes/no or /skip> ": q->multi? "numbers (1,3), text or /skip> ": "answer or /skip> ");
		const char *line = r_line_readline (cons);
		if (!line || r_cons_is_breaked (cons) || !strcmp (line, "/cancel")) {
			result = strdup ("R2AI_SIGINT");
			break;
		}
		if (!r2ai_question_answer (qs, line, 0, &result)) {
			r_cons_println (cons, "Enter a valid answer, /skip or /cancel.");
		}
	}
	r_line_set_prompt (cons->line, r_str_get (prompt));
	free (prompt);
	r2ai_questions_free (qs);
	return (R2AI_ToolResult){ .output = result, .success = strcmp (result, "R2AI_SIGINT") != 0 };
}
