/* r2ai - Copyright 2026 - pancake */

#include <unistd.h>

/* Windows RLine reads the console directly, bypassing r_cons_readpush. */
#if R2_VERSION_NUMBER >= 60200 && !R2__WINDOWS__
#define CHAT_RLINE 1
#else
#define CHAT_RLINE 0
#endif

typedef struct chat_view_t {
	bool panel, capture;
	RCore *core;
	RCons *cons;
	RCons *editor;
	RConsPrintablePalette *pal;
	const char *reset;
	int width, height;
	int id;
	R2AITaskState state;
	ut64 sequence;
	int messages;
	char *tabs;
	RList *lines;
	const char *notice;
} ChatView;

static int chat_width(const char *s) {
#if R2_VERSION_NUMBER >= 60006
	return r_str_display_width (s);
#else
	return r_str_len_utf8 (s);
#endif
}

/* Strip terminal controls before applying the palette or rendering Markdown. */
static char *chat_text(const char *text) {
	char *s = strdup (r_str_get (text));
	r_str_ansi_strip (s);
	char *p;
	for (p = s; *p; p++) {
		if (((ut8)*p < ' ' && *p != '\n') || *p == 127) {
			*p = ' ';
		}
	}
	return s;
}

typedef enum {
	CHAT_USER,
	CHAT_ASSISTANT,
	CHAT_STATUS,
	CHAT_ERROR,
} ChatRole;

static void chat_message(ChatView *v, const char *text, ChatRole role) {
	if (R_STR_ISEMPTY (text)) {
		return;
	}
	bool user = role == CHAT_USER;
	char *plain = chat_text (text);
	char *md = role == CHAT_ASSISTANT && !v->panel? r2ai_render_markdown (v->core, plain): NULL;
	if (!r_list_empty (v->lines)) {
		r_list_append (v->lines, strdup (""));
	}
	if (R_STR_ISNOTEMPTY (md)) {
		/* r2 already laid out these rows for the terminal. Keep indentation,
		 * code backgrounds and inline styling intact when scrolling. */
		r_str_trim_tail (md);
		RList *rows = r_str_split_duplist (md, "\n", false);
		r_list_join (v->lines, rows);
		r_list_free (rows);
		free (plain);
		free (md);
		return;
	}
	free (md);
	char *wrapped = r_str_wrap (plain, user? v->width * 3 / 4: v->width - 2);
	free (plain);
	if (R_STR_ISEMPTY (wrapped)) {
		free (wrapped);
		return;
	}
	RList *lines = r_str_split_list (wrapped, "\n", 0);
	RListIter *it;
	char *line;
	int width = 0;
	if (user) {
		r_list_foreach (lines, it, line) {
			int len = chat_width (line);
			width = R_MAX (width, len);
		}
	}
	const char *color = "";
	if (v->pal && (role == CHAT_STATUS || role == CHAT_ERROR)) {
		color = role == CHAT_ERROR? v->pal->invalid: v->pal->help;
	}
	r_list_foreach (lines, it, line) {
		if (user) {
			int pad = width - chat_width (line);
			r_list_append (v->lines, r_str_newf ("%*s%s%s %s%*s %s",
				v->width - width - 2, "", v->pal? v->pal->linehl: "",
				v->pal? v->pal->input: "", line, pad, "", v->reset));
		} else {
			r_list_append (v->lines, r_str_newf (" %s%s%s", color, line, v->reset));
		}
	}
	r_list_free (lines);
	free (wrapped);
}

/* Reflow only when the selected conversation or terminal width changes.
 * The worker substitutes retrieval context into the current prompt during
 * requests. Its immutable title is the question the user actually typed. */
static void chat_history(ChatView *v, R2AITask *t) {
	r_list_purge (v->lines);
	if (!t) {
		return;
	}
	if (t->state == R2AI_TASK_WAIT_INPUT) {
		R2AIQuestions *qs = t->questions;
		char *display = r2ai_question_display (qs, qs->cursor, qs->checked);
		chat_message (v, display, CHAT_STATUS);
		free (display);
		return;
	}
	RListIter *it;
	R2AI_Message *m;
	r_list_foreach (t->messages, it, m) {
		if (!strcmp (m->role, "user")) {
			chat_message (v, m == t->prompt? t->title: m->content, CHAT_USER);
		} else if (!strcmp (m->role, "assistant")) {
			chat_message (v, m->content, CHAT_ASSISTANT);
		}
	}
	if (t->state == R2AI_TASK_ERROR) {
		chat_message (v, t->error, CHAT_ERROR);
	} else if (t->state == R2AI_TASK_WAIT_APPROVE || t->state == R2AI_TASK_WAIT_FRONTEND) {
		char *tool = r_str_newf ("%s %s", t->pending_tool_name, r_str_get (t->pending_tool_args));
		chat_message (v, tool, CHAT_STATUS);
		free (tool);
	} else if (!is_done (t->state)) {
		chat_message (v, "Thinking...", CHAT_STATUS);
	}
}

static const char *chat_badge(R2AITaskState st) {
	if (st == R2AI_TASK_WAIT_INPUT || st == R2AI_TASK_WAIT_APPROVE || st == R2AI_TASK_WAIT_FRONTEND) {
		return "?";
	}
	return st == R2AI_TASK_COMPLETE? "": is_done (st)? "!": "*";
}

/* Tab zero is the empty composer. Keep the selected tab on screen. */
static char *chat_tabs(ChatView *v, R2AITaskQueue *q, int active) {
	int count = r_list_length (q->tasks) + 1;
	int visible = R_MIN (count, R_MAX (1, (v->width - 5) / 16));
	int first = R_MIN (R_MAX (0, active - visible / 2), count - visible);
	int size = R_MIN (24, (v->width - 5) / visible);
	RStrBuf *sb = r_strbuf_new ("r2ai ");
	RListIter *it = r_list_get_nth (q->tasks, first);
	int i;
	for (i = first; i < first + visible; i++) {
		bool selected = i == active;
		char *label = NULL;
		if (it) {
			R2AITask *t = it->data;
			task_lock (t);
			const R2AI_Message *m = r_list_first (t->messages);
			const char *title = m && m != t->prompt? m->content: t->title;
			char *short_title = r_str_ndup (r_str_get (title), 128);
			short_title[strcspn (short_title, "\r\n")] = 0;
			char *plain = chat_text (short_title);
			label = r_str_newf ("%d%s %s", t->id, chat_badge (t->state), plain);
			free (plain);
			free (short_title);
			task_unlock (t);
			it = it->n;
		}
		char *name = r_str_ansi_crop (label? label: "+ New", 0, 0, size - 3, 1);
		r_str_trim (name);
		r_strbuf_appendf (sb, "%s%c%s%c%s ", selected && v->pal? v->pal->prompt: "",
			selected? '[': ' ', name, selected? ']': ' ', v->reset);
		free (name);
		free (label);
	}
	return r_strbuf_drain (sb);
}

static const char *chat_hint(ChatView *v, R2AIChat *chat) {
	if (v->panel && !v->capture) {
		return "i chat   Tab next panel";
	}
	if (v->notice) {
		return v->notice;
	}
	if (v->state == R2AI_TASK_WAIT_INPUT) {
		return "Enter submit  Esc skip  Space toggle  ^C cancel  PgUp/PgDn scroll";
	}
	if (chat->scroll) {
		return "Up/Down scroll   End latest   Tab switch   Esc back";
	}
	if (v->state == R2AI_TASK_WAIT_APPROVE) {
		return "Run tool?  /yes approve   /no decline   Esc back";
	}
	if (v->state == R2AI_TASK_WAIT_FRONTEND) {
		return "Waiting for a frontend tool   Tab switch   Esc back";
	}
	return "Tab switch   ^N new   Esc back   Up/Down scroll   /close";
}

static void chat_prompt(ChatView *v, RLineBuffer *b) {
	RCons *cons = v->cons;
	char save = b->data[b->index];
	b->data[b->index] = 0;
	int pos = chat_width (b->data);
	b->data[b->index] = save;
	int left = R_MAX (0, pos - v->width + 3);
	if (v->panel && v->capture) {
		char *before = r_str_ansi_crop (b->data, left, 0, pos, 1);
		char *after = r_str_ansi_crop (b->data + b->index, 0, 0, v->width - 3 - (pos - left), 1);
		r_cons_printf (cons, "\n> %s|%s", before, after);
		free (before);
		free (after);
		return;
	}
	char *slice = r_str_ansi_crop (b->data, left, 0, left + v->width - 2, 1);
	if (v->panel) {
		r_cons_printf (cons, "\n> %s", slice);
	} else {
		r_cons_gotoxy (cons, 1, v->height);
		r_cons_printf (cons, R_CONS_CLEAR_LINE "%s> %s%s%s", v->pal? v->pal->prompt: "",
			v->pal? v->pal->input: "", slice, v->reset);
		r_cons_gotoxy (cons, 3 + pos - left, v->height);
	}
	free (slice);
}

static void chat_draw(ChatView *v, R2AIChat *chat) {
	RCons *cons = v->cons;
	int rows = v->height - 3;
	int end = r_list_length (v->lines);
	chat->scroll = R_MIN (chat->scroll, R_MAX (0, end - rows));
	int first = R_MAX (0, end - rows - chat->scroll);
	if (!v->panel) {
		r_cons_clear00 (cons);
	}
	r_cons_println (cons, v->tabs);
	RListIter *it = r_list_get_nth (v->lines, first);
	int i;
	for (i = 0; it && i < rows; it = it->n, i++) {
		r_cons_println (cons, it->data);
	}
	char *hint = r_str_ansi_crop (chat_hint (v, chat), 0, 0, v->width - 1, 1);
	if (v->panel) {
		for (; i < rows; i++) {
			r_cons_newline (cons);
		}
	} else {
		r_cons_gotoxy (cons, 1, v->height - 1);
	}
	r_cons_printf (cons, " %s%s%s", v->pal? v->pal->help: "", hint, v->reset);
	free (hint);
}

/* Refresh idle chats on changes only. Never hold a queue lock while waiting
 * for input, running a tool or writing to the terminal. */
static bool chat_refresh(ChatView *v, R2AITaskQueue *q, int width, int height, bool redraw, bool typing) {
	bool poll = v->panel && !redraw;
	if (width < 16 || height < 4) {
		if (v->panel) {
			if (!poll) {
				r_cons_print (v->cons, "Resize");
			}
		} else if (v->width != width || v->height != height) {
			r_cons_clear00 (v->cons);
			r_cons_print (v->cons, "Resize");
			r_cons_flush (v->cons);
		}
		v->width = width;
		v->height = height;
		return false;
	}
	bool resize = width != v->width || height != v->height;
	v->width = width;
	v->height = height;
	queue_lock (q);
	RListIter *it = NULL;
	R2AITask *t;
	int active = 0;
	r_list_foreach (q->tasks, it, t) {
		if (t->id == q->visual_id) {
			break;
		}
		active++;
	}
	if (!it) {
		t = NULL;
		q->visual_id = 0;
	}
	char *tabs = chat_tabs (v, q, active);
	bool changed = !v->tabs || strcmp (tabs, v->tabs);
	free (v->tabs);
	v->tabs = tabs;
	R2AIChat *chat = &q->blank;
	if (t) {
		task_lock (t);
		if (!t->chat) {
			t->chat = R_NEW0 (R2AIChat);
		}
		chat = t->state == R2AI_TASK_WAIT_INPUT? &t->questions->chat: t->chat;
	}
	R2AITaskState state = t? t->state: R2AI_TASK_COMPLETE;
	ut64 sequence = t? t->tool_sequence: 0;
	int messages = t? r_list_length (t->messages): 0;
	if (resize || v->id != q->visual_id || v->state != state || v->messages != messages || v->sequence != sequence) {
		if (v->id != q->visual_id || v->state != state) {
			v->notice = NULL;
		}
		int old = r_list_length (v->lines);
		chat_history (v, t);
		if (state != R2AI_TASK_WAIT_INPUT && v->id == q->visual_id && !resize && chat->scroll) {
			chat->scroll += R_MAX (0, r_list_length (v->lines) - old);
		}
		v->id = q->visual_id;
		v->state = state;
		v->messages = messages;
		v->sequence = sequence;
		changed = true;
	}
	if (t) {
		task_unlock (t);
	}
	if (poll) {
		queue_unlock (q);
		return changed;
	}
	if (changed || redraw) {
		chat_draw (v, chat);
	}
	if (changed || redraw || typing) {
		chat_prompt (v, &chat->input);
	}
	queue_unlock (q);
	if (!v->panel && (changed || redraw || typing)) {
		r_cons_flush (v->cons);
	}
	return changed;
}

enum {
	CHAT_PREV = 256,
	CHAT_UP, CHAT_DOWN, CHAT_PGUP, CHAT_PGDN,
	CHAT_HOME, CHAT_END, CHAT_DELETE, CHAT_LEFT, CHAT_RIGHT
};

/* Read complete keys without blocking the refresh loop on a lone Escape. */
static int chat_key(RCons *cons, char utf8[5], int ch) {
	if (ch == -1) {
		return -1;
	}
#if R2__WINDOWS__
	if (cons->is_arrow || cons->mouse_event) {
		switch (r_cons_arrow_to_hjkl (cons, ch)) {
		case 'k': return CHAT_UP;
		case 'j': return CHAT_DOWN;
		case 'K': return CHAT_PGUP;
		case 'J': return CHAT_PGDN;
		case 'h': return CHAT_LEFT;
		case 'l': return CHAT_RIGHT;
		}
		return 0;
	}
#endif
	if (ch == R_CONS_KEY_ESC) {
		ch = r_cons_readchar_timeout (cons, 50);
		if (ch != '[' && ch != 'O') {
			return R_CONS_KEY_ESC;
		}
		char seq[32] = { 0 };
		size_t i;
		for (i = 0; i < sizeof (seq) - 1; i++) {
			ch = r_cons_readchar_timeout (cons, 50);
			if (ch < 0 || ch >= '@') {
				break;
			}
			seq[i] = ch;
		}
		switch (ch) {
		case 'A': return CHAT_UP;
		case 'B': return CHAT_DOWN;
		case 'C': return CHAT_RIGHT;
		case 'D': return CHAT_LEFT;
		case 'Z': return CHAT_PREV;
		case 'H': return CHAT_HOME;
		case 'F': return CHAT_END;
		case 'M':
			if (r_str_startswith (seq, "<64;")) {
				return CHAT_UP;
			}
			if (r_str_startswith (seq, "<65;")) {
				return CHAT_DOWN;
			}
			break;
		case '~':
			switch (atoi (seq)) {
			case 3: return CHAT_DELETE;
			case 5: return CHAT_PGUP;
			case 6: return CHAT_PGDN;
			}
		}
		return 0;
	}
	utf8[0] = ch;
	int size = r_utf8_size ((ut8 *)utf8);
	int i;
	for (i = 1; i < size; i++) {
		utf8[i] = r_cons_readchar_timeout (cons, 50);
	}
	utf8[size] = 0;
	RRune rune = 0;
	if (r_utf8_decode ((ut8 *)utf8, size, &rune) != size || (rune >= 128 && rune < 160)) {
		return 0;
	}
	return (ut8)ch;
}

static bool chat_edit(ChatView *v, RLineBuffer *b, int key, const char *utf8) {
	char *p = b->data + b->index;
	int next = r_str_utf8_charsize (p);
	if (key == CHAT_DELETE) {
		memmove (p, p + next, b->length - b->index - next + 1);
		b->length -= next;
		return true;
	}
#if CHAT_RLINE
	/* RLine's HUD mode edits one key and returns. A child console keeps the
	 * prompt, clipboard and input queue separate from the radare2 shell. */
	switch (key) {
	case CHAT_LEFT: utf8 = "\x02"; break;
	case CHAT_RIGHT: utf8 = "\x06"; break;
	case CHAT_HOME: utf8 = "\x01"; break;
	case 1: // ^A
	case 2: // ^B
	case 5: // ^E
	case 6: // ^F
	case 8: // ^H
	case 11: // ^K
	case 21: // ^U
	case 23: // ^W
	case 24: // ^X
	case 25: // ^Y
		break;
	default:
		if (key < ' ' || key >= 256) {
			return true;
		}
	}
	RCons *editor = v->editor;
	RLine *line = editor->line;
	RLineHud hud = { .activate = true };
	line->state.buffer = *b;
	line->hud = &hud;
	bool ok = r_cons_readpush (editor, utf8, strlen (utf8)) && r_line_readline (editor);
	line->hud = NULL;
	if (ok) {
		int old_length = b->length;
		*b = line->state.buffer;
		b->data[b->length] = 0;
		return (ut8)*utf8 < ' ' || *utf8 == 127 || b->length > old_length;
	}
	return false;
#else
	/* Older versions lack child consoles. Keep the timed RCons input loop. */
	(void)v;
	int prev = r_str_utf8_charsize_prev (p, b->index);
	switch (key) {
	case CHAT_LEFT:
	case 2: // ^B
		b->index -= prev;
		break;
	case CHAT_RIGHT:
	case 6: // ^F
		b->index += next;
		break;
	case CHAT_HOME:
	case 1: // ^A
		b->index = 0;
		break;
	case CHAT_END:
	case 5: // ^E
		b->index = b->length;
		break;
	case 21: // ^U
		*b = (RLineBuffer){ 0 };
		break;
	case 23: // ^W
		prev = 0;
		while (prev < b->index && p[-prev - 1] == ' ') {
			prev++;
		}
		while (prev < b->index && p[-prev - 1] != ' ') {
			prev++;
		}
		/* fall through */
	case 8:
	case 127:
		memmove (p - prev, p, b->length - b->index + 1);
		b->index -= prev;
		b->length -= prev;
		break;
	default:
		if (key >= ' ' && key < 256) {
			size_t len = strlen (utf8);
			if (b->length + len >= sizeof (b->data)) {
				return false;
			}
			memmove (p + len, p, b->length - b->index + 1);
			memcpy (p, utf8, len);
			b->length += len;
			b->index += len;
		}
	}
	return true;
#endif
}

static void chat_switch(R2AITaskQueue *q, bool back) {
	RListIter *it = NULL;
	R2AITask *t;
	r_list_foreach (q->tasks, it, t) {
		if (t->id == q->visual_id) {
			break;
		}
	}
	it = back? (it? it->p: q->tasks->tail): (it? it->n: q->tasks->head);
	q->visual_id = it? ((R2AITask *)it->data)->id: 0;
}

static const char *chat_send(RCorePluginSession *cps, ChatView *v, const char *query) {
	R2AITaskQueue *q = queue (cps);
	if (!strcmp (query, "/close")) {
		if (!is_done (v->state)) {
			return "Still running. Esc leaves it in the background.";
		}
		queue_lock (q);
		R2AITask *t = find_task_locked (q, v->id);
		if (t) {
			chat_switch (q, false);
			drop_task_locked (q, t);
		}
		queue_unlock (q);
		return NULL;
	}
	if (!strcmp (query, "/yes") || !strcmp (query, "/no")) {
		ToolDecision decision = query[1] == 'y'? R2AI_TOOL_VISUAL_APPROVE: R2AI_TOOL_DECLINE;
		if (v->state != R2AI_TASK_WAIT_APPROVE || !answer_wait_approve (cps, v->id, v->sequence, decision, false)) {
			return "No matching tool request";
		}
		return NULL;
	}
	if (v->id) {
		if (v->state != R2AI_TASK_COMPLETE) {
			return is_done (v->state)? "Press ^N to start a new chat": "Waiting for a reply. Press ^N to start another chat.";
		}
		return continue_task (cps, v->id, query, true);
	}
	R2AITaskKind kind = r_config_get_b (cps->core->config, "r2ai.auto.query")? R2AI_TASK_AUTO: R2AI_TASK_QUERY;
	R2AITask *t = task_new (cps, kind, query, query, false, NULL, true);
	t->chat = R_NEW0 (R2AIChat);
	submit (cps, t);
	return NULL;
}

/* Keep the question editor separate from the tab's unsent draft. */
static void chat_answer(ChatView *v, R2AITask *t, int key, const char *utf8) {
	R2AIQuestions *qs = t->questions;
	const R2AIQuestion *q = &qs->items[qs->index];
	RLineBuffer *b = &qs->chat.input;
	v->notice = NULL;
	if (key == CHAT_PGUP || key == CHAT_PGDN) {
		qs->chat.scroll = R_MAX (0, qs->chat.scroll + (key == CHAT_PGUP? 1: -1) * (v->height - 3));
	} else if (q->count && (key == CHAT_UP || key == CHAT_DOWN)) {
		qs->cursor = (qs->cursor + q->count + (key == CHAT_UP? -1: 1)) % q->count;
	} else if (key == ' ' && q->multi && !b->length) {
		qs->checked ^= 1U << qs->cursor;
	} else if (key == 3 || ((key == '\r' || key == '\n') && !strcmp (b->data, "/cancel"))) {
		t->cancel_req = true;
		r_th_sem_post (t->gate);
	} else if (key == '\r' || key == '\n' || key == R_CONS_KEY_ESC) {
		unsigned mask = qs->checked;
		if (!mask && q->count) {
			mask = 1U << qs->cursor;
		}
		char *result = NULL;
		if (!r2ai_question_answer (qs, key == R_CONS_KEY_ESC? "/skip": b->data, mask, &result)) {
			v->notice = "Invalid answer. Check the numbers or press Esc to skip.";
		} else if (result) {
			resume_tool_locked (t, result);
		} else {
			qs->chat = (R2AIChat){ 0 };
			qs->checked = 0;
			qs->cursor = 0;
		}
	} else {
		chat_edit (v, b, key, utf8);
	}
	v->sequence = 0;
}

static bool chat_input(RCorePluginSession *cps, ChatView *v, int key, const char *utf8, bool *redraw) {
	if (key == 4 || (v->state != R2AI_TASK_WAIT_INPUT && (key == R_CONS_KEY_ESC || key == 3))) {
		return false;
	}
	if (v->width < 16 || v->height < 4) {
		return true;
	}
	R2AITaskQueue *q = queue (cps);
	queue_lock (q);
	R2AITask *t = find_task_locked (q, v->id);
	if (v->id && !t) {
		queue_unlock (q);
		return true;
	}
	if (t && v->state == R2AI_TASK_WAIT_INPUT && key != '\t' && key != CHAT_PREV && key != 14) {
		task_lock (t);
		if (t->state == v->state && t->tool_sequence == v->sequence && !t->cancel_req) {
			chat_answer (v, t, key, utf8);
		}
		task_unlock (t);
		queue_unlock (q);
		*redraw = true;
		return true;
	}
	R2AIChat *chat = t? t->chat: &q->blank;
	RLineBuffer *b = &chat->input;
	*redraw = true;
	bool notice = v->notice != NULL;
	v->notice = NULL;
	switch (key) {
	case 14: // ^N
		q->visual_id = 0;
		break;
	case '\t':
	case CHAT_PREV:
		chat_switch (q, key == CHAT_PREV);
		break;
	case CHAT_UP:
	case CHAT_PGUP:
		chat->scroll += key == CHAT_UP? 1: v->height - 3;
		break;
	case CHAT_DOWN:
	case CHAT_PGDN:
		chat->scroll = R_MAX (0, chat->scroll - (key == CHAT_DOWN? 1: v->height - 3));
		break;
	case CHAT_END:
		chat->scroll = 0;
		b->index = b->length;
		break;
	case '\r':
	case '\n':
		if (*r_str_trim_head_ro (b->data)) {
			char *query = strdup (b->data);
			queue_unlock (q);
			v->notice = chat_send (cps, v, query);
			free (query);
			queue_lock (q);
			t = find_task_locked (q, v->id);
			if (!v->notice && (t || !v->id)) {
				chat = t? t->chat: &q->blank;
				*chat = (R2AIChat){ 0 };
			}
		} else {
			chat->scroll = 0;
		}
		break;
	default:
		if (chat_edit (v, b, key, utf8)) {
			*redraw = notice;
		} else {
			v->notice = "Message too long. Edit before sending.";
		}
	}
	queue_unlock (q);
	return true;
}

static bool chat_init(ChatView *v, RCorePluginSession *cps) {
	RCons *cons = cps->core->cons;
	R2AITaskQueue *q = queue (cps);
	queue_lock (q);
	if (q->visual_id < 0) {
		R2AITask *last = r_list_last (q->tasks);
		q->visual_id = last? last->id: 0;
	}
	queue_unlock (q);
	*v = (ChatView){
		.core = cps->core,
		.cons = cons,
		.id = -1,
		.lines = r_list_newf (free),
	};
#if CHAT_RLINE
	v->editor = r_cons_new_child (cons);
	if (!v->editor) {
		r_list_free (v->lines);
		return false;
	}
	v->editor->line->echo = false;
#endif
	return true;
}

static void chat_fini(ChatView *v) {
#if CHAT_RLINE
	r_cons_free (v->editor);
#endif
	free (v->tabs);
	r_list_free (v->lines);
}

static void chat_panel_free(ChatView *v) {
	if (v) {
		chat_fini (v);
		free (v);
	}
}

static bool chat_busy(R2AITaskQueue *q) {
	bool busy = false;
	queue_lock (q);
	RListIter *it;
	R2AITask *t;
	r_list_foreach (q->tasks, it, t) {
		task_lock (t);
		busy = !is_done (t->state);
		task_unlock (t);
		if (busy) {
			break;
		}
	}
	queue_unlock (q);
	return busy;
}

R_IPI void r2ai_panel(RCorePluginSession *cps, const char *args) {
	R2AITaskQueue *q = queue (cps);
	RCons *cons = cps->core->cons;
	bool poll = !strcmp (args, "p");
	int width, height, ch;
	if (r_str_startswith (args, "k ") && sscanf (args + 2, "%d", &ch) == 1) {
		ChatView *v = q->panel;
		if (v && ch >= -1 && ch <= 255 && (ch != -1 || (v->width >= 16 && v->height >= 4))) {
			bool redraw = false;
			char utf8[5] = { 0 };
			v->capture = ch == -1 || chat_input (cps, v, chat_key (cons, utf8, ch), utf8, &redraw);
			r_cons_print (cons, v->capture? "1": "0");
		}
		return;
	}
	if (poll) {
		if (!q->panel) {
			return;
		}
		width = q->panel->width;
		height = q->panel->height;
	} else if (sscanf (args, "%d %d", &width, &height) != 2 || width < 1 || height < 1 || width > 16384 || height > 16384) {
		r_cons_println (cons, "r2ai -Vp W H   draw chat in W columns and H rows\n"
			"r2ai -Vpp      print 1 on change, wait while busy, empty when idle\n"
			"r2ai -Vpk N    capture (-1) or process byte N, print 1 while capturing");
		return;
	}
	if (!q->panel) {
		ChatView *v = R_NEW0 (ChatView);
		if (!chat_init (v, cps)) {
			free (v);
			return;
		}
		v->panel = true;
		q->panel = v;
	}
	service_tools (cps, false);
	ChatView *v = q->panel;
	v->reset = "";
	// Check before taking the snapshot so a finishing worker cannot lose its last redraw.
	bool busy = poll && chat_busy (q);
	bool changed = chat_refresh (v, q, width, height, !poll, false);
	if (poll && (changed || busy)) {
		r_cons_print (cons, changed? "1": "wait");
	}
}

R_IPI bool r2ai_visual(RCorePluginSession *cps) {
	RCons *cons = cps->core->cons;
	if (!r_cons_is_interactive (cons) || !isatty (STDIN_FILENO) || !isatty (STDOUT_FILENO)) {
		R_LOG_ERROR ("Visual chat requires an interactive terminal");
		return false;
	}
	ChatView v;
	if (!chat_init (&v, cps)) {
		return false;
	}
	R2AITaskQueue *q = queue (cps);
	bool mouse = cons->mouse;
	r_cons_flush (cons);
	r_cons_break_push (cons, NULL, NULL);
	r_cons_set_cup (true);
	r_cons_set_raw (cons, true);
	r_cons_enable_mouse (cons, r_config_get_b (cps->core->config, "scr.wheel"));
	bool redraw = true, typing = false;
	while (!r_cons_is_breaked (cons)) {
		service_tools (cps, false);
		v.pal = cons->context->color_mode? &cons->context->pal: NULL;
		v.reset = v.pal? Color_RESET: "";
		int height;
		int width = r_cons_get_size (cons, &height) - 1;
		chat_refresh (&v, q, width, height, redraw, typing);
		char utf8[5];
		int key = chat_key (cons, utf8, r_cons_readchar_timeout (cons, 150));
		redraw = false;
		typing = key != -1;
		if (typing && !chat_input (cps, &v, key, utf8, &redraw)) {
			break;
		}
		if (!typing && !isatty (STDIN_FILENO)) {
			break;
		}
	}
	r_cons_enable_mouse (cons, mouse);
	r_cons_set_raw (cons, false);
	r_cons_set_cup (false);
	r_cons_break_pop (cons);
	chat_fini (&v);
	return true;
}
