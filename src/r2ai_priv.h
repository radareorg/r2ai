#ifndef INCLUDE_R2AI_PRIV__H
#define INCLUDE_R2AI_PRIV__H

#include "r2ai.h"
#include <r_th.h>

typedef enum {
	R2AI_API_OPENAI_COMPATIBLE,
	R2AI_API_ANTHROPIC,
	R2AI_API_GEMINI,
	R2AI_API_OLLAMA,
	R2AI_API_VERTEX_GEMINI,
	R2AI_API_VERTEX_ANTHROPIC,
	R2AI_API_ACP
} R2AI_API_Type;

typedef struct r2ai_acp_t R2AIACP;
typedef bool (*R2AIACPCancel)(void *user);
typedef char *(*R2AIACPCommand)(void *user, const char *args, ut64 deadline, bool *failed);

static inline bool r2ai_is_acp(const char *provider) {
	return provider && !strcmp (provider, "acp");
}

R_IPI bool r2ai_acp_tools_requested(const R2AIACP *acp);
R_IPI void r2ai_acp_free(R2AIACP *acp);
R_IPI char *r2ai_acp_prompt(RConfig *config, R2AIACP **session, const char *cwd,
	const char *input, R2AIACPCancel cancel, R2AIACPCommand command, void *user, char **error);
R_IPI char *r2ai_acp_query(RCore *core, R2AIACP **session, const char *input, char **error);
R_IPI char *r2ai_acp_auto(RCorePluginSession *cps, R2AIACP **session, const char *input, char **error);
R_IPI char *r2ai_chat(RCorePluginSession *cps, const char *input, bool keep, bool tools);
R_IPI const R2AI_Tool *r2ai_r2cmd_tool(void);

#define R2AI_OLLAMA_NATIVE_URL "http://localhost:11434/api"
#define R2AI_GEMINI_DEFAULT_MODEL "gemini-3.5-flash-lite"
#define R2AI_GEMINI_PART "gemini_part"

R_IPI RList *r2ai_builtin_tools(RCore *core, R2AI_State *state, bool interactive);

#define R2AI_INVALID_QUESTIONS "Expected 1-5 questions of type confirm, text, select or multi. Use 2-12 distinct options for select/multi only."
typedef struct {
	const char *title, *text;
	const char *labels[12], *details[12];
	int count, recommended;
	bool multi, confirm;
} R2AIQuestion;

typedef struct {
	RLineBuffer input;
	int scroll;
} R2AIChat;

typedef struct {
	R2AIChat chat;
	int cursor;
	unsigned checked;
	char *args;
	RJson *root;
	R2AIQuestion items[5];
	int index, count;
	PJ *answers;
} R2AIQuestions;

R_IPI R2AIQuestions *r2ai_questions_new(const char *args);
R_IPI void r2ai_questions_free(R2AIQuestions *qs);
R_IPI char *r2ai_question_display(const R2AIQuestions *qs, int cursor, unsigned checked);
R_IPI bool r2ai_question_answer(R2AIQuestions *qs, const char *input, unsigned mask, char **result);

/* Async task subsystem (see ASYNC.md) */
typedef enum {
	R2AI_TASK_PENDING = 0,
	R2AI_TASK_RUNNING,
	R2AI_TASK_WAIT_APPROVE,
	R2AI_TASK_WAIT_INPUT,
	R2AI_TASK_WAIT_FRONTEND,
	R2AI_TASK_RUN_TOOL,
	R2AI_TASK_COMPLETE,
	R2AI_TASK_ERROR,
	R2AI_TASK_CANCELLED,
} R2AITaskState;

typedef enum {
	R2AI_TASK_QUERY = 0,
	R2AI_TASK_AUTO,
} R2AITaskKind;

typedef struct r2ai_task_t {
	int id;
	R2AITaskKind kind;
	R2AITaskState state;
	char *title;
	char *offset_source;
	char *context;
	char *system_prompt;
	char *model;
	char *provider;
	char *acp_cwd;
	R2AIACP *acp;
	RList *messages; /* R2AI_Message * - owned conversation */
	const R2AI_Message *prompt; /* current user message, borrowed from messages */
	R2AIChat *chat; /* editor state for an open visual tab */
	RList *tools; /* R2AI_Tool * - borrows built-ins and frontend_tools */
	RList *frontend_tools; /* R2AI_Tool * - snapshot owned by this task */
	int max_runs;
	RStrBuf *output; /* flushed by -si */
	char *error;
	R2AIQuestions *questions;
	char *pending_tool_name;
	char *pending_tool_args;
	char *pending_tool_call_id;
	char *tool_result; /* main -> worker handoff */
	bool tool_failed;
	bool inspected;
	bool cancel_req;
	RThread *thread;
	RThreadLock *lock;
	RThreadSemaphore *gate;
	RCorePluginSession *cps;
	const RConfig *submit_config; /* identity of the submitting command context */
	bool sandboxed;
	RCore *llm_core; /* configuration only, no shared console */
	R2AI_State worker_state; /* private provider caches */
	time_t created;
	time_t started;
	time_t finished;
	int steps;
	ut64 tool_sequence;
} R2AITask;

typedef struct r2ai_task_queue_t {
	RList *tasks;
	RThreadLock *lock;
	int next_id;
	int visual_id;
	R2AIChat blank;
	struct chat_view_t *panel;
} R2AITaskQueue;

R_IPI void r2ai_panel(RCorePluginSession *cps, const char *args);
R_IPI bool r2ai_visual(RCorePluginSession *cps);
R_IPI char *r2ai_render_markdown(RCore *core, const char *text);
R_IPI void r2ai_async_init(R2AI_State *state);
R_IPI void r2ai_async_fini(R2AI_State *state);
R_IPI char *r2ai_apply_offsets(const char *source, const char *answer);
R_IPI int r2ai_async_query(RCorePluginSession *cps, const char *title, const char *query, bool offsets);
R_IPI int r2ai_async_auto(RCorePluginSession *cps, const char *title, const char *query);
R_IPI void r2ai_async_cmd(RCorePluginSession *cps, const char *input);
R_IPI RList *r2ai_frontend_tools_parse(const char *value);
R_IPI const R2AI_Tool *r2ai_tool_find(const RList *tools, const char *name);
R_IPI char *r2ai_base64_decode_text(const char *encoded);
R_IPI char *r2ai_auto_query(RCorePluginSession *cps, const char *query);
R_IPI R2AI_ToolResult r2ai_execute_approved_tool(RCorePluginSession *cps, const char *tool_name, const char *args, bool quiet);

static inline bool r2ai_auto_is_quiet(RCore *core) {
	return r_config_get_b (core->config, "r2ai.quiet");
}

typedef struct {
	const char *name;
	const char *url;
	R2AI_API_Type api_type;
	bool requires_api_key;
	bool supports_custom_baseurl;
} R2AIProvider;

R_API void cmd_r2ai(RCorePluginSession *cps, const char *input);
static inline char *r2ai_cons_editor_cancelable(RCons *cons, const char *file, const char *str, bool *canceled) {
#if R2_ABIVERSION >= 160
	return r_cons_editor (cons, file, str, 0, canceled);
#elif R2_ABIVERSION >= 120
	return r_cons_editor (cons, file, str, canceled);
#else
	(void)canceled;
	return r_cons_editor (cons, file, str);
#endif
}
R_IPI bool r2ai_ensure_config_dir(void);
R_IPI bool r2ai_edit_config_file(RCons *cons, const char *path, const char *defaults);
R_IPI bool r2ai_cmd_edit(RCorePluginSession *cps, const char *suffix, bool reload);
R_IPI bool r2ai_wizard_run(RCorePluginSession *cps, bool automatic);
R_IPI const char *r2ai_model(RConfig *config, const char *provider);
R_IPI bool r2ai_parse_effort(const char *value, const char **effort);
R_IPI bool r2ai_anthropic_budget_supported(const char *model);
R_IPI const R2AIProvider *r2ai_get_provider(const char *name);
R_IPI bool r2ai_is_generate_api(RCore *core);
R_IPI const char *r2ai_system_prompt(RCore *core, const char *sysp);
R_IPI R2AI_ChatResponse *r2ai_send(RCorePluginSession *cps, const R2AIProvider *p, R2AIArgs args);
R_IPI char *r2ai_post(RCore *core, const char *name, const char *url, const char **headers, const char *data, int *code, char **error);
R_IPI char *r2ai_gemini_request(const R2AIArgs *args);
R_IPI R2AI_ChatResponse *r2ai_gemini_parse(char *json, char **error);
static inline bool r2ai_message_has_gemini_parts(const R2AI_Message *message) {
	const R2AI_ContentBlock *first = message->content_blocks? r_list_first (message->content_blocks): NULL;
	return first && !strcmp (r_str_get (first->type), R2AI_GEMINI_PART);
}
R_IPI char *r2ai_anthropic_request(const R2AIArgs *args, bool vertex);
R_IPI R2AI_ChatResponse *r2ai_rawtools_llmcall(RCorePluginSession *cps, const R2AIProvider *p, R2AIArgs args);
R_IPI char *r2ai_get_provider_url(RCore *core, const char *provider);
R_IPI RList *r2ai_fetch_available_models(RCore *core, const char *provider);
R_IPI void r2ai_list_providers(RCore *core, RStrBuf *sb);
R_IPI char *r2ai_query_context(RCorePluginSession *cps, const char *query);
R_IPI bool r2ai_cmd_search(RCorePluginSession *cps, const char *query, bool refresh);
R_API char *r2ai_apikeys_path(bool *exists);
R_API bool r2ai_apikeys_edit(RCorePluginSession *cps);
R_API char *r2ai_apikeys_get(const char *provider);

/* vertex.c */
R_IPI const char *r2ai_vertex_get_token(R2AI_State *state);
R_IPI R2AI_ChatResponse *r2ai_vertex_gemini(RCorePluginSession *cps, R2AIArgs args);
R_IPI R2AI_ChatResponse *r2ai_vertex_anthropic(RCorePluginSession *cps, R2AIArgs args);

/* claw.c - SOUL.md / IDENTITY.md personality files */
#define R2AI_CLAW_HINT "use 'r2ai -E?' for file editing and reset commands"
R_API bool r2ai_claw_exists(void);
R_API char *r2ai_claw_system_prompt(const char *base);
R_API void r2ai_claw_create(RCorePluginSession *cps, const char *user_extra);
R_API void r2ai_claw_show(RCorePluginSession *cps);
R_IPI bool r2ai_claw_update_file(RCorePluginSession *cps, char selector, bool reset);
R_API void r2ai_claw_edit(RCorePluginSession *cps);
R_API void r2ai_claw_delete(RCorePluginSession *cps);

#endif
