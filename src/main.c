/* Copyright r2ai - 2023-2026 - pancake */

#include "r2ai_priv.h"

#define CLIPPY "?E"
// #define CLIPPY "?EC" // pico le croco

static void show_help() {
	printf (
		"Usage: r2ai [-vVahdorEwKS] [-p provider] [-m model] [-q query]\n"
		"            [-b url] [-c command] [-f file] [-s addr]\n"
		"            [-i script] [-e var=value] [prompt]\n"
		"  -v           Show version information\n"
		"  -V           Open tabbed visual chat (Esc returns to the REPL)\n"
		"  -h           Show this help message\n"
		"  -a <query>   Ask with tools in auto mode\n"
		"  -d           Decompile current function\n"
		"  -d <query>   Ask a question on the current function\n"
		"  -do          Decompile current function with source offsets\n"
		"  -dr          Decompile current function recursively\n"
		"  -p <provider> Select provider (use acp for a local ACP agent)\n"
		"  -m <model>   Select LLM model\n"
		"  -q <query>   Execute predefined prompt query (can be used multiple times)\n"
		"  -qj          List predefined prompt queries as JSON\n"
		"  -b <url>     Set base URL for provider API\n"
		"  -c <command> Execute command after loading file (can be used multiple times)\n"
		"  -f <file>    Load file with r2 API\n"
		"  -s <addr>    Seek to address after loading file\n"
		"  -i <script>  Load and interpret script file before executing commands\n"
		"  -e <var=value> Set configuration variable (same as r2ai.var)\n"
		"  -e data=true Include matching local documentation in questions\n"
		"  -e data.path=<dir> Choose the Markdown and text directory (~/.config/r2ai/docs)\n"
		"  -S [text]    Show the local index or search it without calling the model\n"
		"  -E           Create or edit the r2ai rc file\n"
		"  -E?          Show help for editing and resetting r2ai files\n"
		"  -K           Edit the API keys file\n"
		"  -w           Launch interactive setup wizard\n");
}

static void show_version() {
	printf ("r2ai " R2AI_VERSION "\n");
}

static void r2ai_repl(RCorePluginSession *cps) {
	RCore *core = cps->core;
	r_line_set_prompt (core->cons->line, "[r2ai]> ");
	while (true) {
		const char *input = r_line_readline (core->cons);
		if (r_cons_is_breaked (core->cons) || R_STR_ISEMPTY (input)) {
			break;
		}
		const bool acp = r2ai_is_acp (r_config_get (core->config, "r2ai.api"));
		if (input[0] == '!') {
			// Execute shell command
			system (input + 1);
		} else if (input[0] == ':') {
			// Run radare2 command
			char *res = r_core_cmd_str (core, input + 1);
			if (res) {
				r_cons_println (core->cons, res);
				free (res);
			}
		} else if (!strcmp (input, "q")) {
			if (r_cons_yesno (core->cons, 'y', "Do you want to quit? (Y/n)")) {
				break;
			}
		} else if (input[0] == '-') {
			cmd_r2ai (cps, input);
		} else if (r_config_get_b (core->config, "r2ai.auto.query")) {
			cmd_r2ai_a (cps, input);
		} else {
			char *res = r2ai_chat (cps, input, true, false);
			if (res && !acp && r_config_get_b (core->config, "r2ai.clippy")) {
				char *cmd = r_str_newf (CLIPPY " %s", res);
				r_core_call (core, cmd);
				free (cmd);
			} else {
				r2ai_print_response (core, res);
			}
			free (res);
		}
		r_cons_flush (core->cons);
	}
}

int main(int argc, const char **argv) {
	int c;
	int status = 0;
	const char *provider = NULL;
	const char *model = NULL;
	const char *baseurl = NULL;
	const char *filename = NULL;
	const char *seekaddr = NULL;
	const char *scriptfile = NULL;
	bool list_queries_json = false;
	bool search = false;
	bool visual = false;
	bool auto_mode = false;
	bool decompile = false;
	bool decompile_recursive = false;
	bool decompile_offsets = false;
	RList *queries = r_list_newf (free);
	RList *commands = r_list_newf (free);
	RCore *core = r_core_new ();
	RCorePluginSession cps = {
		.core = core
	};
	r2ai_init (&cps);

	RGetopt opt;
	r_getopt_init (&opt, argc, argv, "vVahdorp:m:q:Eb:Kc:f:s:i:e:wS");
	while ((c = r_getopt_next (&opt)) != -1) {
		switch (c) {
		case 'a':
			auto_mode = true;
			break;
		case 'S':
			search = true;
			break;
		case 'd':
			decompile = true;
			break;
		case 'o':
			if (!decompile) {
				goto usage;
			}
			decompile_offsets = true;
			break;
		case 'r':
			if (!decompile) {
				goto usage;
			}
			decompile_recursive = true;
			break;
		case 'p':
			if (!r2ai_get_provider (opt.arg)) {
				R_LOG_ERROR ("Unknown provider: %s", opt.arg);
				goto usage;
			}
			provider = opt.arg;
			break;
		case 'm':
			model = opt.arg;
			break;
		case 'q':
			if (!strcmp (opt.arg, "j")) {
				list_queries_json = true;
			} else {
				r_list_append (queries, strdup (opt.arg));
			}
			break;
		case 'b':
			baseurl = opt.arg;
			break;
		case 'c':
			r_list_append (commands, strdup (opt.arg));
			break;
		case 'f':
			filename = opt.arg;
			break;
		case 's':
			seekaddr = opt.arg;
			break;
		case 'i':
			scriptfile = opt.arg;
			break;
		case 'e':
			{
				char *var_value = strdup (opt.arg);
				char *equals = strchr (var_value, '=');
				if (equals) {
					*equals = '\0';
					const char *var = var_value;
					const char *value = equals + 1;
					char *key = r_str_startswith (var, "r2ai")
						? strdup (var)
						: r_str_newf ("r2ai.%s", var);
					if ((!strcmp (key, "r2ai.api") && !r2ai_get_provider (value))
							|| !r_config_set (core->config, key, value)
							|| ((!strcmp (key, "r2ai.effort") || !strcmp (key, "r2ai.thinking_budget"))
								&& strcmp (r_config_get (core->config, key), value))) {
						R_LOG_ERROR ("Invalid setting: %s", key);
						status = 2;
					}
					free (key);
				} else {
					R_LOG_ERROR ("Invalid format for -e. Use var=value.");
					status = 2;
				}
				free (var_value);
				if (status) {
					goto beach;
				}
			}
			break;
		case 'E':
			status = r2ai_cmd_edit (&cps, opt.place, false)? 0: 1;
			r_cons_flush (core->cons);
			goto beach;
		case 'K':
			status = r2ai_apikeys_edit (&cps)? 0: 1;
			goto beach;
		case 'w':
			{
				r2ai_wizard_run (&cps, false);
				goto beach;
			}
			break;
		case 'v':
			show_version ();
			goto beach;
		case 'V':
			visual = true;
			break;
		case 'h':
			show_help ();
			goto beach;
		default:
			goto usage;
		}
	}

	if (visual && (search || decompile || auto_mode || list_queries_json || !r_list_empty (queries) || opt.ind < argc)) {
		goto usage;
	}
	if (search) {
		if (decompile || auto_mode || list_queries_json || !r_list_empty (queries)) {
			goto usage;
		}
		char *query = opt.ind < argc? r_str_array_join (argv + opt.ind, argc - opt.ind, " "): NULL;
		status = !r2ai_cmd_search (&cps, query, false);
		free (query);
		r_cons_flush (core->cons);
		goto beach;
	}
	if (list_queries_json) {
		r2ai_cmd_qj (&cps, NULL);
		r_cons_flush (core->cons);
		goto beach;
	}
	if ((decompile_offsets && decompile_recursive) || (auto_mode && (decompile || opt.ind == argc || !r_list_empty (queries)))) {
		goto usage;
	}

	if (baseurl) {
		r_config_set (core->config, "r2ai.baseurl", baseurl);
	}
	const bool acp_requested = r2ai_is_acp (provider? provider: r_config_get (core->config, "r2ai.api"));
	if (filename) {
		char *cmd = r_str_newf ("o %s", filename);
		r_core_call (core, cmd);
		free (cmd);
		// TODO: use the C api instead of the 'o' command and check for error if file exists etc
		if (seekaddr) {
			char *seekcmd = r_str_newf ("s %s", seekaddr);
			r_core_call (core, seekcmd);
			free (seekcmd);
		}
	} else if (!acp_requested && !visual) {
		r_core_cmd0 (core, CLIPPY " Interesting, no files to analyse. Use -f or :o");
		r_cons_flush (core->cons);
	}
	if (scriptfile) {
		char *cmd = r_str_newf (". %s", scriptfile);
		r_core_call (core, cmd);
		free (cmd);
	}
	if (!r_list_empty (commands)) {
		RListIter *iter;
		char *cmd;
		r_list_foreach (commands, iter, cmd) {
			char *res = r_core_cmd_str (core, cmd);
			if (res) {
				r_cons_println (core->cons, res);
				free (res);
			}
		}
	}
	r_config_set_b (core->config, "r2ai.clippy", true);
	if (provider) {
		r_config_set (core->config, "r2ai.api", provider);
	}
	if (model) {
		r_config_set (core->config, "r2ai.model", model);
	}
	if (!auto_mode && !decompile && !r_list_empty (queries)) {
		RListIter *iter;
		char *query;
		r_list_foreach (queries, iter, query) {
			if (!r2ai_cmd_q (&cps, query)) {
				status = 1;
			}
		}
	} else if (!decompile && opt.ind >= argc) {
		if (visual) {
			if (!r2ai_visual (&cps)) {
				status = 1;
				goto beach;
			}
		} else {
			r2ai_wizard_run (&cps, true);
		}
		r2ai_repl (&cps);
	} else {
		// One-shot commands must finish before the core is destroyed.
		r_config_set_b (core->config, "r2ai.auto.ask", false);
		r_config_set_b (core->config, "r2ai.async", false);
		char *prompt = opt.ind < argc? r_str_array_join (argv + opt.ind, argc - opt.ind, " "): NULL;
		if (decompile) {
			status = !cmd_r2ai_d (&cps, r_str_get (prompt), decompile_recursive, decompile_offsets);
		} else if (auto_mode || r_config_get_b (core->config, "r2ai.auto.query")) {
			status = !cmd_r2ai_a (&cps, prompt);
		} else {
			char *res = r2ai (&cps, (R2AIArgs){ .input = prompt, .dorag = true });
			if (res) {
				r_cons_println (core->cons, res);
			} else {
				status = 1;
			}
			free (res);
		}
		free (prompt);
	}
	r_cons_flush (core->cons);
	goto beach;
usage:
	show_help ();
	status = 2;
beach:
	r_list_free (queries);
	r_list_free (commands);
	r2ai_fini (&cps);
	r_core_free (core);
	return status;
}
