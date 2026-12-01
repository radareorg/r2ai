#if R2__WINDOWS__
// Helper to escape double quotes for cmd double-quoted strings
static char *escape_cmd_double_quotes(const char *str) {
	if (!str) {
		return NULL;
	}
	size_t len = strlen (str);
	size_t count = 0;
	for (size_t i = 0; i < len; i++) {
		if (str[i] == '"') {
			count++;
		}
	}
	if (count == 0) {
		return strdup (str);
	}
	char *escaped = malloc (len + count + 1);
	if (!escaped) {
		return NULL;
	}
	size_t j = 0;
	for (size_t i = 0; i < len; i++) {
		if (str[i] == '"') {
			escaped[j++] = '\\';
			escaped[j++] = '"';
		} else {
			escaped[j++] = str[i];
		}
	}
	escaped[j] = '\0';
	return escaped;
}
#else
#define escape_cmd_double_quotes r_str_escape_sh
#endif

static HttpResponse build_and_execute_curl(const char *cmd_start, const HTTPRequest *request, const char *input_data) {	HttpResponse error = { .code = -1 };
	int timeout = request->config.timeout;
	if (!request->url) {
		return error;
	}

	// Compose curl command
	RStrBuf *cmd = r_strbuf_new (cmd_start);
	if (!cmd) {
		return error;
	}

	// Add timeout
	r_strbuf_appendf (cmd, " --connect-timeout %d --max-time %d", 10, timeout);

	// Add headers
	if (request->headers) {
		for (int i = 0; request->headers[i] != NULL; i++) {
			char *escaped_header = escape_cmd_double_quotes (request->headers[i]);
			if (escaped_header) {
				r_strbuf_appendf (cmd, " -H \"%s\"", escaped_header);
				free (escaped_header);
			}
		}
	}
	char *escaped_url = escape_cmd_double_quotes (request->url);
	if (!escaped_url) {
		r_strbuf_free (cmd);
		return error;
	}
	r_strbuf_appendf (cmd, " -w \"\\n%%{http_code}\" \"%s\"", escaped_url);
	free (escaped_url);
#if R2__UNIX__
	// radare2 logs failed shell commands verbatim. Return failures via the status trailer.
	r_strbuf_append (cmd, " || printf '\\n000'");
#endif
	char *cmd_str = r_strbuf_drain (cmd);
	if (!cmd_str) {
		return error;
	}
	char *response = r_sys_cmd_str (cmd_str, input_data, NULL);

	free (cmd_str);

	if (!response) {
		return error;
	}

	// Parse the response: body\ncode
	char *last_nl = (char *)r_str_rchr (response, NULL, '\n');
	int code = -1;
	char *body = response;
	if (last_nl) {
		*last_nl = '\0';
		code = atoi (last_nl + 1);
		if (code == 0) {
			code = -1; // Invalid code
		}
	} else {
		// No newline, assume 200 if response
		code = 200;
	}

	return (HttpResponse){ .body = body, .code = code, .length = strlen (body) };
}

HttpResponse system_curl_get(const HTTPRequest *request) {
	R_LOG_DEBUG ("Using system curl GET");
	return build_and_execute_curl ("curl -s", request, NULL);
}

HttpResponse system_curl_post(const HTTPRequest *request) {
	HttpResponse error = { .code = -1 };
	if (!request->url || !request->data) {
		return error;
	}

	R_LOG_DEBUG ("Using system curl POST without files");
	HttpResponse res = build_and_execute_curl ("curl -s -X POST -d @-", request, request->data);
	return res;
}
