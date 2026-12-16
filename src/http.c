/* Copyright r2ai - 2023-2026 - pancake */

#define _GNU_SOURCE
#include "r2ai_priv.h"

// Helper function to get HTTP configuration with defaults
static R2AI_HttpConfig get_http_config(RCore *core) {
	R2AI_HttpConfig config = { 120, 10, 30 };
	if (core) {
		int t = r_config_get_i (core->config, "r2ai.http.timeout");
		if (t > 0) {
			config.timeout = t;
		}
		int mr = r_config_get_i (core->config, "r2ai.http.max_retries");
		if (mr >= 0) {
			config.max_retries = mr;
		}
		int mb = r_config_get_i (core->config, "r2ai.http.max_backoff");
		if (mb > 0) {
			config.max_backoff = mb;
		}
	}
	return config;
}

static bool http_interrupted(void *user) {
	return user && r_cons_is_breaked (user);
}

typedef HttpResponse (*HttpRequestFunc)(const HTTPRequest *request);

static HttpResponse r2ai_http_request_with_retry(HttpRequestFunc func, const HTTPRequest *request) {
	RCons *cons = request->cons;
	if (cons) {
		r_cons_break_push (cons, NULL, NULL);
	}
	HttpResponse result = { .code = -1 };
	int attempt;
	for (attempt = 0; !http_interrupted (cons); attempt++) {
		result = func (request);
		if (http_interrupted (cons)) {
			free (result.body);
			result = (HttpResponse){ .code = -1 };
			break;
		}
		bool retry = !result.body || result.code <= 0 || result.code == 429
			|| (result.code >= 500 && result.code < 600);
		if (!retry || attempt >= request->config.max_retries) {
			break;
		}
		R_LOG_INFO ("Retrying HTTP request (%d/%d) after status %d", attempt + 1, request->config.max_retries, result.code);
		free (result.body);
		result = (HttpResponse){ .code = -1 };
		r_sys_sleep (R_MIN (attempt + 1, request->config.max_backoff));
	}
	if (cons) {
		r_cons_break_pop (cons);
	}
	return result;
}

#include "http/libcurl.inc.c"
#include "http/pwsh.inc.c"
#include "http/curl.inc.c"
#include "http/r2.inc.c"

static HttpRequestFunc select_backend(const char *backend, bool is_post) {
	HttpRequestFunc func = NULL;
	if (!strcmp (backend, "auto")) {
#if __wasi__
		backend = "socket";
#elif R2__WINDOWS__
		// TODO: we should use pwsh or r2 by default, but for not it seems the only backend that works on Windows is r2curl+system
		backend = "system";
#elif USE_LIBCURL && HAVE_LIBCURL
		backend = "libcurl";
#else
		backend = "system";
#endif
		R_LOG_DEBUG ("Auto-selected %s backend", backend);
	}
	if (!strcmp (backend, "system") || !strcmp (backend, "curl")) {
		func = is_post? system_curl_post: system_curl_get;
	} else if (!strcmp (backend, "libcurl")) {
#if USE_LIBCURL && HAVE_LIBCURL
		func = is_post? curl_http_post: curl_http_get;
#else
		R_LOG_WARN ("LibCurl requested but not available, falling back to socket implementation");
		func = socket_http_request;
#endif
	} else if (!strcmp (backend, "socket")) {
		func = socket_http_request;
	} else if (!strcmp (backend, "pwsh") || !strcmp (backend, "powershell")) {
#if R2__WINDOWS__
		func = is_post? windows_http_post: windows_http_get;
#else
		R_LOG_WARN ("powershell is only available on Windows");
		func = socket_http_request;
#endif
	} else if (!strcmp (backend, "r2curl")) {
		func = is_post? system_curl_post: system_curl_get;
	}
	return func;
}

static const char **custom_headers(RCore *core, const char **headers, char **extra) {
	const char *cfg = r_config_get (core->config, "r2ai.http.headers");
	if (R_STR_ISEMPTY (cfg)) {
		return headers;
	}
	*extra = strdup (cfg);
	int i = 0, j = 0;
	for (; headers && headers[i]; i++) {
	}
	const char **merged = R_NEWS0 (const char *, i + strlen (*extra) + 2);
	for (; j < i; j++) {
		merged[j] = headers[j];
	}
	char *p = *extra, *q = p;
	for (; *p; p++) {
		const bool escaped_n = (*p == '\\' && p[1] == 'n');
		if (*p != '\n' && !escaped_n) {
			continue;
		}
		*p = 0;
		if (*q) {
			merged[i++] = q;
		}
		q = p + (escaped_n? 2: 1);
		if (escaped_n) {
			p++;
		}
	}
	if (*q) {
		merged[i] = q;
	}
	return merged;
}

// Generic HTTP request function that handles backend selection
static HttpResponse r2ai_http_request(const char *method, RCore *core, const char *url, const char **headers, const char *data) {
	bool is_post = (data != NULL);
	char *extra = NULL;
	const char **merged = custom_headers (core, headers, &extra);

	HTTPRequest request = {
		.config = get_http_config (core),
		.cons = core->cons,
		.url = url,
		.data = data,
		.headers = merged
	};
	const bool debug = r_config_get_b (core->config, "r2ai.debug");
	if (debug) {
		const char *scheme = url && !r_str_ncasecmp (url, "http://", 7)? "http://":
			(url && !r_str_ncasecmp (url, "https://", 8)? "https://": NULL);
		const char *host = scheme? url + strlen (scheme): "";
		const size_t authority_len = strcspn (host, "/?#");
		if (authority_len) {
			const char *at = r_str_rchr (host, host + authority_len - 1, '@');
			host = at? at + 1: host;
			eprintf ("HTTP %s %s%.*s\n", method, scheme, (int)strcspn (host, "?#\r\n"), host);
		} else {
			eprintf ("HTTP %s\n", method);
		}
	}

	const char *backend = r_config_get (core->config, "r2ai.http.backend");
	HttpRequestFunc func = select_backend (backend, is_post);
	if (!func) {
		R_LOG_ERROR ("Cannot find a valid http backend");
	}
	HttpResponse res = func? r2ai_http_request_with_retry (func, &request): (HttpResponse){ .body = NULL, .code = -1, .length = 0 };
	if (debug) {
		eprintf ("HTTP response status %d\n", res.code);
	}
	if (merged != headers) {
		free (merged);
	}
	free (extra);
	return res;
}

R_API char *r2ai_http_post(RCore *core, const char *url, const char **headers, const char *data, int *code, int *rlen) {
	HttpResponse response = r2ai_http_request ("POST", core, url, headers, data);
	if (response.code <= 0) {
		free (response.body);
		if (code) {
			*code = response.code;
		}
		return NULL;
	}
	if (code) {
		*code = response.code;
	}
	if (rlen) {
		*rlen = response.length;
	}
	return response.body;
}

R_API char *r2ai_http_get(RCore *core, const char *url, const char **headers, int *code, int *rlen) {
	HttpResponse response = r2ai_http_request ("GET", core, url, headers, NULL);
	if (response.code <= 0) {
		if (response.body) {
			R_FREE (response.body);
		}
		if (code) {
			*code = response.code;
		}
		return NULL;
	}
	if (code) {
		*code = response.code;
	}
	if (rlen) {
		*rlen = response.length;
	}
	return response.body;
}

// post a provider request, returns the body on success or NULL with the reason in error
R_IPI char *r2ai_post(RCore *core, const char *name, const char *url, const char **headers, const char *data, int *code, char **error) {
	char *res = r2ai_http_post (core, url, headers, data, code, NULL);
	if (res && *code == 200) {
		return res;
	}
	if (error) {
		free (*error);
		*error = r_str_newf ("%s API error %d", name, *code);
	}
	free (res);
	return NULL;
}
