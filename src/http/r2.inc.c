static HttpResponse socket_http_request(const HTTPRequest *request) {
#if R2_ABIVERSION >= 201 && !__wasi__ && !R2_WASM_HTTP && !R2_WASM_BROWSER
	RSocketHTTPClientOptions options = {
		.timeout_ms = R_MIN (request->config.timeout, INT_MAX / 1000) * 1000,
		.cancel = http_interrupted,
		.user = request->cons
	};
	HttpResponse res = { 0 };
	res.body = r_socket_http_request (request->url, request->headers, request->data, &options, &res.code, &res.length);
	return res;
#elif __wasi__ || R2_WASM_HTTP || R2_WASM_BROWSER
	HttpResponse res = { 0 };
	res.body = request->data
		? r_socket_http_post (request->url, request->headers, request->data, &res.code, &res.length)
		: r_socket_http_get (request->url, request->headers, &res.code, &res.length);
	return res;
#else
	// The legacy socket API has a fixed one-second read timeout.
	return request->data? system_curl_post (request): system_curl_get (request);
#endif
}
