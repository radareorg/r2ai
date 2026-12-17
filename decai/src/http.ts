import { HttpResponse } from "./types";
import { state } from "./state";
import { mergeHeaders } from "./headers";
import { debugLog } from "./utils";

interface HttpRequestOptions {
  method: "GET" | "POST";
  url: string;
  headers: string[];
  payload?: string;
}

function shellEscape(arg: string): string {
  return `'${arg.replace(/'/g, `'"'"'`)}'`;
}

function selectTransport({ method, url }: HttpRequestOptions): "r2" | "curl" {
  if (state.http !== "auto") return state.http;
  if (!r2.http) return "curl";

  // Native plain HTTP can time out after one second during generation.
  // Choose before sending so we never retry a denied or in-flight POST.
  if (
    method === "POST" && /^http:\/\//i.test(url) &&
    r2.call("e cfg.sandbox").trim() === "false" &&
    r2.call("which curl").trim()
  ) {
    return "curl";
  }
  return "r2";
}

function executeRequest(options: HttpRequestOptions): string {
  const { method, url, headers, payload } = options;
  const requestHeaders = mergeHeaders(
    ["Content-Type: application/json"],
    headers,
  );
  const transport = selectTransport(options);
  debugLog(`HTTP ${method} via ${transport}`);
  if (transport === "r2") {
    if (!r2.http) {
      throw new Error("r2.http is not available in this runtime");
    }
    return r2.http(method, url, requestHeaders.join("\n"), payload ?? "").body;
  }
  const cmdParts = ["curl", "-sS"];
  if (state.timeout > 0) {
    cmdParts.push("--max-time", String(state.timeout));
  }
  requestHeaders.forEach((h) => cmdParts.push("-H", shellEscape(h)));

  if (method === "POST") {
    if (!payload) throw new Error("Payload required for POST requests");
    const tmpfile = r2.fdump(payload);
    cmdParts.push("--data-binary", "@" + shellEscape(tmpfile), shellEscape(url));
    return r2.syscmds(cmdParts.join(" ") + " 2>&1; rm " + shellEscape(tmpfile));
  }
  cmdParts.push(shellEscape(url));
  // syscmds discards output on a nonzero exit, including curl's diagnostic.
  return r2.syscmds(cmdParts.join(" ") + " 2>&1 || true");
}

function parseNdjson(output: string): HttpResponse | null {
  const lines = output.split("\n").filter((l) => l.trim() !== "");
  if (lines.length <= 1) return null;

  let content = "";
  let lastObj: Record<string, unknown> | null = null;

  for (const line of lines) {
    try {
      const obj = JSON.parse(line);
      if (obj.error) return obj as HttpResponse;
      if (obj.message?.content !== undefined) {
        content += obj.message.content;
      }
      lastObj = obj;
    } catch {
      return null;
    }
  }

  if (lastObj) {
    lastObj.message = { role: "assistant", content };
    return lastObj as HttpResponse;
  }
  return null;
}

export function httpRequest(options: HttpRequestOptions): HttpResponse {
  try {
    const output = executeRequest(options).trim();
    if (output === "") {
      return { error: "empty response" };
    }
    try {
      return JSON.parse(output) as HttpResponse;
    } catch {
      const ndjson = parseNdjson(output);
      if (ndjson) return ndjson;
      return { error: output, rawOutput: output };
    }
  } catch (e) {
    const err = e as Error;
    return { error: err.message };
  }
}

export function httpGet(url: string, headers: string[]): HttpResponse {
  return httpRequest({ method: "GET", url, headers });
}

export function httpPost(
  url: string,
  headers: string[],
  payload: string,
): HttpResponse {
  return httpRequest({ method: "POST", url, headers, payload });
}
