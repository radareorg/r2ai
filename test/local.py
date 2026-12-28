"""Exercise the CLI and the loaded plugin with a local provider."""
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def answer(text):
    return {"choices": [{"message": {"role": "assistant", "content": text}}]}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append(request)
        reply = self.server.reply
        if callable(reply):
            reply = reply(request)
        body = json.dumps(reply).encode()
        self.send_response(self.server.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass  # The client timed out.


def test_editors(cli, workdir, env):
    config = Path(workdir) / ".config" / "r2ai"

    def edit(flag):
        return subprocess.run([cli, flag], cwd=workdir, env=env, capture_output=True, timeout=10, text=True)

    for flag in ("-E-", "-ES-", "-Ei-"):
        assert edit(flag).returncode == 0
    assert not config.exists()
    for flag, name, template in [("-ES", "SOUL.md", "- Answer"), ("-EI", "IDENTITY.md", "- Name:"),
                                 ("-E", "rc", ""), ("-K", "apikeys.txt", "# API Keys")]:
        path = config / name
        result = edit(flag)
        assert result.returncode == 0 and list(config.iterdir()) == [path], result
        text = path.read_text()
        assert text.startswith(template) and text.splitlines()[-1] == "# edited", text
        if name == "rc":
            assert text == "# edited\n"
        path.write_text("# custom\n")
        assert edit(flag).returncode == 0
        assert path.read_text() == "# custom\n# edited\n"
        path.unlink()
        config.rmdir()
    config.write_text("blocked")
    assert edit("-E").returncode != 0 and config.read_text() == "blocked"
    config.unlink()
    (config / "SOUL.md").mkdir(parents=True)
    assert edit("-ES").returncode != 0
    (config / "SOUL.md").rmdir()
    config.rmdir()


def test_visual(plugin, server, url, workdir, env):
    import fcntl
    import struct
    import termios

    pending = threading.Event()
    release = threading.Event()

    def reply(request):
        last = request["messages"][-1]
        question = last["content"]
        if last["role"] == "tool":
            return answer("tool replied " + question)
        if question == "ask":
            pending.set()
            release.wait(10)
            questions = [{"title": "Export", "type": "multi", "question": "Choose formats",
                          "options": [{"label": "PDF", "description": "Print"}, {"label": "HTML"}]},
                         {"type": "confirm", "question": "Share it?", "recommended": 0}]
            call = {"id": "decision", "type": "function", "function": {
                "name": "ask_user", "arguments": json.dumps({"questions": questions})}}
            return {"choices": [{"message": {"role": "assistant", "tool_calls": [call]}}]}
        if question == "tool":
            call = {"id": "test", "type": "function", "function": {
                "name": "r2cmd", "arguments": json.dumps({"command": "?e confirmed"})}}
            return {"choices": [{"message": {"role": "assistant", "tool_calls": [call]}}]}
        if question == "first":
            pending.set()
            release.wait(10)
            return answer("**background reply**")
        if question == "second":
            return answer("\n".join(f"line {i}" for i in range(20)))
        return answer("**follow-up** `reply`\n\n```c\n    int value;\n```\n\nend marker")

    server.reply = reply
    master, slave = os.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 12, 72, 0, 0))
    args = ["r2", "-NN", "-e", "scr.color=0", "-c", f"L {plugin}", "-c", "r2ai -p lmstudio",
            "-c", f"r2ai -b {url}", "-c", "r2ai -m fixture", "-c", "r2ai -e async.r2cmd=true",
            "-c", "r2ai-V", "--"]
    output = bytearray()

    def expect(token):
        deadline = time.monotonic() + 8
        while token not in output:
            left = deadline - time.monotonic()
            assert left > 0 and select.select([master], [], [], left)[0], (token, output[-1000:])
            data = os.read(master, 8192)
            assert data
            output.extend(data)
        end = output.index(token) + len(token)
        seen = bytes(output[:end])
        del output[:end]
        return seen

    with subprocess.Popen(args, cwd=workdir, env=env, stdin=slave, stdout=slave, stderr=slave) as r2:
        try:
            expect(b"Tab switch")
            os.write(master, b"first\r")
            assert pending.wait(5)
            os.write(master, b"draft\x0esecond\r")
            view = expect(b"line 19")
            assert b"1* first" in view and b" " * 64 + b"first " in view
            os.write(master, b"\x1b[5~")
            expect(b"End latest")
            os.write(master, b"\x1b[Z")
            expect(b"> draft")
            os.write(master, b"\x1b")
            expect(b"]>")
            release.set()
            os.write(master, b"r2ai -sa\rr2ai -sj\r")
            expect(b'"response":"**background reply**"')
            os.write(master, b"r2ai -V\r")
            view = expect(b"> draft")
            assert b"background reply" in view and b"**background reply**" not in view
            # Ctrl+W removes a word and trailing spaces, leaving the suffix in place.
            os.write(master, " café   again".encode() + b"\x1b[D" * 5 + b"\x17\r")
            view = expect(b"end marker")
            assert b"follow-up reply" in view and b"    int value;" in view
            assert b"**follow-up**" not in view and b"```" not in view
            assert [m["content"] for m in server.requests[-1]["messages"] if m["role"] != "system"] == [
                "first", "**background reply**", "draft again"]
            os.write(master, b"\x04r2ai -e markdown=false\rr2ai -V\r")
            expect(b"**follow-up** `reply`")
            os.write(master, b"/close\r")
            expect(b"[2 second]")
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 16, 50, 0, 0))
            expect(b"\x1b[16;3H")
            os.write(master, b"\x0eextra \x17toolx\x7f\r")
            assert b"?e confirmed" in expect(b"/yes approve")
            os.write(master, b"/yes\r")
            assert b"?e confirmed" not in expect(b"tool replied confirmed")
            pending.clear()
            release.clear()
            os.write(master, b"\x0eask\r")
            assert pending.wait(10)
            assert "ask_user" in [tool["function"]["name"] for tool in server.requests[-1]["tools"]]
            os.write(master, b"unsent")
            expect(b"> unsent")
            release.set()
            expect(b"PDF - Print")
            os.write(master, b" \x1b[B \r")
            expect(b"Share it?")
            os.write(master, b"n\r")
            expect(b"tool replied")
            expect(b"> unsent")
            result = server.requests[-1]["messages"][-1]
            assert result["tool_call_id"] == "decision"
            assert json.loads(result["content"]) == {"answers": [{"selected": ["PDF", "HTML"]}, {"selected": ["No"]}]}
            os.write(master, b"\x04")
            expect(b"]>")
            pending.clear()
            release.clear()
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 120, 0, 0))
            os.write(master, b"v\r")
            expect(b"[M]")
            os.write(master, b"er2ai -Vp\r")
            expect(b"i chat")
            os.write(master, b"i\x0efirst\r")
            expect(b"Thinking...")
            assert pending.wait(5)
            os.write(master, b"draft\x1b")
            expect(b"i chat")
            os.write(master, b"\t")
            expect(b"> draft")
            expect(b"> draft")
            release.set()
            expect(b"background reply")
            os.write(master, b"Q")
            expect(b"]>")
            os.write(master, b"r2ai -V\r")
            expect(b"> draft")
            os.write(master, b"\x04q!\r")
            assert r2.wait(timeout=5) == 0
        finally:
            release.set()
            if r2.poll() is None:
                r2.kill()
            os.close(slave)
            os.close(master)


def test(cli, plugin, server, workdir):
    env = dict(PATH=os.environ["PATH"], HOME=workdir, XDG_CONFIG_HOME=workdir, NO_PROXY="127.0.0.1",
               EDITOR="sh ./editor")
    (Path(workdir) / "editor").write_text('echo "# edited" >> "$1"\n')
    test_editors(cli, workdir, env)
    url = f"http://127.0.0.1:{server.server_port}/v1"
    server.requests = []
    server.status = 200
    test_visual(plugin, server, url, workdir, env)
    server.requests.clear()
    server.reply = answer("test reply")

    def call(*args, chat=None):
        return subprocess.run([cli, "-p", "lmstudio", "-m", "fixture", "-b", url,
                               "-e", "http.max_retries=0", *args], cwd=workdir, env=env,
                              input=chat, capture_output=True, timeout=10, text=True)

    version = call("-v").stdout.strip()
    assert version.startswith("r2ai ")
    assert call("-V", chat="").returncode == 1
    chat = call("-e", "wizard=false", chat="query 1\n-m second\nquery 2\n-R\nquery 3\n")
    assert chat.returncode == 0
    assert [(r["model"], len(r["messages"])) for r in server.requests] == [
        ("fixture", 2), ("second", 4), ("second", 2)]
    for status in (400, 429, 503):
        server.status = status
        failure = call("hello")
        assert failure.returncode == 1 and f"lmstudio API error {status}" in failure.stderr, failure
    decompile = ("-e", "async=true", "-e", "cmds=?e test", "-d")
    assert call(*decompile).returncode == 1
    assert call("-a", "fail").returncode == 1
    server.status = 200
    result = call(*decompile)
    assert result.returncode == 0 and "test reply" in result.stdout, result
    def delayed(request):
        time.sleep(1.3)
        return answer("delayed reply")

    server.reply = delayed
    socket = ("-e", "http.backend=socket")
    assert call(*socket, "-e", "http.timeout=1", "slow").returncode == 1
    assert "delayed reply" in call(*socket, "-e", "http.timeout=5", "slow").stdout
    server.reply = answer("test reply")
    assert call("-Z").returncode == 2
    before = len(server.requests)
    assert call("-p", "unknown", "test").returncode == 2
    assert call("-e", "api=unknown", "test").returncode == 2
    assert len(server.requests) == before
    assert call("-e", "stream=true", "test").returncode == 2
    assert "reasoning_effort" not in server.requests[-1]
    before = len(server.requests)
    for invalid in ("invalid", "0", "1", "4096", "-1", "3.5", "12abc"):
        assert call("-e", f"effort={invalid}", "test").returncode == 2, invalid
    for invalid in ("high", "-2", "3.5", "12abc", "2147483648", "999999999999999999999"):
        assert call("-e", f"thinking_budget={invalid}", "test").returncode == 2, invalid
    assert len(server.requests) == before
    for level, expected in {
        "default": None, "automatic": None, "auto": None, "disabled": "none", "off": "none",
        "none": "none", "minimal": "minimal", "low": "low", "medium": "medium",
        "high": "high", "X-High": "xhigh", "max": "max",
    }.items():
        result = call("-e", "thinking_budget=3001", "-e", f"effort={level}", "test")
        assert result.returncode == 0 and server.requests[-1].get("reasoning_effort") == expected, (level, result)
        assert "thinking_token_budget" not in server.requests[-1]

    def reasoning(provider, budget, effort="default", *options):
        env[provider.upper() + "_API_KEY"] = "fixture"
        result = call("-p", provider, "-e", f"thinking_budget={budget}", "-e", f"effort={effort}", *options, "test")
        assert result.returncode == 0, result
        return server.requests[-1]

    vllm = reasoning("vllm", 3001, "medium")
    assert vllm["thinking_token_budget"] == 3001 and vllm["reasoning_effort"] == "medium"
    assert "thinking_token_budget" not in reasoning("vllm", -1)
    assert reasoning("vllm", 0, "high")["reasoning_effort"] == "none"
    assert reasoning("vllm", -1, "default", "-e", "thinking_tokens=1234")["thinking_token_budget"] == 1234
    assert reasoning("vllm", 3001, "default", "-e", "thinking_tokens=1234")["thinking_token_budget"] == 3001
    assert "thinking_token_budget" not in reasoning("vllm", 3001, "disabled")
    assert reasoning("openrouter", 3001, "high")["reasoning"] == {"max_tokens": 3001}
    assert reasoning("openrouter", -1, "high")["reasoning"] == {"effort": "high"}
    for provider in ("deepseek", "ollama", "openai"):
        body = reasoning(provider, 3001)
        assert not {"thinking_token_budget", "thinking", "reasoning_effort", "reasoning"}.intersection(body), body
    for value, deterministic, expected in [("0.37", "false", 0.37), ("0", "false", 0), ("0.4", "true", 0)]:
        result = call("-e", f"temperature={value}", "-e", f"deterministic={deterministic}", "test")
        assert result.returncode == 0 and abs(server.requests[-1]["temperature"] - expected) < 1e-5, result
    script = Path(workdir) / "fixture.r2"
    script.write_text("?e script_marker\n")
    result = call("-i", str(script), "-a", "hello")
    assert result.returncode == 0 and "script_marker" in result.stdout, result
    assert server.requests[-1]["tools"]
    assert "ask_user" not in [tool["function"]["name"] for tool in server.requests[-1]["tools"]]
    assert "script_marker" not in str(server.requests[-1]["messages"])

    docs = Path(workdir) / "handbook"
    (docs / "setup").mkdir(parents=True)
    guide = docs / "setup" / "guide.md"
    guide.write_text("# Cobaltmarker\n\nSelect the provider\nand configure it like this.\n\n"
                     "```text\n# Example\nr2ai -p lmstudio\n```\n\n## Other\nUnrelated section\n")
    (docs / "other.markdown").write_text("Ambermarker another passage\n")
    (docs / "ignore.json").write_text("Cobaltmarker ignored file\n")
    (docs / ".private.md").write_text("Cobaltmarker hidden file\n")
    (docs / "link.md").symlink_to(guide)
    (docs / "loop").symlink_to(docs)
    path = ("-e", "data.path=~/handbook")
    before = len(server.requests)
    status = call(*path, "-S")
    assert "r2ai.data=false" in status.stdout and str(docs.resolve()) in status.stdout, status
    preview = call(*path, "-S", "cobaltmarker")
    assert preview.returncode == 0 and len(server.requests) == before, preview
    assert "[setup/guide.md]" in preview.stdout and preview.stdout.count(") ") == 1, preview
    assert "Select the provider\nand configure" in preview.stdout and "r2ai -p lmstudio" in preview.stdout
    assert "Unrelated" not in preview.stdout
    assert call(*path, "cobaltmarker").returncode == 0
    assert server.requests[-1]["messages"][-1]["content"] == "cobaltmarker"
    assert call(*path, "-e", "data=true", "cobaltmarker").returncode == 0
    assert "r2ai -p lmstudio" in server.requests[-1]["messages"][-1]["content"]
    assert call(*path, "-e", "data=true", "nomatchxyz").returncode == 0
    assert server.requests[-1]["messages"][-1]["content"] == "nomatchxyz"
    rc = Path(workdir) / ".config" / "r2ai" / "rc"
    rc.parent.mkdir(parents=True, exist_ok=True)
    rc.write_text("r2ai -e data.path=~/handbook\nr2ai -e data=true\n")
    saved = call("cobaltmarker")
    assert saved.returncode == 0 and "test reply" in saved.stdout, saved
    assert "r2ai -p lmstudio" in server.requests[-1]["messages"][-1]["content"]
    rc.unlink()
    bundled = Path(__file__).resolve().parents[1] / "doc" / "data"
    for question, expected in [("How do I configure r2ai?", "r2ai -w"), ("How do I print a hex dump?", "px")]:
        result = call("-e", f"data.path={bundled}", "-e", "data=true", "-e", "data.nth=1", question)
        content = server.requests[-1]["messages"][-1]["content"]
        assert result.returncode == 0 and expected in content and content.endswith(question), content

    with subprocess.Popen(["r2", "-NN", "-q0", "--"], cwd=workdir, env=env,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as r2:
        def run(command=None):
            if command is not None:
                r2.stdin.write((command + "\n").encode())
                r2.stdin.flush()
            reply = bytearray()
            while not reply.endswith(b"\0"):
                assert select.select([r2.stdout], [], [], 10)[0], command
                data = os.read(r2.stdout.fileno(), 4096)
                assert data, command
                reply.extend(data)
            return reply[:-1].decode().strip()

        try:
            run()
            run(f"L {plugin}")
            assert run("r2ai-v") == run("r2ai -v") == version
            assert run("r2ai -V") == ""
            assert run("r2ai -m") == "gpt-oss:20b"
            config = Path(workdir) / ".config" / "r2ai"
            soul, identity = config / "SOUL.md", config / "IDENTITY.md"
            run("e scr.interactive=true")
            run("r2ai -Es")
            assert soul.read_text().endswith("# edited\n") and not identity.exists()
            run("r2ai -Es-")
            run("r2ai -Ei")
            assert identity.read_text().endswith("# edited\n") and not soul.exists()
            run("r2ai -id-")
            run("r2ai -ide")
            assert all(p.read_text().endswith("# edited\n") for p in (identity, soul))
            identity.write_text("# custom\n")
            run("r2ai -ES-")
            run("r2ai -ide")
            assert identity.read_text() == "# custom\n# edited\n" and soul.exists()
            (Path(workdir) / "editor").write_text('echo "-m from-rc" >> "$1"\n')
            run("r2ai -E")
            assert run("r2ai -m") == "from-rc"
            run("r2ai -E-")
            assert not (config / "rc").exists()
            run("e scr.interactive=false")
            run("r2ai -e model=")
            run("r2ai -p anthropic")
            assert run("r2ai -m").startswith("claude-")
            run("r2ai -m explicit")
            run("r2ai -p openai")
            assert run("r2ai -m") == "explicit"
            run("r2ai -e model=")
            assert run("r2ai -m") == "gpt-4o-mini"
            run("r2ai -p lmstudio")
            run(f"r2ai -b {url}")
            run("r2ai -m fixture")
            run("r2ai -e markdown=false")
            run("r2ai -e http.max_retries=0")
            run("r2ai -EI-")
            original = soul.read_text()
            before = len(server.requests)
            run("r2ai -id")
            run("r2ai -id")
            assert len(server.requests) == before + 1
            assert identity.read_text() == "test reply" and soul.read_text() == original
            run("r2ai -id-")
            assert not identity.exists() and not soul.exists()
            server.status = 400
            run("r2ai -e async=true")
            run("r2ai hello")
            run("r2ai -sa")
            assert json.loads(run("r2ai -sj"))["tasks"][0]["error"] == "lmstudio API error 400"
            run("r2ai -e async=false")
            server.status = 200
            run(f"r2ai -i {script} hello")
            assert "script_marker" in server.requests[-1]["messages"][-1]["content"]
            run(f"r2ai -e promptdir={workdir}")
            (Path(workdir) / "location.r2ai.md").write_text(
                "---\ntitle: Current address\ncommand: s\n---\nReport the current address in decimal.\n")
            prompts = json.loads(run("r2ai -qj"))
            assert any(p["name"] == "location" and p["valid"] for p in prompts)
            assert run("r2ai -q location") == "test reply"
            assert "Report the current address" in server.requests[-1]["messages"][-1]["content"]
            run("r2ai -e history=true")
            assert run("r2ai first") == "test reply"
            history = run("r2ai -Lj")
            assert len(json.loads(history)) == 2
            for empty in ["", "  \n"]:
                server.reply = answer(empty)
                run("r2ai -C")
                assert run("r2ai -Lj") == history
            server.reply = {"choices": []}
            run("r2ai -a invalid")
            assert [m["role"] for m in json.loads(run("r2ai -Lj"))] == ["user", "assistant", "user"]
            assert call("invalid").returncode == 1
            server.reply = answer("summary")
            run("r2ai -C")
            assert json.loads(run("r2ai -Lj")) == [{"role": "system", "content": "summary"}]
            run("r2ai -R")

            run("r2ai -e cmds=?e 0x1234 return 7")
            server.reply = answer("// comment\nreturn 7;\n0xbad | unknown")
            mapped = run("r2ai -do")
            assert mapped.splitlines()[0] == "| // comment" and "0x1234 | return 7;" in mapped, mapped
            assert "0xbad" not in mapped
            run("r2ai -e async=true")
            run("r2ai -do")
            run("r2ai -sa")
            assert run("r2ai -sqq") == mapped
            run("r2ai -e async=false")
            run("r2ai -R")

            (Path(workdir) / "notes.txt").write_text("azulmarker alpha violet\n")
            run(f"r2ai -e data.path={workdir}")
            run("r2ai -e data=true")
            server.reply = answer("found")
            assert "alpha violet" in run("r2ai -S azulmarker")
            run("r2ai -e data.path=handbook")
            run("r2ai -e data.nth=1")
            assert "another passage" in run("r2ai -S ambermarker")
            assert " 2)" not in run("r2ai -S cobaltmarker ambermarker")
            run("r2ai -e data.nth=10")
            assert " 2)" in run("r2ai -S cobaltmarker ambermarker")
            run("r2ai azulmarker")
            assert server.requests[-1]["messages"][-1]["content"] == "azulmarker"
            run("r2ai -R")
            guide.write_text("# Cobaltmarker\nUpdated guide\n")
            assert "Updated guide" not in run("r2ai -S cobaltmarker")
            assert "Updated guide" in run("r2ai -Rq cobaltmarker")
            run(f"r2ai -e data.path={workdir}")
            for mode in ["", "-a "]:
                for background in ["false", "true"]:
                    run(f"r2ai -e async={background}")
                    run("r2ai " + mode + "azulmarker cobaltmarker")
                    run("r2ai -sa")
                    content = server.requests[-1]["messages"][-1]["content"]
                    history = run("r2ai -Lj")
                    for excerpt in ["alpha violet", "Updated guide"]:
                        assert excerpt in content and excerpt not in history
                    run("r2ai -R")
            run("r2ai -e data=false")
            run("r2ai -e async=false")
            run("r2ai cobaltmarker")
            assert server.requests[-1]["messages"][-1]["content"] == "cobaltmarker"
            run("r2ai -R")

            def tools(request):
                if request["messages"][-1]["role"] == "tool":
                    return answer("done")
                calls = [{"id": str(i), "type": "function", "function": {
                    "name": "r2cmd", "arguments": json.dumps({"command": cmd})}}
                         for i, cmd in enumerate(commands)]
                return {"choices": [{"message": {"role": "assistant", "tool_calls": calls}}]}

            commands = ["?e 0 # note", "?e 1 # note"]
            server.reply = tools
            run("r2ai -e auto.yolo=true")
            assert run("r2ai -a two calls") == "done"
            sent = server.requests[-1]["messages"][-3]["tool_calls"]
            assert [json.loads(c["function"]["arguments"])["command"] for c in sent] == ["?e 0", "?e 1"]
            history = run("r2ai -Lj")
            run("r2ai -L-2")
            assert run("r2ai -Lj") == history
            assert "Deleted 4 messages" in run("r2ai -L-4")
            assert "Deleted 1 message" in run("r2ai -L-20")

            commands = ["!printf help", "! printf path", "!!printf captured", "!printf one; !printf two"]
            run("r2ai -e auto.query=true")
            output = run("r2ai how do I configure Ollama?")
            assert output == "done", output
            messages = server.requests[-1]["messages"]
            sent = messages[-len(commands) - 1]["tool_calls"]
            assert [json.loads(c["function"]["arguments"])["command"] for c in sent] == commands
            assert [m["content"] for m in messages[-len(commands):]] == ["help", "path", "captured", "onetwo"]
            run("r2ai -e auto.query=false")
            run("r2ai -R")
            commands = ["r2ai -R"]
            assert run("r2ai -a nested reset") == "done"
            assert len(json.loads(run("r2ai -Lj"))) == 4
        finally:
            r2.stdin.close()
            assert r2.wait(timeout=10) == 0


if __name__ == "__main__" and os.name == "posix":
    with tempfile.TemporaryDirectory() as workdir, ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            test(*(str(Path(path).resolve()) for path in sys.argv[1:]), server, workdir)
        finally:
            server.shutdown()
    print("Local provider checks passed")
