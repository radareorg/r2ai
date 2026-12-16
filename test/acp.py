#!/usr/bin/env python3
"""Exercise the ACP client with a local stdio agent and no API credentials."""

import base64
import http.client
import json
import os
import select
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit


def send(**message):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
    sys.stdout.flush()


def mcp_request(server, method, params=None, *, auth=True, notification=False):
    endpoint = urlsplit(server["url"])
    assert endpoint.hostname == "127.0.0.1" and endpoint.port
    headers = {entry["name"]: entry["value"] for entry in server["headers"]} if auth else {}
    headers["Content-Type"] = "application/json"
    body = {"jsonrpc": "2.0", "method": method, "params": params or {}}
    if not notification:
        body["id"] = "mcp-fixture"
    conn = http.client.HTTPConnection(endpoint.hostname, endpoint.port, timeout=15)
    try:
        conn.request("POST", endpoint.path, json.dumps(body), headers)
        reply = conn.getresponse()
        data = reply.read()
        if not auth or notification:
            assert reply.status == (202 if auth else 403), (reply.status, data)
            return
        assert reply.status == 200, (reply.status, data)
        reply = json.loads(data)
        assert reply["id"] == body["id"], reply
        return reply
    finally:
        conn.close()


def agent(label):
    turn = 0
    server = None
    session = f"test-{os.getpid()}"
    for line in sys.stdin:
        msg = json.loads(line)
        method = msg["method"]
        params = msg["params"]
        if method == "initialize":
            assert params["protocolVersion"] == 1
            assert params["clientCapabilities"] == {}
            send(id=msg["id"], result={"protocolVersion": 1, "agentCapabilities": {"mcpCapabilities": {"http": True}}})
        elif method == "session/new":
            assert params["cwd"] == os.getcwd()
            if params["mcpServers"]:
                server, = params["mcpServers"]
                assert server["type"] == "http" and server["name"] == "r2ai"
                mcp_request(server, "tools/list", auth=False)
                setup = mcp_request(server, "initialize", {"protocolVersion": "2025-11-25"})
                assert setup["result"]["protocolVersion"] == "2025-11-25", setup
                mcp_request(server, "notifications/initialized", notification=True)
                tool, = mcp_request(server, "tools/list")["result"]["tools"]
                assert tool["name"] == "r2cmd" and tool["inputSchema"]["required"] == ["command"]
                inactive = mcp_request(server, "tools/call", {"name": "r2cmd", "arguments": {"command": "s 0x555"}})
                assert inactive["result"]["isError"]
            send(id=msg["id"], result={"sessionId": session})
        elif method == "session/prompt":
            assert params["sessionId"] == session
            assert len(params["prompt"]) == 1
            block = params["prompt"][0]
            assert block["type"] == "text"
            if block["text"] == "stall":
                Path("agent-ready").touch()
                cancel = json.loads(sys.stdin.readline())
                assert cancel == {"jsonrpc": "2.0", "method": "session/cancel", "params": {"sessionId": session}}
                Path("agent-cancelled").touch()
                send(id=msg["id"], result={"stopReason": "cancelled"})
                continue
            turn += 1
            text = block["text"]
            query = text.split("\n")[-1]
            if query.startswith("mcp "):
                assert server and text.startswith("Use the r2ai r2cmd tool")
                send(method="session/request_permission", id="mcp-decision", params={
                    "sessionId": session, "toolCall": {"name": "mcp__r2ai__r2cmd"}, "options": [
                        {"kind": "allow_once", "optionId": "allow"}, {"kind": "reject_once", "optionId": "deny"},
                    ],
                })
                decision = json.loads(sys.stdin.readline())
                assert decision["result"]["outcome"]["optionId"] == "allow", decision
                invalid = mcp_request(server, "tools/call", {"name": "r2cmd", "arguments": {"command": 5}})
                assert invalid["error"]["code"] == -32602, invalid
                result = mcp_request(server, "tools/call", {"name": "r2cmd", "arguments": {"command": query[4:]}})["result"]
                if query == "mcp ZZZzzz":
                    assert result["isError"] and "Invalid command" in result["content"][0]["text"], result
                    text = "failed"
                else:
                    text = "declined" if result["isError"] else result["content"][0]["text"].strip()
            elif server:
                # An auto session retained for ordinary chat must still gate tool execution per turn.
                result = mcp_request(server, "tools/call", {"name": "r2cmd", "arguments": {"command": "s 0x555"}})
                assert result["result"]["isError"]
            send(method="session/request_permission", id="decision", params={"sessionId": session, "options": [
                {"kind": "allow_once", "optionId": "allow"}, {"kind": "reject_once", "optionId": "deny"},
            ]})
            decision = json.loads(sys.stdin.readline())
            assert decision == {"jsonrpc": "2.0", "id": "decision", "result": {
                "outcome": {"outcome": "selected", "optionId": "deny"},
            }}
            send(method="fs/read_text_file", id=41, params={"sessionId": session, "path": "/tmp/acp-test"})
            unsupported = json.loads(sys.stdin.readline())
            assert unsupported["id"] == 41 and unsupported["error"]["code"] == -32601
            for update, key, chunk in [
                ("agent_thought_chunk", session, "ignore this thought"),
                ("agent_message_chunk", "another-session", "ignore this session"),
                ("agent_message_chunk", session, f"{label} {turn}: "),
                ("agent_message_chunk", session, text),
            ]:
                send(method="session/update", params={"sessionId": key, "update": {
                    "sessionUpdate": update, "content": {"type": "text", "text": chunk},
                }})
            send(id=msg["id"], result={"stopReason": "end_turn"})
        else:
            raise AssertionError(method)


def expect_file(path):
    deadline = time.monotonic() + 5
    while not path.exists():
        assert time.monotonic() < deadline, f"Agent did not create {path.name}"
        time.sleep(0.01)


def test(cli, plugin):
    with tempfile.TemporaryDirectory() as workdir:
        env = dict(os.environ, HOME=workdir, XDG_CONFIG_HOME=workdir)
        command = f'"{sys.executable}" "{Path(__file__).resolve()}" --agent "test agent"'
        prompt = 'First line\n"Second line" with café'
        result = subprocess.run([cli, "-p", "acp", "-e", f"acp.command={command}", prompt],
                                cwd=workdir, env=env, text=True, capture_output=True, timeout=10, check=True)
        assert result.stdout == f"test agent 1: {prompt}\n", result
        plain = subprocess.run([cli, "-p", "acp", "-e", f"acp.command={command}", "-f", cli,
                                "-e", "auto.init_commands=", "-e", "markdown=false", "-a", "hello"],
                               cwd=workdir, env=env, text=True, capture_output=True, timeout=10, check=True)
        assert "Current radare2" not in plain.stdout and plain.stdout.strip().endswith("hello"), plain
        failure = subprocess.run([cli, "-p", "acp", "-e", "acp.command=./missing-agent", prompt],
                                 cwd=workdir, env=env, text=True, capture_output=True, timeout=10)
        assert failure.returncode == 1 and "Cannot start ACP agent" in failure.stderr, failure

        with subprocess.Popen(["r2", "-NN", "-q0", "--"], cwd=workdir, env=env,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as r2:
            def read_reply():
                reply = bytearray()
                while True:
                    assert select.select([r2.stdout], [], [], 10)[0], "Timed out waiting for radare2"
                    data = os.read(r2.stdout.fileno(), 4096)
                    assert data, "radare2 closed before replying"
                    reply.extend(data)
                    if data.endswith(b"\0"):
                        return reply[:-1].decode().strip()

            def run(cmd):
                r2.stdin.write((cmd + "\n").encode())
                r2.stdin.flush()
                return read_reply()

            try:
                assert read_reply() == ""
                run(f"L {plugin}")
                run("r2ai -p acp")
                run(f"r2ai -e acp.command={command}")
                run("r2ai -e markdown=false")
                run("r2ai -e history=true")
                assert run("r2ai hello") == "test agent 1: hello"
                assert run("r2ai again") == "test agent 2: again"
                run("r2ai -R")
                assert run("r2ai reset") == "test agent 1: reset"
                run("s 0x1234")
                reply = run("r2ai -a mcp s 0x3456")
                assert reply == "test agent 1: declined", reply
                assert run("s") == "0x1234"
                run("r2ai -e auto.yolo=true")
                assert run("r2ai -a mcp s") == "test agent 2: 0x1234"
                run("r2ai -a mcp s 0x3456")
                assert run("s") == "0x3456"
                assert run("r2ai still chatting") == "test agent 4: still chatting"
                assert run("s") == "0x3456"

                assert run("r2ai -a mcp ZZZzzz").endswith(": failed")
                run("r2ai -e async=true")
                run("r2ai -e async.purge=false")
                run("r2ai -a mcp s")
                run("r2ai independent")
                run("r2ai -sa")
                tasks = json.loads(run("r2ai -sj"))["tasks"]
                assert [(task["state"], task["response"]) for task in tasks] == [
                    ("complete", "test agent 1: 0x3456"), ("complete", "test agent 1: independent"),
                ], tasks
                assert "0x3456" in run(f"r2ai -si {tasks[0]['id']}")
                assert "independent" in run("r2ai -si")
                assert run("r2ai -si") == ""
                assert "0x3456" in run(f"r2ai -si {tasks[0]['id']}")
                run("s 0x4567")
                encoded = base64.b64encode(b"mcp s").decode()
                run(f"r2ai -sc {tasks[0]['id']} {encoded}")
                run("r2ai -sa")
                tasks = json.loads(run("r2ai -sj"))["tasks"]
                assert tasks[-1]["response"] == "test agent 2: 0x4567", tasks

                run("r2ai -a mcp ZZZzzz")
                run("r2ai -sa")
                assert json.loads(run("r2ai -sj"))["tasks"][-1]["response"].endswith(": failed")
                run("r2ai -e auto.yolo=false")
                run("r2ai -e async.r2cmd=true")
                followup = f"r2ai -sc {tasks[1]['id']} YWdhaW4="
                assert "started without tools" in run(followup)
                run("r2ai -e async.r2cmd=false")
                run(followup)
                run("r2ai -sa")
                assert json.loads(run("r2ai -sj"))["tasks"][-1]["response"] == "test agent 2: again"
                run("r2ai -e async.r2cmd=true")
                run("r2ai mcp s 0x5678")
                run("r2ai -sa")
                task = json.loads(run("r2ai -sj"))["tasks"][-1]
                assert task["state"] == "wait-approve" and task["pending_tool"] == "r2cmd", task
                assert run("s") == "0x4567"
                run(f"r2ai -sy {task['id']} {task['pending_tool_sequence']}")
                run("r2ai -sa")
                assert run("s") == "0x5678"
                task = json.loads(run("r2ai -sj"))["tasks"][-1]
                assert task["state"] == "complete", task

                run("r2ai -e async.r2cmd=false")
                run("r2ai stall")
                expect_file(Path(workdir, "agent-ready"))
                run("r2ai -sk")
                expect_file(Path(workdir, "agent-cancelled"))
            finally:
                r2.stdin.close()
                try:
                    status = r2.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    r2.kill()
                    r2.wait()
                    raise
                if status or sys.exc_info()[0]:
                    print(r2.stderr.read().decode(), file=sys.stderr)
                assert status == 0


if __name__ == "__main__":
    if sys.argv[1] == "--agent":
        agent(sys.argv[2])
    elif os.name == "posix":
        test(*(str(Path(path).resolve()) for path in sys.argv[1:]))
