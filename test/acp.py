#!/usr/bin/env python3
"""Exercise the ACP client with a local stdio agent and no API credentials."""

import base64
import json
import os
import select
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def send(**message):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
    sys.stdout.flush()


def agent(label):
    turn = 0
    session = f"test-{os.getpid()}"
    for line in sys.stdin:
        msg = json.loads(line)
        method = msg["method"]
        params = msg["params"]
        if method == "initialize":
            assert params["protocolVersion"] == 1
            assert params["clientCapabilities"] == {}
            send(id=msg["id"], result={"protocolVersion": 1})
        elif method == "session/new":
            assert params == {"cwd": os.getcwd(), "mcpServers": []}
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
            for update, key, text in [
                ("agent_thought_chunk", session, "ignore this thought"),
                ("agent_message_chunk", "another-session", "ignore this session"),
                ("agent_message_chunk", session, f"{label} {turn}: "),
                ("agent_message_chunk", session, block["text"]),
            ]:
                send(method="session/update", params={"sessionId": key, "update": {
                    "sessionUpdate": update, "content": {"type": "text", "text": text},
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

                run("r2ai -e async=true")
                run("r2ai -e async.purge=false")
                run("r2ai -e auto.yolo=true")
                run("r2ai -a first")
                run("r2ai independent")
                run("r2ai -sa")
                tasks = json.loads(run("r2ai -sj"))["tasks"]
                assert [(task["state"], task["response"]) for task in tasks] == [
                    ("complete", "test agent 1: first"), ("complete", "test agent 1: independent"),
                ], tasks
                encoded = base64.b64encode(b"next").decode()
                run(f"r2ai -sc {tasks[0]['id']} {encoded}")
                run("r2ai -sa")
                tasks = json.loads(run("r2ai -sj"))["tasks"]
                assert tasks[-1]["response"] == "test agent 2: next", tasks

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
                assert status == 0, r2.stderr.read().decode()


if __name__ == "__main__":
    if sys.argv[1] == "--agent":
        agent(sys.argv[2])
    elif os.name == "posix":
        test(*(str(Path(path).resolve()) for path in sys.argv[1:]))
