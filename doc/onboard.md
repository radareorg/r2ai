# Get started with r2ai

Install [radare2](https://github.com/radareorg/radare2#install), then install r2ai.

```sh
r2pm -Uci r2ai
r2pm -r r2ai -h
```

From an r2ai checkout, you can also run `make && make user-install`.

## Use an ACP agent

On macOS or Linux, pick one agent and make sure its command is on your `PATH`.
Use the agent's own setup for sign-in, model selection, tools, and permissions.

| Agent | One-time setup | Agent command |
| --- | --- | --- |
| pmai | [Install pmai](https://github.com/trufae/pmai#install) and run `pmai` to configure its default agent. | `pmai --acp` |
| OpenCode | Run `npm install -g opencode-ai` and `opencode auth login` if your model needs credentials. [OpenCode ACP](https://opencode.ai/docs/cli/acp/) | `opencode acp` |
| Codex | Run `npm install -g @agentclientprotocol/codex-acp` and sign in with `codex login` or `npx -y @openai/codex login`. [Codex adapter](https://github.com/agentclientprotocol/codex-acp) · [Codex CLI sign-in](https://developers.openai.com/codex/auth) | `codex-acp` |
| Claude | [Install Claude Code](https://code.claude.com/docs/en/quickstart), run `npm install -g @agentclientprotocol/claude-agent-acp`, then start `claude` and sign in. | `claude-agent-acp` |

Run a first prompt from your project directory. This example uses OpenCode.
Replace `opencode acp` with your agent command. pmai is the default when you
omit `-e 'acp.command=…'`.

```sh
r2pm -r r2ai -p acp -e 'acp.command=opencode acp' 'Say hello in one sentence.'
```

For analysis, open a binary with `r2 ./mybinary` and run the following at the
radare2 prompt. `-d` sends the current function to the agent.

```text
r2ai -p acp
r2ai -e acp.command=opencode acp
aa
s main
r2ai -d Explain what this function does
```

Use `r2ai -a` to let an ACP agent run commands in the open radare2 session.
Codex (`codex-acp`) and Claude (`claude-agent-acp`) can use the `r2cmd` MCP
tool for this. For example, `r2ai -a Use r2cmd to show the current seek address`
reads the address in the session where you ran the query. Review or edit each
command at the radare2 prompt. The existing `r2ai.auto.yolo` setting skips
that confirmation. The first tool-enabled query starts a new ACP conversation
if the current one was created without tools.

Use `r2ai -r` for a chat. To keep context across ordinary r2ai queries, set
`r2ai -e history=true`. Start a fresh conversation with `r2ai -R` at the
radare2 prompt or `/reset` inside `r2ai -r`.

### Run in the background

```text
r2ai -e async=true
r2ai -e async.purge=false
r2ai -d Explain what this function does
r2ai -sj
```

Use `r2ai -sa` to wait and `r2ai -sqq` to print the reply. Continue a completed
ACP task with `r2ai -sc <id> <base64-query>`, using the new task ID for the next
follow-up. The agent retains the conversation between turns.

Background `r2cmd` calls use the async tool approval flow. Use `r2ai -si` to
review the pending command, or `r2ai -sy <id>` and `r2ai -sn <id>` to approve
or decline it. Set `r2ai.async.r2cmd=true` to offer the tool for ordinary
background queries as well. Agents must advertise MCP over HTTP to receive the
tool. Configure other agent tools and their permissions in the agent.

To save the provider and agent command, add the two configuration lines from
above to `~/.config/r2ai/rc` or open it with `r2ai -E`. The command creates
the directory and an empty rc file on first use.

## Use a model directly

An HTTP provider needs three pieces: a provider, a model, and usually an API
key. This example uses OpenAI with `OPENAI_API_KEY` already set in your shell.

```sh
r2pm -r r2ai -p openai -m gpt-5-mini 'Say hello in one sentence.'
```

Set the key with an environment variable named after the provider
(`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `MISTRAL_API_KEY`, ...) or add one
`PROVIDER=KEY` line to the keys file with `r2ai -K`.

Add `-b <url>` when the provider needs a custom API root, such as a self-hosted
or OpenAI-compatible gateway. The URL is the full root including the scheme and
the provider path (`/v1`, `/v4`, `/api`); r2ai appends the operation path.

```sh
r2pm -r r2ai -p openai -b https://llm.example.com/v1 -m my-model 'Say hello.'
```

So the complete form is baseurl + apikey + model: `-b` picks the server, the
provider key picks the credentials, and `-m` picks the model name that server
expects. The same three values can be set once at the radare2 prompt, and they
persist for the session:

```text
r2ai -e api=openai
r2ai -e baseurl=https://llm.example.com/v1
r2ai -e model=my-model
```

Put the `-p`, `-b` and `-m` lines in `~/.config/r2ai/rc` (`r2ai -E`) to keep them
across sessions. See the [configuration reference](../src/README.md#configuration)
for provider options.

## Ask about r2ai and radare2

After `make user-install`, run `r2ai -e data=true` at the radare2 prompt
to include matching documentation with your questions. To use your own
Markdown files, set `r2ai -e data.path=/path/to/docs`. You can
[preview the matches locally](local-index.md) with `r2ai -S r2pipe`.

## Advanced setup

Everyday use needs no more than the above. The rest lives in
[advanced.md](advanced.md): customizing the assistant with a soul and identity
file, running async conversations and tool loops, enabling the local vector
database for document context, and YOLO and tool setups for automated runs.
