# Advanced r2ai setup

This page assumes you followed [onboard.md](onboard.md): radare2 and r2ai
installed, and a working provider + model. Everything here is optional.

## Soul and identity

Two files give the assistant a personality:

| File | What it controls |
| --- | --- |
| `~/.config/r2ai/IDENTITY.md` | Who the assistant is: name, voice, style |
| `~/.config/r2ai/SOUL.md` | How it behaves: values, rules, opinions, character |

They are read at request time and appended to the system prompt, which costs
prompt tokens on every request. Keep them short. A missing file falls back to
built-in defaults, but only once at least one of the two files exists.

You can edit either file directly. The editor starts with the built-in defaults
when a file is missing. Editing works without a model.

```text
r2ai -ES                 edit SOUL.md (also -Es)
r2ai -EI                 edit IDENTITY.md (also -Ei)
r2ai -ide                edit both files
r2ai -id                 generate missing files with the model
r2ai -id careful         same, with a hint about the tone you want
r2ai -id-                delete both files and go back to the defaults
```

Use `-ES-` or `-EI-` to reset just one file. Running `-id` again keeps any
existing file and generates only the missing one.

## Async conversations

Async mode runs requests in the background so the radare2 prompt stays usable
while the model works.

Open `r2ai -V` to see the queue as chat tabs. Press Ctrl+N to start a new
conversation, Tab to switch and Esc to leave. Visual chat runs requests in
the background without changing `r2ai.async`. A follow-up in the same tab
keeps its task ID. Status listings retain tabs you have opened, even with
`r2ai.async.purge=true`. Use `/close` in a finished tab or `r2ai -sp` at the
prompt to remove finished conversations. Tabs last for the current process.

In radare2 panels (`v`), choose **View → Other → AI Chat** or press
`e` and enter `r2ai -Vp`. Press `i` to type, Enter to send, Ctrl+N for
a new conversation and Tab to cycle conversations. Esc returns the keyboard
to panels, where Tab changes panel focus. Replies update in the background
while the chat stays visible. All chat panels and `r2ai -V` share the same
selected conversation, drafts and queue. Panel text wraps to the pane width
and displays Markdown as plain text.

To queue work from the radare2 prompt, enable async mode first.

```text
r2ai -e async=true
r2ai -e async.purge=false
r2ai -d Explain what this function does
r2ai -sj
```

`-sj` prints the task queue as JSON, `-sq` prints the captured output, and
`-sqq` prints only the final replies. `-sa` runs pending steps and returns when
something needs a decision; `-si <id>` shows one task.

Task control:

- `r2ai -sy <id> <sequence>` approves a pending command, `r2ai -sn <id> <sequence>`
  declines it. Both take the id and sequence shown by `-sj`.
- `r2ai -sr <id> <sequence> <base64-text>` returns the result of a frontend tool.
- `r2ai -sc <id> <base64-query>` continues a finished task with a follow-up
  query. Use the new task id for the next turn. This needs
  `r2ai.async.purge=false` and the same session plus provider/model.
- `r2ai -sk` kills all tasks, `r2ai -sk <id>` kills one, `r2ai -sp` drops
  finished tasks.

Encoding a query or a tool result as standard base64 avoids quoting problems
with the radare2 command transport. See `r2ai -s?` for the full list.

## Local documentation

Set `data.path` to a directory of Markdown guides, such as the checkout's
`doc/data` directory. Run `-S` to search it locally before enabling retrieval.
Once enabled, r2ai sends matching passages to the provider with your question.

```text
r2ai -e data.path=/path/to/r2ai/doc/data
r2ai -S r2pipe
r2ai -e data=true
r2ai What does r2pipe do?
```

The default directory is `~/.config/r2ai/docs` after `make user-install`.
Use `r2ai -e data.nth=3` to limit the number of passages, `r2ai -Rq` to
refresh after edits, and `r2ai -e data=false` to disable retrieval.
See [local-index.md](local-index.md) for file formats and ranking details.

## YOLO and tool setups

Auto mode lets the model call tools such as `r2cmd` against the live session.

```text
r2ai -a Inspect this binary and list its imported symbols
r2ai -e auto.query=true
```

Approval policy:

- By default r2ai asks before running a command the model proposed.
- `r2ai -e auto.yolo=true` approves tool calls automatically. This is
  **dangerous**: any command the model writes runs in your radare2 session.
  Keep it off unless you trust the model and the binary you analyze.
- YOLO must also be set when the task was queued; an async task submitted with
  YOLO off keeps asking for approval.

Useful knobs:

- `r2ai.auto.max_runs` caps model requests per auto or async run (default 500).
- `r2ai.auto.init_commands` sets the context collected when auto mode starts
  (default `i`).
- `r2ai.auto.trace=true` logs modes, tool names and approval outcomes without
  prompts, arguments, output or credentials.
- `r2ai.auto.verbose=true` prints the local output of each tool the model ran.
- `r2ai.quiet=false` shows intermediate replies, tool activity and usage stats.

### Tools provided by a frontend

A frontend can register its own functions with `r2ai.async.tools`, using an
OpenAI tools JSON array. Bare async queries then see those tools, and
`r2ai.async.r2cmd=true` adds radare2 commands without switching the query to
auto mode. The frontend serves the calls:

```text
r2ai -e async.tools=<tools array>
r2ai -sj
r2ai -sr <id> <sequence> <base64-result>
```

The full protocol, including `wait-frontend` and `wait-approve` states, is in
the [configuration reference](../src/README.md#configuration).
