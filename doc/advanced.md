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

```text
r2ai -id                 generate both files with the model
r2ai -id careful         same, with a hint about the tone you want
r2ai -ide                edit both files
r2ai -id-                delete both files and go back to the defaults
```

`-ide` and `-id-` act on existing files only, so run `r2ai -id` once first.

`r2ai -ES` / `r2ai -Ei` edit only `SOUL.md` / `IDENTITY.md`, and `-ES-` / `-Ei-`
reset one of them.

## Async conversations

Async mode runs requests in the background so the radare2 prompt stays usable
while the model works.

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

## Local vector database

`r2ai.data` indexes a directory of text and injects the most relevant lines of
it into each request, without any external embedding service.

```text
r2ai -e data=true
r2ai -e data.path=/tmp/embeds
r2ai -e data.nth=10
r2ai -Rq which port does the proxy use
```

Every `.txt` file in `data.path` supplies documents, one non-empty line per
document. `r2ai -Rq [query]` rebuilds the index and then queries it,
`r2ai -S [query]` queries the existing index, and `data.nth` sets how many
documents are retrieved. Ranking is exact TF-IDF cosine; only documents that
share at least one term with the query are injected.

The design notes, measured quality and limits are in
[local-index.md](local-index.md).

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
