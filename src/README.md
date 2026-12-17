# R2AI

The r2ai plugin for radare2.

## Installation

Requires a C compiler and modern version of radare2 if you want to use the stream HTTP APIs. It will fallback to curl or powershell if not available and `R2_CURL` environment is set to `1`.

```console
make
make user-install
```

## Features

* Decompilation into any programming language
* Explain weaknesses and purpose of a function
* Function and local variable renaming, type propagation
* Ollama by default, any other remote AI service as choice
* Auto mode and function calling with any model
* Fix and improve function signatures
* Assistant mode with a REPL chat

## Experimental

* Own vector database for embeddings
* Custom reasoning engine with any model

## Usage

```console
[0x100003f58]> r2ai -h
Usage: r2ai   [-args] [...]
| r2ai -d                 Decompile current function
| r2ai -d [query]         Ask a question on the current function
| r2ai -do                Decompile current function with source offsets
| r2ai -dr                Decompile current function (+ 1 level of recursivity)
| r2ai -a [query]         Resolve question using auto mode
| r2ai -e (k(=v))         Same as '-e r2ai.'
| r2ai -h                 Show this help message
| r2ai -i [file] [query]  read file and ask the llm with the given query
| r2ai -m                 show selected model, list suggested ones, choose one
| r2ai -p [provider]      set LLM provider (openai, anthropic, gemini, etc.)
| r2ai -q                 list available query prompts
| r2ai -qj                list available query prompts in JSON
| r2ai -q [name] (inst)   run predefined prompt with optional instructions
| r2ai -r                 enter the chat repl
| r2ai -w                 launch the interactive setup wizard
| r2ai -L                 show chat logs (See -Lj for json)
| r2ai -L-[N]             delete the last (or N last messages from the chat history)
| r2ai -R                 reset the chat conversation context
| r2ai -S [text]          show the local index or search it without calling the model
| r2ai -Rq ([text])       rebuild the local index and optionally search it
| r2ai [query]            query the selected model+provider with the given query
[0x100003f58]> 
```

## Query Prompts

The `-q` command loads `.r2ai.md` files from the prompt directories. To migrate a legacy `.r2ai.txt` file, save it with the new extension, put lowercase metadata keys between `---` lines and move the prompt text below the second delimiter.

For example, save this as `location.r2ai.md` in `~/.config/r2ai/prompts/` and run `r2ai -q location`. Use `r2ai -qj` to check the resolved path and parsed fields.

```markdown
---
title: Current address
command: s
---
Report the current address in decimal.
```

### Available Prompts

- `autoname`: Automatically rename functions and variables
- `decompile`: Decompile the current function
- `devices`: Analyze device-related code
- `dlopen`: Analyze dynamic library loading
- `explain`: Explain the purpose of the current function
- `libs`: Analyze library usage
- `signature`: Improve function signatures
- `varnames`: Rename variables based on context
- `vulns`: Find vulnerabilities in the current function

### Usage

- `r2ai -q`: List all available query prompts
- `r2ai -qj`: List all available query prompts in JSON
- `r2ai -q [name]`: Run the specified prompt on the current function
- `r2ai -q [name] [instructions]`: Run the prompt with additional custom instructions

### Example

```console
[0x00001303]> r2ai -q explain
The main function implements a simple substitution cipher program that reads user input, encrypts it using a hardcoded alphabet, and then decrypts it back to demonstrate the algorithm.
```

Query prompts automate repetitive analysis tasks by executing predefined radare2 commands and sending context-aware prompts to the LLM.

## Configuration

Use `r2ai -p acp` to connect a stdio ACP agent. See the [onboarding guide](../doc/onboard.md#use-an-acp-agent) for setup.

These can be set with `r2ai -e <keyname>=<value>`

| Setting name     | Description                                                                                    |
|------------------|------------------------------------------------------------------------------------------------|
| r2ai.api         | Name of the provider e.g `openai`. List possibilities with `r2ai -e r2ai.api=?`                |
| r2ai.model       | Explicit model override. Clear with `r2ai -e model=` to use a provider default. Check `r2ai -m` and select with `-m name` if empty. |
| r2ai.baseurl     | Full API root for providers that support a custom URL. Include the scheme and the provider's path, such as `/v1`, `/v4`, or `/api`. r2ai appends the operation path, such as `/chat/completions`. Leave empty to use the provider default. |
| r2ai.acp.command | Command and arguments for the ACP agent. Defaults to `pmai --acp`. |
| r2ai.acp.timeout | Timeout in seconds for ACP session setup and for each prompt. Defaults to 300. |
| r2ai.apitype | Use chat completions (default) or the native Ollama `generate` operation. |
| r2ai.cacheck | Warn when chat requests are not append-only and may miss provider prompt-cache hits. |
| r2ai.max_tokens  | Maximum output tokens or maximum total tokens. Check the appropriate limits for your model     |
| r2ai.temperature | Sampling temperature for HTTP requests. Empty uses the provider default. Set only for models that accept temperature. |
| r2ai.deterministic | Request greedy sampling with zero temperature. Anthropic thinking mode overrides sampling controls. ACP agents manage sampling separately. |
| r2ai.cmds        | R2 command to issue and send output in context to model                                        |
| r2ai.hlang | Response language for templates that reference it, including `-q explain`. |
| r2ai.lang        | Tells LLM which programming language to use for decompilation result. Only works for `r2ai -d` |
| r2ai.prompt      | User prompt to send to LLM with `r2ai -d` |
| r2ai.clippy      | Display chat replies using `r2clippy` instead of plain text |
| r2ai.markdown    | Render LLM responses with the radare2 markdown colorizer (default: true) |
| r2ai.data        | Send matching [local documentation](../doc/local-index.md) with questions. Enable with `r2ai -e data=true` (default false). |
| r2ai.data.path   | Directory of Markdown and text files. Set with `r2ai -e data.path=/path/to/docs` (default `~/.config/r2ai/docs`). |
| r2ai.data.nth    | Maximum matching passages to return per question (default 10). |
| r2ai.wizard      | Auto-start the setup wizard on the first interactive chat session |
| r2ai.history     | Keep direct queries (`r2ai [query]`, `r2ai -d`, `r2ai -i`) in the conversation context instead of sending each one alone. Inspect it with `r2ai -L`, reset it with `r2ai -R` (default: false) |
| r2ai.auto.max_runs | Maximum model requests per auto-mode or async tool loop. Defaults to 500. Set a higher limit with `r2ai -e auto.max_runs=1000`. |
| r2ai.auto.query | Enable auto mode for bare `r2ai <question>` commands. Defaults to `false`. |
| r2ai.auto.init_commands | Collect session context when auto mode starts. The default `i` reads binary metadata. Custom commands use the configured approval policy. Use an empty value to skip initialization. |
| r2ai.auto.trace | Log request mode, tool names, call and result counts, and approval outcomes. The trace omits prompts, command arguments, output, and credentials. Defaults to `false`. |
| r2ai.async | Run LLM requests in the background. Use `r2ai -sj` to poll tasks or `r2ai -sa` to wait for them. |
| r2ai.async.r2cmd | Offer the built-in `r2cmd` tool in async queries even with `r2ai.auto.query=false`. Defaults to `false`. |
| r2ai.async.tools | Frontend tool definitions as an OpenAI tools array. Defaults to empty. |
| r2ai.auto.verbose | Only for auto mode `r2ai -a`. Will show the output of the tool which ran locally |
| r2ai.auto.yolo | Set this to true if you don't want r2ai to ask you for approval before running commands sent by the LLM. This is **dangerous**. Recommendation: **leave this to false** unless you fully trust your LLM not to create havoc! |
| r2ai.quiet | Show the final reply and any approval prompts in synchronous auto mode. Defaults to `true`. Set `r2ai -e quiet=false` to show intermediate replies, tool activity, and usage statistics. |
| r2ai.debug | Log HTTP methods, endpoints with URL credentials, queries and fragments removed, and response status codes. Defaults to `false`. |
| r2ai.http.headers | Extra HTTP headers to inject in every provider request. One per line, '\n' separated, e.g. `Authorization: Bearer x\nUser-Agent: r2ai/1.0`. Defaults to `R2AI_HEADERS`. |

For native Ollama chat, set the API root to a URL ending in `/api`, such as `http://localhost:11434/api`.

With HTTP providers, use `r2ai -a <question>` to let the model inspect the live radare2 session. Set `r2ai.auto.query=true` to give bare questions the same access, including setups that previously used `r2ai.async=true` and `r2ai.auto.yolo=true` for this. `r2ai.async` controls background execution. `r2ai.auto.yolo` controls approval.

With async and YOLO enabled, pending tools run when radare2 processes its command queue or when you poll with `r2ai -s` or `r2ai -sj`. Automatic approval requires YOLO both when the task was queued and when its tools are serviced. Use `r2ai -sa` to run through pending steps in one command. It returns when remaining tasks need approval. Use `r2ai -si` to review those calls.

An async frontend can enable `r2ai.async.r2cmd` to offer radare2 commands while keeping its queries outside auto mode. The `wait-approve` state in `r2ai -sj` includes the pending command and its sequence. Pass the task ID and sequence to `r2ai -sy` or `r2ai -sn` to approve or decline the displayed command.

Gemini and Vertex Gemini use native function calls in auto mode and fall back to `gemini-3.5-flash-lite` if no model is selected. Set `r2ai.auto.raw=true` to use text-based tool calls.

Use `r2ai-sq` or `r2ai -sq` to display only the captured output of async tasks. Use `r2ai-sqq` or `r2ai -sqq` to see only the final replies from completed tasks. Text views render Markdown when `r2ai.markdown=true`. The JSON view (`r2ai -sj`) returns the original text.

To continue a completed async query, set `r2ai.async.purge=false` and use `r2ai -sc <id> <base64-query>` with a UTF-8 follow-up encoded as standard base64. The new task carries the preceding messages, including tool calls and results. The source task must belong to the same session and provider/model and stays available until purged. The `response` field in `r2ai -sj` provides the final assistant reply separately from the captured output.

### Frontend tools

Set `r2ai.async=true` and register the tools your frontend provides with `r2ai -e async.tools=<value>`. Use an OpenAI tools array such as the one below. For r2pipe and other radare2 command transports, use `base64:<encoded JSON>` to preserve quotes and command punctuation. For payloads that exceed the command transport's length limit, a frontend with access to the same filesystem can write the command to an r2 script and run `. <script>`.

```json
[
  {
    "type": "function",
    "function": {
      "name": "lookup_note",
      "description": "Look up a note by its title",
      "parameters": {
        "type": "object",
        "properties": {"title": {"type": "string"}},
        "required": ["title"]
      }
    }
  }
]
```

The setting replaces the frontend tool list for new tasks. Use `[]` or an empty value to clear it. Names must be unique and may use up to 64 ASCII letters, digits, underscores, and hyphens. The names `r2cmd` and `execute_js` are reserved. A bare async query uses the frontend tools. Async auto mode (`r2ai -a` or `r2ai.auto.query=true`) adds the built-in tools alongside them. Synchronous requests ignore this setting.

1. Submit a query and record its task ID.
2. Poll `r2ai -sj`. When the task's `state` is `wait-frontend`, read `pending_tool`, parse the JSON-encoded string in `pending_tool_args`, and record `pending_tool_sequence`. The entry also includes the provider's `pending_tool_call_id`.
3. Run the tool in your frontend and send its result with `r2ai -sr <id> <sequence> <base64-output>`. Encode the UTF-8 result text using standard base64. Omit the output argument for an empty result. To report a tool failure, send its error text as the result.
4. Resume polling. r2ai passes the result back to the model and handles any subsequent calls in order. A result for a stale or already answered sequence is rejected. `r2ai -sa` returns when the task is waiting for the frontend, even with YOLO enabled.

## Example

- Get the [substitute example binary](https://github.com/radareorg/r2ai/tree/master/examples)
- Initialize r2 and r2ai
```
$ r2 ./substitute
[0x000010a0]> r2ai -e api=anthropic
[0x000010a0]> r2ai -e model=claude-sonnet-5-5
[0x000010a0]> aa
```

- Decompile the main function: `r2ai -d` or `r2ai -do` to show source offsets in the left column. `-do` accepts addresses from the input or uniquely matching statements. Unmapped lines have a blank address

```
[0x000010a0]> s main
[0x00001303]> r2ai -d
int main(int argc, char **argv, char **envp) {
    char input[256];
    char encrypted[512];
    char *alphabet = "QWERTYUIOPASDFGHJKLZXCVBNM";
    
    printf("Enter text to encrypt: ");
    fgets(input, 256, stdin);
    
    input[strcspn(input, "\n")] = 0;
    
    substitute(input, alphabet, encrypted, 0);
    printf("Encrypted text: %s\n", encrypted);
    
    substitute(encrypted, alphabet, input, 1);
    printf("Decrypted text: %s\n", input);
    
    return 0;
}
```

- Ask a question on the current function: `r2ai -d query`

```
[0x00001303]> r2ai -d what is input buffer size?
Based on the disassembly provided, I can see that the input buffer size is 0x100 (256) bytes.

This is visible in the call to `fgets()` where we see:
```
esi = 0x100
rdi = rax  // pointing to var_110h which is the input buffer
sym.imp.fgets()  // char *fgets("", 0x00000100, 0)
```

The fgets function is being called with a second argument of 0x100, which specifies the maximum number of characters to read (including the null terminator). This means the program allocates a 256-byte buffer for user input.
```

Note that the context is **reset between each direct query**. For example, the context of the second command `r2ai -d what is input buffer size?` does not contain the request/response of the first `r2ai -d`.

- Find vulnerabilities: `r2ai -V`

```
[0x00001303]> r2ai -V
# Vulnerability Analysis

## Identified Vulnerabilities

1. **Buffer Overflow Risk**: The program uses `fgets()` with a 256-byte buffer to read user input, but doesn't validate if the substitute function's target buffer can handle this much data.

2. **Lack of Input Validation**: There appears to be no validation of the input character range, which could lead to unexpected behavior if special characters are used.

3. **Predictable Encryption**: The cipher uses a hardcoded key "QWERTYUIOPASDFGHJKLZXCVBNM", making it trivially breakable.

4. **Insufficient Memory Handling**: No verification that memory allocations succeed before use.

## Sample Exploit

```python
# Buffer overflow exploit example
from pwn import *

# Connect to the target (adjust as needed)
p = process('./cipher_program')

# Create payload: 256 'A's + return address override
payload = b"A" * 256 + p64(0x4141414141414141)  # Example address

# Send the payload
p.sendlineafter(b"Enter text to encrypt: ", payload)
p.interactive()
```

## Security Recommendations

1. **Implement Buffer Size Checks**: Ensure that destination buffers are large enough for the operation and implement bounds checking.

2. **Input Validation**: Validate all user inputs for expected character ranges and length.

3. **Dynamic Key Generation**: Use cryptographically secure random number generators to create unique keys for each session.

4. **Memory Safety**: Use secure memory allocation practices with proper error handling.

5. **Modern Cryptography**: Replace the simple substitution cipher with standard cryptographic libraries (e.g., OpenSSL).

6. **Stack Protection**: Compile with stack canaries (`-fstack-protector-all`) and address space layout randomization (ASLR).

7. **Error Handling**: Implement proper error checking and graceful failure mechanisms.

8. **Secure Coding Practices**: Follow guidelines like OWASP for secure coding standards.
```


- Automatic mode: `r2ai -a query`. In the auto mode, r2ai offers use of tools.

```
[0x00001303]> r2ai -e quiet=false
[0x00001303]> r2ai -a The main implements a substitution algorithm. Give me an input that would end up as RADARE2 when substituted
[r2cmd]> 
[0x00001303]> afl~main
afl~main

0x00001303    1    231 main

[Assistant]

I'll analyze the substitution algorithm in the main function to determine what input would result in "RADARE2" after substitution. Let me examine the main function code.
[r2cmd]> 
[0x00001303]> pdf @ main
...
```

- See the chat logs (only in auto mode): `r2ai -L`:

```
[r2ai] Chat Logs (12 messages)
Note: System prompt is applied automatically but not stored in history

[user]: The main implements a substitution algorithm. Give me an input that would end up as RADARE2 when substituted

[assistant]: I'll analyze the substitution algorithm in the main function to determine what input would result in "RADARE2" after substitution. Let me examine the main function code.
  [tool call]: r2cmd
    {"command":"pdf @ main"}
```

## TODO

* add "undo" command to drop the last message
* dump / restore conversational states (see -L command)
* Implement `~`, `|` and `>` and other r2shell features
* keep context between direct commands unless explicitly reset
* modify context if tool command is user edited

## Messages API

The r2ai project includes a new API for managing messages and tool calls in conversations with AI models. This API is implemented in `messages.c` and `messages.h`.

### Key Functions

- `r2ai_messages_new()`: Create a new messages array
- `r2ai_messages_free(msgs)`: Free a messages array and all associated data
- `r2ai_messages_add(msgs, role, content, tool_call_id)`: Add a new message
- `r2ai_messages_add_tool_call(msgs, name, arguments, id)`: Add a tool call to the last message
- `r2ai_messages_last(msgs)`: Get the last message in the array
- `r2ai_messages_parse_json(msgs, json)`: Parse a JSON response into messages
- `r2ai_messages_clear(msgs)`: Clear all messages

### Example Usage

```c
// Create a new messages array
R2AI_Messages *msgs = r2ai_messages_new();

// Add a user message
r2ai_messages_add(msgs, "user", "What is the disassembly of function main?", NULL);

// Add an assistant message with a tool call
R2AI_Message *msg = r2ai_messages_add(msgs, "assistant", NULL, NULL);
r2ai_messages_add_tool_call(msgs, "r2cmd", "{\"command\":\"pdf@main\"}", "tool-123");

// Free all resources when done
r2ai_messages_free(msgs);
```
## lm-studio

Install [LM Studio](https://lmstudio.ai/). On a server, LM Studio must be run as a normal user (not root) + install *FUSE*.

Then, download your preferred model(s). For example to install GPT-OSS,  follow this [cookbook](https://cookbook.openai.com/articles/gpt-oss/run-locally-lmstudio).

When you launch LM Studio, go to developer options, Settings, and select server **port** (1234 by default) and check whether you need "serve on a local network" or not (accessible on localhost only, or on a local network).

In r2ai, as lm-studio uses an OpenAI-like API, configure:

- `r2ai -e api=openai`
- `r2ai -e baseurl=http://LM-STUDIO-IP:PORT/v1`
- `r2ai -e model=?` to list available models
