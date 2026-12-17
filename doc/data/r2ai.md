# Configuring r2ai

## How do I configure r2ai?

Run `r2ai -w` for the setup wizard. At the radare2 prompt, `r2ai -e` lists
settings, `r2ai -e model` reads one and `r2ai -e model=my-model` changes it
for this session. Use `r2ai -h` for command help.

## Save settings and set the default model

Open `~/.config/r2ai/rc` with `r2ai -E`. Put one r2ai command on each line
to set the default provider and model at startup. For example, to use Ollama
with a model you have already downloaded, replace `my-model` below.

```text
r2ai -e api=ollama
r2ai -e model=my-model
```

## Configure r2ai to use a local model

To use LM Studio, start its local server and select a loaded model. Set
`baseurl` to the server's API root, including `/v1`. Replace `my-model`
with the model name reported by the server.

```text
r2ai -p lmstudio
r2ai -b http://127.0.0.1:1234/v1
r2ai -m my-model
```

## Change the provider or model

Use `r2ai -p` to show the provider and `r2ai -p openai` to select OpenAI.
Check the current model with `r2ai -m`, select one with `r2ai -m my-model`
or clear the override with `r2ai -e model=`. To use an ACP agent, run
`r2ai -p acp` and choose the model in the agent.

## Set an API key

Set the provider's environment variable, such as `OPENAI_API_KEY`, before
starting radare2. Alternatively, run `r2ai -K` to edit
`~/.config/r2ai/apikeys.txt` and put one `PROVIDER=KEY` entry per line.
Keep credentials outside the documentation directory.

## Use local Markdown documentation

Set `r2ai -e data.path=/path/to/docs` to choose a documentation directory.
Preview matches with `r2ai -S search terms`. Run `r2ai -e data=true` to send
matching passages with questions. After editing a file, run `r2ai -Rq` at
the radare2 prompt to rebuild the index. Use `r2ai -e data=false` to disable it.

## Keep or reset chat history

Use `r2ai -e history=true` to keep direct questions and replies across turns.
Inspect the conversation with `r2ai -L` and reset it with `r2ai -R`.
