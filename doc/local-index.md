# The local document index (`r2ai.data`)

Use local Markdown guides and plain text to answer questions about r2ai,
radare2 or your own project. The index runs locally. When you enable
`r2ai.data`, the matching excerpts go to the configured model or ACP agent
along with your question. Choose a directory whose contents you can share.

## At the radare2 prompt

`make user-install` installs the guides in `~/.config/r2ai/docs`, the default
value of `r2ai.data.path`. To use the files from a checkout instead, replace
`/path/to/r2ai` below with its absolute path.

```text
r2ai -e data.path=/path/to/r2ai/doc/data
r2ai -S seek
r2ai -e data=true
r2ai Explain how to undo a seek in radare2
```

- `r2ai -S` shows the resolved directory and whether retrieval is enabled.
  `r2ai -S <text>` previews the ranked passages without calling the model.
  You can use it even when retrieval is off.
- `r2ai -e data=true` enables retrieval for questions. It is off by default.
  Use `r2ai -e data=false` to disable it.
- `r2ai -e data.nth=3` limits the search and prompt to three matches. The
  default is ten.
- Changing `data.path` selects a new index on the next search or question.
  After editing files in the same directory, run `r2ai -Rq` to refresh or
  `r2ai -Rq <text>` to refresh and search in one step.

To save settings for both the plugin and the CLI, open `~/.config/r2ai/rc`
with `r2ai -E` and add the `r2ai -e` lines you want to keep. Use an absolute
path or a path starting with `~/` so it works from any directory. At the
radare2 prompt, quote the entire command when using a tilde, as in
`"r2ai -e data.path=~/docs"`, to keep radare2 from treating it as a filter.

## From the shell

Run these commands from the root of a built checkout. Each invocation
starts a new session.

```sh
./src/r2ai -e data.path=doc/data -S 'hex dump'
./src/r2ai -e data.path=doc/data -e data=true 'Explain the hex dump command'
```

## Files and passages

Markdown files (`.md` and `.markdown`) are read from the selected directory
and up to 32 levels of subdirectories. Hidden entries and symbolic links
are skipped.
Each passage carries its relative filename and nearest heading. Wrapped
paragraphs stay together with any following fenced example, up to 1024 bytes
of body text per passage.

Each non-empty line of a `.txt` file directly in the selected directory is
one document. If you used the old default, set `r2ai -e data.path=/tmp/embeds`
to continue using that directory.

## Design

Exact TF-IDF cosine over an inverted index — no vectors of fixed dimension, no
approximate search.

* For ranking, r2ai skips an introductory “How do I” or “How can I” so the
  pronoun does not match the radare2 `i` command. The model still receives
  the original question.
* Tokenizer: split on anything that is not alphanumeric, lowercase ASCII,
  keep UTF-8 bytes together (CJK/Cyrillic stay whole words), drop empties.
* Weight of a term: `(1 + log(tf)) * (log((N + 1) / (df + 1)) + 1)`,
  with `N` documents and `df` documents containing the term.
* Documents are L2 normalized, so a dot product is a cosine.
* Reported distance is `2 - 2 * cosine` (squared euclidean over unit vectors),
  `0.0` means identical, `2.0` means nothing in common.
* The vocabulary and the postings are built once, lazily, on the first query;
  `r2ai -Rq` rebuilds the whole index.
* Duplicate lines are dropped before indexing: they inflate `df` and used to
  degenerate the tree.
* Only documents with `dist_sq < 2.0` (at least one shared term) are injected
  into the prompt; an empty context block is not added at all.

## Why the previous design was replaced

It hashed terms into a fixed number of float buckets and searched them with a
k-d tree. It was correct as a k-d tree, and useless as a ranker.

Measured on 265 documentation chunks with 29 paraphrased queries (MRR@5):

| implementation        | hit@1 | hit@3 | MRR@5 |
|-----------------------|-------|-------|-------|
| hashing, 16 dimensions| 0.069 | 0.138 | 0.121 |
| hashing, 64 dimensions| 0.276 | 0.552 | 0.399 |
| hashing, 256 dims     | 0.621 | 0.724 | 0.682 |
| hashing, 1024 dims    | 0.621 | 0.793 | 0.710 |
| `grep`/`rg` baseline  | 0.586 | 0.759 | 0.681 |
| exact TF-IDF (now)    | 0.724 | 0.828 | 0.776 |

The default was 16 dimensions. That is not a tuning detail: with 16 buckets
every word collides with several others, so unrelated documents can be
*exactly* identical to the query. Concretely, `r_str_hash("red") % 256` and
`r_str_hash("date") % 256` are the same bucket, so the document `"red date"`
scores a perfect `0.0` for the query `"red"` and beats `"red apple"`.

Collisions were not the only problem:

1. **The statistics were updated while indexing.** `total_docs` and `df` grew
   as documents arrived, so a document's weights depended on when it was
   inserted. The same text indexed first and last produced different vectors.
2. **Nothing was recomputed.** Old vectors kept the IDF of their own moment,
   so documents were not comparable with each other or with the query.
3. **The tokenizer ran after splitting on whitespace.** Punctuation was turned
   into spaces *inside* a token, so `"hello,world"` became the single token
   `"hello world"`, unsearchable by `"world"`. `"---"` became an empty token.
4. **Non-ASCII text was dropped**: `isalnum()` in the C locale returns false for
   every byte above 0x7f, so Cyrillic or CJK documents produced all-zero
   vectors and were never retrievable.
5. **Duplicate lines degenerated the tree.** Equal vectors always went right,
   so a file with many repeated lines became a linked list: 50k lines with 7
   distinct contents took ~3 s to insert and recursed one frame per line
   (stack overflow around 100k).
6. **Duplicates were also counted in `df`**, silently changing the ranking of
   every other document.

## What made the tests worth something

The first test suite passed while most of the ranking logic was broken. It
asserted shapes (`46 checks, 0 failures`) and used a corpus so small that
removing IDF, removing TF, or disabling half of the search changed nothing.

Mutation testing was the fix: reintroduce a real bug, and see whether a test
fails. Of 21 realistic regressions, 16 survived the first suite. The tests that
actually catch them are:

* **Brute-force reference.** `test/vdb.c` reimplements TF-IDF cosine
  independently and asserts that the index returns the same top-1 and the same
  distance for every query. This kills almost every ranking mutation at once.
* **Self retrieval.** Every document queried with its own text must return
  distance `0.0`. This catches normalization and statistics bugs.
* **Order independence.** The same corpus indexed in reverse must produce the
  same score, which catches incremental-statistics bugs.
* **Rebuild after insert.** `insert → query → insert → query` must find the new
  document. The lazy build path was completely untested before.
* **Dedupe.** 50 identical lines plus one unique line must report `ndocs == 2`
  and return 2 results, not 51. Asserting the count is what makes the test real.
* **Query edge cases.** Empty index, `k = 0`, `k > n`, a query with no terms, a
  query with terms present in no document, and UTF-8 text.
* **Scale with a known answer.** 5000 generated lines must index quickly and
  return the exact term first, not merely return 10 results.

Run `make -C src test-vdb` for the ranking tests or `make test` for the
full suite, including Markdown retrieval through the CLI and plugin.

## Practical lessons

* **Global statistics require two passes.** Collect the corpus, then weight.
  Anything else makes results depend on insertion order.
* **Hashing the vocabulary into buckets is a last resort.** It needs thousands
  of dimensions to stop colliding, and still loses (0.710 vs 0.776 MRR here).
  For a few thousand documents, an inverted index with exact scoring is
  smaller, faster to write, and better.
* **The tokenizer matters more than the model.** Most of the wrong answers came
  from punctuation, case, and UTF-8 handling, not from the ranking formula.
* **A k-d tree is the wrong structure for sparse text vectors.** Dimensions are
  irrelevant (sparse), distances concentrate, and duplicate points build a
  linked list. Score directly, prune by postings.
* **Never inject an empty or zero-overlap context.** It costs tokens and teaches
  the model to ignore the block.
* **Filtering is part of retrieval quality.** Returning `k` documents always,
  including ones at distance `2.0`, looks like a working feature and reads like
  noise.
* **Speed was never the problem.** Indexing 5000 lines takes ~30 ms and a query
  is sub-millisecond; the old implementation spent 90 s inserting 50k lines.
  Ranking quality dominated every other metric.

## Next steps worth trying

* BM25 instead of plain TF-IDF (saturating term frequency, document length
  normalization) — a few lines, usually a clear improvement on prose.
* Include line numbers alongside filenames to make the source easier to find.
* Hybrid retrieval: keep `rg` for identifiers and strings, and use the index for
  paraphrase; merge the two rank lists.
* Persist the index (postings + vocabulary) so `r2ai.data` does not re-read the
  directory on the first query of every session.
