# The local document index (`r2ai.data`)

Ranked local context for r2ai: index a directory of text, then retrieve the
most relevant lines for the current query. This document records how it works,
what it measures, and the mistakes that were made on the way — so the next
attempt starts from a better place.

## Usage

```sh
r2ai -e r2ai.data=true                 # enable local context
r2ai -e r2ai.data.path=/tmp/embeds     # one .txt per source, one line per document
r2ai -e r2ai.data.nth=10               # how many documents to retrieve
r2ai -Rq "which port does the proxy use"  # reindex, then query and print ranks
r2ai -S "same query"                   # query without reindexing
```

Every non-empty line of every `*.txt` file in that directory is one document.

## Design

Exact TF-IDF cosine over an inverted index — no vectors of fixed dimension, no
approximate search.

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

Run them with `make -C test` (or `make -C src test-vdb`). The suite is 78
checks and runs in well under a second.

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
* Chunk by paragraph and store `file:line` with the text, so the injected
  context is self-describing and long sections are not truncated arbitrarily.
* Hybrid retrieval: keep `rg` for identifiers and strings, and use the index for
  paraphrase; merge the two rank lists.
* Persist the index (postings + vocabulary) so `r2ai.data` does not re-read the
  directory on the first query of every session.
