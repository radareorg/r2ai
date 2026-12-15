/* r2ai - MIT - Copyright 2024-2026 pancake */
/* Unit and ranking tests for the local document index (src/vdb.c) */

#include <r_util.h>
#include "r2ai.h"

static int fails;
static int checks;

#define CHECK(cond, ...) do { \
		checks++; \
		if (!(cond)) { \
			fails++; \
			printf ("FAIL %s:%d: ", __FILE__, __LINE__); \
			printf (__VA_ARGS__); \
			printf ("\n"); \
		} \
	} while (0)

static const char *corpus[] = {
	"patch a binary with radare2 wa command",
	"how to open a file and seek to an address",
	"analyze function and rename variables with afn",
	"authentication token parsing in http client",
	"the quick brown fox jumps over the lazy dog",
	"graph view of the control flow with agf",
	"embedding vectors and cosine similarity ranking",
	"python script to unpack a zip archive",
	"write assembly instruction at current offset",
	"tokenizer splits text on whitespace and punctuation",
	"database index for full text search of documents",
	"the cat sat on the mat and looked at the dog",
	"memory leak reported by valgrind in the parser",
	"kernel module symbol resolution at boot time",
	"encryption key derivation with pbkdf2 iterations",
	"network packet capture with tcpdump filters",
	NULL
};

typedef struct {
	const char *query;
	int expected;
} Sample;

static Sample samples[] = {
	{ "bin patch", 0 },
	{ "vector search ranking", 6 },
	{ "http auth token", 3 },
	{ "control flow graph edges", 5 },
	{ "unzip archive script", 7 },
	{ "valgrind leak", 12 },
	{ "kernel symbol boot", 13 },
	{ "encryption key iterations", 14 },
	{ NULL, 0 }
};

/*------------------ independent brute force reference ------------------*/

static bool wc(int c) {
	return isalnum (c) || (c & 0x80);
}

static char **tok(const char *s, int *n) {
	int cap = 8, k = 0;
	char **v = calloc (cap, sizeof (char *));
	char *b = strdup (s), *p = b;
	while (*p) {
		char *st, sv;
		while (*p && !wc ((unsigned char)*p)) {
			p++;
		}
		if (!*p) {
			break;
		}
		st = p;
		while (*p && wc ((unsigned char)*p)) {
			if ((unsigned char)*p < 0x80) {
				*p = (char)tolower ((unsigned char)*p);
			}
			p++;
		}
		sv = *p;
		*p = 0;
		if (k == cap) {
			cap <<= 1;
			v = realloc (v, cap * sizeof (char *));
		}
		v[k++] = strdup (st);
		if (!sv) {
			break;
		}
		*p = sv;
	}
	free (b);
	*n = k;
	return v;
}

static void tok_free(char **v, int n) {
	int i;
	for (i = 0; i < n; i++) {
		free (v[i]);
	}
	free (v);
}

static double ref_idf(int total, int df) {
	return log (((double)total + 1.0) / ((double)df + 1.0)) + 1.0;
}

static int ref_df(const char **docs, int n, const char *term) {
	int i, df = 0;
	for (i = 0; i < n; i++) {
		int k, cnt, found = 0;
		char **t = tok (docs[i], &cnt);
		for (k = 0; k < cnt; k++) {
			if (!strcmp (t[k], term)) {
				found = 1;
			}
		}
		df += found;
		tok_free (t, cnt);
	}
	return df;
}

/* cosine similarity between the query and one document */
static double ref_cosine(const char **docs, int n, const char *doc, const char *query) {
	int dn, qn, i, j;
	char **dt = tok (doc, &dn);
	char **qt = tok (query, &qn);
	double dnorm = 0.0, qnorm = 0.0, dot = 0.0;
	double *dw = calloc (dn + 1, sizeof (double));
	double *qw = calloc (qn + 1, sizeof (double));
	for (i = 0; i < dn; i++) {
		int tf = 1;
		while (i + tf < dn && !strcmp (dt[i], dt[i + tf])) {
			tf++;
		}
		dw[i] = (1.0 + log ((double)tf)) * ref_idf (n, ref_df (docs, n, dt[i]));
		dnorm += dw[i] * dw[i];
		i += tf - 1;
	}
	for (i = 0; i < qn; i++) {
		int tf = 1, df;
		while (i + tf < qn && !strcmp (qt[i], qt[i + tf])) {
			tf++;
		}
		/* terms absent from the corpus cannot contribute to the cosine */
		df = ref_df (docs, n, qt[i]);
		qw[i] = df? (1.0 + log ((double)tf)) * ref_idf (n, df): 0.0;
		qnorm += qw[i] * qw[i];
		i += tf - 1;
	}
	if (dnorm > 0.0 && qnorm > 0.0) {
		for (i = 0; i < dn; i++) {
			if (!dw[i]) {
				continue;
			}
			for (j = 0; j < qn; j++) {
				if (qw[j] && !strcmp (dt[i], qt[j])) {
					dot += dw[i] * qw[j];
				}
			}
		}
	}
	free (dw);
	free (qw);
	tok_free (dt, dn);
	tok_free (qt, qn);
	return dot / (sqrt (dnorm) * sqrt (qnorm));
}

static int corpus_size(void) {
	int n = 0;
	while (corpus[n]) {
		n++;
	}
	return n;
}

/*------------------------------ tests ----------------------------------*/

static RVdb *index_corpus(void) {
	RVdb *db = r_vdb_new ();
	int i;
	for (i = 0; corpus[i]; i++) {
		r_vdb_insert (db, corpus[i]);
	}
	return db;
}

static int rank_of(RVdb *db, const char *q, const char *want, float *dist) {
	RVdbResultSet *rs = r_vdb_query (db, q, 512);
	int rank = 0;
	int i;
	for (i = 0; rs && i < rs->size; i++) {
		if (!strcmp (rs->results[i].text, want)) {
			rank = i + 1;
			if (dist) {
				*dist = rs->results[i].dist_sq;
			}
			break;
		}
	}
	r_vdb_result_free (rs);
	return rank;
}

static void test_empty(void) {
	RVdb *db = r_vdb_new ();
	RVdbResultSet *rs = r_vdb_query (db, "anything", 5);
	CHECK (!rs, "query on an empty index must return NULL");
	CHECK (!r_vdb_query (db, "x", 0), "k = 0 must return NULL");
	CHECK (!r_vdb_query (NULL, "x", 5), "NULL db must return NULL");
	r_vdb_result_free (rs);
	r_vdb_free (db);
}

static void test_k_bounds(void) {
	RVdb *db = index_corpus ();
	RVdbResultSet *rs = r_vdb_query (db, "graph", 1000);
	CHECK (rs && rs->size == corpus_size (), "k > n must clamp to %d (got %d)", corpus_size (), rs? rs->size: -1);
	r_vdb_result_free (rs);
	rs = r_vdb_query (db, "graph", 1);
	CHECK (rs && rs->size == 1, "k = 1 must return one result");
	r_vdb_result_free (rs);
	r_vdb_free (db);
}

static void test_self_retrieval(void) {
	RVdb *db = index_corpus ();
	int i;
	for (i = 0; corpus[i]; i++) {
		float d = -1;
		int rank = rank_of (db, corpus[i], corpus[i], &d);
		CHECK (rank == 1, "doc %d must retrieve itself first (rank %d)", i, rank);
		CHECK (d >= 0 && d < 1e-5, "doc %d self distance must be zero (%.6f)", i, d);
	}
	r_vdb_free (db);
}

/* the ranking must match an independent brute force cosine */
static void test_reference_agreement(void) {
	RVdb *db = index_corpus ();
	int i;
	for (i = 0; samples[i].query; i++) {
		const char *q = samples[i].query;
		RVdbResultSet *rs = r_vdb_query (db, q, 3);
		int best = -1, j;
		double best_cos = -1.0;
		for (j = 0; corpus[j]; j++) {
			double c = ref_cosine (corpus, corpus_size (), corpus[j], q);
			if (c > best_cos) {
				best_cos = c;
				best = j;
			}
		}
		CHECK (rs && rs->size > 0, "query '%s' must return results", q);
		if (rs && rs->size > 0) {
			CHECK (!strcmp (rs->results[0].text, corpus[best]),
				"query '%s' must agree with brute force (%s != %s)", q,
				rs->results[0].text, corpus[best]);
			CHECK (R_ABS (rs->results[0].dist_sq - (2.0 - 2.0 * best_cos)) < 1e-3,
				"query '%s' distance must match brute force (%.5f vs %.5f)", q,
				rs->results[0].dist_sq, 2.0 - 2.0 * best_cos);
		}
		r_vdb_result_free (rs);
	}
	r_vdb_free (db);
}

static void test_ranking_quality(void) {
	RVdb *db = index_corpus ();
	int i, hits = 0, total = 0;
	double mrr = 0;
	for (i = 0; samples[i].query; i++) {
		int rank = rank_of (db, samples[i].query, corpus[samples[i].expected], NULL);
		total++;
		if (rank == 1) {
			hits++;
		}
		if (rank > 0) {
			mrr += 1.0 / rank;
		}
	}
	mrr /= total;
	printf ("ranking: hit@1 %d/%d, MRR@5 %.2f\n", hits, total, mrr);
	CHECK (hits >= total - 1, "hit@1 must be >= %d/%d (got %d)", total - 1, total, hits);
	CHECK (mrr >= 0.85, "MRR@5 must be >= 0.85 (got %.2f)", mrr);
	r_vdb_free (db);
}

static void test_dedupe(void) {
	RVdb *db = r_vdb_new ();
	int i;
	for (i = 0; i < 50; i++) {
		r_vdb_insert (db, "repeated line from a code file");
	}
	r_vdb_insert (db, "unique line about elf relocation");
	RVdbResultSet *rs = r_vdb_query (db, "elf relocation", 5);
	CHECK (db->ndocs == 2, "duplicates must be indexed once (got %d)", db->ndocs);
	CHECK (rs && rs->size == 2, "duplicates must not be returned twice (got %d)", rs? rs->size: -1);
	CHECK (rs && !strcmp (rs->results[0].text, "unique line about elf relocation"), "relevant doc must win");
	r_vdb_result_free (rs);
	r_vdb_free (db);
}

static void test_rebuild_after_insert(void) {
	RVdb *db = r_vdb_new ();
	r_vdb_insert (db, "alpha document about elf headers");
	RVdbResultSet *rs = r_vdb_query (db, "elf", 3);
	CHECK (rs && rs->size == 1, "first query must see the first document");
	r_vdb_result_free (rs);
	r_vdb_insert (db, "beta document about pe headers");
	rs = r_vdb_query (db, "pe headers", 3);
	CHECK (rs && rs->size == 2, "second query must see both documents (got %d)", rs? rs->size: -1);
	CHECK (rs && !strcmp (rs->results[0].text, "beta document about pe headers"), "new document must be searchable");
	r_vdb_result_free (rs);
	r_vdb_free (db);
}

static void test_order_independence(void) {
	int n = corpus_size (), i;
	RVdb *a = index_corpus ();
	RVdb *b = r_vdb_new ();
	for (i = n - 1; i >= 0; i--) {
		r_vdb_insert (b, corpus[i]);
	}
	float da = -1, dbdist = -1;
	int ra = rank_of (a, "vector search ranking", corpus[6], &da);
	int rb = rank_of (b, "vector search ranking", corpus[6], &dbdist);
	CHECK (ra == 1 && rb == 1, "both orders must rank the target first (%d/%d)", ra, rb);
	CHECK (R_ABS (da - dbdist) < 1e-6, "insert order must not change scores (%.6f vs %.6f)", da, dbdist);
	r_vdb_free (a);
	r_vdb_free (b);
}

static void test_zero_signal_query(void) {
	RVdb *db = index_corpus ();
	CHECK (!r_vdb_query (db, "!!! --- ???", 5), "a query with no terms must return NULL");
	CHECK (!r_vdb_query (db, "zzzznomatch", 5), "a query with unknown terms must return NULL");
	r_vdb_free (db);
}

static void test_utf8(void) {
	RVdb *db = r_vdb_new ();
	r_vdb_insert (db, "привет мир");
	r_vdb_insert (db, "hello world");
	RVdbResultSet *rs = r_vdb_query (db, "мир", 2);
	CHECK (rs && rs->size == 2 && !strcmp (rs->results[0].text, "привет мир"),
		"non ascii text must be tokenized and searchable");
	r_vdb_result_free (rs);
	r_vdb_free (db);
}

/* ascii queries must find accented words, in NFC and in NFD form */
static void test_accents(void) {
	RVdb *db = r_vdb_new ();
	r_vdb_insert (db, "café au lait");          /* NFC e acute */
	r_vdb_insert (db, "el sen\xcc\x83or de la casa"); /* NFD n + tilde */
	r_vdb_insert (db, "naïve Über Brücke ß");
	r_vdb_insert (db, "unrelated filler content");
	RVdbResultSet *rs = r_vdb_query (db, "cafe", 2);
	CHECK (rs && rs->size > 0 && !strcmp (rs->results[0].text, "café au lait"),
		"an ascii query must match an NFC accented word");
	r_vdb_result_free (rs);
	rs = r_vdb_query (db, "senor casa", 2);
	CHECK (rs && rs->size > 0 && strstr (rs->results[0].text, "la casa"),
		"NFD accents must fold like ascii (got %s)", rs && rs->size? rs->results[0].text: "none");
	r_vdb_result_free (rs);
	rs = r_vdb_query (db, "naive uber brucke ss", 2);
	CHECK (rs && rs->size > 0 && strstr (rs->results[0].text, "naïve"),
		"every accented word must fold (got %s)", rs && rs->size? rs->results[0].text: "none");
	r_vdb_result_free (rs);
	rs = r_vdb_query (db, "café", 2);
	CHECK (rs && rs->size > 0 && !strcmp (rs->results[0].text, "café au lait"),
		"an accented query must still match itself");
	r_vdb_result_free (rs);
	r_vdb_free (db);
}

static void test_scale(void) {
	const int n = 5000;
	RVdb *db = r_vdb_new ();
	clock_t t0 = clock ();
	int i;
	for (i = 0; i < n; i++) {
		char buf[96];
		snprintf (buf, sizeof (buf), "function_%d calls function_%d with arg_%d", i, (i * 7) % n, (i * 13) % n);
		r_vdb_insert (db, buf);
	}
	r_vdb_result_free (r_vdb_query (db, "warmup", 1)); // build now
	clock_t t1 = clock ();
	RVdbResultSet *rs = r_vdb_query (db, "function_42", 10);
	clock_t t2 = clock ();
	const double build_ms = (t1 - t0) * 1000.0 / CLOCKS_PER_SEC;
	const double query_ms = (t2 - t1) * 1000.0 / CLOCKS_PER_SEC;
	printf ("indexed %d lines in %.0fms, k=10 query in %.1fms\n", n, build_ms, query_ms);
	CHECK (build_ms < 5000, "indexing %d lines must stay under 5s (took %.0fms)", n, build_ms);
	CHECK (query_ms < 100, "query must stay under 100ms (took %.0fms)", query_ms);
	CHECK (rs && rs->size == 10, "k=10 must be honored on a large index");
	CHECK (rs && rs->size > 0 && strstr (rs->results[0].text, "function_42"), "the exact term must rank first");
	r_vdb_result_free (rs);
	r_vdb_free (db);
}

int main(void) {
	test_empty ();
	test_k_bounds ();
	test_self_retrieval ();
	test_reference_agreement ();
	test_ranking_quality ();
	test_dedupe ();
	test_rebuild_after_insert ();
	test_order_independence ();
	test_zero_signal_query ();
	test_utf8 ();
	test_accents ();
	test_scale ();
	printf ("%d checks, %d failures\n", checks, fails);
	return fails? 1: 0;
}
