/* r2ai - MIT - Copyright 2024-2026 pancake */

#include "r2ai.h"

/* Exact TF-IDF cosine ranking over an inverted index.
 * Documents and queries use the same corpus statistics, so scores do not
 * depend on insertion order and no hashing/dimension collisions are involved.
 * Documents are L2 normalized and distances are squared euclidean
 * (2 - 2 * cosine), matching what the rest of the code prints. */

typedef struct {
	int doc;
	float weight;
} Posting;

static bool wordchar(int c) {
	return isalnum (c) || (c & 0x80); // keep utf-8 words in one piece
}

static int cmp_str(const void *a, const void *b) {
	return strcmp (*(const char *const *)a, *(const char *const *)b);
}

static int cmp_term(const void *key, const void *elem) {
	return strcmp ((const char *)key, ((const RVdbTerm *)elem)->term);
}

static void tokens_free(char **toks, int n) {
	int i;
	for (i = 0; i < n; i++) {
		free (toks[i]);
	}
	free (toks);
}

/* Split on non alphanumeric characters, lowercase ascii, skip empty tokens */
static char **tokenize(const char *text, int *count) {
	int n = 0, cap = 16;
	char **toks = malloc (cap * sizeof (char *));
	char *buf = strdup (text);
	char *p = buf;
	while (toks && p && *p) {
		char save, *start;
		while (*p && !wordchar ((unsigned char)*p)) {
			p++;
		}
		if (!*p) {
			break;
		}
		start = p;
		while (*p && wordchar ((unsigned char)*p)) {
			if ((unsigned char)*p < 0x80) {
				*p = (char)tolower ((unsigned char)*p);
			}
			p++;
		}
		save = *p;
		*p = 0;
		if (n == cap) {
			char **nw;
			cap <<= 1;
			nw = realloc (toks, cap * sizeof (char *));
			if (!nw) {
				break;
			}
			toks = nw;
		}
		toks[n++] = strdup (start);
		if (!save) {
			break;
		}
		*p = save;
	}
	free (buf);
	*count = n;
	return toks;
}

static float idf_weight(int total, int df) {
	return log (((float)total + 1.0f) / ((float)df + 1.0f)) + 1.0f;
}

static void postings_add(RVdbTerm *term, int doc, float weight) {
	if (term->count == term->capacity) {
		int cap = term->capacity? term->capacity << 1: 8;
		Posting *p = realloc (term->postings, cap * sizeof (Posting));
		if (!p) {
			return;
		}
		term->postings = p;
		term->capacity = cap;
	}
	((Posting *)term->postings)[term->count].doc = doc;
	((Posting *)term->postings)[term->count].weight = weight;
	term->count++;
}

static void index_free(RVdb *db) {
	int i;
	for (i = 0; i < db->nterms; i++) {
		free (db->terms[i].term);
		free (db->terms[i].postings);
	}
	R_FREE (db->terms);
	db->nterms = 0;
}

RVdb *r_vdb_new(void) {
	return R_NEW0 (RVdb);
}

void r_vdb_free(RVdb *db) {
	if (db) {
		int i;
		index_free (db);
		for (i = 0; i < db->ndocs; i++) {
			free (db->docs[i]);
		}
		free (db->docs);
		free (db);
	}
}

void r_vdb_insert(RVdb *db, const char *text) {
	if (!db || !text || !*text) {
		return;
	}
	if (db->ndocs == db->doccap) {
		int cap = db->doccap? db->doccap << 1: 64;
		char **docs = realloc (db->docs, cap * sizeof (char *));
		if (!docs) {
			return;
		}
		db->docs = docs;
		db->doccap = cap;
	}
	db->docs[db->ndocs++] = strdup (text);
	db->dirty = true;
}

/* Repeated lines are dropped so they cannot skew document frequencies */
static void docs_dedup(RVdb *db) {
	int i, k = 0;
	if (db->ndocs < 2) {
		return;
	}
	qsort (db->docs, db->ndocs, sizeof (char *), cmp_str);
	for (i = 0; i < db->ndocs; i++) {
		if (k > 0 && !strcmp (db->docs[k - 1], db->docs[i])) {
			free (db->docs[i]);
		} else {
			db->docs[k++] = db->docs[i];
		}
	}
	db->ndocs = k;
}

/* Collect the vocabulary and the document frequency of every term */
static void build_vocabulary(RVdb *db) {
	int n = 0, cap = 64, doc, i;
	char **all = malloc (cap * sizeof (char *));
	for (doc = 0; doc < db->ndocs; doc++) {
		int cnt = 0;
		char **toks = tokenize (db->docs[doc], &cnt);
		qsort (toks, cnt, sizeof (char *), cmp_str);
		for (i = 0; i < cnt; i++) {
			if (i > 0 && !strcmp (toks[i], toks[i - 1])) {
				continue;
			}
			if (n == cap) {
				char **nw;
				cap <<= 1;
				nw = realloc (all, cap * sizeof (char *));
				if (!nw) {
					break;
				}
				all = nw;
			}
			all[n++] = strdup (toks[i]);
		}
		tokens_free (toks, cnt);
	}
	qsort (all, n, sizeof (char *), cmp_str);
	db->terms = calloc (n + 1, sizeof (RVdbTerm));
	db->nterms = 0;
	for (i = 0; i < n; ) {
		int j = i + 1;
		while (j < n && !strcmp (all[i], all[j])) {
			free (all[j]);
			j++;
		}
		db->terms[db->nterms].term = all[i];
		db->terms[db->nterms].df = j - i;
		db->nterms++;
		i = j;
	}
	free (all);
}

/* Weight every document: (1 + log tf) * idf, normalized to unit length */
static void build_postings(RVdb *db) {
	int doc, i;
	for (doc = 0; doc < db->ndocs; doc++) {
		int cnt = 0, nrun = 0;
		char **toks = tokenize (db->docs[doc], &cnt);
		qsort (toks, cnt, sizeof (char *), cmp_str);
		float *weights = calloc (cnt + 1, sizeof (float));
		RVdbTerm **terms = calloc (cnt + 1, sizeof (RVdbTerm *));
		double norm_sq = 0.0;
		for (i = 0; i < cnt; ) {
			int tf = 1;
			RVdbTerm *t;
			while (i + tf < cnt && !strcmp (toks[i], toks[i + tf])) {
				tf++;
			}
			t = bsearch (toks[i], db->terms, db->nterms, sizeof (RVdbTerm), cmp_term);
			terms[nrun] = t;
			weights[nrun] = t? (1.0f + log ((float)tf)) * idf_weight (db->ndocs, t->df): 0.0f;
			norm_sq += (double)weights[nrun] * weights[nrun];
			nrun++;
			i += tf;
		}
		if (norm_sq > 0.0) {
			double norm = sqrt (norm_sq);
			for (i = 0; i < nrun; i++) {
				if (terms[i]) {
					postings_add (terms[i], doc, (float)(weights[i] / norm));
				}
			}
		}
		free (terms);
		free (weights);
		tokens_free (toks, cnt);
	}
}

static void r_vdb_build(RVdb *db) {
	if (db->dirty) {
		index_free (db);
		docs_dedup (db);
		if (db->ndocs > 0) {
			build_vocabulary (db);
			build_postings (db);
		}
		db->dirty = false;
	}
}

RVdbResultSet *r_vdb_query(RVdb *db, const char *text, int k) {
	if (!db || !text || k < 1) {
		return NULL;
	}
	r_vdb_build (db);
	if (db->ndocs < 1) {
		return NULL;
	}
	int cnt = 0, i;
	char **toks = tokenize (text, &cnt);
	qsort (toks, cnt, sizeof (char *), cmp_str);
	/* resolve the query terms and their weights */
	int nq = 0;
	RVdbTerm **qterms = calloc (cnt + 1, sizeof (RVdbTerm *));
	float *qweights = calloc (cnt + 1, sizeof (float));
	double norm_sq = 0.0;
	for (i = 0; i < cnt; ) {
		int tf = 1;
		RVdbTerm *t;
		while (i + tf < cnt && !strcmp (toks[i], toks[i + tf])) {
			tf++;
		}
		t = bsearch (toks[i], db->terms, db->nterms, sizeof (RVdbTerm), cmp_term);
		if (t) { // unknown terms cannot match any document
			float w = (1.0f + log ((float)tf)) * idf_weight (db->ndocs, t->df);
			qterms[nq] = t;
			qweights[nq] = w;
			norm_sq += (double)w * w;
			nq++;
		}
		i += tf;
	}
	tokens_free (toks, cnt);
	RVdbResultSet *rs = NULL;
	float *scores = (norm_sq > 0.0)? calloc (db->ndocs, sizeof (float)): NULL;
	if (scores) {
		double norm = sqrt (norm_sq);
		for (i = 0; i < nq; i++) {
			int j;
			for (j = 0; j < qterms[i]->count; j++) {
				Posting *p = &((Posting *)qterms[i]->postings)[j];
				scores[p->doc] += (float)((double)qweights[i] / norm) * p->weight;
			}
		}
		rs = R_NEW0 (RVdbResultSet);
		rs->capacity = k;
		rs->results = calloc (k, sizeof (RVdbResult));
		for (i = 0; i < db->ndocs && rs->results; i++) {
			float dist = 2.0f - 2.0f * scores[i];
			int pos;
			if (dist < 0.0f) {
				dist = 0.0f;
			}
			if (rs->size == k && dist >= rs->results[k - 1].dist_sq) {
				continue;
			}
			pos = (rs->size < k)? rs->size: k - 1;
			while (pos > 0 && rs->results[pos - 1].dist_sq > dist) {
				rs->results[pos] = rs->results[pos - 1];
				pos--;
			}
			rs->results[pos].text = db->docs[i];
			rs->results[pos].dist_sq = dist;
			if (rs->size < k) {
				rs->size++;
			}
		}
	}
	free (scores);
	free (qterms);
	free (qweights);
	return rs;
}

void r_vdb_result_free(RVdbResultSet *rs) {
	if (rs) {
		free (rs->results);
		free (rs);
	}
}
