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

/* Any byte outside ascii belongs to a utf-8 word, so words stay in one piece */
static bool wordchar(int c) {
	return c < 0x80? isalnum (c): true;
}

/* Diacritical marks are dropped, so NFD (e + U+0301) folds like NFC (e) */
static bool combining(int cp) {
	return cp >= 0x300 && cp <= 0x36f;
}

/* Ascii base letters of the latin-1 supplement and latin extended-a, so that
 * "café", "naïve" and "Über" match "cafe", "naive" and "uber" */
static const char *fold_char(int cp) {
	switch (cp) {
	case 0xc0: case 0xc1: case 0xc2: case 0xc3: case 0xc4: case 0xc5:
	case 0xe0: case 0xe1: case 0xe2: case 0xe3: case 0xe4: case 0xe5:
	case 0x100: case 0x101: case 0x102: case 0x103: case 0x104: case 0x105:
		return "a";
	case 0xc6: case 0xe6: case 0x152: case 0x153:
		return "ae";
	case 0xc7: case 0xe7:
	case 0x106: case 0x107: case 0x108: case 0x109: case 0x10a: case 0x10b:
	case 0x10c: case 0x10d:
		return "c";
	case 0xd0: case 0xf0:
	case 0x10e: case 0x10f: case 0x110: case 0x111:
		return "d";
	case 0xc8: case 0xc9: case 0xca: case 0xcb:
	case 0xe8: case 0xe9: case 0xea: case 0xeb:
	case 0x112: case 0x113: case 0x114: case 0x115: case 0x116: case 0x117:
	case 0x118: case 0x119: case 0x11a: case 0x11b:
		return "e";
	case 0x11c: case 0x11d: case 0x11e: case 0x11f: case 0x120: case 0x121:
	case 0x122: case 0x123:
		return "g";
	case 0x124: case 0x125: case 0x126: case 0x127:
		return "h";
	case 0xcc: case 0xcd: case 0xce: case 0xcf:
	case 0xec: case 0xed: case 0xee: case 0xef:
	case 0x128: case 0x129: case 0x12a: case 0x12b: case 0x12c: case 0x12d:
	case 0x12e: case 0x12f: case 0x130: case 0x131:
		return "i";
	case 0x132: case 0x133:
		return "ij";
	case 0x134: case 0x135:
		return "j";
	case 0x136: case 0x137: case 0x138:
		return "k";
	case 0x139: case 0x13a: case 0x13b: case 0x13c:
	case 0x13d: case 0x13e: case 0x13f: case 0x140: case 0x141: case 0x142:
		return "l";
	case 0xd1: case 0xf1:
	case 0x143: case 0x144: case 0x145: case 0x146: case 0x147: case 0x148:
	case 0x149: case 0x14a: case 0x14b:
		return "n";
	case 0xd2: case 0xd3: case 0xd4: case 0xd5: case 0xd6: case 0xd8:
	case 0xf2: case 0xf3: case 0xf4: case 0xf5: case 0xf6: case 0xf8:
	case 0x14c: case 0x14d: case 0x14e: case 0x14f: case 0x150: case 0x151:
		return "o";
	case 0x154: case 0x155: case 0x156: case 0x157: case 0x158: case 0x159:
		return "r";
	case 0x15a: case 0x15b: case 0x15c: case 0x15d: case 0x15e: case 0x15f:
	case 0x160: case 0x161: case 0x17f:
		return "s";
	case 0xdf:
		return "ss";
	case 0x162: case 0x163: case 0x164: case 0x165: case 0x166: case 0x167:
		return "t";
	case 0xde: case 0xfe:
		return "th";
	case 0xd9: case 0xda: case 0xdb: case 0xdc:
	case 0xf9: case 0xfa: case 0xfb: case 0xfc:
	case 0x168: case 0x169: case 0x16a: case 0x16b: case 0x16c: case 0x16d:
	case 0x16e: case 0x16f: case 0x170: case 0x171: case 0x172: case 0x173:
		return "u";
	case 0x174: case 0x175:
		return "w";
	case 0xdd: case 0xfd: case 0xff: case 0x176: case 0x177: case 0x178:
		return "y";
	case 0x179: case 0x17a: case 0x17b: case 0x17c: case 0x17d: case 0x17e:
		return "z";
	}
	return NULL;
}

/* Decode one utf-8 codepoint, returns the bytes consumed (1 when invalid) */
static int utf8_decode(const unsigned char *s, int *cp) {
	int len, i, v;
	if (s[0] < 0x80) {
		*cp = s[0];
		return 1;
	}
	if ((s[0] & 0xe0) == 0xc0) {
		len = 2;
		v = s[0] & 0x1f;
	} else if ((s[0] & 0xf0) == 0xe0) {
		len = 3;
		v = s[0] & 0x0f;
	} else if ((s[0] & 0xf8) == 0xf0) {
		len = 4;
		v = s[0] & 0x07;
	} else {
		*cp = s[0];
		return 1;
	}
	for (i = 1; i < len; i++) {
		if ((s[i] & 0xc0) != 0x80) { // truncated sequence, keep the raw byte
			*cp = s[0];
			return 1;
		}
		v = (v << 6) | (s[i] & 0x3f);
	}
	*cp = v;
	return len;
}

/* Append a copy of the token, growing the array when needed */
static bool token_push(char ***toks, int *n, int *cap, const char *tok) {
	char *dup;
	if (*n == *cap) {
		char **nw;
		nw = realloc (*toks, (*cap << 1) * sizeof (char *));
		if (!nw) {
			return false;
		}
		*toks = nw;
		*cap <<= 1;
	}
	dup = strdup (tok);
	if (!dup) {
		return false;
	}
	(*toks)[(*n)++] = dup;
	return true;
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

/* Split on non alphanumeric characters, lowercase ascii, fold latin accents
 * and skip empty tokens. Documents and queries go through the same folding,
 * so "café" and "cafe" (or NFD "cafe" + U+0301) are the same term. */
static char **tokenize(const char *text, int *count) {
	int n = 0, cap = 16, len = 0, bcap = 64;
	char **toks = NULL;
	char *tok = NULL;
	const unsigned char *p = (const unsigned char *)text;
	*count = 0;
	if (!text) {
		return NULL;
	}
	toks = malloc (cap * sizeof (char *));
	tok = malloc (bcap);
	if (!toks || !tok) {
		free (toks);
		free (tok);
		return NULL;
	}
	while (*p) {
		const char *add = NULL, *fold;
		char lower = 0;
		int cp = 0, used = utf8_decode (p, &cp);
		int addlen = 0;
		if (combining (cp)) {
			p += used; // a bare accent never starts nor ends a word
			continue;
		}
		fold = fold_char (cp);
		if (!wordchar (cp)) {
			if (len > 0) {
				tok[len] = 0;
				if (!token_push (&toks, &n, &cap, tok)) {
					break;
				}
				len = 0;
			}
			p += used;
			continue;
		}
		if (fold) {
			add = fold;
			addlen = strlen (fold);
		} else if (cp < 0x80) {
			lower = (char)tolower (cp);
			add = &lower;
			addlen = 1;
		} else { // unknown non ascii codepoint, keep its bytes
			add = (const char *)p;
			addlen = used;
		}
		if (len + addlen + 1 > bcap) {
			char *nb;
			while (len + addlen + 1 > bcap) {
				bcap <<= 1;
			}
			nb = realloc (tok, bcap);
			if (!nb) {
				break;
			}
			tok = nb;
		}
		memcpy (tok + len, add, addlen);
		len += addlen;
		p += used;
	}
	if (len > 0) {
		tok[len] = 0;
		token_push (&toks, &n, &cap, tok);
	}
	free (tok);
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
	char *doc;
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
	doc = strdup (text);
	if (!doc) {
		return;
	}
	db->docs[db->ndocs++] = doc;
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
	if (!all) {
		return;
	}
	for (doc = 0; doc < db->ndocs; doc++) {
		int cnt = 0;
		char **toks = tokenize (db->docs[doc], &cnt);
		qsort (toks, cnt, sizeof (char *), cmp_str);
		for (i = 0; i < cnt; i++) {
			char *term;
			if (i > 0 && !strcmp (toks[i], toks[i - 1])) {
				continue;
			}
			if (n == cap) {
				char **nw;
				nw = realloc (all, (cap << 1) * sizeof (char *));
				if (!nw) {
					break;
				}
				all = nw;
				cap <<= 1;
			}
			term = strdup (toks[i]);
			if (!term) {
				break;
			}
			all[n++] = term;
		}
		tokens_free (toks, cnt);
	}
	qsort (all, n, sizeof (char *), cmp_str);
	db->terms = calloc (n + 1, sizeof (RVdbTerm));
	db->nterms = 0;
	if (!db->terms) {
		for (i = 0; i < n; i++) {
			free (all[i]);
		}
		free (all);
		return;
	}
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
		if (!weights || !terms) {
			free (weights);
			free (terms);
			tokens_free (toks, cnt);
			continue;
		}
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
	if (!qterms || !qweights) {
		free (qterms);
		free (qweights);
		tokens_free (toks, cnt);
		return NULL;
	}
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
		if (rs) {
			rs->capacity = k;
			rs->results = calloc (k, sizeof (RVdbResult));
		}
		if (!rs || !rs->results) {
			r_vdb_result_free (rs);
			free (scores);
			free (qterms);
			free (qweights);
			return NULL;
		}
		for (i = 0; i < db->ndocs; i++) {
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
