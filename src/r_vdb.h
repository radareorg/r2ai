#ifndef R_VDB_H
#define R_VDB_H 1

/* A term of the vocabulary with its document frequency and postings */
typedef struct {
	char *term;
	void *postings; // Posting array, private
	int count; // number of postings
	int capacity;
	int df; // number of documents containing it
} RVdbTerm;

/* Local document index with exact TF-IDF cosine ranking */
typedef struct {
	char **docs; // unique documents, insertion order
	int ndocs;
	int doccap;
	RVdbTerm *terms; // vocabulary sorted by term
	int nterms;
	bool dirty; // index must be built before querying
} RVdb;

/* A single ranked document. dist_sq is squared euclidean over unit vectors */
typedef struct {
	const char *text;
	float dist_sq;
} RVdbResult;

typedef struct {
	RVdbResult *results;
	int capacity;
	int size;
} RVdbResultSet;

RVdb *r_vdb_new (void);
void r_vdb_insert (RVdb *db, const char *text); // add_document
RVdbResultSet *r_vdb_query (RVdb *db, const char *text, int k);
void r_vdb_free (RVdb *db);
void r_vdb_result_free (RVdbResultSet *rs);

#endif
