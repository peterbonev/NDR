#ifndef HFX_IOC_ROOT_H
#define HFX_IOC_ROOT_H
#include <stddef.h>
#include <stdint.h>
/* Standalone reference adapter, NOT the native HyperROOT ABI. One writer;
 * readers may run concurrently. Close only after external quiescence. */
#define HR_TYPES 7u
#define HR_SOURCES 8u
#define HR_READERS 64u
#define HR_MAX_KEY 512u
typedef struct hr_store hr_store;
typedef struct { uint64_t generation; unsigned n; uint64_t offsets[HR_SOURCES]; } hr_hits;
/* create=1 requires a new file, create=0 replays an existing journal.
 * capacities must match its boot record; zero disables a typed root. */
hr_store *hr_open(const char *path,int create,size_t arena_bytes,const uint32_t caps[HR_TYPES]);
/* Cold read-only replay of a trusted, quiescent journal up to an exact
 * committed generation. Later suffix is not validated; never live authority. */
hr_store *hr_open_history(const char *path,size_t arena_bytes,const uint32_t caps[HR_TYPES],uint64_t generation);
void hr_close(hr_store *s);
int hr_is_history(const hr_store *s);
/* Immutable replayed prefix; borrowed until history store is closed. Cold only. */
int hr_history_prefix(const hr_store *s,const uint8_t **data,size_t *size,uint64_t *generation);
int hr_readonly(const hr_store *s);
int hr_lockfree(const hr_store *s);
int hr_begin(hr_store *s);
/* source 1..8; revision strictly increasing per (type,key,source), exact
 * repeated revision is a no-op; active=0 is an explicit tombstone. */
int hr_add(hr_store *s,unsigned type,const void *key,unsigned len,unsigned source,
           uint64_t revision,uint64_t from,uint64_t until,int active,const uint8_t digest[32]);
int hr_end(hr_store *s,int commit);
/* -1 invalid, 0 miss, 1 candidate; offsets point to persistent observation records. */
int hr_lookup(hr_store *s,unsigned type,const void *key,unsigned len,uint64_t now,hr_hits *out);
/* Register once per packet worker. Each slot is exclusively owned by its caller.
 * Release only after its lookup returns. No concurrent reuse or release. */
int hr_reader_acquire(hr_store *s);
void hr_reader_release(hr_store *s,unsigned id);
int hr_lookup_reader(hr_store *s,unsigned id,unsigned type,const void *key,unsigned len,uint64_t now,hr_hits *out);
/* One generation per bounded batch; caller owns registered slot and keys.
 * Return 1 completed, 0 invalid arguments or pin failure. Per-item -1 invalid,
 * 0 miss, 1 candidate. Inputs and outputs must not alias. */
#define HR_BATCH_MAX 64u
typedef struct { unsigned type; const void *key; unsigned len; uint64_t now; } hr_query;
typedef struct { int result; hr_hits hits; } hr_batch_hit;
int hr_lookup_batch(hr_store *s,unsigned id,const hr_query *q,hr_batch_hit *out,unsigned count);
/* Writer-only opportunistic reclamation, no global reader quiescence needed. */
void hr_reclaim_quiescent(hr_store *s);
uint64_t hr_bytes(const hr_store *s);
/* Writer-only diagnostic. No caller may concurrently begin/end/reclaim. */
int hr_page_stats(const hr_store *s,uint32_t *allocated,uint32_t *reusable);
int hr_page_classes(const hr_store *s,uint32_t high[4],uint32_t unused[4],uint64_t *reserved);
#endif
