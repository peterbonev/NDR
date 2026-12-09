#ifndef NDR_IOC_L7_H
#define NDR_IOC_L7_H
#include "ndr_ioc.h"
/* Canonical keys are temporary worker-owned buffers; no plaintext export. */
int nj_domain(const uint8_t *s,size_t n,uint8_t out[HR_MAX_KEY],unsigned *len);
/* Strict origin-form HTTP, scheme supplied by verified parser context. Exact
 * case/port/path/query preserved as in I40C URL ingestion; no guessed scheme. */
int nj_http_url(unsigned https,const uint8_t *host,size_t hn,const uint8_t *target,size_t tn,uint8_t out[HR_MAX_KEY],unsigned *len);
/* Only a complete, validated visible ClientHello SNI. ECH => HOLD. */
int nj_tls_sni(const uint8_t *s,size_t n,int complete,int ech,uint8_t out[HR_MAX_KEY],unsigned *len);
#define NJ_MAX_SPANS 4096u
/* Hot callback input: only validated parser observations, no durable I/O. */
typedef struct {uint64_t capture,event,session,utc_sec;unsigned direction,type,len;const uint8_t *key;} nj_query;
typedef struct {ni_status status;uint64_t capture,event,session,utc_sec;unsigned direction,type,len;uint8_t key[HR_MAX_KEY];hr_hits hits;} nj_candidate;
int nj_lookup(ni_worker *w,const nj_query *q,nj_candidate *out,unsigned count);
/* One span per actually selected byte range. Same packet may contribute multiple
 * spans. Retransmitted bytes not selected by reassembly are NOT contributors. */
typedef struct {uint8_t slab[16];uint64_t offset;ni_ref packet;uint64_t stream_offset;uint32_t packet_offset,length;} nj_span;
typedef struct {uint64_t capture,event,session,utc_sec,bytes;uint32_t count;unsigned direction;const nj_span *spans;const nj_candidate *candidate;} nj_object;
/* Trusted resolver checks issued durable slab reference, capture/packet identity,
 * frame bounds, session/direction and chosen reconstruction provenance. It must
 * not infer provenance merely from the referenced frame's contents. The trusted
 * reconstruction owner must also establish candidate key derivation from this
 * object; this module does not independently reconstruct or hash payloads. */
typedef int (*nj_resolver)(void *ctx,const nj_object *obj,const nj_span *span);
int nj_verify_object(const nj_object *obj,nj_resolver resolve,void *ctx);
/* Cold append-only metadata file: single writer, externally identified file,
 * pre-existing durable directory entry, no mmap. File offset+digest is locator.
 * On append failure retire the writer; no truncation/reuse of uncertain suffix. */
typedef struct {uint64_t offset,bytes;uint8_t digest[32];} nj_binding;
int nj_append_binding(int fd,const nj_object *obj,nj_resolver resolve,void *ctx,nj_binding *out);
/* Verifies exact canonical record at issued offset against trusted digest and
 * current resolver, not a recovery scanner; no reading arbitrary offsets as proof. */
int nj_check_binding(int fd,const nj_binding *binding,const nj_object *obj,nj_resolver resolve,void *ctx);
#endif
