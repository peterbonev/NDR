#ifndef NDR_IOC_PROVENANCE_H
#define NDR_IOC_PROVENANCE_H
#include "ndr_ioc_l7.h"
/* Cold path only. Ledger must originate independently from the reconstruction
 * owner, not the candidate. A resolver returns a borrowed immutable frame
 * after validating its issued durable locator and capture identity. It must
 * establish packet payload bounds and session/direction independently. */
typedef struct {const uint8_t *frame;size_t frame_len;uint32_t payload_offset,payload_len;} nk_frame;
typedef int (*nk_read_frame)(void *,const nj_span *,uint64_t session,unsigned direction,nk_frame *);
typedef struct {uint64_t capture,event,session,utc_sec,bytes;unsigned direction;uint32_t count;const nj_span *spans;} nk_ledger;
typedef enum {NK_HTTP_CLEAR=1,NK_OBJECT_HASH=2,NK_DNS_QUERY=3,NK_TLS_CLIENT_HELLO=4} nk_profile;
/* HTTP profile: exactly one complete cleartext request header (no body), strict
 * origin-form HTTP/1.1. Object profile: bytes of complete selected object.
 * Trusted owner must attest the boundary, completeness and parser context. */
int nk_verify_bytes(const nj_object *,const nk_ledger *,nk_profile,nk_read_frame,void *);
/* Wrapper verifies actual bytes before appending metadata. Resolver called
 * synchronously; caller holds immutable references throughout both passes. */
int nk_append_verified(int fd,const nj_object *,const nk_ledger *,nk_profile,nk_read_frame,void *,nj_binding *);
/* Read-only I40J wire scanner. Integrity/framing only; never authority. A
 * visitor sees a borrowed locator; independent provenance recheck required. */
typedef enum {NK_SCAN_OK=0,NK_SCAN_TORN,NK_SCAN_CORRUPT,NK_SCAN_IO,NK_SCAN_STOP} nk_scan_status;
typedef int (*nk_visit)(void *,const nj_binding *);
nk_scan_status nk_scan(int fd,nk_visit,void *,uint64_t *verified_bytes,uint64_t *records);
#endif
