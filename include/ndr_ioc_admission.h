#ifndef NDR_IOC_ADMISSION_H
#define NDR_IOC_ADMISSION_H
#include "ndr_ioc_retention_gate.h"
#include "ndr_ioc_catalog.h"
#include <stdatomic.h>
/* Exact directed scope admission. Preallocated immutable node arena, index 0
 * null. One atomic head per way. Logical deletion publishes a tombstone;
 * deletion twin reserved at creation, no node reuse, no reader registration, no mutex, no state machine.
 * Multiwriter CAS; finite capacity, contention returns HOLD, no reclamation
 * until external quiescence. Run/authority issuer identity is fixed at init. */
#define NQ_WAYS 8u
#define NQ_TRIES 32u
typedef struct {
 nj_verified_permit permit;
 uint64_t id,serial,target_generation,episode;
 uint8_t run[16];
} nq_proof;
/* Trusted independent native resolver; must validate the exact source flow,
 * target generation, episode, revocation and issuer/run, NOT just a target
 * alarm, IOC result or historical evidence. Thread-safe if used concurrently. */
typedef bool (*nq_resolve)(void *,uint64_t,nq_proof *);
typedef struct {nq_proof proof;uint32_t prev;bool deleted;} nq_node;
typedef struct {atomic_uint head[NQ_WAYS];} nq_bucket;
typedef struct {nq_bucket *b;unsigned buckets;nq_node *nodes;unsigned capacity;atomic_uint used;uint8_t run[16];} nq_root;
typedef enum {NQ_OK,NQ_MISS,NQ_HOLD,NQ_STALE,NQ_FULL,NQ_DENIED} nq_status;
bool nq_init(nq_root *,nq_bucket *,unsigned,nq_node *,unsigned,const uint8_t[16]);
/* expected is the exact current revision (0 only for new scope). New serial
 * must exceed previous serial, including after deletion. Active replacement
 * is forbidden: delete the exact live revision before creating again. Caller supplies trusted
 * current UTC ns; returned revision is an immutable node index, not a permit. */
nq_status nq_create(nq_root *,const nj_flow_scope *,uint32_t,uint64_t,uint64_t,nq_resolve,void *,uint32_t *);
nq_status nq_delete(nq_root *,const nj_flow_scope *,uint32_t,uint32_t *);
nq_status nq_lookup(const nq_root *,const nj_flow_scope *,uint64_t,nq_resolve,void *,uint32_t *);
/* Cold catalog authorization. Realm must come from trusted capture catalog;
 * now is trusted decision UTC, packet time is original receipt UTC. Both must
 * lie in permit interval. Restrict to full Ethernet IPv4/IPv6 TCP/UDP, no
 * fragments/extensions, validated checksums, exact tags. No I/O inside gate.
 * Caller serializes native revocation and export if stronger than point-in-time
 * authorization is required; a decision is not a permanent export permit. */
typedef bool (*nq_realm)(void *,const ni_ref *,uint64_t *);
typedef struct {const nq_root *root;uint64_t now;nq_resolve resolve;void *authority;nq_realm realm;void *catalog;} nq_export_context;
bool nq_packet_scope(const ni_ref *,const HfxPsRecord *,const uint8_t *,uint64_t,nj_flow_scope *);
bool nq_export_allowed(void *,const ni_ref *,const HfxPsRecord *,const uint8_t *);
#endif
