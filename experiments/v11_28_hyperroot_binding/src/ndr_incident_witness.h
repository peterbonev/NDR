/* V11.29R: offline, single-ingress-writer incident witness component.
 * Fixed preallocated records, append-only IDs, bounded cold reads, no locks.
 * Caller MUST derive capture_sha from the exact stable replay source before
 * starting ingress. This component does not hash files or authorize permits.
 */
#ifndef NDR_INCIDENT_WITNESS_H
#define NDR_INCIDENT_WITNESS_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

enum { HFX_W_EMPTY=0, HFX_W_OPEN=1, HFX_W_CLOSED=2 };
enum { HFX_W_QUIET=1, HFX_W_EOF=2 };
typedef struct {
    uint8_t ip_version,protocol,kind,ip[16];
    uint16_t port;
} HfxWitnessEndpoint;
typedef struct {
    atomic_uint state;
    uint32_t target_slot;
    uint8_t vector,close_reason;
    HfxWitnessEndpoint endpoint;
    uint64_t generation, epoch, first_ns;
    atomic_uint_fast64_t last_ns;
} HfxWitnessRecord;
typedef struct {
    atomic_uint_fast64_t *latest; /* target_slot * 3 + vector index */
    HfxWitnessRecord *records;
    uint32_t targets;
    size_t capacity, used; /* used is ingress-writer-owned */
    uint8_t capture_sha[32], nonce[16]; /* immutable after initialization */
    atomic_bool failed;
} HfxWitnessBank;
typedef struct {
    uint64_t id, generation, epoch, first_ns, last_ns;
    uint32_t target_slot;
    uint8_t vector, state, close_reason, capture_sha[32], nonce[16];
    HfxWitnessEndpoint endpoint;
} HfxWitnessSnapshot;

static inline bool hfx_w_nonzero(const uint8_t *p,size_t n){
    uint8_t v=0; for(size_t i=0;i<n;i++)v|=p[i]; return v!=0;
}
static inline unsigned hfx_w_vector(uint8_t v){return v==1?0u:v==2?1u:v==4?2u:3u;}
static inline bool hfx_w_init(HfxWitnessBank *b,uint32_t targets,size_t capacity,
                              const uint8_t sha[32],const uint8_t nonce[16]){
    if(!b||!targets||!capacity||!sha||!nonce||!hfx_w_nonzero(sha,32)||
       !hfx_w_nonzero(nonce,16)||capacity>SIZE_MAX/sizeof(HfxWitnessRecord)||
       (uint64_t)targets*3u>SIZE_MAX/sizeof(atomic_uint_fast64_t))return false;
    memset(b,0,sizeof *b);
    b->latest=calloc((size_t)targets*3u,sizeof *b->latest);
    b->records=calloc(capacity,sizeof *b->records);
    if(!b->latest||!b->records){free(b->latest);free(b->records);b->latest=NULL;b->records=NULL;return false;}
    b->targets=targets;b->capacity=capacity;memcpy(b->capture_sha,sha,32);memcpy(b->nonce,nonce,16);
    atomic_init(&b->failed,false);
    for(size_t i=0;i<(size_t)targets*3u;i++)atomic_init(&b->latest[i],0);
    for(size_t i=0;i<capacity;i++){
        atomic_init(&b->records[i].state,HFX_W_EMPTY);atomic_init(&b->records[i].last_ns,0);
    }
    if(!atomic_is_lock_free(&b->latest[0])||!atomic_is_lock_free(&b->records[0].state)||
       !atomic_is_lock_free(&b->records[0].last_ns)||!atomic_is_lock_free(&b->failed)){
        free(b->latest);free(b->records);b->latest=NULL;b->records=NULL;return false;
    }
    return true;
}
/* Only after all readers and the writer have stopped. */
static inline void hfx_w_destroy(HfxWitnessBank *b){
    if(b){free(b->latest);free(b->records);b->latest=NULL;b->records=NULL;}
}
static inline bool hfx_w_ready(const HfxWitnessBank *b){
    return b&&b->records&&b->latest&&!atomic_load_explicit(&b->failed,memory_order_seq_cst);
}
static inline bool hfx_w_fail(HfxWitnessBank *b){
    if(b&&b->records&&b->latest)atomic_store_explicit(&b->failed,true,memory_order_seq_cst);
    return false;
}
static inline bool hfx_w_key(const HfxWitnessBank *b,uint32_t slot,uint8_t vector,size_t *ix){
    unsigned v=hfx_w_vector(vector);
    if(!hfx_w_ready(b)||slot>=b->targets||v>=3)return false;
    *ix=(size_t)slot*3u+v;return true;
}
/* Single ingress writer only. A writer contract violation poisons the bank;
 * no subsequent claim can use an incomplete or ambiguous witness. */
static inline bool hfx_w_open_bound(HfxWitnessBank *b,uint32_t slot,uint8_t vector,
                              uint64_t gen,uint64_t epoch,uint64_t ns,const HfxWitnessEndpoint *endpoint,uint64_t *id){
    size_t ix;if(id)*id=0;
    if(!id||!hfx_w_key(b,slot,vector,&ix)||!gen||!epoch||!ns||ns==UINT64_MAX||
       b->used>=b->capacity)return hfx_w_fail(b);
    uint64_t prior=atomic_load_explicit(&b->latest[ix],memory_order_seq_cst);
    if(prior){
        HfxWitnessRecord *p=&b->records[prior-1u];
        if(atomic_load_explicit(&p->state,memory_order_seq_cst)!=HFX_W_CLOSED||
           ns<=atomic_load_explicit(&p->last_ns,memory_order_seq_cst)||gen<p->generation||
           (gen==p->generation?(p->epoch==UINT64_MAX||epoch!=p->epoch+1u):epoch!=1u))
            return hfx_w_fail(b);
    }else if(epoch!=1u)return hfx_w_fail(b);
    size_t n=b->used++;
    HfxWitnessRecord *r=&b->records[n];
    r->target_slot=slot;r->vector=vector;r->generation=gen;r->epoch=epoch;r->first_ns=ns;
    if(endpoint)r->endpoint=*endpoint;
    r->close_reason=0;
    atomic_store_explicit(&r->last_ns,ns,memory_order_seq_cst);
    atomic_store_explicit(&r->state,HFX_W_OPEN,memory_order_seq_cst);
    atomic_store_explicit(&b->latest[ix],(uint64_t)n+1u,memory_order_seq_cst);
    *id=(uint64_t)n+1u;return true;
}
static inline bool hfx_w_open(HfxWitnessBank *b,uint32_t slot,uint8_t vector,
                              uint64_t gen,uint64_t epoch,uint64_t ns,uint64_t *id){
    return hfx_w_open_bound(b,slot,vector,gen,epoch,ns,NULL,id);
}
static inline HfxWitnessRecord *hfx_w_writer_record(HfxWitnessBank *b,uint32_t slot,uint8_t vector,
                                                   uint64_t gen,uint64_t epoch){
    size_t ix;if(!hfx_w_key(b,slot,vector,&ix))return NULL;
    uint64_t id=atomic_load_explicit(&b->latest[ix],memory_order_seq_cst);
    if(!id)return NULL;
    HfxWitnessRecord *r=&b->records[id-1u];
    if(atomic_load_explicit(&r->state,memory_order_seq_cst)!=HFX_W_OPEN||
       r->generation!=gen||r->epoch!=epoch)return NULL;
    return r;
}
static inline bool hfx_w_observe(HfxWitnessBank *b,uint32_t slot,uint8_t vector,
                                 uint64_t gen,uint64_t epoch,uint64_t ns){
    HfxWitnessRecord *r=hfx_w_writer_record(b,slot,vector,gen,epoch);
    if(!r||!ns||ns==UINT64_MAX||ns<atomic_load_explicit(&r->last_ns,memory_order_seq_cst))
        return hfx_w_fail(b);
    atomic_store_explicit(&r->last_ns,ns,memory_order_seq_cst);return true;
}
static inline bool hfx_w_close_reason(HfxWitnessBank *b,uint32_t slot,uint8_t vector,
                               uint64_t gen,uint64_t epoch,uint8_t reason){
    HfxWitnessRecord *r=hfx_w_writer_record(b,slot,vector,gen,epoch);
    if(!r||(reason!=HFX_W_QUIET&&reason!=HFX_W_EOF))return hfx_w_fail(b);
    r->close_reason=reason;
    atomic_store_explicit(&r->state,HFX_W_CLOSED,memory_order_seq_cst);return true;
}
static inline bool hfx_w_close(HfxWitnessBank *b,uint32_t slot,uint8_t vector,
                               uint64_t gen,uint64_t epoch){
    return hfx_w_close_reason(b,slot,vector,gen,epoch,HFX_W_QUIET);
}
/* Reads are bounded. Immutable fields are read only after atomic publication;
 * no record is reused. An active snapshot must still be the latest OPEN record
 * at its final checks. Concurrent observations may advance last_ns afterward. */
static inline bool hfx_w_read(const HfxWitnessBank *b,uint64_t id,uint32_t slot,uint8_t vector,
    uint64_t gen,uint64_t epoch,const uint8_t sha[32],const uint8_t nonce[16],
    unsigned want,HfxWitnessSnapshot *out){
    if(!out)return false;
    memset(out,0,sizeof *out);size_t ix;
    if(!hfx_w_key(b,slot,vector,&ix)||!id||id>b->capacity||!sha||!nonce||
       memcmp(sha,b->capture_sha,32)||memcmp(nonce,b->nonce,16)||
       (want!=HFX_W_OPEN&&want!=HFX_W_CLOSED))return false;
    const HfxWitnessRecord *r=&b->records[id-1u];
    if(atomic_load_explicit(&r->state,memory_order_seq_cst)!=want)return false;
    if(r->target_slot!=slot||r->vector!=vector||r->generation!=gen||r->epoch!=epoch)return false;
    uint64_t last=atomic_load_explicit(&r->last_ns,memory_order_seq_cst);
    if(last<r->first_ns||atomic_load_explicit(&r->state,memory_order_seq_cst)!=want||
       (want==HFX_W_OPEN&&atomic_load_explicit(&b->latest[ix],memory_order_seq_cst)!=id)||
       !hfx_w_ready(b))return false;
    out->id=id;out->target_slot=slot;out->vector=vector;out->generation=gen;out->epoch=epoch;
    out->first_ns=r->first_ns;out->last_ns=last;out->state=(uint8_t)want;
    out->endpoint=r->endpoint;
    if(want==HFX_W_CLOSED)out->close_reason=r->close_reason;
    memcpy(out->capture_sha,sha,32);memcpy(out->nonce,nonce,16);return true;
}
static inline bool hfx_w_read_active(const HfxWitnessBank *b,uint32_t slot,uint8_t vector,
    uint64_t gen,uint64_t epoch,const uint8_t sha[32],const uint8_t nonce[16],HfxWitnessSnapshot *out){
    size_t ix;
    if(!hfx_w_key(b,slot,vector,&ix)){if(out)memset(out,0,sizeof *out);return false;}
    uint64_t id=atomic_load_explicit(&b->latest[ix],memory_order_seq_cst);
    return hfx_w_read(b,id,slot,vector,gen,epoch,sha,nonce,HFX_W_OPEN,out);
}
/* Reviewed half-open window must contain observed endpoints. This is not a
 * proof of continuous activity or attack truth; OPEN is prefix-only. */
static inline bool hfx_w_contains(const HfxWitnessSnapshot *s,uint64_t start,uint64_t end){
    return s&&s->id&&(s->state==HFX_W_OPEN||s->state==HFX_W_CLOSED)&&
           start<end&&s->first_ns<=s->last_ns&&start<=s->first_ns&&s->last_ns<end;
}
#endif
