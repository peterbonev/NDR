/* HF-X NDR V11.12: generation-pinned attack-target-first index + source observations.
 * Fixed slabs; C11 atomics; no locks, queues, malloc, DB, or scheduler in hot path.
 * IMPORTANT: candidate is never proof; no source is ever labeled an attacker here.
 */
#ifndef NDR_ATTACK_INDEX_H
#define NDR_ATTACK_INDEX_H
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <inttypes.h>
#include <stdio.h>
#include <sys/random.h>

#define HFX_TARGET_CAP 16384u
#define HFX_SOURCE_CAP 16384u
#define HFX_TARGET_WAYS 8u
#define HFX_TARGET_TTL_NS UINT64_C(617000000000)
#define HFX_SOURCE_WAYS 8u
#define HFX_SOURCE_TTL_NS UINT64_C(60000000000)
#define HFX_AT_EMPTY 0u
#define HFX_AT_BUSY 1u
#define HFX_AT_READY 2u
#define HFX_AT_PIN 4u
#define HFX_KIND_SERVICE 1u
#define HFX_KIND_REFLECTION 2u
#define HFX_KIND_PROTOCOL 3u
#define HFX_EVID_G01 1u
#define HFX_EVID_G02 2u
#define HFX_EVID_G04 4u

typedef struct {
    uint8_t ip_version,protocol,kind,ip[16];
    uint16_t port;
    HfxVlanDomain domain;
} HfxTargetKey;
typedef struct {
    atomic_uint control; /* 0 empty, 1 busy, 2 ready, 2+4*n pinned ready */
    HfxTargetKey key; /* immutable only while slot is pinned/ready */
    uint64_t generation; /* increment on every (re)admission; never wraps */
    atomic_uint_fast64_t observed_packets,observed_wire_bytes, candidate_checks,candidate_openings;
    atomic_uint active_vectors; /* evidence candidates only; not verified attacks */
    atomic_uint_fast64_t last_observed_ns;
    /* Per-vector incident epochs: monotonically increment on each new alarm. */
    atomic_uint_fast64_t incident_epoch[3], proven_epoch[3];
    /* AUTHORITATIVE vector lifecycle: (epoch << 1) | active. Atomic as one word. */
    atomic_uint_fast64_t episode_state[3];
} HfxTarget;
typedef struct {
    uint32_t target_slot;
    uint64_t target_generation; /* rejects stale source history on slot reuse */
    uint8_t ip_version,protocol,ip[16];
    uint16_t source_port;
} HfxSourceKey;
typedef struct {
    atomic_uint control; /* atomic all-in-one state + pins prevents ABA/key races */
    HfxSourceKey key;
    atomic_uint_fast64_t first_ns,last_ns,packets,wire_bytes;
} HfxSource;
typedef struct {
    const char *name;
    uint8_t vector;
    bool qualified; /* none currently independently validated */
} HfxPatternRoot;
static const HfxPatternRoot HFX_PATTERN_ROOTS[]={
    {"G01_HEADER_VOLUME_DIVERSITY",HFX_EVID_G01,false},
    {"G02_SYN_DOMINANCE",HFX_EVID_G02,false},
    {"G04_RESPONSE_CHANNEL",HFX_EVID_G04,false}
};
typedef struct {
    HfxTarget *targets;
    HfxSource *sources;
    uint8_t run_nonce[16]; /* Linux kernel CSPRNG; fresh per process */
    atomic_uint_fast64_t proof_accepted, proof_rejected;
    atomic_uint_fast64_t target_hits,target_creates,target_recycles,target_misses,target_busy,target_recycle_blocked;
    atomic_uint_fast64_t source_hits,source_creates,source_recycles,source_misses,source_busy;
    atomic_uint_fast64_t candidate_checks,candidate_openings,source_observations;
    atomic_uint_fast64_t pattern_probes[3];
} HfxAttackIndex;

static uint64_t hfx_ai_mix(uint64_t h,const uint8_t *b,size_t n){
    for(size_t i=0;i<n;i++){h^=b[i];h*=UINT64_C(1099511628211);}return h;
}
static uint64_t hfx_ai_target_hash(const HfxTargetKey *k){
    uint8_t fields[5]={k->ip_version,k->protocol,k->kind,(uint8_t)(k->port>>8),(uint8_t)k->port};
    return hfx_vlan_mix(hfx_ai_mix(hfx_ai_mix(UINT64_C(14695981039346656037),fields,sizeof fields),k->ip,16),&k->domain);
}
static bool hfx_ai_target_equal(const HfxTargetKey *a,const HfxTargetKey *b){
    return a->ip_version==b->ip_version&&a->protocol==b->protocol&&a->kind==b->kind&&
        a->port==b->port&&memcmp(a->ip,b->ip,16)==0&&hfx_vlan_equal(&a->domain,&b->domain);
}
static bool hfx_ai_response_service(uint16_t port){
    switch(port){case 53:case 123:case 161:case 1900:case 389:case 11211:case 19:case 3702:case 10001:case 80:return true;
    default:return false;}
}
static bool hfx_ai_target_key(const PacketRecord *p,HfxTargetKey *key){
    if(p->ip_version!=4&&p->ip_version!=6)return false;
    memset(key,0,sizeof *key);key->ip_version=p->ip_version;key->protocol=p->protocol;key->domain=p->vlan_domain;
    memcpy(key->ip,p->dst,16);
    if(p->have_ports&&hfx_ai_response_service(p->sport)){
        key->kind=HFX_KIND_REFLECTION;key->port=p->sport;
    }else if(p->have_ports){
        key->kind=HFX_KIND_SERVICE;key->port=p->dport;
    }else{key->kind=HFX_KIND_PROTOCOL;key->port=0;}
    return true;
}
static bool hfx_ai_init(HfxAttackIndex *a){
    a->targets=calloc(HFX_TARGET_CAP,sizeof *a->targets);
    a->sources=calloc(HFX_SOURCE_CAP,sizeof *a->sources);
    if(!a->targets||!a->sources){free(a->targets);free(a->sources);a->targets=NULL;a->sources=NULL;return false;}
    /* Fail closed if no cryptographically random run identity is available. */
    size_t off=0;
    while(off<sizeof a->run_nonce){
        ssize_t got=getrandom(a->run_nonce+off,sizeof a->run_nonce-off,0);
        if(got<=0){free(a->targets);free(a->sources);a->targets=NULL;a->sources=NULL;return false;}
        off+=(size_t)got;
    }
    return true;
}
static void hfx_ai_destroy(HfxAttackIndex *a){free(a->targets);free(a->sources);a->targets=NULL;a->sources=NULL;}
/* Target readers pin control in the same atomic word as writer ownership.
 * This is a fixed 8-way set: unlike open-addressing deletion, recycling a
 * key cannot break an unrelated lookup chain. Every returned target is PINNED
 * and MUST be released by hfx_ai_target_unpin(). No target ref escapes.
 * Memory is bounded and contention/saturation are explicitly reported. */
static bool hfx_ai_target_pin(HfxTarget *t){
    unsigned ctl=atomic_load_explicit(&t->control,memory_order_acquire);
    while((ctl&3u)==HFX_AT_READY && ctl<=UINT32_MAX-HFX_AT_PIN){
        if(atomic_compare_exchange_weak_explicit(&t->control,&ctl,ctl+HFX_AT_PIN,
                memory_order_acq_rel,memory_order_acquire))return true;
    }
    return false;
}
static void hfx_ai_target_unpin(HfxTarget *t){
    atomic_fetch_sub_explicit(&t->control,HFX_AT_PIN,memory_order_release);
}
static HfxTarget *hfx_ai_target_find_at(HfxAttackIndex *a,const HfxTargetKey *key,bool create,uint64_t now_ns){
    if(!a||!a->targets)return NULL;
    const uint32_t first=(uint32_t)(hfx_ai_target_hash(key)%(HFX_TARGET_CAP/HFX_TARGET_WAYS))*HFX_TARGET_WAYS;
    /* Before creating, search ALL ways, and abort on a transient BUSY way.
     * This conservative rule prevents duplicate identity admission. */
    for(unsigned w=0;w<HFX_TARGET_WAYS;w++){
        HfxTarget *t=&a->targets[first+w];
        unsigned ctl=atomic_load_explicit(&t->control,memory_order_acquire);
        if(ctl==HFX_AT_BUSY){
            atomic_fetch_add_explicit(&a->target_busy,1,memory_order_relaxed);return NULL;
        }
        if((ctl&3u)!=HFX_AT_READY)continue;
        if(!hfx_ai_target_pin(t)){
            atomic_fetch_add_explicit(&a->target_busy,1,memory_order_relaxed);return NULL;
        }
        if(hfx_ai_target_equal(&t->key,key)){
            atomic_fetch_add_explicit(&a->target_hits,1,memory_order_relaxed);
            return t; /* pinned */
        }
        hfx_ai_target_unpin(t);
    }
    if(!create)return NULL;
    /* Fill empty way first; then use an inactive, unpinned expired one.
     * Never evict active candidates, or entries still within 617 seconds. */
    for(unsigned pass=0;pass<2;pass++)for(unsigned w=0;w<HFX_TARGET_WAYS;w++){
        HfxTarget *t=&a->targets[first+w];
        unsigned ctl=atomic_load_explicit(&t->control,memory_order_acquire);
        if(ctl==HFX_AT_BUSY){
            atomic_fetch_add_explicit(&a->target_busy,1,memory_order_relaxed);
            return NULL;
        }
        /* A competing publisher may have installed the SAME key after the
         * first scan; never admit a duplicate in another way. */
        if((ctl&3u)==HFX_AT_READY){
            if(!hfx_ai_target_pin(t)){
                atomic_fetch_add_explicit(&a->target_busy,1,memory_order_relaxed);
                return NULL;
            }
            if(hfx_ai_target_equal(&t->key,key)){
                atomic_fetch_add_explicit(&a->target_hits,1,memory_order_relaxed);
                return t;
            }
            hfx_ai_target_unpin(t);
            /* The control may change after the pin is released. The CAS below
             * must win before reading any non-atomic generation data. */
        }
        if(pass==0){if(ctl!=HFX_AT_EMPTY)continue;}
        else{
            if(ctl!=HFX_AT_READY || !now_ns)continue;
            if(atomic_load_explicit(&t->active_vectors,memory_order_acquire)!=0)continue;
            if((atomic_load(&t->episode_state[0])&1u)||
               (atomic_load(&t->episode_state[1])&1u)||
               (atomic_load(&t->episode_state[2])&1u))continue;
            uint64_t last=atomic_load_explicit(&t->last_observed_ns,memory_order_acquire);
            if(now_ns<=last || now_ns-last<=HFX_TARGET_TTL_NS)continue;
        }
        unsigned exp=ctl;
        if(!atomic_compare_exchange_strong_explicit(&t->control,&exp,HFX_AT_BUSY,
                memory_order_acq_rel,memory_order_acquire)){
            atomic_fetch_add_explicit(&a->target_busy,1,memory_order_relaxed);
            return NULL;
        }
        /* Only the BUSY owner may read generation, preventing races with
         * another recycler. Exhaustion stops reuse rather than wrapping. */
        if(t->generation==UINT64_MAX){
            atomic_store_explicit(&t->control,ctl,memory_order_release);
            atomic_fetch_add_explicit(&a->target_recycle_blocked,1,memory_order_relaxed);
            continue;
        }
        uint64_t generation=t->generation+1u;
        t->key=*key;
        t->generation=generation;
        atomic_store_explicit(&t->observed_packets,0,memory_order_relaxed);
        atomic_store_explicit(&t->observed_wire_bytes,0,memory_order_relaxed);
        atomic_store_explicit(&t->candidate_checks,0,memory_order_relaxed);
        atomic_store_explicit(&t->candidate_openings,0,memory_order_relaxed);
        atomic_store_explicit(&t->active_vectors,0,memory_order_relaxed);
        for(unsigned v=0;v<3;v++){
            atomic_store_explicit(&t->incident_epoch[v],0,memory_order_relaxed);
            atomic_store_explicit(&t->proven_epoch[v],0,memory_order_relaxed);
            atomic_store_explicit(&t->episode_state[v],0,memory_order_relaxed);
        }
        atomic_store_explicit(&t->last_observed_ns,now_ns,memory_order_relaxed);
        /* Publish already pinned. The writer owns it until unpin(). */
        atomic_store_explicit(&t->control,HFX_AT_READY+HFX_AT_PIN,memory_order_release);
        atomic_fetch_add_explicit(pass==0?&a->target_creates:&a->target_recycles,1,memory_order_relaxed);
        return t;
    }
    atomic_fetch_add_explicit(&a->target_misses,1,memory_order_relaxed);
    return NULL;
}
/* Compatibility for explicit unit calls without expiry; returns a PINNED ptr. */
static HfxTarget *hfx_ai_target_find(HfxAttackIndex *a,const HfxTargetKey *key,bool create){
    return hfx_ai_target_find_at(a,key,create,0);
}
static uint64_t hfx_ai_source_hash(const HfxSourceKey *k){
    uint8_t v[16]={ (uint8_t)(k->target_slot>>24),(uint8_t)(k->target_slot>>16),
        (uint8_t)(k->target_slot>>8),(uint8_t)k->target_slot,k->ip_version,k->protocol,
        (uint8_t)(k->source_port>>8),(uint8_t)k->source_port};
    for(unsigned i=0;i<8;i++)v[8+i]=(uint8_t)(k->target_generation>>(56u-8u*i));
    return hfx_ai_mix(hfx_ai_mix(UINT64_C(14695981039346656037),v,sizeof v),k->ip,16);
}
static bool hfx_ai_source_equal(const HfxSourceKey *a,const HfxSourceKey *b){
    return a->target_slot==b->target_slot&&a->target_generation==b->target_generation&&
        a->ip_version==b->ip_version&&
        a->protocol==b->protocol&&a->source_port==b->source_port&&memcmp(a->ip,b->ip,16)==0;
}
static void hfx_ai_atomic_max(atomic_uint_fast64_t *a,uint64_t val){
    uint64_t old=atomic_load_explicit(a,memory_order_relaxed);
    while(val>old&&!atomic_compare_exchange_weak_explicit(a,&old,val,memory_order_relaxed,memory_order_relaxed)){}
}
/* Reader/owner pin uses the SAME atomic word as READY; a recycler can only
 * change READY(2) -> BUSY(1) when there are exactly zero pins. */
static bool hfx_ai_pin(HfxSource *s){
    unsigned ctl=atomic_load_explicit(&s->control,memory_order_acquire);
    while(ctl>=HFX_AT_READY && (ctl&3u)==HFX_AT_READY && ctl<UINT32_MAX-HFX_AT_PIN){
        if(atomic_compare_exchange_weak_explicit(&s->control,&ctl,ctl+HFX_AT_PIN,memory_order_acq_rel,memory_order_acquire))return true;
    }
    return false;
}
static void hfx_ai_unpin(HfxSource *s){atomic_fetch_sub_explicit(&s->control,HFX_AT_PIN,memory_order_release);}
/* Fixed eight-way set associativity avoids searching 16k source slots on every
 * candidate, with bounded evictions based on 60-second inactivity only. */
static void hfx_ai_source_observe(HfxAttackIndex *a,HfxTarget *target,const PacketRecord *p,uint64_t ns){
    if(!a||!a->sources||!target||!ns)return;
    HfxSourceKey k={0};k.target_slot=(uint32_t)(target-a->targets);
    k.target_generation=target->generation;
    k.ip_version=p->ip_version;k.protocol=p->protocol;k.source_port=p->have_ports?p->sport:0;
    memcpy(k.ip,p->src,16);
    unsigned start=(unsigned)(hfx_ai_source_hash(&k)%(HFX_SOURCE_CAP/HFX_SOURCE_WAYS))*HFX_SOURCE_WAYS;
    /* Existing key lookup always wins over a blank/recyclable candidate. */
    for(unsigned way=0;way<HFX_SOURCE_WAYS;way++){
        HfxSource *s=&a->sources[start+way];
        unsigned observed=atomic_load_explicit(&s->control,memory_order_acquire);
        if(observed==HFX_AT_BUSY){
            atomic_fetch_add_explicit(&a->source_busy,1,memory_order_relaxed);return;
        }
        if(!hfx_ai_pin(s))continue;
        bool match=hfx_ai_source_equal(&s->key,&k);
        if(match){
            atomic_fetch_add_explicit(&s->packets,1,memory_order_relaxed);
            atomic_fetch_add_explicit(&s->wire_bytes,p->wire_bytes,memory_order_relaxed);
            hfx_ai_atomic_max(&s->last_ns,ns);
            atomic_fetch_add_explicit(&a->source_hits,1,memory_order_relaxed);
            hfx_ai_unpin(s);return;
        }
        hfx_ai_unpin(s);
    }
    for(unsigned way=0;way<HFX_SOURCE_WAYS;way++){
        HfxSource *s=&a->sources[start+way];
        unsigned ctl=atomic_load_explicit(&s->control,memory_order_acquire);
        if(ctl==HFX_AT_BUSY){
            atomic_fetch_add_explicit(&a->source_busy,1,memory_order_relaxed);return;
        }
        /* Recheck the key after the first scan. Without this, another
         * publisher may create the same source between the scan and CAS. */
        if((ctl&3u)==HFX_AT_READY){
            if(!hfx_ai_pin(s)){
                atomic_fetch_add_explicit(&a->source_busy,1,memory_order_relaxed);return;
            }
            if(hfx_ai_source_equal(&s->key,&k)){
                atomic_fetch_add_explicit(&s->packets,1,memory_order_relaxed);
                atomic_fetch_add_explicit(&s->wire_bytes,p->wire_bytes,memory_order_relaxed);
                hfx_ai_atomic_max(&s->last_ns,ns);
                atomic_fetch_add_explicit(&a->source_hits,1,memory_order_relaxed);
                hfx_ai_unpin(s);return;
            }
            hfx_ai_unpin(s);
        }
        if(ctl!=HFX_AT_EMPTY&&ctl!=HFX_AT_READY)continue;
        if(ctl==HFX_AT_READY){
            uint64_t last=atomic_load_explicit(&s->last_ns,memory_order_acquire);
            if(ns<=last||ns-last<=HFX_SOURCE_TTL_NS)continue;
        }
        unsigned expected=ctl;
        if(!atomic_compare_exchange_strong_explicit(&s->control,&expected,HFX_AT_BUSY,memory_order_acq_rel,memory_order_relaxed)){
            atomic_fetch_add_explicit(&a->source_busy,1,memory_order_relaxed);return;
        }
        /* While control is BUSY, no reader pins or writes can exist. */
        s->key=k;
        atomic_store_explicit(&s->first_ns,ns,memory_order_relaxed);
        atomic_store_explicit(&s->last_ns,ns,memory_order_relaxed);
        atomic_store_explicit(&s->packets,1,memory_order_relaxed);
        atomic_store_explicit(&s->wire_bytes,p->wire_bytes,memory_order_relaxed);
        atomic_store_explicit(&s->control,HFX_AT_READY,memory_order_release);
        atomic_fetch_add_explicit(ctl==HFX_AT_EMPTY?&a->source_creates:&a->source_recycles,1,memory_order_relaxed);
        return;
    }
    atomic_fetch_add_explicit(&a->source_misses,1,memory_order_relaxed);
}
static void hfx_ai_candidate_probe(HfxAttackIndex *a,const PacketRecord *p,uint8_t vector,uint64_t event_ns){
    if(!a||!a->targets)return;
    HfxTargetKey key;if(!hfx_ai_target_key(p,&key))return;
    HfxTarget *t=hfx_ai_target_find_at(a,&key,true,event_ns);
    if(!t)return;
    atomic_fetch_add_explicit(&t->candidate_checks,1,memory_order_relaxed);
    atomic_fetch_add_explicit(&a->candidate_checks,1,memory_order_relaxed);
    hfx_ai_atomic_max(&t->last_observed_ns,event_ns);
    unsigned id=vector==HFX_EVID_G01?0u:vector==HFX_EVID_G02?1u:2u;
    if(id<3)atomic_fetch_add_explicit(&a->pattern_probes[id],1,memory_order_relaxed);
    /* This lookup supplies context only. Source-history membership does NOT
     * modify candidate approval or assign malicious attribution. */
    hfx_ai_target_unpin(t);
}
static void hfx_ai_after_monitor(HfxAttackIndex *a,const PacketRecord *p,uint8_t vector,
                                  bool active,uint64_t event_ns){
    if(!a||!a->targets||!active)return;
    HfxTargetKey key;if(!hfx_ai_target_key(p,&key))return;
    HfxTarget *t=hfx_ai_target_find_at(a,&key,true,event_ns);
    if(!t)return;
    unsigned vecid=vector==HFX_EVID_G01?0u:vector==HFX_EVID_G02?1u:
                   vector==HFX_EVID_G04?2u:3u;
    bool first=false;
    if(vecid<3){
        uint64_t oldstate=atomic_load_explicit(&t->episode_state[vecid],memory_order_acquire);
        while(!(oldstate&1u) && (oldstate>>1)<(UINT64_MAX>>1)-1){
            uint64_t newer=(((oldstate>>1)+1u)<<1)|1u;
            if(atomic_compare_exchange_weak_explicit(&t->episode_state[vecid],
                &oldstate,newer,memory_order_acq_rel,memory_order_acquire)){
                first=true;
                hfx_ai_atomic_max(&t->incident_epoch[vecid],newer>>1);
                break;
            }
        }
    }
    atomic_fetch_or_explicit(&t->active_vectors,vector,memory_order_release);
    if(first){
        atomic_fetch_add_explicit(&t->candidate_openings,1,memory_order_relaxed);
        atomic_fetch_add_explicit(&a->candidate_openings,1,memory_order_relaxed);
    }
    hfx_ai_atomic_max(&t->last_observed_ns,event_ns);
    atomic_fetch_add_explicit(&t->observed_packets,1,memory_order_relaxed);
    atomic_fetch_add_explicit(&t->observed_wire_bytes,p->wire_bytes,memory_order_relaxed);
    atomic_fetch_add_explicit(&a->source_observations,1,memory_order_relaxed);
    hfx_ai_source_observe(a,t,p,event_ns);
    hfx_ai_target_unpin(t);
}
/* Mode synchronization on recovery; no source list defines target status. */
static void hfx_ai_target_recovered(HfxAttackIndex *a,const PacketRecord *p,uint8_t vector){
    if(!a||!a->targets)return;
    HfxTargetKey key;if(!hfx_ai_target_key(p,&key))return;
    HfxTarget *t=hfx_ai_target_find(a,&key,false);
    if(t){
        unsigned v=vector==HFX_EVID_G01?0u:vector==HFX_EVID_G02?1u:
                   vector==HFX_EVID_G04?2u:3u;
        if(v<3){
            uint64_t state=atomic_load_explicit(&t->episode_state[v],memory_order_acquire);
            while(state&1u){
                if(atomic_compare_exchange_weak_explicit(&t->episode_state[v],
                    &state,state&~UINT64_C(1),memory_order_acq_rel,memory_order_acquire))break;
            }
        }
        atomic_fetch_and_explicit(&t->active_vectors,~(unsigned)vector,memory_order_release);
        hfx_ai_target_unpin(t);
    }
}
static void hfx_ai_report(const HfxAttackIndex *a){
    if(!a->targets){printf("\"attack_index\":{\"enabled\":false,\"proven_attacker_count\":0},");return;}
    uint64_t allocated_targets=0,active_targets=0,allocated_sources=0;
    for(unsigned i=0;i<HFX_TARGET_CAP;i++){
        if((atomic_load_explicit(&a->targets[i].control,memory_order_acquire)&3u)==HFX_AT_READY){
            allocated_targets++;if(atomic_load(&a->targets[i].active_vectors))active_targets++;
        }
    }
    for(unsigned i=0;i<HFX_SOURCE_CAP;i++){
        if(atomic_load_explicit(&a->sources[i].control,memory_order_acquire)==HFX_AT_READY)allocated_sources++;
    }
    printf("\"attack_index\":{\"enabled\":true,\"primary_key\":\"l2_namespace+ordered_tpid_vid+protected_dst_ip+protocol+service_or_reflection_port\","
           "\"source_role\":\"temporary_observation_not_proof\",\"proven_attacker_count\":0,"
           "\"pattern_qualified_count\":0,\"target_capacity\":%u,\"target_allocated\":%" PRIu64 ","
           "\"target_active_candidates\":%" PRIu64 ",\"target_creates\":%" PRIu64 ","
           "\"target_recycles\":%" PRIu64 ",\"target_recycle_blocked\":%" PRIu64 ",\"target_lookup_hits\":%" PRIu64 ",\"target_overflows\":%" PRIu64 ","
           "\"target_busy\":%" PRIu64 ",\"candidate_checks\":%" PRIu64 ","
           "\"candidate_openings\":%" PRIu64 ",\"source_capacity\":%u,\"source_allocated\":%" PRIu64 ","
           "\"source_observations\":%" PRIu64 ",\"source_lookup_hits\":%" PRIu64 ","
           "\"source_creates\":%" PRIu64 ",\"source_recycles\":%" PRIu64 ","
           "\"source_misses\":%" PRIu64 ",\"source_busy\":%" PRIu64 ","
           "\"pattern_checks\":{\"g01\":%" PRIu64 ",\"g02\":%" PRIu64 ",\"g04\":%" PRIu64 "}},",
           HFX_TARGET_CAP,allocated_targets,active_targets,atomic_load(&a->target_creates),
           atomic_load(&a->target_recycles),atomic_load(&a->target_recycle_blocked),atomic_load(&a->target_hits),atomic_load(&a->target_misses),atomic_load(&a->target_busy),
           atomic_load(&a->candidate_checks),atomic_load(&a->candidate_openings),
           HFX_SOURCE_CAP,allocated_sources,atomic_load(&a->source_observations),
           atomic_load(&a->source_hits),atomic_load(&a->source_creates),atomic_load(&a->source_recycles),
           atomic_load(&a->source_misses),atomic_load(&a->source_busy),
           atomic_load(&a->pattern_probes[0]),atomic_load(&a->pattern_probes[1]),atomic_load(&a->pattern_probes[2]));
}
#endif
