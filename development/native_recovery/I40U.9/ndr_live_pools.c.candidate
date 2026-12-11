/* HF-X NDR V11.9 reference: time-indexed sparse slab pool, no FIFO queues.
 * Data plane only: raw AF_PACKET sniffing OR offline PCAP input, never replay.
 * Concurrent ingress, per-shard time sorting, per-shard analysis, two watermarks.
 * This is a reference prototype, NOT a qualified production fast-path detector.
 */
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <stdatomic.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <inttypes.h>
#include <limits.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include <fcntl.h>
#include "ndr_vlan.h"
#include "ndr_sort_key.h"
#include "ndr_vlan_report.h"
#include "ndr_vlan_run_gate.h"
#include "ndr_ingress_abi.h"
#include "ndr_tcp_http.h"
#include "ndr_pcapng_checked.h"
#include <arpa/inet.h>
#ifdef __linux__
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <linux/sockios.h>
#endif

#ifdef HFX_CONTROL_ENABLED
#error Legacy proof ABI does not bind VLAN domains; do not build this VLAN variant with legacy control
#endif
#define MAX_CAPTURES 8u
#define MAX_SHARDS 4u
#define TRACKS 2u
#define MAX_BATCH 1024u
#define TIME_BUCKETS 64u
#define TIME_BUSY UINT64_MAX
#define SECOND_NS UINT64_C(1000000000)
#define MAX_FRAME 16777216u
#define PREFIX 256u
#define ID_SAMPLE 3u
#define EOF_STALL_NS (UINT64_C(5)*SECOND_NS)
#define BATCH_FREE 0u
#define BATCH_WRITING 1u
#define BATCH_READY 2u
#define BATCH_ANALYZING 3u

#include "binding.h"
#include "ndr_vlan5i_monitor.h"
#include "ndr_service_history.h"
#include "ndr_slab_bindings.h"
#include "ndr_packet_arena.h"
#include "ndr_authority_arena.h"
#include "ndr_retention.h"
#ifdef HFX_IOC_OFFLINE_ENABLED
#include "ndr_ioc_offline_worker.h"
#endif
_Static_assert(TIME_BUCKETS==HFX_SORT_BUCKETS,"wheel layout mismatch");
#ifdef HFX_CONTROL_ENABLED
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "ndr_control_runtime.h"
#pragma GCC diagnostic pop
#endif
typedef struct {
    atomic_uint state;
    unsigned n;
    NdrBatchRef refs[MAX_BATCH];
} Batch;
typedef struct {
    atomic_uint_fast64_t packets,bytes,syn,synack,rst,udp,icmp,other;
    atomic_uint_fast64_t fast_alarm_candidates;
} Immediate;
typedef struct {
    uint64_t packets,wire_bytes,syn,synack,rst,udp,icmp,other;
    uint64_t regressions,late_records,batches;
    uint64_t last_monotonic_ns,first_monotonic_ns;
    uint64_t first_sequence,last_sequence;
    uint64_t checksum; /* deterministic order checksum for this shard */
    uint64_t admission[4];
    uint64_t full_flow_wire_bytes;
    bool full_flow_wire_overflow;
} Analysis;
typedef struct Engine Engine;
struct Engine {
    HfxPacketArena packet;
    atomic_uint_fast64_t admission[4];
    Monitor monitor;
    HfxHistory history;
    HfxSlabDirectory slabs;
    HfxRetention retention[MAX_CAPTURES];
    uint32_t retention_records,retention_bytes;
    bool l7_enabled,l7_memory;
    uint32_t frame_capacity;
    HfxFramePool frame_pool;
    atomic_uint_fast64_t l7_frame_holds,retire_errors;
    atomic_uint_fast64_t lease_generation_exhausted,lease_pin_exhausted,lease_claim_denied,lease_shutdown_stall;
    atomic_uint_fast64_t slot_no_credit_drops,slot_contention_drops,slot_allocator_errors;
    atomic_bool sort_failed[TRACKS][MAX_SHARDS];
    int l7_fd[MAX_CAPTURES];
    HfxL7Engine l7[MAX_SHARDS];
#ifdef HFX_IOC_OFFLINE_ENABLED
    hr_store *ioc_store;
    NrScreen ioc_screen[MAX_SHARDS];
    const char *ioc_journal;
    uint32_t ioc_generation,ioc_capacity,ioc_arena_bytes;
#endif
#ifdef HFX_CONTROL_ENABLED
    HfxControlRuntime *control;
    const char *control_socket,*control_pubkey,*control_journal,*control_root;
    const char *claim_socket,*runtime_key;
#endif
    /* One offset-addressed wheel/fallback arena per shard, no work queue. */
    HfxSortArena sort[MAX_SHARDS];
    uint32_t bitmap_words,summary_words;
    atomic_uint_fast64_t pending[TRACKS][MAX_SHARDS];
    atomic_uint_fast64_t fallback_active[MAX_SHARDS];
    atomic_uint_fast64_t wheel_assignments,wheel_reuses,wheel_fallbacks;
    atomic_uint_fast64_t wheel_reads,wheel_summary_reads,bitmap_scans;
    uint32_t cap, mask;
    unsigned n_shards;
    Batch batches[TRACKS][MAX_SHARDS];
    atomic_uint_fast64_t next_seq,scan_hint;
    atomic_uint_fast64_t accepted,dropped,invalid,pcap_truncated,prefix_skipped_bytes;
    atomic_uint_fast64_t active_capture,finished_capture,session_skips;
    atomic_uint_fast64_t clock_failures;
    atomic_uint_fast64_t live_loss_kernel;
    atomic_uint_fast64_t native_pcapng_frames,native_pcapng_sections,native_pcapng_opaque;
    atomic_uint_fast64_t max_backpressure_us;
    atomic_uint_fast64_t first_sort_ns[TRACKS],first_analyze_ns[TRACKS],last_ingest_ns;
    char run_nonce[33];
    atomic_bool capture_done;
    atomic_uint_fast64_t max_seen_mono;
    atomic_uint_fast64_t max_seen_event;
    bool sort_by_capture,shared_l2_domain;
    atomic_uint_fast64_t vlan_tagged,vlan_auxiliary,vlan_rejected,vlan_invalid_ip;
    atomic_uint_fast64_t last_fast_second;
    Immediate immediate;
    Analysis results[TRACKS][MAX_SHARDS];
    uint64_t reorder_ns[TRACKS],run_id;
    uint32_t fast_threshold,pace_us;
    const char *capture_paths[MAX_CAPTURES];
    unsigned n_inputs;
    const char *iface;
    int live_seconds;
    int capture_workers;
    PacketRecord id_samples[ID_SAMPLE];
    atomic_uint samples_saved;
};
typedef struct {Engine *e;int track,shard;} Worker;
typedef struct {Engine *e;int index;} CaptureArg;
static uint64_t nsclock(clockid_t clockid){struct timespec t;if(clock_gettime(clockid,&t))return 0;return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;}
static void idle(void){struct timespec t={.tv_sec=0,.tv_nsec=200000L};nanosleep(&t,NULL);}
static uint32_t rd32(const uint8_t *p,bool le){return le? (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24) : (uint32_t)p[3]|((uint32_t)p[2]<<8)|((uint32_t)p[1]<<16)|((uint32_t)p[0]<<24);}
static void max_atomic(atomic_uint_fast64_t *a,uint64_t v){uint64_t old=atomic_load(a);while(v>old&&!atomic_compare_exchange_weak(a,&old,v)){} }
static uint64_t hash_bytes(uint64_t h,const uint8_t *v,size_t n){for(size_t i=0;i<n;++i){h^=v[i];h*=UINT64_C(1099511628211);}return h;}
static uint64_t endpoint_hash(const PacketRecord *p){
    /* IP endpoint-pair affinity is required for fragmented TCP: later IPv4/IPv6
     * fragments have no L4 ports. Both traffic directions and every fragment
     * must reach the same one-writer L7 shard. Service identity is preserved
     * independently inside the session table using both port numbers. */
    uint64_t h=UINT64_C(14695981039346656037);
    uint8_t v[2]={p->ip_version,p->protocol};h=hfx_vlan_mix(hash_bytes(h,v,2),&p->vlan_domain);
    if(p->protocol==6 || p->protocol==17){
        const bool flip=memcmp(p->src,p->dst,p->ip_version==4?4u:16u)>0;
        const uint8_t *a=flip?p->dst:p->src,*b=flip?p->src:p->dst;
        h=hash_bytes(h,a,16);return hash_bytes(h,b,16);
    }
    uint8_t ports[4]={(uint8_t)(p->sport>>8),(uint8_t)p->sport,(uint8_t)(p->dport>>8),(uint8_t)p->dport};
    h=hash_bytes(h,p->src,16);h=hash_bytes(h,p->dst,16);return hash_bytes(h,ports,4);
}
static uint64_t vlan_namespace(const Engine *e,unsigned source,unsigned iface,uint32_t section){
    return hfx_vlan_namespace(e->shared_l2_domain,e->iface!=NULL,(uint16_t)source,(uint16_t)iface,section);
}
static int reserve_slot(Engine *e,NdrSlotToken *token){
    /* Candidate policy: retry transient summary contention up to four calls.
     * No-credit is an admission refusal, not proof of physical fullness.
     * Do not block a capture-clock producer waiting on its own watermark. */
    for(unsigned attempt=0;attempt<4;attempt++){
        int ix=-1;HfxPacketAlloc a=hfx_packet_try(&e->packet,token,&ix);
        if(a==HFX_PA_OK)return ix;
        if(a==HFX_PA_NO_CREDIT){atomic_fetch_add(&e->slot_no_credit_drops,1);return -1;}
        if(a!=HFX_PA_RETRY){atomic_fetch_add(&e->slot_allocator_errors,1);atomic_fetch_add(&e->retire_errors,1);return -1;}
    }
    atomic_fetch_add(&e->slot_contention_drops,1);return -1;
}
static void immediate_account(Engine *e,const PacketRecord *p,bool endpoint){
    atomic_fetch_add(&e->immediate.packets,1);atomic_fetch_add(&e->immediate.bytes,p->wire_bytes);
    if(endpoint&&p->protocol==6){if((p->tcp_flags&18u)==2u)atomic_fetch_add(&e->immediate.syn,1);if((p->tcp_flags&18u)==18u)atomic_fetch_add(&e->immediate.synack,1);if(p->tcp_flags&4u)atomic_fetch_add(&e->immediate.rst,1);}
    else if(endpoint&&p->protocol==17)atomic_fetch_add(&e->immediate.udp,1);
    else if(endpoint&&(p->protocol==1||p->protocol==58))atomic_fetch_add(&e->immediate.icmp,1);
    else atomic_fetch_add(&e->immediate.other,1);
    /* The immediate counters are intentionally NOT attack verdicts. */
}
/* Nonblocking epoch transition: if a bucket is still observed, use the
 * independent fallback bitmap. A stalled worker cannot hold new writers.
 * Bits/summary are reset only after writers, readers and active packets are 0.
 */
static bool wheel_enter(Engine *e,unsigned shard,uint64_t mono,uint8_t *out_idx,uint64_t *out_epoch){
    uint64_t sec=mono/SECOND_NS;
    if(sec==0 || sec==TIME_BUSY)return false;
    unsigned ix=(unsigned)(sec%TIME_BUCKETS);
    TimeBucket *b=hfx_sort_bucket(&e->sort[shard],ix);
    uint64_t old=atomic_load_explicit(&b->epoch,memory_order_seq_cst);
    if(old!=sec){
        if(old==0){
            uint64_t expected=0;
            if(!atomic_compare_exchange_strong_explicit(&b->epoch,&expected,sec,memory_order_seq_cst,memory_order_seq_cst) && expected!=sec)
                return false;
        }else{
            /* Never roll the epoch backward on delayed or stale writers. */
            if(old==TIME_BUSY || old>sec || atomic_load(&b->active) || atomic_load(&b->writers) || atomic_load(&b->readers))return false;
            uint64_t expected=old;
            if(!atomic_compare_exchange_strong_explicit(&b->epoch,&expected,TIME_BUSY,memory_order_seq_cst,memory_order_seq_cst))return false;
            if(atomic_load(&b->writers) || atomic_load(&b->readers) || atomic_load(&b->active)){
                atomic_store_explicit(&b->epoch,old,memory_order_seq_cst);
                return false;
            }
            for(uint32_t w=0;w<e->bitmap_words;w++)atomic_store_explicit(&hfx_sort_bits(&e->sort[shard],ix)[w],0,memory_order_relaxed);
            for(uint32_t w=0;w<e->summary_words;w++)atomic_store_explicit(&hfx_sort_summary(&e->sort[shard],ix)[w],0,memory_order_relaxed);
            atomic_fetch_add_explicit(&e->wheel_reuses,1,memory_order_relaxed);
            atomic_store_explicit(&b->epoch,sec,memory_order_seq_cst);
        }
    }
    atomic_fetch_add_explicit(&b->writers,1,memory_order_seq_cst);
    if(atomic_load_explicit(&b->epoch,memory_order_seq_cst)!=sec){
        atomic_fetch_sub_explicit(&b->writers,1,memory_order_seq_cst);
        return false;
    }
    *out_idx=(uint8_t)ix;*out_epoch=sec;
    return true;
}
static void publish_slot(Engine *e,Slot *s,unsigned index,NdrSlotToken token){
    PacketRecord *p=&s->r;
    unsigned shard=p->shard;
    atomic_fetch_add_explicit(&e->pending[0][shard],1,memory_order_relaxed);
    atomic_fetch_add_explicit(&e->pending[1][shard],1,memory_order_relaxed);
    uint8_t bucket=TIME_BUCKETS;uint64_t epoch=0;
    /* Historical capture-clock diagnostics retain the legacy bitmap, since
     * capture timestamps need not correlate with local receive-time buckets. */
    bool indexed=!e->sort_by_capture && wheel_enter(e,shard,p->receive_monotonic_ns,&bucket,&epoch);
    p->directory_bucket=bucket;p->directory_epoch=epoch;
    if(indexed){
        TimeBucket *b=hfx_sort_bucket(&e->sort[shard],bucket);
        atomic_fetch_add_explicit(&b->active,1,memory_order_seq_cst);
        atomic_fetch_or_explicit(&hfx_sort_bits(&e->sort[shard],bucket)[index>>6],UINT64_C(1)<<(index&63u),memory_order_release);
        atomic_fetch_or_explicit(&hfx_sort_summary(&e->sort[shard],bucket)[(index>>6)>>6],UINT64_C(1)<<((index>>6)&63u),memory_order_release);
        /* Store CAP_LIVE after complete directory publication. */
        if(ns_publish(&s->lease,token)!=NS_OK){fprintf(stderr,"slot publish ownership violation\n");abort();}
        atomic_fetch_sub_explicit(&b->writers,1,memory_order_seq_cst);
        atomic_fetch_add_explicit(&e->wheel_assignments,1,memory_order_relaxed);
    }else{
        atomic_fetch_add_explicit(&e->fallback_active[shard],1,memory_order_relaxed);
        atomic_fetch_or_explicit(&hfx_sort_fallback(&e->sort[shard])[index>>6],UINT64_C(1)<<(index&63u),memory_order_release);
        if(ns_publish(&s->lease,token)!=NS_OK){fprintf(stderr,"slot publish ownership violation\n");abort();}
        if(!e->sort_by_capture)atomic_fetch_add_explicit(&e->wheel_fallbacks,1,memory_order_relaxed);
    }
}
static void retire_slot(Engine *e,Slot *s,uint32_t index,NdrSlotToken token){
    const unsigned shard=s->r.shard;
    if(s->r.directory_bucket<TIME_BUCKETS){
        TimeBucket *b=hfx_sort_bucket(&e->sort[shard],s->r.directory_bucket);
        uint32_t word=index>>6;
        uint64_t bit=UINT64_C(1)<<(index&63u);
        uint64_t old=atomic_fetch_and_explicit(&hfx_sort_bits(&e->sort[shard],s->r.directory_bucket)[word],~bit,memory_order_acq_rel);
        if((old&~bit)==0){
            uint32_t summary_word=word>>6;
            uint64_t summary_bit=UINT64_C(1)<<(word&63u);
            atomic_fetch_and_explicit(&hfx_sort_summary(&e->sort[shard],s->r.directory_bucket)[summary_word],~summary_bit,memory_order_acq_rel);
            /* Repair publisher/finalizer races. A publisher writes its data
             * bit before its summary bit and before CAP_LIVE. */
            if(atomic_load_explicit(&hfx_sort_bits(&e->sort[shard],s->r.directory_bucket)[word],memory_order_acquire))
                atomic_fetch_or_explicit(&hfx_sort_summary(&e->sort[shard],s->r.directory_bucket)[summary_word],summary_bit,memory_order_release);
        }
        atomic_fetch_sub_explicit(&b->active,1,memory_order_seq_cst);
    }else{
        atomic_fetch_and_explicit(&hfx_sort_fallback(&e->sort[shard])[index>>6],~(UINT64_C(1)<<(index&63u)),memory_order_acq_rel);
        atomic_fetch_sub_explicit(&e->fallback_active[shard],1,memory_order_acq_rel);
    }
    if(s->r.frame_mem_ref&&!hfx_fp_drop(&e->frame_pool,s->r.frame_offset))atomic_fetch_add(&e->retire_errors,1);
    if(hfx_packet_release(&e->packet,index,token,false)!=NS_OK)atomic_fetch_add(&e->retire_errors,1);
    else if(token.generation==NS_GEN_MAX)atomic_fetch_add(&e->lease_generation_exhausted,1);
}
static void ingest_section(Engine *e,const uint8_t *bytes,size_t n,uint32_t caplen,uint32_t wire,unsigned dlt,uint64_t orig_ns,int capture_id,unsigned interface_id,
                   uint64_t utc,uint64_t mono,bool header_only,uint32_t actual_read_bytes,uint64_t frame_offset,uint32_t section_id){
    /* Full-read experiment: never authorize prefix skipping. */
    if(header_only||n!=caplen||actual_read_bytes!=caplen){monitor_cancel(&e->monitor,(unsigned)capture_id);atomic_fetch_add(&e->session_skips,1);return;}
    if(!utc||!mono){monitor_cancel(&e->monitor,(unsigned)capture_id);atomic_fetch_add(&e->clock_failures,1);return;}
    /* I40U: no unfiltered capture retention. Only a future independently
     * authorized exact-flow export owner may admit persistent evidence. */
    NdrSlotToken token={0};int ix=reserve_slot(e,&token);
    if(ix<0){monitor_cancel(&e->monitor,(unsigned)capture_id);atomic_fetch_add(&e->dropped,1);return;}
    Slot *s=&hfx_packet_slots(&e->packet)[ix];PacketRecord *p=&s->r;memset(p,0,sizeof *p);
    p->receive_realtime_ns=utc;p->receive_monotonic_ns=mono;p->original_capture_ns=orig_ns;
    p->event_order_ns=e->sort_by_capture?orig_ns:mono;
    p->sequence=atomic_fetch_add_explicit(&e->next_seq,1,memory_order_relaxed)+1;
    p->source_capture=(uint16_t)capture_id;p->source_interface=(uint16_t)interface_id;p->source_section=section_id;p->wire_bytes=wire;p->captured_bytes=caplen;p->prefix_bytes=(uint32_t)n;
    p->header_only=(uint8_t)header_only;p->actual_read_bytes=actual_read_bytes;
    s->raw_source_offset=frame_offset;
    p->frame_offset=frame_offset;p->frame_caplen=caplen;p->frame_dlt=(uint16_t)dlt;
    s->verdict=nb_full(token,p,bytes,n,caplen,wire,dlt,vlan_namespace(e,(unsigned)capture_id,interface_id,section_id));
    const bool ep=nb_endpoint(&s->verdict,token);
    const bool flow=nb_flow(&s->verdict,token);
    const NbClass cls=nb_class(&s->verdict,token);
    atomic_fetch_add(&e->admission[cls],1);
    if(s->verdict.result.status!=NX_OK && s->verdict.result.status!=NX_NON_IP){
        atomic_fetch_add(&e->invalid,1);
        if(p->vlan_status==HFX_VLAN_OK && s->verdict.result.status==NX_MALFORMED)atomic_fetch_add(&e->vlan_invalid_ip,1);
    }
    if(p->vlan.count)atomic_fetch_add(&e->vlan_tagged,1);
    if(p->vlan.count&&p->vlan.tag[0].auxiliary)atomic_fetch_add(&e->vlan_auxiliary,1);
    if(p->vlan_status!=HFX_VLAN_OK&&p->vlan_status!=HFX_VLAN_NON_IP)atomic_fetch_add(&e->vlan_rejected,1);
    if(e->l7_enabled && nb_l7(&s->verdict,token) && (p->protocol==6 || (p->protocol==17&&(p->sport==53u||p->dport==53u)))){
        if(e->l7_memory){
            if(n==caplen && caplen<=HFX_FP_FRAME_BYTES){
                uint64_t token=hfx_fp_store(&e->frame_pool,bytes,caplen);
                if(token){p->frame_ref_valid=1;p->frame_mem_ref=1;p->frame_offset=token;
                    p->frame_caplen=caplen;p->frame_dlt=(uint16_t)dlt;}
            }
        }else if(!e->iface){p->frame_ref_valid=1;p->frame_offset=frame_offset;
            p->frame_caplen=caplen;p->frame_dlt=(uint16_t)dlt;}
    }
    if(wire>caplen)atomic_fetch_add(&e->pcap_truncated,1);
    if(caplen>n)atomic_fetch_add(&e->prefix_skipped_bytes,caplen-n);
    p->shard=(uint8_t)nz_shard(&s->verdict,token,ep?endpoint_hash(p):0,p->sequence,e->n_shards);
    unsigned sample=atomic_fetch_add(&e->samples_saved,1);
    if(sample<ID_SAMPLE)e->id_samples[sample]=*p;
    immediate_account(e,p,ep);
    if(flow)hfx_history_account(&e->history,(unsigned)capture_id,p,e->history.capture_clock?orig_ns:mono);
    const IOrigin origin=section_id?I_PCAPNG:I_PCAP;
    const uint64_t event=monitor_event_ns(&e->monitor,orig_ns,mono);
    /* Existing authority creates the ticket; complete read already occurred. */
    if(ep)(void)monitor_before_read(&e->monitor,(unsigned)capture_id,p,origin,frame_offset,event);
    monitor_account(&e->monitor,(unsigned)capture_id,p,origin,frame_offset,event,cls);
    atomic_fetch_add(&e->accepted,1);
    max_atomic(&e->max_seen_mono,mono);
    max_atomic(&e->last_ingest_ns,nsclock(CLOCK_MONOTONIC));
    const uint64_t event_ns=p->event_order_ns;
    publish_slot(e,s,(unsigned)ix,token);
    max_atomic(&e->max_seen_event,event_ns);
}
static void ingest(Engine *e,const uint8_t *bytes,size_t n,uint32_t caplen,uint32_t wire,unsigned dlt,uint64_t orig_ns,int capture_id,unsigned interface_id,
                   uint64_t utc,uint64_t mono,bool header_only,uint32_t actual_read_bytes,uint64_t frame_offset){
    ingest_section(e,bytes,n,caplen,wire,dlt,orig_ns,capture_id,interface_id,utc,mono,header_only,actual_read_bytes,frame_offset,0);
}
typedef struct {uint64_t epoch;unsigned index;} TimeOrder;
/* Pin before every record read, including cross-shard stale bitmap hits.
 * The heap retains only the immutable keys and a generation token. */
static bool sort_candidate(Engine *e,uint32_t ix,unsigned track,unsigned shard,uint64_t end,
                           uint8_t bucket,uint64_t epoch,NdrSortKey *key){
    Slot *s=&hfx_packet_slots(&e->packet)[ix];NdrSlotToken token;
    NdrSlotResult r=ns_pin(&s->lease,&token);
    if(r!=NS_OK){
        if(r==NS_EXHAUSTED)atomic_fetch_add_explicit(&e->lease_pin_exhausted,1,memory_order_relaxed);
        return false;
    }
    const PacketRecord *p=&s->r;
    uint64_t w=atomic_load_explicit(&s->lease.word,memory_order_acquire);
    bool eligible=ns_track(w,track)==0 && p->shard==shard && p->directory_bucket==bucket &&
        p->directory_epoch==epoch && p->event_order_ns<=end;
    if(eligible)*key=(NdrSortKey){p->event_order_ns,p->sequence,token,ix};
    r=ns_unpin(&s->lease,token);
    if(r==NS_FINALIZE)retire_slot(e,s,ix,token);
    else if(r!=NS_OK){atomic_fetch_add(&e->retire_errors,1);return false;}
    return eligible;
}
static unsigned claim_keys(Engine *e,unsigned track,unsigned shard,uint8_t bucket,uint64_t epoch,
                           NdrSortKey *keys,unsigned count){
    unsigned accepted=0;
    for(unsigned j=0;j<count;j++){
        NdrSortKey k=keys[j];Slot *s=&hfx_packet_slots(&e->packet)[k.index];
        if(ns_claim(&s->lease,k.token,track)!=NS_OK){
            atomic_fetch_add_explicit(&e->lease_claim_denied,1,memory_order_relaxed);continue;
        }
        /* The exact-generation claim protects the record. Check the directory
         * identity and copied ordering keys before handing it to analysis. */
        const PacketRecord *p=&s->r;
        if(p->shard==shard&&p->directory_bucket==bucket&&p->directory_epoch==epoch&&
           p->event_order_ns==k.event_ns&&p->sequence==k.sequence){
            keys[accepted++]=k;
        }else{
            atomic_fetch_add(&e->retire_errors,1);
            if(ns_unclaim(&s->lease,k.token,track)!=NS_OK){fprintf(stderr,"claim rollback violation\n");abort();}
        }
    }
    return accepted;
}
/* Scan at most one eligible SECOND bucket per batch. For each bucket, choose
 * the 1,024 earliest packets across all occupied words, not the first 1,024
 * arbitrary slot indices. This preserves intra-bucket chronological batches.
 */
static unsigned choose_wheel(Worker *w,uint64_t end,bool done,NdrSortKey *eligible){
    Engine *e=w->e;unsigned count=0;
    TimeOrder order[TIME_BUCKETS];unsigned n=0;
    for(unsigned i=0;i<TIME_BUCKETS;i++){
        TimeBucket *b=hfx_sort_bucket(&e->sort[w->shard],i);
        if(!atomic_load_explicit(&b->active,memory_order_seq_cst))continue;
        uint64_t ep=atomic_load_explicit(&b->epoch,memory_order_seq_cst);
        if(ep==0||ep==TIME_BUSY||(!done && ep>end/SECOND_NS))continue;
        unsigned j=n++;
        while(j && order[j-1].epoch>ep){order[j]=order[j-1];j--;}
        order[j]=(TimeOrder){.epoch=ep,.index=i};
    }
    for(unsigned pos=0;pos<n;pos++){
        TimeBucket *b=hfx_sort_bucket(&e->sort[w->shard],order[pos].index);
        uint64_t ep=order[pos].epoch;
        atomic_fetch_add_explicit(&b->readers,1,memory_order_seq_cst);
        if(atomic_load_explicit(&b->epoch,memory_order_seq_cst)!=ep){
            atomic_fetch_sub_explicit(&b->readers,1,memory_order_seq_cst);continue;
        }
        for(uint32_t sw=0;sw<e->summary_words;sw++){
            uint64_t mask=atomic_load_explicit(&hfx_sort_summary(&e->sort[w->shard],order[pos].index)[sw],memory_order_acquire);
            atomic_fetch_add_explicit(&e->wheel_summary_reads,1,memory_order_relaxed);
            while(mask){
                unsigned bit=(unsigned)__builtin_ctzll(mask);mask&=mask-1u;
                uint32_t word=(sw<<6)+bit;
                if(word>=e->bitmap_words)continue;
                uint64_t bits=atomic_load_explicit(&hfx_sort_bits(&e->sort[w->shard],order[pos].index)[word],memory_order_acquire);
                atomic_fetch_add_explicit(&e->wheel_reads,1,memory_order_relaxed);
                while(bits){
                    unsigned sb=(unsigned)__builtin_ctzll(bits);bits&=bits-1u;
                    uint32_t ix=(word<<6)+sb;
                    if(ix>=e->cap)continue;
                    NdrSortKey key;
                    if(sort_candidate(e,ix,w->track,w->shard,done?UINT64_MAX:end,
                                      (uint8_t)order[pos].index,ep,&key))
                        ndr_key_offer(eligible,&count,MAX_BATCH,key);
                }
            }
        }
        /* Keep the bucket epoch stable while claiming the selected set. */
        unsigned accepted=claim_keys(e,w->track,w->shard,(uint8_t)order[pos].index,ep,eligible,count);
        atomic_fetch_sub_explicit(&b->readers,1,memory_order_seq_cst);
        if(accepted)return accepted;
        count=0;
    }
    return 0;
}
static unsigned choose_fallback(Worker *w,uint64_t end,bool done,NdrSortKey *eligible){
    Engine *e=w->e;if(!atomic_load_explicit(&e->fallback_active[w->shard],memory_order_acquire))return 0;
    unsigned count=0;
    for(uint32_t word=0;word<e->bitmap_words;word++){
        uint64_t bits=atomic_load_explicit(&hfx_sort_fallback(&e->sort[w->shard])[word],memory_order_acquire);
        atomic_fetch_add_explicit(&e->bitmap_scans,1,memory_order_relaxed);
        while(bits){
            unsigned bit=(unsigned)__builtin_ctzll(bits);bits&=bits-1u;
            uint32_t ix=(word<<6)+bit;
            if(ix>=e->cap)continue;
            NdrSortKey key;
            if(sort_candidate(e,ix,w->track,w->shard,done?UINT64_MAX:end,TIME_BUCKETS,0,&key))
                ndr_key_offer(eligible,&count,MAX_BATCH,key);
        }
    }
    return claim_keys(e,w->track,w->shard,TIME_BUCKETS,0,eligible,count);
}
static void *sort_worker(void *arg){
    Worker *w=arg;Engine *e=w->e;Batch *b=&e->batches[w->track][w->shard];
    NdrSortKey *eligible=calloc(MAX_BATCH*2u,sizeof *eligible);
    uint64_t eof_stall_start=0;
    if(!eligible){fprintf(stderr,"sort scratch allocation failed\n");abort();}
    for(;;){
        if(atomic_load_explicit(&b->state,memory_order_acquire)!=BATCH_FREE){idle();continue;}
        bool done=atomic_load_explicit(&e->capture_done,memory_order_acquire);
        uint64_t now=e->sort_by_capture?atomic_load(&e->max_seen_event):nsclock(CLOCK_MONOTONIC);
        uint64_t end=now>e->reorder_ns[w->track]?now-e->reorder_ns[w->track]:0;
        unsigned wheel_n=choose_wheel(w,end,done,eligible);
        unsigned fallback_n=choose_fallback(w,end,done,eligible+wheel_n);
        unsigned count=wheel_n+fallback_n;
        if(!count){
            if(done){
                if(!atomic_load_explicit(&e->pending[w->track][w->shard],memory_order_acquire))break;
                /* A transient empty scan is not an invariant violation.
                 * Fail the EOF gate rather than force-recycle an owned slot. */
                uint64_t stamp=nsclock(CLOCK_MONOTONIC);
                if(!eof_stall_start)eof_stall_start=stamp;
                if(!stamp||(stamp>=eof_stall_start&&stamp-eof_stall_start>=EOF_STALL_NS)){
                    atomic_fetch_add(&e->lease_shutdown_stall,1);
                    atomic_fetch_add(&e->retire_errors,1);
                    atomic_store_explicit(&e->sort_failed[w->track][w->shard],true,memory_order_release);
                    break;
                }
            }
            idle();continue;
        }
        eof_stall_start=0;
        /* Merge the wheel and overflow candidates chronologically. Free
         * unused claims before publishing the chosen prefix. */
        qsort(eligible,count,sizeof eligible[0],ndr_key_cmp);
        unsigned take=count>MAX_BATCH?MAX_BATCH:count;
        for(unsigned j=take;j<count;j++){
            NdrSortKey k=eligible[j];
            if(ns_unclaim(&hfx_packet_slots(&e->packet)[k.index].lease,k.token,w->track)!=NS_OK){fprintf(stderr,"heap release ownership violation\n");abort();}
        }
        count=take;
        unsigned expected=BATCH_FREE;
        if(!atomic_compare_exchange_strong_explicit(&b->state,&expected,BATCH_WRITING,memory_order_acq_rel,memory_order_relaxed))abort();
        b->n=count;
        for(unsigned j=0;j<count;j++)b->refs[j]=ndr_key_ref(eligible[j]);
        uint64_t stamp=nsclock(CLOCK_MONOTONIC),zero=0;
        atomic_compare_exchange_strong(&e->first_sort_ns[w->track],&zero,stamp);
        atomic_store_explicit(&b->state,BATCH_READY,memory_order_release);
    }
    free(eligible);return NULL;
}
static void account(Analysis *a,const PacketRecord *p,bool endpoint){
    a->packets++;a->wire_bytes+=p->wire_bytes;
    if(endpoint&&p->protocol==6){if((p->tcp_flags&18u)==2u)a->syn++;if((p->tcp_flags&18u)==18u)a->synack++;if(p->tcp_flags&4u)a->rst++;}
    else if(endpoint&&p->protocol==17)a->udp++;
    else if(endpoint&&(p->protocol==1||p->protocol==58))a->icmp++;
    else a->other++;
    if(!a->first_monotonic_ns)a->first_monotonic_ns=p->event_order_ns;
    if(a->packets>1&&(p->event_order_ns<a->last_monotonic_ns||
       (p->event_order_ns==a->last_monotonic_ns&&p->sequence<=a->last_sequence))){
        a->regressions++;a->late_records++;
    }
    if(!a->first_sequence)a->first_sequence=p->sequence;
    a->last_monotonic_ns=p->event_order_ns;a->last_sequence=p->sequence;
    a->checksum^=p->sequence*UINT64_C(11400714819323198485);
}
/* Either the last analysis completion or the last temporary pin owns retirement. */
static void complete_slot(Engine *e,Slot *s,NdrBatchRef ref,unsigned track){
    NdrSlotResult r=ns_complete(&s->lease,ref.token,track);
    if(r==NS_FINALIZE)retire_slot(e,s,ref.index,ref.token);
    else if(r!=NS_OK){atomic_fetch_add(&e->retire_errors,1);fprintf(stderr,"analysis completion ownership violation\n");abort();}
}
static void *analyze_worker(void *arg){
    Worker *w=arg;Engine *e=w->e;Batch *b=&e->batches[w->track][w->shard];Analysis *a=&e->results[w->track][w->shard];
    if(w->track==0 && e->l7_memory)hfx_fp_active=&e->frame_pool;
    for(;;){
        unsigned wanted=BATCH_READY;
        if(!atomic_compare_exchange_strong_explicit(&b->state,&wanted,BATCH_ANALYZING,memory_order_acq_rel,memory_order_relaxed)){
            if(atomic_load_explicit(&e->capture_done,memory_order_acquire) &&
                (atomic_load_explicit(&e->pending[w->track][w->shard],memory_order_acquire)==0 ||
                 atomic_load_explicit(&e->sort_failed[w->track][w->shard],memory_order_acquire)) &&
                atomic_load_explicit(&b->state,memory_order_acquire)==BATCH_FREE)break;
            idle();continue;
        }
        uint64_t stamp=nsclock(CLOCK_MONOTONIC),zero=0;
        atomic_compare_exchange_strong(&e->first_analyze_ns[w->track],&zero,stamp);
        for(unsigned j=0;j<b->n;j++){
            NdrBatchRef ref=b->refs[j];
            if(ref.index>=e->cap){fprintf(stderr,"batch index violation\n");abort();}
            Slot *s=&hfx_packet_slots(&e->packet)[ref.index];
            uint64_t lease=atomic_load_explicit(&s->lease.word,memory_order_acquire);
            if(!ns_same(lease,ref.token)||ns_phase(lease)!=NS_LIVE||ns_track(lease,w->track)!=1){fprintf(stderr,"batch generation violation\n");abort();}
            const NbClass cls=nb_class(&s->verdict,ref.token);
            a->admission[cls]++;
            if(cls==NB_FULL_FLOW&&!hl_add(&a->full_flow_wire_bytes,s->r.wire_bytes))a->full_flow_wire_overflow=true;
            account(a,&s->r,nb_endpoint(&s->verdict,ref.token));
#ifdef HFX_IOC_OFFLINE_ENABLED
            if(w->track==0&&e->ioc_store){
                const PacketRecord *p=&s->r;
                uint64_t capture=p->source_capture<e->n_inputs?(uint64_t)p->source_capture+1u:0;
                nr_feed(&e->ioc_screen[w->shard],p,nb_endpoint(&s->verdict,ref.token),capture);
            }
#endif
            /* Exactly one ordering track owns L7 state. Each shard is single-
             * writer and owns both directions of every TCP session. */
            if(w->track==0 && e->l7_enabled && nb_l7(&s->verdict,ref.token)){
                PacketRecord *p=&s->r;
                hfx_l7_flow(&e->l7[w->shard],p->ip_version,p->protocol,
                    p->src,p->sport,p->dst,p->dport,p->event_order_ns,p->wire_bytes,&p->vlan_domain);
                if(p->protocol!=6 && p->fragment)e->l7[w->shard].stats.ip_fragments++;
                /* Domain namespace is common across a configured shared observation realm. */
                const uint64_t frag_source=p->vlan_domain.namespace_id;
                if(p->protocol==17 && p->fragment){
                    HfxL7Engine *l=&e->l7[w->shard];
                    if(p->header_only)l->stats.udp_frag_header_skipped++;
                    else if(p->source_capture<MAX_CAPTURES&&p->frame_ref_valid)
                        hfx_ip_frag_observe(l,p->frame_mem_ref?HFX_FP_VFD:e->l7_fd[p->source_capture],
                            p->frame_offset,p->frame_caplen,p->frame_dlt,p->event_order_ns,frag_source,&p->vlan_domain);
                    else l->stats.udp_frag_reference_hold++;
                }
                if(p->protocol==17 && !p->fragment && p->have_ports && (p->sport==53u||p->dport==53u)){
                    HfxL7Engine *l=&e->l7[w->shard];
                    if(p->header_only)l->stats.dns.header_skipped++;
                    else if(p->source_capture<MAX_CAPTURES&&p->frame_ref_valid)
                        hfx_l7_udp_dns(l,p->frame_mem_ref?HFX_FP_VFD:e->l7_fd[p->source_capture],
                            p->frame_offset,p->frame_caplen,p->frame_dlt,p->event_order_ns,frag_source,&p->vlan_domain);
                    else l->stats.dns.reference_hold++;
                }
                if(p->protocol==6 && p->source_capture<MAX_CAPTURES){
                    if(p->frame_ref_valid)
                        hfx_l7_packet(&e->l7[w->shard],p->frame_mem_ref?HFX_FP_VFD:e->l7_fd[p->source_capture],
                            p->frame_offset,p->frame_caplen,p->frame_dlt,p->event_order_ns,false,frag_source,&p->vlan_domain);
                    else if(p->header_only){
                        hfx_l7_packet(&e->l7[w->shard],-1,0,0,0,p->event_order_ns,true,frag_source,&p->vlan_domain);
                        if(p->have_ports)
                            hfx_l7_attack_gap(&e->l7[w->shard],p->ip_version,p->src,p->sport,p->dst,p->dport,&p->vlan_domain);
                    }else if(e->l7_memory && !p->frame_ref_valid){
                        /* Pool exhaustion is an evidence gap, NOT an attack header-only event. */
                        e->l7[w->shard].stats.packets++;
                        hfx_l7_reference_gap(&e->l7[w->shard],p->ip_version,p->src,p->sport,
                                             p->dst,p->dport,false,&p->vlan_domain);
                    }
                }
            }
            complete_slot(e,s,ref,w->track);
            atomic_fetch_sub_explicit(&e->pending[w->track][w->shard],1,memory_order_acq_rel);
        }
#ifdef HFX_IOC_OFFLINE_ENABLED
        if(w->track==0&&e->ioc_store)nr_flush(&e->ioc_screen[w->shard]);
#endif
        a->batches++;
        b->n=0;atomic_store_explicit(&b->state,BATCH_FREE,memory_order_release);
    }
#ifdef HFX_IOC_OFFLINE_ENABLED
    if(w->track==0&&e->ioc_store)nr_screen_close(&e->ioc_screen[w->shard]);
#endif
    return NULL;
}
static int capture_pcap(Engine *e,const char *path,int worker){
    FILE *f=fopen(path,"rb");if(!f){perror(path);return -1;}
    uint8_t hdr[24];if(fread(hdr,1,24,f)!=24){fclose(f);return -1;}
    bool le,ns=false;
    if(hdr[0]==0xd4&&hdr[1]==0xc3&&hdr[2]==0xb2&&hdr[3]==0xa1)le=true;
    else if(hdr[0]==0xa1&&hdr[1]==0xb2&&hdr[2]==0xc3&&hdr[3]==0xd4)le=false;
    else if(hdr[0]==0x4d&&hdr[1]==0x3c&&hdr[2]==0xb2&&hdr[3]==0xa1){le=true;ns=true;}
    else if(hdr[0]==0xa1&&hdr[1]==0xb2&&hdr[2]==0x3c&&hdr[3]==0x4d){le=false;ns=true;}
    else {fprintf(stderr,"unsupported PCAP magic: %s\n",path);fclose(f);return -1;}
    unsigned dlt=rd32(hdr+20,le);
    uint32_t snaplen=rd32(hdr+16,le);
    if(!snaplen||snaplen>MAX_FRAME){fclose(f);return -1;}
    struct stat st;
    if(fstat(fileno(f),&st)){fclose(f);return -1;}
    uint64_t file_bytes=(uint64_t)st.st_size;
    uint8_t *scratch=malloc(MAX_FRAME);
    if(!scratch){fclose(f);return -1;}
    while(1){
        uint8_t ph[16];size_t rd=fread(ph,1,16,f);
        if(!rd){
            if(ferror(f)){fprintf(stderr,"PCAP record header read error %s\n",path);free(scratch);fclose(f);return -1;}
            break;
        }
        if(rd!=16){fprintf(stderr,"truncated PCAP record header %s\n",path);free(scratch);fclose(f);return -1;}
        uint32_t sec=rd32(ph,le),frac=rd32(ph+4,le),caplen=rd32(ph+8,le),wire=rd32(ph+12,le);
        if(caplen>snaplen||!wire||caplen>wire){fprintf(stderr,"invalid PCAP caplen %s\n",path);free(scratch);fclose(f);return -1;}
        if(frac>=(ns?1000000000u:1000000u)){fprintf(stderr,"invalid PCAP subsecond %s\n",path);free(scratch);fclose(f);return -1;}
        uint64_t capture_ns=(uint64_t)sec*UINT64_C(1000000000)+(uint64_t)frac*(ns?1u:1000u);
        uint64_t utc=nsclock(CLOCK_REALTIME),mono=nsclock(CLOCK_MONOTONIC);
        off_t frame_off=ftello(f);
        if(frame_off<0){free(scratch);fclose(f);return -1;}
        if((uint64_t)frame_off>file_bytes||caplen>file_bytes-(uint64_t)frame_off||
           (caplen&&fread(scratch,1,caplen,f)!=caplen)){free(scratch);fclose(f);return -1;}
        ingest(e,scratch,caplen,caplen,wire,dlt,capture_ns,worker,0u,utc,mono,false,caplen,(uint64_t)frame_off);
        if(e->pace_us){struct timespec t={.tv_sec=e->pace_us/1000000u,.tv_nsec=(long)(e->pace_us%1000000u)*1000L};nanosleep(&t,NULL);}
    }
    free(scratch);fclose(f);return 0;
}
/* V11.20: native PCAPNG ingestion, preserving direct EPB payload offsets.
 * The decoder validates entire blocks before callbacks. We therefore account
 * actual source bytes as fully fetched, even when L7 inspection is skipped
 * after an alarm. No deceptive PCAPNG byte-savings claim is emitted. */
typedef struct {Engine *engine;int worker;const NdrNgState *state;} NdrNgCtx;
static bool ndr_pcapng_ingest(void *v,const uint8_t *frame,uint32_t cap,uint32_t wire,
                             unsigned dlt,unsigned interface_id,uint64_t capture_ns,uint64_t frame_off){
    NdrNgCtx *c=v;Engine *e=c->engine;
    uint64_t utc=nsclock(CLOCK_REALTIME),mono=nsclock(CLOCK_MONOTONIC);
    if(c->state->sections>UINT32_MAX||interface_id>UINT16_MAX)return false;
    ingest_section(e,frame,cap,cap,wire,dlt,capture_ns,c->worker,interface_id,utc,mono,false,cap,frame_off,(uint32_t)c->state->sections);
    if(e->pace_us){struct timespec t={.tv_sec=e->pace_us/1000000u,.tv_nsec=(long)(e->pace_us%1000000u)*1000L};nanosleep(&t,NULL);}
    return true;
}
static int capture_pcapng(Engine *e,const char *path,int worker){
    FILE *f=fopen(path,"rb");if(!f){perror(path);return -1;}
    NdrNgState state={0};NdrNgCtx ctx={.engine=e,.worker=worker,.state=&state};
    bool ok=ndr_ng_iterate(f,&state,ndr_pcapng_ingest,&ctx);
    if(fclose(f))ok=false;
    atomic_fetch_add(&e->native_pcapng_frames,state.packets);
    atomic_fetch_add(&e->native_pcapng_sections,state.sections);
    atomic_fetch_add(&e->native_pcapng_opaque,state.opaque);
    if(!ok)fprintf(stderr,"PCAPNG_REJECT: unsupported, ambiguous, or corrupt capture: %s\n",path);
    return ok?0:-1;
}
static bool capture_is_pcapng(const char *path){
    uint8_t magic[4];FILE *f=fopen(path,"rb");if(!f)return false;
    bool ok=fread(magic,1,4,f)==4&&magic[0]==10&&magic[1]==13&&magic[2]==13&&magic[3]==10;
    fclose(f);return ok;
}
static void *capture_worker(void *arg){
    CaptureArg *c=arg;Engine *e=c->e;int rc;
    if(!monitor_register(&e->monitor,(unsigned)c->index)){atomic_fetch_add(&e->session_skips,1);atomic_fetch_add(&e->finished_capture,1);return NULL;}
    if(e->iface)rc=-1;
    else if(capture_is_pcapng(e->capture_paths[c->index]))
        rc=capture_pcapng(e,e->capture_paths[c->index],c->index);
    else rc=capture_pcap(e,e->capture_paths[c->index],c->index);
    if(!monitor_unregister(&e->monitor,(unsigned)c->index))rc=-1;
    if(rc)atomic_fetch_add(&e->session_skips,1);
    atomic_fetch_add(&e->finished_capture,1);
    return NULL;
}
static bool uint_arg(const char *s,uint32_t *out){char *end=NULL;errno=0;unsigned long v=strtoul(s,&end,10);if(errno||!end||*end||v>UINT32_MAX)return false;*out=(uint32_t)v;return true;}
static void show_id(const PacketRecord *p){
    char src[INET6_ADDRSTRLEN],dst[INET6_ADDRSTRLEN];
    int af=p->ip_version==6?AF_INET6:AF_INET;
    inet_ntop(af,p->src,src,sizeof src);inet_ntop(af,p->dst,dst,sizeof dst);
    printf("{\"utc_ns\":%" PRIu64 ",\"monotonic_ns\":%" PRIu64 ",\"original_capture_ns\":%" PRIu64 ",\"src\":\"%s\",\"sport\":%u,\"dst\":\"%s\",\"dport\":%u,\"protocol\":%u,\"ports_valid\":%s,\"sequence\":%" PRIu64 ",\"capture_source\":%u,\"capture_interface\":%u,\"capture_section\":%u",
        p->receive_realtime_ns,p->receive_monotonic_ns,p->original_capture_ns,src,p->sport,dst,p->dport,p->protocol,p->have_ports?"true":"false",p->sequence,(unsigned)p->source_capture,(unsigned)p->source_interface,(unsigned)p->source_section);
    hfx_vlan_report_domain(&p->vlan_domain);hfx_vlan_report_stack(&p->vlan,p->vlan_status);printf("}");
}
int main(int argc,char **argv){
    Engine *e=calloc(1,sizeof *e);if(!e)return 2;
    e->cap=16384u;e->n_shards=2;e->reorder_ns[0]=UINT64_C(10000000000);e->reorder_ns[1]=UINT64_C(15000000000);
    e->capture_workers=2;e->live_seconds=5;e->frame_capacity=512;
    for(unsigned i=0;i<MAX_CAPTURES;i++)e->l7_fd[i]=-1;
    e->monitor.recover_s=5;
    e->monitor.candidate_min_pps=1000;
    e->monitor.candidate_min_bytes=65536;
    e->monitor.candidate_min_peer_bits=3;
    HfxIngressConfig mode={0};
    for(int i=1;i<argc;i++){
        if(!strcmp(argv[i],"--pcap")&&i+1<argc){if(e->n_inputs==MAX_CAPTURES){fprintf(stderr,"too many PCAPs\n");return 2;}e->capture_paths[e->n_inputs++]=argv[++i];}
        else if(!strcmp(argv[i],"--iface")&&i+1<argc)e->iface=argv[++i];
        else if((!strcmp(argv[i],"--mode")||!strcmp(argv[i],"--forensic-mode"))&&i+1<argc){
            bool legacy=!strcmp(argv[i],"--forensic-mode");if(!hfx_ingress_parse(&mode,argv[++i],legacy))return 2;
        }
        else if(!strcmp(argv[i],"--shared-l2-domain"))e->shared_l2_domain=true;
#ifdef HFX_IOC_OFFLINE_ENABLED
        else if(!strcmp(argv[i],"--ioc-journal")&&i+1<argc)e->ioc_journal=argv[++i];
        else if(!strcmp(argv[i],"--ioc-generation")&&i+1<argc){if(!uint_arg(argv[++i],&e->ioc_generation))return 2;}
        else if(!strcmp(argv[i],"--ioc-capacity")&&i+1<argc){if(!uint_arg(argv[++i],&e->ioc_capacity))return 2;}
        else if(!strcmp(argv[i],"--ioc-arena-bytes")&&i+1<argc){if(!uint_arg(argv[++i],&e->ioc_arena_bytes))return 2;}
#endif
        else if(!strcmp(argv[i],"--l7"))e->l7_enabled=true;
        else if(!strcmp(argv[i],"--l7-memory")){e->l7_enabled=true;e->l7_memory=true;}
        else if(!strcmp(argv[i],"--frame-slots")&&i+1<argc){if(!uint_arg(argv[++i],&e->frame_capacity))return 2;}
        else if(!strcmp(argv[i],"--retention-records-per-second")&&i+1<argc){if(!uint_arg(argv[++i],&e->retention_records)||!e->retention_records)return 2;}
        else if(!strcmp(argv[i],"--retention-bytes-per-second")&&i+1<argc){if(!uint_arg(argv[++i],&e->retention_bytes)||!e->retention_bytes)return 2;}
#ifdef HFX_CONTROL_ENABLED
        else if(!strcmp(argv[i],"--control-socket")&&i+1<argc)e->control_socket=argv[++i];
        else if(!strcmp(argv[i],"--control-pubkey")&&i+1<argc)e->control_pubkey=argv[++i];
        else if(!strcmp(argv[i],"--control-journal")&&i+1<argc)e->control_journal=argv[++i];
        else if(!strcmp(argv[i],"--control-root")&&i+1<argc)e->control_root=argv[++i];
        else if(!strcmp(argv[i],"--claim-socket")&&i+1<argc)e->claim_socket=argv[++i];
        else if(!strcmp(argv[i],"--runtime-key")&&i+1<argc)e->runtime_key=argv[++i];
#endif
        else if(!strcmp(argv[i],"--slots")&&i+1<argc){if(!uint_arg(argv[++i],&e->cap)){return 2;}}
        else if(!strcmp(argv[i],"--shards")&&i+1<argc){uint32_t v;if(!uint_arg(argv[++i],&v)){return 2;}e->n_shards=v;}
        else if(!strcmp(argv[i],"--reorder-ms")&&i+1<argc){uint32_t v;if(!uint_arg(argv[++i],&v))return 2;e->reorder_ns[0]=(uint64_t)v*1000000u;e->reorder_ns[1]=((uint64_t)v+5000u)*1000000u;}
        else if(!strcmp(argv[i],"--sort-clock")&&i+1<argc){
            const char *mode=argv[++i];
            if(!strcmp(mode,"capture"))e->sort_by_capture=true;
            else if(!strcmp(mode,"receive"))e->sort_by_capture=false;
            else return 2;
        }
        else if(!strcmp(argv[i],"--test-alarm-pps")&&i+1<argc){if(!uint_arg(argv[++i],&e->monitor.threshold_pps))return 2;}
        else if(!strcmp(argv[i],"--candidate-gates"))e->monitor.candidate_gates=true;
        else if(!strcmp(argv[i],"--candidate-pps")&&i+1<argc){if(!uint_arg(argv[++i],&e->monitor.candidate_min_pps))return 2;}
        else if(!strcmp(argv[i],"--candidate-min-bytes")&&i+1<argc){if(!uint_arg(argv[++i],&e->monitor.candidate_min_bytes))return 2;}
        else if(!strcmp(argv[i],"--candidate-peer-bits")&&i+1<argc){if(!uint_arg(argv[++i],&e->monitor.candidate_min_peer_bits))return 2;}
        else if(!strcmp(argv[i],"--recover-s")&&i+1<argc){if(!uint_arg(argv[++i],&e->monitor.recover_s))return 2;}
        else if(!strcmp(argv[i],"--rate-clock")&&i+1<argc){
            const char *clock=argv[++i];
            if(!strcmp(clock,"capture"))e->monitor.rate_clock_capture=true;
            else if(!strcmp(clock,"receive"))e->monitor.rate_clock_capture=false;
            else return 2;
        }
        else if(!strcmp(argv[i],"--history-clock")&&i+1<argc){
            const char *clock=argv[++i];
            if(!strcmp(clock,"capture"))e->history.capture_clock=true;
            else if(!strcmp(clock,"receive"))e->history.capture_clock=false;
            else return 2;
        }
        else if(!strcmp(argv[i],"--pace-us")&&i+1<argc){if(!uint_arg(argv[++i],&e->pace_us))return 2;}
        else if(!strcmp(argv[i],"--seconds")&&i+1<argc){uint32_t v;if(!uint_arg(argv[++i],&v))return 2;e->live_seconds=(int)v;}
        else if(!strcmp(argv[i],"--capture-workers")&&i+1<argc){uint32_t v;if(!uint_arg(argv[++i],&v))return 2;e->capture_workers=(int)v;}
        else {fprintf(stderr,"unknown argument: %s\n",argv[i]);return 2;}
    }
    if(e->retention_records||e->retention_bytes){fprintf(stderr,"HOLD: legacy unfiltered retention disabled; exact-flow authority required\n");return 2;}
    if(mode.mode!=HFX_INGRESS_FAST){fprintf(stderr,"HOLD: forensic-default engine binding not yet qualified; explicit --mode fast only\n");return 2;}
    if(e->iface){fprintf(stderr,"HOLD: VLAN.5i candidate is offline only\n");return 2;}
#ifdef HFX_IOC_OFFLINE_ENABLED
    if(e->ioc_journal||e->ioc_generation||e->ioc_capacity||e->ioc_arena_bytes){
        if(!e->ioc_journal||!*e->ioc_journal||!e->ioc_generation||!e->ioc_capacity||!e->ioc_arena_bytes||e->retention_records||e->retention_bytes){
            fprintf(stderr,"IOC offline screen requires journal, generation, uniform capacity, arena bytes and disabled legacy retention\n");return 2;
        }
    }
#endif
    if((e->l7_enabled && e->iface && !e->l7_memory) ||
       (e->l7_memory && (e->frame_capacity<1 || e->frame_capacity>4096)) || (e->monitor.candidate_gates && e->monitor.threshold_pps) ||
       (e->monitor.candidate_gates && (!e->monitor.candidate_min_pps || !e->monitor.candidate_min_bytes ||
        e->monitor.candidate_min_peer_bits>32 || !e->monitor.candidate_min_peer_bits)) ||
       (e->iface && e->monitor.rate_clock_capture)||(e->iface && e->sort_by_capture)||(e->iface && e->history.capture_clock)||(e->iface && e->n_inputs)||(!e->iface&&!e->n_inputs)||e->n_shards==0||e->n_shards>MAX_SHARDS||e->cap<1024||e->cap>(1u<<22)||(e->cap&(e->cap-1u))||e->capture_workers<1||e->capture_workers>8||e->live_seconds<1){fprintf(stderr,"invalid config\n");return 2;}
#ifdef HFX_CONTROL_ENABLED
    if((e->control_socket||e->control_pubkey||e->control_journal||e->control_root||
        e->claim_socket||e->runtime_key)&&
       (!e->monitor.candidate_gates||!e->control_socket||!e->control_pubkey||
        !e->control_journal||!e->control_root||
        (!!e->claim_socket!=!!e->runtime_key))){
        fprintf(stderr,"control mode requires candidate-gates and all four control paths\n");return 2;
    }
#endif
    /* A per-run nonce and ingestion sequence make packet IDs unambiguous in a run. */
    unsigned char nonce[16];FILE *rng=fopen("/dev/urandom","rb");
    if(!rng || fread(nonce,1,16,rng)!=16){fprintf(stderr,"run nonce unavailable\n");return 2;}
    fclose(rng);
    for(int i=0;i<16;i++)sprintf(e->run_nonce+i*2,"%02x",nonce[i]);
    e->run_nonce[32]=0;
    if(!atomic_is_lock_free(&e->next_seq)||!atomic_is_lock_free(&e->immediate.packets)){fprintf(stderr,"atomic counters not lock-free on this CPU\n");return 2;}
    e->mask=e->cap-1;e->bitmap_words=e->cap/64u;e->summary_words=(e->bitmap_words+63u)/64u;
    for(unsigned shard=0;shard<e->n_shards;shard++){
        if(!hfx_sort_init(&e->sort[shard],e->cap)){fprintf(stderr,"wheel arena allocation/lockfree qualification failed\n");return 2;}
    }
    if(!hfx_history_init(&e->history,(unsigned)(e->iface?e->capture_workers:(int)e->n_inputs))){fprintf(stderr,"history slab allocation failed\n");return 2;}
    if(!monitor_init(&e->monitor,2048,NDR_MAX_EPISODES)){fprintf(stderr,"VLAN.5i authority/rate initialization failed\n");return 2;}
    if(e->l7_memory && !hfx_fp_init(&e->frame_pool,e->frame_capacity)){
        fprintf(stderr,"frame payload pool allocation/lockfree qualification failed\n");return 2;
    }
    if(e->l7_enabled){
        for(unsigned shard=0;shard<e->n_shards;shard++){
            if(!hfx_l7_init(&e->l7[shard])){fprintf(stderr,"L7 session pool allocation failed\n");return 2;}
        }
        for(unsigned i=0;!e->l7_memory && i<e->n_inputs;i++){
            e->l7_fd[i]=open(e->capture_paths[i],O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
            if(e->l7_fd[i]<0){perror("L7 offline capture reference");return 2;}
        }
    }
    if(!hfx_packet_init(&e->packet,e->cap)){fprintf(stderr,"packet arena allocation/lockfree qualification failed\n");return 2;}
    for(unsigned t=0;t<TRACKS;t++)for(unsigned sh=0;sh<MAX_SHARDS;sh++)atomic_init(&e->sort_failed[t][sh],false);
    for(unsigned k=0;k<4;k++)atomic_init(&e->admission[k],0);
    atomic_init(&e->slot_no_credit_drops,0);atomic_init(&e->slot_contention_drops,0);atomic_init(&e->slot_allocator_errors,0);
    atomic_init(&e->lease_generation_exhausted,0);atomic_init(&e->lease_pin_exhausted,0);atomic_init(&e->lease_claim_denied,0);atomic_init(&e->lease_shutdown_stall,0);
#ifdef HFX_CONTROL_ENABLED
    if(e->control_socket){
        e->control=calloc(1,sizeof *e->control);
        if(!e->control||!hfx_ctrl_start(e->control,&e->attack_index,e->control_socket,
          e->control_journal,e->control_root,e->control_pubkey,e->claim_socket,e->runtime_key)){
            fprintf(stderr,"cold control initialization failed (fail closed)\n");return 2;
        }
    }
#endif
    if(!hfx_sd_init(&e->slabs,nonce)||!hfx_sd_history(&e->slabs,&e->history)){
        fprintf(stderr,"history directory registration failed\n");return 2;
    }
    if(e->l7_enabled)for(unsigned shard=0;shard<e->n_shards;shard++)
        if(!hfx_sd_l7(&e->slabs,&e->l7[shard],shard)){fprintf(stderr,"L7 directory registration failed\n");return 2;}
    if(!hfx_sd_packet(&e->slabs,&e->packet)){fprintf(stderr,"packet directory registration failed\n");return 2;}
    if(e->l7_memory&&!hfx_sd_frames(&e->slabs,&e->frame_pool)){fprintf(stderr,"frame directory registration failed\n");return 2;}
    for(unsigned shard=0;shard<e->n_shards;shard++)
        if(!hfx_sd_sort(&e->slabs,&e->sort[shard],shard)){fprintf(stderr,"sorting directory registration failed\n");return 2;}
    if(e->monitor.enabled&&!hfx_sd_authority(&e->slabs,&e->monitor.ingress.authority,&e->monitor.rates)){
        fprintf(stderr,"authority directory registration failed\n");return 2;
    }
    if(e->retention_records)for(unsigned w=0;w<e->n_inputs;w++){
        if(!hfx_ret_init(&e->retention[w],w,e->retention_records,e->retention_bytes)||
           !hfx_sd_retention(&e->slabs,&e->retention[w])){fprintf(stderr,"retention arena initialization failed\n");return 2;}
    }
    if(!hfx_sd_seal(&e->slabs)){fprintf(stderr,"slab directory seal failed\n");return 2;}
#ifdef HFX_IOC_OFFLINE_ENABLED
    if(e->ioc_journal){
        uint32_t caps[HR_TYPES];for(unsigned i=0;i<HR_TYPES;i++)caps[i]=e->ioc_capacity;
        e->ioc_store=hr_open_history(e->ioc_journal,e->ioc_arena_bytes,caps,e->ioc_generation);
        if(!e->ioc_store){fprintf(stderr,"IOC historical journal replay HOLD\n");return 2;}
        for(unsigned sh=0;sh<e->n_shards;sh++)if(!nr_screen_open(&e->ioc_screen[sh],e->ioc_store,e->ioc_generation)){
            for(unsigned k=0;k<sh;k++)nr_screen_close(&e->ioc_screen[k]);
            hr_close(e->ioc_store);fprintf(stderr,"IOC worker registration HOLD\n");return 2;
        }
    }
#endif
    const int ncap=e->iface?e->capture_workers:(int)e->n_inputs;
    pthread_t capthread[MAX_CAPTURES],sortthread[TRACKS][MAX_SHARDS],analysisthread[TRACKS][MAX_SHARDS];
    Worker w[TRACKS][MAX_SHARDS];CaptureArg ca[MAX_CAPTURES];
    for(unsigned t=0;t<TRACKS;t++)for(unsigned s=0;s<e->n_shards;s++){
        w[t][s]=(Worker){.e=e,.track=t,.shard=(int)s};
        if(pthread_create(&analysisthread[t][s],NULL,analyze_worker,&w[t][s]))abort();
        if(pthread_create(&sortthread[t][s],NULL,sort_worker,&w[t][s]))abort();
    }
    for(int i=0;i<ncap;i++){
        ca[i]=(CaptureArg){.e=e,.index=i};
        if(pthread_create(&capthread[i],NULL,capture_worker,&ca[i]))abort();
    }
    for(int i=0;i<ncap;i++)pthread_join(capthread[i],NULL);
    atomic_store_explicit(&e->capture_done,true,memory_order_release);
    for(unsigned t=0;t<TRACKS;t++)for(unsigned s=0;s<e->n_shards;s++)pthread_join(sortthread[t][s],NULL);
    for(unsigned t=0;t<TRACKS;t++)for(unsigned s=0;s<e->n_shards;s++)pthread_join(analysisthread[t][s],NULL);
#ifdef HFX_CONTROL_ENABLED
    if(e->control)hfx_ctrl_stop(e->control);
#endif
    if(e->l7_memory)hfx_fp_active=&e->frame_pool;
    if(e->l7_enabled)for(unsigned sh=0;sh<e->n_shards;sh++){hfx_ip_frag_finish(&e->l7[sh]);hfx_l7_stream_finish(&e->l7[sh]);}
    uint64_t unrecycled=0;
    for(uint32_t i=0;i<e->cap;i++)if(ns_phase(atomic_load_explicit(&hfx_packet_slots(&e->packet)[i].lease.word,memory_order_acquire))!=NS_FREE)unrecycled++;
    uint64_t pkt[TRACKS]={0},wire[TRACKS]={0},syn[TRACKS]={0},bad[TRACKS]={0},sumcheck[TRACKS]={0};
    for(unsigned t=0;t<TRACKS;t++)for(unsigned sh=0;sh<e->n_shards;sh++){
        Analysis *a=&e->results[t][sh];
        pkt[t]+=a->packets;wire[t]+=a->wire_bytes;syn[t]+=a->syn;bad[t]+=a->regressions;sumcheck[t]^=a->checksum;
    }
    if(!hfx_packet_pool_clean(&e->packet))atomic_fetch_add(&e->retire_errors,1);
    const HfxVlanRunGate completion={
        .capture_errors=atomic_load(&e->session_skips),.clock_failures=atomic_load(&e->clock_failures),
        .pool_drops=atomic_load(&e->dropped),.kernel_drops=atomic_load(&e->live_loss_kernel),
        .unrecycled=unrecycled,.retire_errors=atomic_load(&e->retire_errors),
        .rejected_l2=atomic_load(&e->vlan_rejected),.rejected_ip=atomic_load(&e->vlan_invalid_ip),
        .accepted=atomic_load(&e->accepted),.immediate_packets=atomic_load(&e->immediate.packets),
        .immediate_bytes=atomic_load(&e->immediate.bytes),.packets={pkt[0],pkt[1]},
        .bytes={wire[0],wire[1]},.track_check={sumcheck[0],sumcheck[1]}
    };
    ISummary monitor_stats;bool monitor_complete=monitor_summary(&e->monitor,completion.accepted,&monitor_stats);
    uint64_t admission[4],track_admission[2][4]={{0}};
    for(unsigned k=0;k<4;k++)admission[k]=atomic_load(&e->admission[k]);
    for(unsigned t=0;t<2;t++)for(unsigned sh=0;sh<e->n_shards;sh++)
        for(unsigned k=0;k<4;k++)track_admission[t][k]+=e->results[t][sh].admission[k];
    bool admission_complete=nb_counts_complete(completion.accepted,admission,track_admission);
    uint64_t full_flow_wire[TRACKS]={0};bool full_flow_wire_ok=true;
    for(unsigned t=0;t<TRACKS;t++)for(unsigned sh=0;sh<e->n_shards;sh++){
        const Analysis *a=&e->results[t][sh];
        if(a->full_flow_wire_overflow||!hl_add(&full_flow_wire[t],a->full_flow_wire_bytes))full_flow_wire_ok=false;
    }
    const bool history_complete=full_flow_wire_ok&&full_flow_wire[0]==full_flow_wire[1]&&hfx_history_complete_bytes(&e->history,admission[NB_FULL_FLOW],full_flow_wire[0]);
    bool retention_complete=true;
    if(e->retention_records)for(unsigned w=0;w<e->n_inputs;w++){
        const HfxRetStats*z=&e->retention[w].stats;
        if(z->invalid||z->late||z->record_full||z->byte_full||z->pinned||z->exhausted)retention_complete=false;
    }
    const unsigned completion_failures=hfx_vlan_run_failures(&completion)|(monitor_complete?0u:M5I_COMPLETION)|(admission_complete?0u:(1u<<11))|(history_complete?0u:(1u<<12))|(retention_complete?0u:(1u<<13))|((bad[0]||bad[1])?(1u<<14):0u);
    printf("{\"status\":\"%s\",\"pipeline\":\"lock_free_fixed_slot_pool\",\"capture_workers\":%d,\"sort_workers\":%u,\"analyze_workers\":%u,\"slots\":%u,",
        completion_failures?"INCOMPLETE":"COMPLETE",ncap,2*e->n_shards,2*e->n_shards,e->cap);
    printf("\"completion_failures\":%u,\"history_complete\":%s,",completion_failures,history_complete?"true":"false");
    printf("\"admission\":{\"complete\":%s,\"non_ip\":%" PRIu64 ",\"policy_hold\":%" PRIu64 ",\"endpoint_only\":%" PRIu64 ",\"full_flow\":%" PRIu64 "},",admission_complete?"true":"false",admission[0],admission[1],admission[2],admission[3]);
    printf("\"pool_index\":\"sparse_64_second_time_wheel_with_fallback\",\"pool_bitmap_words_scanned\":%" PRIu64 ",",atomic_load(&e->bitmap_scans));
    printf("\"time_directory\":{\"seconds\":%u,\"assigned\":%" PRIu64 ",\"bucket_reuses\":%" PRIu64 ","
           "\"fallback_assignments\":%" PRIu64 ",\"slot_words_scanned\":%" PRIu64 ",\"summary_words_scanned\":%" PRIu64 "},",
        TIME_BUCKETS,atomic_load(&e->wheel_assignments),atomic_load(&e->wheel_reuses),
        atomic_load(&e->wheel_fallbacks),atomic_load(&e->wheel_reads),atomic_load(&e->wheel_summary_reads));
    printf("\"retirement\":{\"incomplete_slots_at_eof\":%" PRIu64 ",\"errors\":%" PRIu64 "},",unrecycled,atomic_load(&e->retire_errors));
    printf("\"slot_leases\":{\"generation_exhausted_probes\":%" PRIu64 ",\"pin_exhausted_probes\":%" PRIu64 ",\"claim_denied\":%" PRIu64 ",\"eof_stalls\":%" PRIu64 "},",
        atomic_load(&e->lease_generation_exhausted),atomic_load(&e->lease_pin_exhausted),atomic_load(&e->lease_claim_denied),atomic_load(&e->lease_shutdown_stall));
    printf("\"packet_allocator\":{\"no_credit_drops\":%" PRIu64 ",\"contention_drops\":%" PRIu64 ",\"errors\":%" PRIu64 ",\"search_retries\":%" PRIu64 ",\"lookup_word_visits\":%" PRIu64 "},",
        atomic_load(&e->slot_no_credit_drops),atomic_load(&e->slot_contention_drops),atomic_load(&e->slot_allocator_errors),atomic_load(&e->packet.scan_retries),atomic_load(&e->packet.word_visits));
    printf("\"run_nonce\":\"%s\",\"ordering_clock\":\"%s\",",e->run_nonce,e->sort_by_capture?"original_pcap_timestamp":"local_receive_monotonic");
    printf("\"local_receive_timestamps\":true,\"packet_id_fields\":[\"run_nonce\",\"receive_utc_ns\",\"src_ip\",\"src_port\",\"dst_ip\",\"dst_port\",\"protocol\",\"capture_source\",\"capture_interface\",\"capture_section\",\"vlan_domain\",\"ingress_sequence\"],");
    printf("\"recorded\":%" PRIu64 ",\"pool_drops\":%" PRIu64 ",\"capture_errors\":%" PRIu64 ",\"invalid_network_headers\":%" PRIu64 ",\"source_snaplen_truncated_records\":%" PRIu64 ",\"prefix_skipped_bytes\":%" PRIu64 ",\"kernel_drops\":%" PRIu64 ",",
        atomic_load(&e->accepted),atomic_load(&e->dropped),atomic_load(&e->session_skips),atomic_load(&e->invalid),atomic_load(&e->pcap_truncated),atomic_load(&e->prefix_skipped_bytes),atomic_load(&e->live_loss_kernel));
    printf("\"clock_failures\":%" PRIu64 ",",atomic_load(&e->clock_failures));
    printf("\"vlan\":{\"tagged_packets\":%" PRIu64 ",\"auxiliary_packets\":%" PRIu64 ",\"rejected_l2\":%" PRIu64 ",\"rejected_ip\":%" PRIu64 ",\"shared_l2_domain\":%s},",atomic_load(&e->vlan_tagged),atomic_load(&e->vlan_auxiliary),atomic_load(&e->vlan_rejected),atomic_load(&e->vlan_invalid_ip),e->shared_l2_domain?"true":"false");
    printf("\"capture_formats\":{\"direct_native_pcapng_packets\":%" PRIu64 ",\"native_pcapng_sections\":%" PRIu64 ",\"opaque_blocks\":%" PRIu64 ",\"pcapng_full_block_validation\":true},",
           atomic_load(&e->native_pcapng_frames),atomic_load(&e->native_pcapng_sections),atomic_load(&e->native_pcapng_opaque));
    printf("\"immediate\":{\"packets\":%" PRIu64 ",\"bytes\":%" PRIu64 ",\"tcp_syn\":%" PRIu64 "},",
        atomic_load(&e->immediate.packets),atomic_load(&e->immediate.bytes),atomic_load(&e->immediate.syn));
    printf("\"tracks\":[");
    for(unsigned t=0;t<TRACKS;t++){
        if(t)printf(",");
        printf("{\"reorder_ms\":%" PRIu64 ",\"shards\":[",e->reorder_ns[t]/UINT64_C(1000000));
        for(unsigned s=0;s<e->n_shards;s++){
            Analysis *a=&e->results[t][s];if(s)printf(",");
            printf("{\"id\":%u,\"packets\":%" PRIu64 ",\"bytes\":%" PRIu64 ",\"syn\":%" PRIu64 ",\"out_of_order\":%" PRIu64 ",\"batches\":%" PRIu64 "}",s,a->packets,a->wire_bytes,a->syn,a->regressions,a->batches);
        }
        printf("],\"packets\":%" PRIu64 ",\"bytes\":%" PRIu64 ",\"syn\":%" PRIu64 ",\"out_of_order\":%" PRIu64 ",\"checksum\":%" PRIu64 "}",pkt[t],wire[t],syn[t],bad[t],sumcheck[t]);
    }
    if(e->l7_enabled){
        HfxL7Stats totals={0};
        for(unsigned sh=0;sh<e->n_shards;sh++){
            HfxL7Stats *v=&e->l7[sh].stats;
#define AGG(f) totals.f+=v->f
            AGG(packets);AGG(tcp_packets);AGG(payload_packets);AGG(segments);AGG(ip_fragments);AGG(truncated);
            AGG(flows_created);AGG(flow_reuse);AGG(flow_overflows);AGG(udp_flows);AGG(icmp_flows);AGG(other_flows);AGG(flow_late);AGG(control_only_tcp);AGG(handshake_overflow);AGG(handshake_admitted);AGG(http_event_overflow);
            AGG(flow_input_packets);AGG(flow_input_bytes);AGG(flow_accounted_packets);AGG(flow_accounted_bytes);AGG(flow_overflow_bytes);
            AGG(frag_completed);AGG(frag_incomplete);AGG(frag_overflows);AGG(frag_conflicts);AGG(frag_unsupported);AGG(unfinished_tcp_streams);AGG(unfinished_http_messages);
            AGG(udp_frag_completed);AGG(udp_frag_invalid);AGG(udp_frag_payload_bytes);AGG(udp_frag_reference_hold);AGG(udp_frag_header_skipped);
            AGG(udp_frag_checksum_valid);AGG(udp_frag_checksum_absent);AGG(udp_frag_checksum_bad);AGG(udp_frag_read_hold);
            AGG(dns.queries);AGG(dns.responses);AGG(dns.matched);AGG(dns.repeated_queries);AGG(dns.duplicate_responses);AGG(dns.unmatched_responses);AGG(dns.expired_pending);AGG(dns.pending_at_end);AGG(dns.capacity_hold);AGG(dns.late_hold);AGG(dns.reuse_hold);AGG(dns.ambiguous_responses);AGG(dns.malformed);AGG(dns.profile_hold);AGG(dns.checksum_hold);AGG(dns.reference_hold);AGG(dns.header_skipped);
            AGG(sessions_created);AGG(sessions_closed);AGG(sessions_reused);AGG(session_evictions);AGG(session_overflows);
            AGG(tls.records);AGG(tls.handshake_records);AGG(tls.appdata_records);AGG(tls.encrypted_bytes);
            AGG(tls.client_hellos);AGG(tls.server_hellos);AGG(tls.sni_present);AGG(tls.alpn_present);
            AGG(tls.ech_advertised);AGG(tls.malformed);AGG(tls.oversized_hello);AGG(tls.partial_hello);
            AGG(tls.version_tls13);AGG(tls.opaque_handshakes);
            AGG(non_http);AGG(requests);AGG(responses);AGG(paired);AGG(interim);AGG(chunked);AGG(bodies_bytes);
            AGG(malformed);AGG(http_ambiguous);AGG(headers_too_large);AGG(stream_gaps);AGG(reference_gaps);AGG(retrans);AGG(overlaps);
            AGG(overlap_conflicts);AGG(pending_overflow);AGG(read_errors);AGG(midstream);AGG(tunnels);AGG(header_only_skipped);AGG(attack_gaps);
#undef AGG
        }
        printf("],\"l7\":{\"mode\":\"%s\",\"evidence_status\":\"%s\",\"session_pool_per_shard\":%u,",
            e->l7_memory?"generation_safe_frame_pool_no_replay":"sorted_pcap_refs_no_replay",
            (totals.reference_gaps||totals.read_errors||totals.pending_overflow)?"PARTIAL_HOLD":"NO_REFERENCE_GAPS_OBSERVED",HFX_L7_SESSIONS);
        printf("\"flows\":%" PRIu64 ",\"udp_flows\":%" PRIu64 ",\"icmp_flows\":%" PRIu64 ",\"flow_overflows\":%" PRIu64 ",\"tcp_packets\":%" PRIu64 ",\"sessions\":%" PRIu64 ",\"closed\":%" PRIu64 ",\"reused\":%" PRIu64 ",\"overflows\":%" PRIu64 ",",totals.flows_created,totals.udp_flows,totals.icmp_flows,totals.flow_overflows,totals.tcp_packets,totals.sessions_created,totals.sessions_closed,totals.sessions_reused,totals.session_overflows);
        printf("\"flow_accounting\":{\"status\":\"%s\",\"input_packets\":%" PRIu64 ",\"input_bytes\":%" PRIu64
            ",\"accounted_packets\":%" PRIu64 ",\"accounted_bytes\":%" PRIu64 ",\"overflow_bytes\":%" PRIu64 "},",
            (totals.flow_input_packets-totals.flow_accounted_packets!=totals.flow_overflows||
             totals.flow_input_bytes-totals.flow_accounted_bytes!=totals.flow_overflow_bytes)?"ACCOUNTING_HOLD":
            totals.flow_overflows?"CAPACITY_HOLD":"NO_CAPACITY_GAPS_OBSERVED",
            totals.flow_input_packets,totals.flow_input_bytes,totals.flow_accounted_packets,totals.flow_accounted_bytes,totals.flow_overflow_bytes);
        uint64_t event_total=0;for(unsigned sh=0;sh<e->n_shards;sh++)event_total+=e->l7[sh].event_used;
        printf("\"tls_metadata\":{\"client_hellos\":%" PRIu64 ",\"server_hellos\":%" PRIu64
            ",\"records\":%" PRIu64 ",\"encrypted_records\":%" PRIu64 ",\"encrypted_bytes\":%" PRIu64
            ",\"sni_present\":%" PRIu64 ",\"alpn_present\":%" PRIu64 ",\"ech_advertised\":%" PRIu64
            ",\"tls13_supported\":%" PRIu64 ",\"malformed_hold\":%" PRIu64 ",\"oversized_hold\":%" PRIu64
            ",\"partial_hold\":%" PRIu64 ",\"opaque_handshakes\":%" PRIu64 ",\"decrypted\":false},",
            totals.tls.client_hellos,totals.tls.server_hellos,totals.tls.records,totals.tls.appdata_records,
            totals.tls.encrypted_bytes,totals.tls.sni_present,totals.tls.alpn_present,totals.tls.ech_advertised,
            totals.tls.version_tls13,totals.tls.malformed,totals.tls.oversized_hello,totals.tls.partial_hello,
            totals.tls.opaque_handshakes);
        printf("\"http_events\":%" PRIu64 ",\"http_event_overflow\":%" PRIu64 ",\"requests\":%" PRIu64 ",\"responses\":%" PRIu64 ",\"paired\":%" PRIu64 ",\"interim\":%" PRIu64 ",\"chunked\":%" PRIu64 ",\"body_bytes\":%" PRIu64 ",",event_total,totals.http_event_overflow,
            totals.requests,totals.responses,totals.paired,totals.interim,totals.chunked,totals.bodies_bytes);
        printf("\"unfinished_tcp_streams\":%" PRIu64 ",\"unfinished_http_messages\":%" PRIu64 ",\"gaps\":%" PRIu64 ",\"reference_gaps\":%" PRIu64 ",\"retrans\":%" PRIu64 ",\"overlaps\":%" PRIu64 ",\"malformed\":%" PRIu64 ",\"ambiguous\":%" PRIu64 ",",totals.unfinished_tcp_streams,totals.unfinished_http_messages,totals.stream_gaps,totals.reference_gaps,totals.retrans,totals.overlaps,totals.malformed,totals.http_ambiguous);
        printf("\"ip_fragments_observed\":%" PRIu64 ",\"fragments_hold\":%" PRIu64 ",\"truncated_hold\":%" PRIu64 ",\"pending_overflow\":%" PRIu64 ",\"read_errors\":%" PRIu64 ",\"header_only_skipped\":%" PRIu64 ",",totals.ip_fragments,totals.ip_fragments,totals.truncated,totals.pending_overflow,totals.read_errors,totals.header_only_skipped);
        printf("\"control_only_tcp\":%" PRIu64 ",\"midstream\":%" PRIu64 ",\"tunnels\":%" PRIu64 ",\"non_http\":%" PRIu64 ",\"attack_gaps\":%" PRIu64 ",\"overlap_conflicts\":%" PRIu64 ",\"session_samples\":[",totals.control_only_tcp,totals.midstream,totals.tunnels,totals.non_http,totals.attack_gaps,totals.overlap_conflicts);
        unsigned shown=0;
        for(unsigned sh=0;sh<e->n_shards && shown<8;sh++)for(unsigned j=0;j<HFX_L7_SESSIONS && shown<8;j++){
            HfxTcpSession *ss=&hfx_l7_sessions(&e->l7[sh])[j];if(!ss->used)continue;
            if(shown++)printf(",");
            printf("{\"shard\":%u,\"id\":%" PRIu64 ",\"ports\":[%u,%u],\"closed\":%s",sh,ss->id,ss->key.port[0],ss->key.port[1],ss->closed?"true":"false");
            hfx_vlan_report_domain(&ss->key.domain);printf("}");
        }
        printf("],\"fragment_reassembly\":{\"completed_tcp_datagrams\":%" PRIu64 ",\"incomplete_datagrams\":%" PRIu64 ",\"conflicting_fragments\":%" PRIu64 ",\"pool_overflows\":%" PRIu64 ",\"unsupported\":%" PRIu64 "},",totals.frag_completed,totals.frag_incomplete,totals.frag_conflicts,totals.frag_overflows,totals.frag_unsupported);
        printf("\"udp_fragment_reassembly\":{\"structurally_complete\":%" PRIu64 ",\"invalid_transport\":%" PRIu64
            ",\"declared_payload_bytes\":%" PRIu64 ",\"reference_hold\":%" PRIu64 ",\"header_only_skipped\":%" PRIu64
            ",\"checksum_verified\":false,\"checksum_valid\":%" PRIu64 ",\"checksum_absent\":%" PRIu64 ",\"checksum_bad\":%" PRIu64 ",\"read_hold\":%" PRIu64 "},",
            totals.udp_frag_completed,totals.udp_frag_invalid,totals.udp_frag_payload_bytes,totals.udp_frag_reference_hold,
            totals.udp_frag_header_skipped,totals.udp_frag_checksum_valid,totals.udp_frag_checksum_absent,totals.udp_frag_checksum_bad,totals.udp_frag_read_hold);
        printf("\"dns\":{\"queries\":%" PRIu64 ",\"responses\":%" PRIu64 ",\"matched\":%" PRIu64 ",\"repeated_queries\":%" PRIu64 ",\"duplicate_responses\":%" PRIu64 ",\"unmatched_responses\":%" PRIu64 ",\"expired_pending\":%" PRIu64 ",\"pending_at_end\":%" PRIu64 ",\"capacity_hold\":%" PRIu64 ",\"late_hold\":%" PRIu64 ",\"reuse_hold\":%" PRIu64 ",\"ambiguous_responses\":%" PRIu64 ",\"malformed\":%" PRIu64 ",\"profile_hold\":%" PRIu64 ",\"checksum_hold\":%" PRIu64 ",\"reference_hold\":%" PRIu64 ",\"header_skipped\":%" PRIu64 "},",totals.dns.queries,totals.dns.responses,totals.dns.matched,totals.dns.repeated_queries,totals.dns.duplicate_responses,totals.dns.unmatched_responses,totals.dns.expired_pending,totals.dns.pending_at_end,totals.dns.capacity_hold,totals.dns.late_hold,totals.dns.reuse_hold,totals.dns.ambiguous_responses,totals.dns.malformed,totals.dns.profile_hold,totals.dns.checksum_hold,totals.dns.reference_hold,totals.dns.header_skipped);
        printf("\"tls_session_samples\":[");unsigned shown_tls=0;
        for(unsigned sh=0;sh<e->n_shards && shown_tls<8;sh++)for(unsigned j=0;j<HFX_L7_SESSIONS && shown_tls<8;j++){
            HfxTcpSession *ss=&hfx_l7_sessions(&e->l7[sh])[j];if(!ss->used||ss->l7_protocol!=2)continue;
            if(shown_tls++)printf(",");
            printf("{\"shard\":%u,\"session_id\":%" PRIu64 ",\"ports\":[%u,%u],\"client_hello_seen\":%s,\"server_hello_seen\":%s,\"sni_hash64\":%" PRIu64 ",\"alpn_first_hash64\":%" PRIu64 ",\"ech_advertised\":%s",
                sh,ss->id,ss->key.port[0],ss->key.port[1],
                (ss->dir[0].tls.parsed_hello&&ss->dir[0].tls.message_type==1)||
                (ss->dir[1].tls.parsed_hello&&ss->dir[1].tls.message_type==1)?"true":"false",
                (ss->dir[0].tls.parsed_hello&&ss->dir[0].tls.message_type==2)||
                (ss->dir[1].tls.parsed_hello&&ss->dir[1].tls.message_type==2)?"true":"false",
                ss->dir[0].tls.sni_hash?ss->dir[0].tls.sni_hash:ss->dir[1].tls.sni_hash,
                ss->dir[0].tls.alpn_hash?ss->dir[0].tls.alpn_hash:ss->dir[1].tls.alpn_hash,
                (ss->dir[0].tls.ech||ss->dir[1].tls.ech)?"true":"false");
            hfx_vlan_report_domain(&ss->key.domain);printf("}");
        }
        printf("],");
        printf("\"http_event_samples\":[");unsigned shown_events=0;
        for(unsigned sh=0;sh<e->n_shards && shown_events<8;sh++)for(unsigned j=0;j<e->l7[sh].event_used && shown_events<8;j++){
            HfxHttpEvent *evt=&hfx_l7_events(&e->l7[sh])[j];
            if(shown_events++)printf(",");
            printf("{\"shard\":%u,\"session_id\":%" PRIu64 ",\"ordinal\":%" PRIu64 ",\"kind\":%u,\"method\":%u,\"status\":%u,\"header_count\":%u,\"body_bytes\":%" PRIu64 ",\"chunked\":%s",sh,evt->session_id,evt->ordinal,evt->kind,evt->method,evt->status,evt->headers,evt->body_bytes,evt->chunked?"true":"false");
            hfx_vlan_report_domain(&evt->domain);printf("}");
        }
        printf("]}");
    }else printf("]");
    printf(",\"overlap\":{\"last_ingest_monotonic_ns\":%" PRIu64 ",\"tracks\":[",atomic_load(&e->last_ingest_ns));
    for(unsigned t=0;t<TRACKS;t++){
        if(t)printf(",");
        uint64_t last=atomic_load(&e->last_ingest_ns);
        uint64_t first_sort=atomic_load(&e->first_sort_ns[t]);
        uint64_t first_analyze=atomic_load(&e->first_analyze_ns[t]);
        printf("{\"sort_started_before_last_ingest\":%s,\"analyze_started_before_last_ingest\":%s}",
            first_sort&&first_sort<last?"true":"false",first_analyze&&first_analyze<last?"true":"false");
    }
    printf("]},\"id_samples\":[");
    unsigned sn=atomic_load(&e->samples_saved);if(sn>ID_SAMPLE)sn=ID_SAMPLE;
    for(unsigned i=0;i<sn;i++){if(i)printf(",");show_id(&e->id_samples[i]);}
    printf("],");monitor_report(&e->monitor,&monitor_stats,monitor_complete,atomic_load(&e->last_ingest_ns));
    printf("\"equal_track_count\":%s,",pkt[0]==pkt[1]?"true":"false");
    /* Signed offline qualification is deliberately detached from the hot path.
     * Untrusted packets and candidate alarms must never promote themselves. */
#ifdef HFX_CONTROL_ENABLED
    if(e->control){
        printf("\"proof_admission\":{\"mode\":\"AUTHENTICATED_LOCAL_IPC_V11_16\","
               "\"live_bridge\":\"LOCAL_PEERCRED_MAILBOX\","
               "\"permits_submitted\":%" PRIu64 ",\"permits_admitted\":%" PRIu64 ","
               "\"permits_rejected\":%" PRIu64 ",\"root_records\":%" PRIu64 ","
               "\"root_failures\":%" PRIu64 ",\"runtime_claims\":%" PRIu64 ",\"incident_lookups\":%" PRIu64 ",\"degraded\":%s,"
               "\"auto_mitigation\":false,\"source_ip_is_proof\":false},",
               atomic_load(&e->control->ipc.accepted),atomic_load(&e->control->proofs_admitted),
               atomic_load(&e->control->proofs_rejected),atomic_load(&e->control->root_published),
               atomic_load(&e->control->root_failed),atomic_load(&e->control->claims.issued),
               atomic_load(&e->control->claims.lookups),atomic_load(&e->control->degraded)?"true":"false");
    }else
#endif
    printf("\"proof_admission\":{\"mode\":\"VLAN_LEGACY_PROOF_DISABLED\",\"live_bridge\":\"DISABLED\",\"proven_attack_windows\":0,\"auto_mitigation\":false,\"source_ip_is_proof\":false},");
    if(e->l7_memory)printf("\"frame_pool\":{\"slots\":%u,\"stored\":%" PRIu64 ",\"admission_misses\":%" PRIu64 ",\"oversized\":%" PRIu64 ",\"read_failures\":%" PRIu64 ",\"peak_live\":%" PRIu64 ",\"remaining_live\":%" PRIu64 ",\"free_slots\":%u,\"saturation_events\":%" PRIu64 ",\"recovery_events\":%" PRIu64 ",\"fast_full_rejects\":%" PRIu64 ",\"claim_word_visits\":%" PRIu64 ",\"retired_blocks\":%" PRIu64 "},",e->frame_capacity,atomic_load(&e->frame_pool.stored),atomic_load(&e->frame_pool.acquire_fail),atomic_load(&e->frame_pool.oversized),atomic_load(&e->frame_pool.read_fail),atomic_load(&e->frame_pool.peak_blocks),atomic_load(&e->frame_pool.live_blocks),atomic_load(&e->frame_pool.free_count),atomic_load(&e->frame_pool.saturation_events),atomic_load(&e->frame_pool.recovery_events),atomic_load(&e->frame_pool.fast_full_rejects),atomic_load(&e->frame_pool.claim_word_visits),atomic_load(&e->frame_pool.retired_blocks));
    printf("\"evidence_retention\":{\"enabled\":%s,\"status\":\"%s\",\"seconds\":600,\"buckets\":%u,\"clock\":\"receive_monotonic\",\"persistent\":false,\"lanes\":[",
        e->retention_records?"true":"false",!e->retention_records?"DISABLED":retention_complete?"NO_REJECTION_OBSERVED":"RETENTION_HOLD",HFX_RET_BUCKETS);
    if(e->retention_records)for(unsigned w=0;w<e->n_inputs;w++){
        const HfxRetention*r=&e->retention[w];const HfxRetStats*z=&r->stats;
        printf("%s{\"lane\":%u,\"slab_id\":%" PRIu64 ",\"allocated_bytes\":%zu,\"records_per_second\":%u,\"bytes_per_second\":%u,\"lifetime_admitted\":%" PRIu64 ",\"lifetime_captured_bytes\":%" PRIu64 ",\"truncated\":%" PRIu64 ",\"invalid\":%" PRIu64 ",\"late\":%" PRIu64 ",\"record_full\":%" PRIu64 ",\"byte_full\":%" PRIu64 ",\"pinned\":%" PRIu64 ",\"exhausted\":%" PRIu64 "}",
            w?",":"",w,r->arena.slab_id,r->arena.bytes,r->per_records,r->per_bytes,z->admitted,z->bytes,z->truncated,z->invalid,z->late,z->record_full,z->byte_full,z->pinned,z->exhausted);
    }
    printf("]},");
#ifdef HFX_IOC_OFFLINE_ENABLED
    bool ioc_failed=false;
    if(e->ioc_store){
        uint64_t total[4]={0};
        for(unsigned sh=0;sh<e->n_shards;sh++){
            const NrScreen *z=&e->ioc_screen[sh];if(z->errors||z->used||z->reader.store)ioc_failed=true;
            for(unsigned j=0;j<4;j++)if(UINT64_MAX-total[j]<z->count[j])ioc_failed=true;else total[j]+=z->count[j];
        }
        uint64_t screened=0;for(unsigned j=0;j<4;j++)if(UINT64_MAX-screened<total[j])ioc_failed=true;else screened+=total[j];
        if(screened!=pkt[0])ioc_failed=true;
        printf("\"ioc_screen\":{\"historical_generation\":%u,\"skip\":%" PRIu64 ",\"miss\":%" PRIu64 ",\"candidate\":%" PRIu64 ",\"hold\":%" PRIu64 ",\"screened\":%" PRIu64 ",\"failed\":%s,\"authority\":false},",e->ioc_generation,total[NI_SKIP],total[NI_MISS],total[NI_CANDIDATE],total[NI_HOLD],screened,ioc_failed?"true":"false");
        hr_close(e->ioc_store);e->ioc_store=NULL;
    }
#endif
    hfx_history_report(&e->history);
    printf("}\n");
    int rc=completion_failures?1:0;
#ifdef HFX_IOC_OFFLINE_ENABLED
    if(ioc_failed)rc=1;
#endif
    if(!hfx_sd_unseal(&e->slabs))rc=1;
    if(e->retention_records)for(unsigned w=0;w<e->n_inputs;w++){
        if(!hfx_sd_retire(&e->slabs,&e->retention[w].arena)||!hfx_ret_end(&e->retention[w]))rc=1;
    }
    if(e->monitor.enabled&&!hfx_sd_authority_retire(&e->slabs,&e->monitor.ingress.authority,&e->monitor.rates))rc=1;
    if(!hfx_sd_retire(&e->slabs,&e->packet.arena))rc=1;
    if(e->l7_memory&&!hfx_sd_retire(&e->slabs,&e->frame_pool.arena))rc=1;
    for(unsigned shard=0;shard<e->n_shards;shard++){
        if(!hfx_sd_retire(&e->slabs,&e->sort[shard].arena))rc=1;
        hfx_sort_end(&e->sort[shard]);
    }
    if(!hfx_sd_retire(&e->slabs,&e->history.arena))rc=1;
    if(e->l7_enabled)for(unsigned shard=0;shard<e->n_shards;shard++)
        if(!hfx_sd_retire(&e->slabs,&e->l7[shard].arena))rc=1;
    hfx_history_destroy(&e->history);
#ifdef HFX_CONTROL_ENABLED
    if(e->control){if(atomic_load(&e->control->degraded))rc=1;free(e->control);}
#endif
    for(unsigned i=0;i<MAX_CAPTURES;i++)if(e->l7_fd[i]>=0)close(e->l7_fd[i]);
    if(e->l7_enabled)for(unsigned shard=0;shard<e->n_shards;shard++)hfx_l7_destroy(&e->l7[shard]);
    if(e->l7_memory && atomic_load_explicit(&e->frame_pool.live_blocks,memory_order_acquire)){
        fprintf(stderr,"live frame leases not fully released during teardown\n");
        rc=1;
    }
    if(!monitor_destroy(&e->monitor))rc=1;
    if(e->l7_memory)hfx_fp_destroy(&e->frame_pool);
    hfx_packet_end(&e->packet);free(e);return rc;
}
