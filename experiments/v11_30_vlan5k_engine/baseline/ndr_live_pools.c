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
#include "ndr_vlan_report.h"
#include "ndr_vlan_run_gate.h"
#include "ndr_ingress_abi.h"
#include "ndr_tcp_http.h"
#include "ndr_pcapng_stream.h"
#include <arpa/inet.h>
#ifdef __linux__
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <linux/if_packet.h>
#include "ndr_vlan_linux.h"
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
#define CAP_FREE 0u
#define CAP_WRITING 1u
#define CAP_LIVE 2u
#define CAP_RETIRING 3u
#define BATCH_FREE 0u
#define BATCH_WRITING 1u
#define BATCH_READY 2u
#define BATCH_ANALYZING 3u

typedef struct {
    uint64_t receive_realtime_ns; /* local machine UTC at receipt */
    uint64_t receive_monotonic_ns;/* local monotonic for ordering & delays */
    uint64_t original_capture_ns; /* PCAP-sourced, not used as live ID */
    uint64_t event_order_ns; /* live receive monotonic OR offline original capture */
    uint64_t sequence;            /* collision breaker across identical tuples/timestamps */
    uint16_t source_capture;
    uint16_t source_interface; /* original PCAPNG interface ID; 0 for classic PCAP/live */
    uint32_t source_section; /* 1-based PCAPNG section, 0 for classic PCAP/live */
    uint8_t ip_version,protocol;
    HfxVlanStack vlan;
    HfxVlanDomain vlan_domain;
    HfxVlanStatus vlan_status;
    uint8_t src[16],dst[16];
    uint16_t sport,dport;
    uint8_t have_ports,tcp_flags,fragment;
    uint32_t wire_bytes,captured_bytes,prefix_bytes;
    uint64_t frame_offset; /* immutable offline capture file byte offset */
    uint32_t frame_caplen;
    uint16_t frame_dlt;
    uint8_t frame_ref_valid, frame_mem_ref;
    uint8_t shard,header_only;
    uint32_t actual_read_bytes;
    uint8_t directory_bucket; /* 0..63 or TIME_BUCKETS for fallback */
    uint64_t directory_epoch; /* local monotonic second */
} PacketRecord;
#include "ndr_attack_index.h"
#include "ndr_scope_monitor.h"
#include "ndr_service_history.h"
#ifdef HFX_CONTROL_ENABLED
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "ndr_control_runtime.h"
#pragma GCC diagnostic pop
#endif
typedef struct {
    atomic_uint state;
    atomic_uint track_claim[TRACKS]; /* 0 ready, 1 sorter-owned, 2 analyzed */
    atomic_uint completed_tracks; /* single atomic completion rendezvous */
    PacketRecord r;
} Slot;
typedef struct {
    atomic_uint_fast64_t epoch; /* local second, 0 empty, UINT64_MAX transition */
    atomic_uint writers,readers,active;
    atomic_uint_fast64_t *bits;
    atomic_uint_fast64_t *summary; /* sparse bitset of occupied data words */
} TimeBucket;
typedef struct {
    atomic_uint state;
    unsigned n;
    uint32_t index[MAX_BATCH];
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
} Analysis;
typedef struct Engine Engine;
struct Engine {
    Slot *slots;
    Monitor monitor;
    HfxAttackIndex attack_index;
    HfxHistory history;
    bool l7_enabled,l7_memory;
    uint32_t frame_capacity;
    HfxFramePool frame_pool;
    atomic_uint_fast64_t l7_frame_holds,retire_errors;
    int l7_fd[MAX_CAPTURES];
    HfxL7Engine l7[MAX_SHARDS];
#ifdef HFX_CONTROL_ENABLED
    HfxControlRuntime *control;
    const char *control_socket,*control_pubkey,*control_journal,*control_root;
    const char *claim_socket,*runtime_key;
#endif
    /* Bitmap per shard: preallocated metadata slab directory, no work queue. */
    atomic_uint_fast64_t *occupied[MAX_SHARDS];
    uint32_t bitmap_words,summary_words;
    /* Sparse, 1s, 64s receive-time directory. occupied[] is FALLBACK only. */
    TimeBucket wheel[MAX_SHARDS][TIME_BUCKETS];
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
static uint16_t be16(const uint8_t *p){return (uint16_t)(((uint16_t)p[0]<<8)|(uint16_t)p[1]);}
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
static bool decode_vlan_core(const uint8_t *f,size_t n,unsigned dlt,PacketRecord *p,const HfxVlanRx *rx){
    if(rx&&!rx->valid){p->vlan_status=HFX_VLAN_AUX_UNKNOWN;return false;}
    HfxVlanView l2=hfx_vlan_parse(f,n,dlt,rx?&rx->tag:NULL);
    p->vlan=l2.stack;p->vlan_domain=l2.domain;p->vlan_status=l2.status;
    if(l2.status!=HFX_VLAN_OK)return false;
    size_t off=l2.l3;
    if((l2.type==0x0800u&&(f[off]>>4)!=4)||(l2.type==0x86ddu&&(f[off]>>4)!=6))return false;
    const uint8_t *ip=f+off;size_t len=n-off,pos=0;uint8_t proto;
    if((ip[0]>>4)==4){
        if(len<20)return false;
        size_t ihl=(ip[0]&15u)*4u;if(ihl<20||ihl>len)return false;
        uint16_t total=be16(ip+2);
        if(total<ihl)return false;
        if(len>total)len=total;
        p->ip_version=4;proto=ip[9];memcpy(p->src,ip+12,4);memcpy(p->dst,ip+16,4);
        uint16_t frag=be16(ip+6);p->fragment=(frag&0x3fffu)!=0; if(frag&0x1fffu){p->protocol=proto;return true;}pos=ihl;
    }else if((ip[0]>>4)==6){
        if(len<40)return false;
        uint32_t total=40u+be16(ip+4);
        if(len>total)len=total;
        p->ip_version=6;proto=ip[6];pos=40;
        memcpy(p->src,ip+8,16);memcpy(p->dst,ip+24,16);
        for(int i=0;i<8;i++){
            if(proto!=0&&proto!=43&&proto!=60&&proto!=44&&proto!=51)break;
            if(pos+2>len)return false;
            uint8_t nxt=ip[pos];size_t elen;
            if(proto==44){elen=8;if(pos+8>len)return false;uint16_t frag=be16(ip+pos+2);p->fragment=true;if(frag&0xfff8u){p->protocol=nxt;return true;}}
            else if(proto==51)elen=((size_t)ip[pos+1]+2u)*4u;
            else elen=((size_t)ip[pos+1]+1u)*8u;
            if(elen<8||elen>len-pos)return false;
            pos+=elen;proto=nxt;
        }
    }else return false;
    p->protocol=proto;
    if(proto==6&&pos+20<=len){
        uint8_t hdr=(uint8_t)((ip[pos+12]>>4)*4u);if(hdr>=20&&pos+hdr<=len){p->tcp_flags=ip[pos+13];p->have_ports=1;}
    }else if(proto==17&&pos+8<=len)p->have_ports=1;
    if(p->have_ports){p->sport=be16(ip+pos);p->dport=be16(ip+pos+2);}
    return true;
}
/* Failed network decode must not publish a partial endpoint identity. Keep
 * the L2 observation and raw evidence intact, even on failure. */
static bool decode_vlan(const uint8_t *f,size_t n,unsigned dlt,PacketRecord *p,const HfxVlanRx *rx){
    bool ok=decode_vlan_core(f,n,dlt,p,rx);
    if(!ok){
        p->ip_version=p->protocol=p->have_ports=p->tcp_flags=p->fragment=0;
        p->sport=p->dport=0;
        memset(p->src,0,sizeof p->src);memset(p->dst,0,sizeof p->dst);
    }
    return ok;
}
static bool decode(const uint8_t *f,size_t n,unsigned dlt,PacketRecord *p){
    return decode_vlan(f,n,dlt,p,NULL);
}
static uint64_t vlan_namespace(const Engine *e,unsigned source,unsigned iface,uint32_t section){
    return hfx_vlan_namespace(e->shared_l2_domain,e->iface!=NULL,(uint16_t)source,(uint16_t)iface,section);
}
static int reserve_slot(Engine *e){
    unsigned shift=0;for(unsigned tries=0;tries<e->cap;tries++){
        uint64_t cursor=atomic_fetch_add_explicit(&e->scan_hint,1,memory_order_relaxed);
        unsigned i=(unsigned)(cursor&e->mask),zero=CAP_FREE;
        if(atomic_compare_exchange_strong_explicit(&e->slots[i].state,&zero,CAP_WRITING,memory_order_acq_rel,memory_order_relaxed))return (int)i;
        if(++shift==256){shift=0;sched_yield();}
    }
    return -1;
}
static void immediate_account(Engine *e,const PacketRecord *p){
    atomic_fetch_add(&e->immediate.packets,1);atomic_fetch_add(&e->immediate.bytes,p->wire_bytes);
    if(p->protocol==6){if((p->tcp_flags&18u)==2u)atomic_fetch_add(&e->immediate.syn,1);if((p->tcp_flags&18u)==18u)atomic_fetch_add(&e->immediate.synack,1);if(p->tcp_flags&4u)atomic_fetch_add(&e->immediate.rst,1);}
    else if(p->protocol==17)atomic_fetch_add(&e->immediate.udp,1);
    else if(p->protocol==1||p->protocol==58)atomic_fetch_add(&e->immediate.icmp,1);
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
    TimeBucket *b=&e->wheel[shard][ix];
    uint64_t old=atomic_load_explicit(&b->epoch,memory_order_acquire);
    if(old!=sec){
        if(old==0){
            uint64_t expected=0;
            if(!atomic_compare_exchange_strong_explicit(&b->epoch,&expected,sec,memory_order_acq_rel,memory_order_acquire) && expected!=sec)
                return false;
        }else{
            /* Never roll the epoch backward on delayed or stale writers. */
            if(old==TIME_BUSY || old>sec || atomic_load(&b->active) || atomic_load(&b->writers) || atomic_load(&b->readers))return false;
            uint64_t expected=old;
            if(!atomic_compare_exchange_strong_explicit(&b->epoch,&expected,TIME_BUSY,memory_order_acq_rel,memory_order_acquire))return false;
            if(atomic_load(&b->active) || atomic_load(&b->writers) || atomic_load(&b->readers)){
                atomic_store_explicit(&b->epoch,old,memory_order_release);
                return false;
            }
            for(uint32_t w=0;w<e->bitmap_words;w++)atomic_store_explicit(&b->bits[w],0,memory_order_relaxed);
            for(uint32_t w=0;w<e->summary_words;w++)atomic_store_explicit(&b->summary[w],0,memory_order_relaxed);
            atomic_fetch_add_explicit(&e->wheel_reuses,1,memory_order_relaxed);
            atomic_store_explicit(&b->epoch,sec,memory_order_release);
        }
    }
    atomic_fetch_add_explicit(&b->writers,1,memory_order_acq_rel);
    if(atomic_load_explicit(&b->epoch,memory_order_acquire)!=sec){
        atomic_fetch_sub_explicit(&b->writers,1,memory_order_acq_rel);
        return false;
    }
    *out_idx=(uint8_t)ix;*out_epoch=sec;
    return true;
}
static void publish_slot(Engine *e,Slot *s,unsigned index){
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
        TimeBucket *b=&e->wheel[shard][bucket];
        atomic_fetch_add_explicit(&b->active,1,memory_order_acq_rel);
        atomic_fetch_or_explicit(&b->bits[index>>6],UINT64_C(1)<<(index&63u),memory_order_release);
        atomic_fetch_or_explicit(&b->summary[(index>>6)>>6],UINT64_C(1)<<((index>>6)&63u),memory_order_release);
        /* Store CAP_LIVE after complete directory publication. */
        atomic_store_explicit(&s->state,CAP_LIVE,memory_order_release);
        atomic_fetch_sub_explicit(&b->writers,1,memory_order_acq_rel);
        atomic_fetch_add_explicit(&e->wheel_assignments,1,memory_order_relaxed);
    }else{
        atomic_fetch_add_explicit(&e->fallback_active[shard],1,memory_order_relaxed);
        atomic_fetch_or_explicit(&e->occupied[shard][index>>6],UINT64_C(1)<<(index&63u),memory_order_release);
        atomic_store_explicit(&s->state,CAP_LIVE,memory_order_release);
        if(!e->sort_by_capture)atomic_fetch_add_explicit(&e->wheel_fallbacks,1,memory_order_relaxed);
    }
}
static void retire_slot(Engine *e,Slot *s,uint32_t index){
    const unsigned shard=s->r.shard;
    if(s->r.directory_bucket<TIME_BUCKETS){
        TimeBucket *b=&e->wheel[shard][s->r.directory_bucket];
        uint32_t word=index>>6;
        uint64_t bit=UINT64_C(1)<<(index&63u);
        uint64_t old=atomic_fetch_and_explicit(&b->bits[word],~bit,memory_order_acq_rel);
        if((old&~bit)==0){
            uint32_t summary_word=word>>6;
            uint64_t summary_bit=UINT64_C(1)<<(word&63u);
            atomic_fetch_and_explicit(&b->summary[summary_word],~summary_bit,memory_order_acq_rel);
            /* Repair publisher/finalizer races. A publisher writes its data
             * bit before its summary bit and before CAP_LIVE. */
            if(atomic_load_explicit(&b->bits[word],memory_order_acquire))
                atomic_fetch_or_explicit(&b->summary[summary_word],summary_bit,memory_order_release);
        }
        atomic_fetch_sub_explicit(&b->active,1,memory_order_acq_rel);
    }else{
        atomic_fetch_and_explicit(&e->occupied[shard][index>>6],~(UINT64_C(1)<<(index&63u)),memory_order_acq_rel);
        atomic_fetch_sub_explicit(&e->fallback_active[shard],1,memory_order_acq_rel);
    }
    if(s->r.frame_mem_ref)(void)hfx_fp_drop(&e->frame_pool,s->r.frame_offset);
    atomic_store_explicit(&s->state,CAP_FREE,memory_order_release);
}
static void ingest_section(Engine *e,const uint8_t *bytes,size_t n,uint32_t caplen,uint32_t wire,unsigned dlt,uint64_t orig_ns,int capture_id,unsigned interface_id,
                   uint64_t utc,uint64_t mono,bool header_only,uint32_t actual_read_bytes,uint64_t frame_offset,uint32_t section_id,const HfxVlanRx *rx){
    /* Stamping occurs in capture worker before optional full-frame reads. */
    if(!utc||!mono){atomic_fetch_add(&e->clock_failures,1);return;}
    int ix=reserve_slot(e);
    if(ix<0){atomic_fetch_add(&e->dropped,1);return;}
    Slot *s=&e->slots[ix];PacketRecord *p=&s->r;memset(p,0,sizeof *p);
    p->receive_realtime_ns=utc;p->receive_monotonic_ns=mono;p->original_capture_ns=orig_ns;
    p->event_order_ns=e->sort_by_capture?orig_ns:mono;
    p->sequence=atomic_fetch_add_explicit(&e->next_seq,1,memory_order_relaxed)+1;
    p->source_capture=(uint16_t)capture_id;p->source_interface=(uint16_t)interface_id;p->source_section=section_id;p->wire_bytes=wire;p->captured_bytes=caplen;p->prefix_bytes=(uint32_t)n;
    p->header_only=(uint8_t)header_only;p->actual_read_bytes=actual_read_bytes;
    if(!decode_vlan(bytes,n,dlt,p,rx)){
        atomic_fetch_add(&e->invalid,1);
        if(p->vlan_status==HFX_VLAN_OK)atomic_fetch_add(&e->vlan_invalid_ip,1);
    }
    p->vlan_domain.namespace_id=vlan_namespace(e,(unsigned)capture_id,interface_id,section_id);
    if(p->vlan.count)atomic_fetch_add(&e->vlan_tagged,1);
    if(p->vlan.count&&p->vlan.tag[0].auxiliary)atomic_fetch_add(&e->vlan_auxiliary,1);
    if(p->vlan_status!=HFX_VLAN_OK&&p->vlan_status!=HFX_VLAN_NON_IP)atomic_fetch_add(&e->vlan_rejected,1);
    if(e->l7_enabled && !header_only && (p->protocol==6 || (p->protocol==17&&(p->fragment||(p->have_ports&&(p->sport==53u||p->dport==53u)))))){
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
    p->shard=(uint8_t)(endpoint_hash(p)%e->n_shards);
    atomic_store_explicit(&s->track_claim[0],0,memory_order_relaxed);
    atomic_store_explicit(&s->track_claim[1],0,memory_order_relaxed);
    atomic_store_explicit(&s->completed_tracks,0,memory_order_relaxed);
    unsigned sample=atomic_fetch_add(&e->samples_saved,1);
    if(sample<ID_SAMPLE)e->id_samples[sample]=*p;
    immediate_account(e,p);
    hfx_history_account(&e->history,p,e->history.capture_clock?orig_ns:mono);
    monitor_account(&e->monitor,p,header_only,monitor_event_ns(&e->monitor,orig_ns,mono),mono,actual_read_bytes);
    atomic_fetch_add(&e->accepted,1);
    max_atomic(&e->max_seen_mono,mono);
    max_atomic(&e->last_ingest_ns,nsclock(CLOCK_MONOTONIC));
    publish_slot(e,s,(unsigned)ix);
    max_atomic(&e->max_seen_event,p->event_order_ns);
}
static void ingest(Engine *e,const uint8_t *bytes,size_t n,uint32_t caplen,uint32_t wire,unsigned dlt,uint64_t orig_ns,int capture_id,unsigned interface_id,
                   uint64_t utc,uint64_t mono,bool header_only,uint32_t actual_read_bytes,uint64_t frame_offset){
    ingest_section(e,bytes,n,caplen,wire,dlt,orig_ns,capture_id,interface_id,utc,mono,header_only,actual_read_bytes,frame_offset,0,NULL);
}
static int cmp_slots(const void *av,const void *bv,void *opaque){
    const Engine *e=opaque;uint32_t a=*(const uint32_t*)av,b=*(const uint32_t*)bv;
    const PacketRecord *p=&e->slots[a].r,*q=&e->slots[b].r;
    if(p->event_order_ns<q->event_order_ns)return -1;
    if(p->event_order_ns>q->event_order_ns)return 1;
    if(p->sequence<q->sequence)return -1;
    return p->sequence>q->sequence?1:0;
}
typedef struct {uint64_t epoch;unsigned index;} TimeOrder;
static void heap_sift_up(Engine *e,uint32_t *a,unsigned j){
    while(j){unsigned parent=(j-1u)/2u;
        if(cmp_slots(&a[parent],&a[j],e)>=0)break;
        uint32_t tmp=a[j];a[j]=a[parent];a[parent]=tmp;j=parent;
    }
}
static void heap_sift_down(Engine *e,uint32_t *a,unsigned n){
    unsigned j=0;
    for(;;){unsigned left=2u*j+1u;if(left>=n)break;
        unsigned max=left,right=left+1u;
        if(right<n && cmp_slots(&a[left],&a[right],e)<0)max=right;
        if(cmp_slots(&a[j],&a[max],e)>=0)break;
        uint32_t tmp=a[j];a[j]=a[max];a[max]=tmp;j=max;
    }
}
static void choose_earliest(Engine *e,uint32_t *a,unsigned *n,uint32_t index){
    if(*n<MAX_BATCH){a[*n]=index;heap_sift_up(e,a,(*n)++);}
    else if(cmp_slots(&index,&a[0],e)<0){a[0]=index;heap_sift_down(e,a,*n);}
}
/* Single track/shard sorter owns each track_claim. Other track cannot release
 * an unclaimed slot, so the record is stable after checking claim==0. */
static bool sort_candidate(Slot *s,unsigned track,unsigned shard,uint64_t end,
                           uint8_t bucket,uint64_t epoch){
    if(atomic_load_explicit(&s->track_claim[track],memory_order_acquire)!=0 ||
       atomic_load_explicit(&s->state,memory_order_acquire)!=CAP_LIVE)return false;
    const PacketRecord *p=&s->r;
    return p->shard==shard && p->directory_bucket==bucket &&
        p->directory_epoch==epoch && p->event_order_ns<=end;
}
/* Scan at most one eligible SECOND bucket per batch. For each bucket, choose
 * the 1,024 earliest packets across all occupied words, not the first 1,024
 * arbitrary slot indices. This preserves intra-bucket chronological batches.
 */
static unsigned choose_wheel(Worker *w,uint64_t end,bool done,uint32_t *eligible){
    Engine *e=w->e;unsigned count=0;
    TimeOrder order[TIME_BUCKETS];unsigned n=0;
    for(unsigned i=0;i<TIME_BUCKETS;i++){
        TimeBucket *b=&e->wheel[w->shard][i];
        if(!atomic_load_explicit(&b->active,memory_order_acquire))continue;
        uint64_t ep=atomic_load_explicit(&b->epoch,memory_order_acquire);
        if(ep==0||ep==TIME_BUSY||(!done && ep>end/SECOND_NS))continue;
        unsigned j=n++;
        while(j && order[j-1].epoch>ep){order[j]=order[j-1];j--;}
        order[j]=(TimeOrder){.epoch=ep,.index=i};
    }
    for(unsigned pos=0;pos<n;pos++){
        TimeBucket *b=&e->wheel[w->shard][order[pos].index];
        uint64_t ep=order[pos].epoch;
        atomic_fetch_add_explicit(&b->readers,1,memory_order_acq_rel);
        if(atomic_load_explicit(&b->epoch,memory_order_acquire)!=ep){
            atomic_fetch_sub_explicit(&b->readers,1,memory_order_acq_rel);continue;
        }
        for(uint32_t sw=0;sw<e->summary_words;sw++){
            uint64_t mask=atomic_load_explicit(&b->summary[sw],memory_order_acquire);
            atomic_fetch_add_explicit(&e->wheel_summary_reads,1,memory_order_relaxed);
            while(mask){
                unsigned bit=(unsigned)__builtin_ctzll(mask);mask&=mask-1u;
                uint32_t word=(sw<<6)+bit;
                if(word>=e->bitmap_words)continue;
                uint64_t bits=atomic_load_explicit(&b->bits[word],memory_order_acquire);
                atomic_fetch_add_explicit(&e->wheel_reads,1,memory_order_relaxed);
                while(bits){
                    unsigned sb=(unsigned)__builtin_ctzll(bits);bits&=bits-1u;
                    uint32_t ix=(word<<6)+sb;
                    if(ix>=e->cap)continue;
                    Slot *s=&e->slots[ix];
                    if(sort_candidate(s,w->track,w->shard,done?UINT64_MAX:end,
                                      (uint8_t)order[pos].index,ep))
                        choose_earliest(e,eligible,&count,ix);
                }
            }
        }
        /* Keep the bucket epoch stable while claiming the selected set. */
        unsigned accepted=0;
        for(unsigned j=0;j<count;j++){
            Slot *s=&e->slots[eligible[j]];unsigned expected=0;
            if(atomic_compare_exchange_strong_explicit(&s->track_claim[w->track],&expected,1,memory_order_acq_rel,memory_order_relaxed)){
                if(s->r.directory_epoch==ep && s->r.directory_bucket==order[pos].index){
                    eligible[accepted++]=eligible[j];
                }else{atomic_store_explicit(&s->track_claim[w->track],0,memory_order_release);}
            }
        }
        atomic_fetch_sub_explicit(&b->readers,1,memory_order_acq_rel);
        if(accepted)return accepted;
        count=0;
    }
    return 0;
}
static unsigned choose_fallback(Worker *w,uint64_t end,bool done,uint32_t *eligible){
    Engine *e=w->e;if(!atomic_load_explicit(&e->fallback_active[w->shard],memory_order_acquire))return 0;
    unsigned count=0;
    for(uint32_t word=0;word<e->bitmap_words;word++){
        uint64_t bits=atomic_load_explicit(&e->occupied[w->shard][word],memory_order_acquire);
        atomic_fetch_add_explicit(&e->bitmap_scans,1,memory_order_relaxed);
        while(bits){
            unsigned bit=(unsigned)__builtin_ctzll(bits);bits&=bits-1u;
            uint32_t ix=(word<<6)+bit;
            if(ix>=e->cap)continue;
            Slot *s=&e->slots[ix];
            if(sort_candidate(s,w->track,w->shard,done?UINT64_MAX:end,TIME_BUCKETS,0))
                choose_earliest(e,eligible,&count,ix);
        }
    }
    unsigned accepted=0;
    for(unsigned j=0;j<count;j++){
        Slot *s=&e->slots[eligible[j]];unsigned expected=0;
        if(atomic_compare_exchange_strong_explicit(&s->track_claim[w->track],&expected,1,memory_order_acq_rel,memory_order_relaxed)){
            if(s->r.directory_bucket==TIME_BUCKETS)eligible[accepted++]=eligible[j];
            else atomic_store_explicit(&s->track_claim[w->track],0,memory_order_release);
        }
    }
    return accepted;
}
static void *sort_worker(void *arg){
    Worker *w=arg;Engine *e=w->e;Batch *b=&e->batches[w->track][w->shard];
    uint32_t *eligible=calloc(MAX_BATCH*2u,sizeof *eligible);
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
                /* All producers have finished. Anything not yet claimed must
                 * either be in a batch or have been reported as a coverage bug. */
                if(!atomic_load_explicit(&e->pending[w->track][w->shard],memory_order_acquire))break;
                /* Another sorter-owned batch may still be in analysis. */
                if(atomic_load_explicit(&b->state,memory_order_acquire)==BATCH_FREE){
                    fprintf(stderr,"unreachable pending slot track=%d shard=%d\n",w->track,w->shard);
                    abort();
                }
            }
            idle();continue;
        }
        /* Merge the wheel and overflow candidates chronologically. Free
         * unused claims before publishing the chosen prefix. */
        qsort_r(eligible,count,sizeof eligible[0],cmp_slots,e);
        unsigned take=count>MAX_BATCH?MAX_BATCH:count;
        for(unsigned j=take;j<count;j++)
            atomic_store_explicit(&e->slots[eligible[j]].track_claim[w->track],0,memory_order_release);
        count=take;
        unsigned expected=BATCH_FREE;
        if(!atomic_compare_exchange_strong_explicit(&b->state,&expected,BATCH_WRITING,memory_order_acq_rel,memory_order_relaxed))abort();
        b->n=count;
        for(unsigned j=0;j<count;j++)b->index[j]=eligible[j];
        uint64_t stamp=nsclock(CLOCK_MONOTONIC),zero=0;
        atomic_compare_exchange_strong(&e->first_sort_ns[w->track],&zero,stamp);
        atomic_store_explicit(&b->state,BATCH_READY,memory_order_release);
    }
    free(eligible);return NULL;
}
static void account(Analysis *a,const PacketRecord *p){
    a->packets++;a->wire_bytes+=p->wire_bytes;
    if(p->protocol==6){if((p->tcp_flags&18u)==2u)a->syn++;if((p->tcp_flags&18u)==18u)a->synack++;if(p->tcp_flags&4u)a->rst++;}
    else if(p->protocol==17)a->udp++;
    else if(p->protocol==1||p->protocol==58)a->icmp++;
    else a->other++;
    if(!a->first_monotonic_ns)a->first_monotonic_ns=p->event_order_ns;
    if(p->event_order_ns<a->last_monotonic_ns)a->regressions++;
    if(a->last_monotonic_ns && p->event_order_ns<a->last_monotonic_ns)a->late_records++;
    if(!a->first_sequence)a->first_sequence=p->sequence;
    a->last_monotonic_ns=p->event_order_ns;a->last_sequence=p->sequence;
    a->checksum^=p->sequence*UINT64_C(11400714819323198485);
}
/* Both sorted analysis tracks must rendezvous on ONE atomic word.
 * Separate release stores followed by cross-track acquire loads permit the
 * store-buffering outcome in which BOTH readers see the old state and neither
 * retires the packet. One acq_rel RMW is the release linearization point.
 */
static void complete_slot(Engine *e,Slot *s,uint32_t index,unsigned track){
    atomic_store_explicit(&s->track_claim[track],2,memory_order_release);
    unsigned previous=atomic_fetch_add_explicit(&s->completed_tracks,1,memory_order_acq_rel);
    if(previous==1u){
        unsigned expected=CAP_LIVE;
        if(atomic_compare_exchange_strong_explicit(&s->state,&expected,CAP_RETIRING,
                                                   memory_order_acq_rel,memory_order_acquire))
            retire_slot(e,s,index);
        else atomic_fetch_add_explicit(&e->retire_errors,1,memory_order_relaxed);
    }else if(previous>=TRACKS){
        atomic_fetch_add_explicit(&e->retire_errors,1,memory_order_relaxed);
    }
}
static void *analyze_worker(void *arg){
    Worker *w=arg;Engine *e=w->e;Batch *b=&e->batches[w->track][w->shard];Analysis *a=&e->results[w->track][w->shard];
    if(w->track==0 && e->l7_memory)hfx_fp_active=&e->frame_pool;
    for(;;){
        unsigned wanted=BATCH_READY;
        if(!atomic_compare_exchange_strong_explicit(&b->state,&wanted,BATCH_ANALYZING,memory_order_acq_rel,memory_order_relaxed)){
            if(atomic_load_explicit(&e->capture_done,memory_order_acquire) &&
                atomic_load_explicit(&e->pending[w->track][w->shard],memory_order_acquire)==0 &&
                atomic_load_explicit(&b->state,memory_order_acquire)==BATCH_FREE)break;
            idle();continue;
        }
        uint64_t stamp=nsclock(CLOCK_MONOTONIC),zero=0;
        atomic_compare_exchange_strong(&e->first_analyze_ns[w->track],&zero,stamp);
        for(unsigned j=0;j<b->n;j++){
            Slot *s=&e->slots[b->index[j]];
            account(a,&s->r);
            /* Exactly one ordering track owns L7 state. Each shard is single-
             * writer and owns both directions of every TCP session. */
            if(w->track==0 && e->l7_enabled){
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
            complete_slot(e,s,b->index[j],w->track);
            atomic_fetch_sub_explicit(&e->pending[w->track][w->shard],1,memory_order_acq_rel);
        }
        a->batches++;
        b->n=0;atomic_store_explicit(&b->state,BATCH_FREE,memory_order_release);
    }
    return NULL;
}
/* Read only L2/L3/L4 header bytes for attack-scoped PCAP inspection.
 * Staged reads avoid pulling L7 bytes into the process after an alarm.
 * Unknown/unsupported/truncated headers fail back to bounded prefix inspection,
 * never pretending byte-precise acquisition occurred. No IPv4/IPv6 payload
 * reassembly, no kernel stack. TCP/IP options and bounded IPv6 ext are included.
 */
static bool pcap_read_to(FILE *f,uint8_t out[PREFIX],uint32_t caplen,uint32_t *have,size_t need){
    if(need>PREFIX||need>caplen||need<*have)return false;
    if(need>*have && fread(out+*have,1,need-*have,f)!=need-*have)return false;
    *have=(uint32_t)need;
    return true;
}
static bool pcap_precise_header(FILE *f,uint8_t out[PREFIX],uint32_t caplen,
                                unsigned dlt,uint32_t *have){
    size_t off=0;uint16_t l2type=0;
    *have=0;
    if(dlt==1||dlt==113||dlt==276){
        off=dlt==1?14u:dlt==113?16u:20u;
        if(!pcap_read_to(f,out,caplen,have,off))return false;
        l2type=be16(out+(dlt==1?12u:dlt==113?14u:0u));
        for(unsigned i=0;hfx_vlan_tpid(l2type);i++){
            if(i==HFX_VLAN_MAX||!pcap_read_to(f,out,caplen,have,off+4))return false;
            if(hfx_vlan_vid(be16(out+off))==4095u)return false;
            l2type=be16(out+off+2);off+=4;
        }
        if(l2type!=0x0800&&l2type!=0x86dd)return true;
    }else if(dlt!=101)return false;
    if(!pcap_read_to(f,out,caplen,have,off+1))return false;
    uint8_t ver=out[off]>>4,proto;
    size_t l4,logical_end=caplen;
    if(ver==4){
        if(!pcap_read_to(f,out,caplen,have,off+20))return false;
        size_t ihl=(size_t)(out[off]&15u)*4u;
        if(ihl<20||ihl>60||!pcap_read_to(f,out,caplen,have,off+ihl))return false;
        size_t total=be16(out+off+2);
        if(total<ihl||off+total<*have)return false;
        if(off+total<logical_end)logical_end=off+total;
        uint16_t frag=be16(out+off+6);
        if(frag&0x1fffu)return true; /* nonfirst fragment: no L4 ports */
        proto=out[off+9];l4=off+ihl;
    }else if(ver==6){
        if(!pcap_read_to(f,out,caplen,have,off+40))return false;
        size_t payload=be16(out+off+4);
        if(payload==0)return false; /* IPv6 jumbograms not supported */
        if(off+40+payload<logical_end)logical_end=off+40+payload;
        proto=out[off+6];l4=off+40;
        for(unsigned i=0;i<8;i++){
            if(proto!=0&&proto!=43&&proto!=60&&proto!=44&&proto!=51)break;
            if(l4+2>logical_end||!pcap_read_to(f,out,caplen,have,l4+2))return false;
            uint8_t nxt=out[l4];
            size_t ext=proto==44?8:(proto==51?((size_t)out[l4+1]+2u)*4u:((size_t)out[l4+1]+1u)*8u);
            if(ext<8||l4+ext>logical_end||!pcap_read_to(f,out,caplen,have,l4+ext))return false;
            if(proto==44 && (be16(out+l4+2)&0xfff8u))return true;
            proto=nxt;l4+=ext;
        }
    }else return false;
    if(proto==6){
        if(l4+20>logical_end||!pcap_read_to(f,out,caplen,have,l4+20))return false;
        size_t hlen=(size_t)(out[l4+12]>>4)*4u;
        if(hlen<20||hlen>60||l4+hlen>logical_end||
           !pcap_read_to(f,out,caplen,have,l4+hlen))return false;
    }else if(proto==17||proto==1||proto==58){
        if(l4+8>logical_end||!pcap_read_to(f,out,caplen,have,l4+8))return false;
    }
    return true;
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
    struct stat st;
    if(fstat(fileno(f),&st)){fclose(f);return -1;}
    uint64_t file_bytes=(uint64_t)st.st_size;
    uint8_t prefix[PREFIX];
    uint8_t *scratch=e->l7_memory?malloc(HFX_FP_FRAME_BYTES):NULL;
    if(e->l7_memory && !scratch){fclose(f);return -1;}
    while(1){
        uint8_t ph[16];size_t rd=fread(ph,1,16,f);
        if(!rd){
            if(ferror(f)){fprintf(stderr,"PCAP record header read error %s\n",path);free(scratch);fclose(f);return -1;}
            break;
        }
        if(rd!=16){fprintf(stderr,"truncated PCAP record header %s\n",path);free(scratch);fclose(f);return -1;}
        uint32_t sec=rd32(ph,le),frac=rd32(ph+4,le),caplen=rd32(ph+8,le),wire=rd32(ph+12,le);
        if(caplen>MAX_FRAME||!wire||caplen>wire){fprintf(stderr,"invalid PCAP caplen %s\n",path);free(scratch);fclose(f);return -1;}
        if(frac>=(ns?1000000000u:1000000u)){fprintf(stderr,"invalid PCAP subsecond %s\n",path);free(scratch);fclose(f);return -1;}
        uint64_t capture_ns=(uint64_t)sec*UINT64_C(1000000000)+(uint64_t)frac*(ns?1u:1000u);
        uint64_t utc=nsclock(CLOCK_REALTIME),mono=nsclock(CLOCK_MONOTONIC);
        off_t frame_off=ftello(f);
        if(frame_off<0){free(scratch);fclose(f);return -1;}
        uint32_t take=0;
        bool precise=pcap_precise_header(f,prefix,caplen,dlt,&take);
        if(!precise){
            /* Unsupported or malformed: preserve the old inspection prefix. */
            uint32_t fallback=caplen>PREFIX?PREFIX:caplen;
            if(take<fallback&&fread(prefix+take,1,fallback-take,f)!=fallback-take){
                fprintf(stderr,"truncated PCAP packet %s\n",path);free(scratch);fclose(f);return -1;
            }
            take=fallback;
        }
        PacketRecord peek={0};(void)decode(prefix,take,dlt,&peek);
        peek.vlan_domain.namespace_id=vlan_namespace(e,(unsigned)worker,0,0);
        bool header_only=monitor_before_read(&e->monitor,&peek,monitor_event_ns(&e->monitor,capture_ns,mono));
        if(!header_only){
            /* Preserve previous metadata parser prefix for normal processing. */
            uint32_t extended=caplen>PREFIX?PREFIX:caplen;
            if(take<extended&&fread(prefix+take,1,extended-take,f)!=extended-take){
                fprintf(stderr,"truncated PCAP packet %s\n",path);free(scratch);fclose(f);return -1;
            }
            take=extended;
        }
        uint32_t remain=caplen-take;
        off_t cursor=ftello(f);
        if(cursor<0 || (uint64_t)cursor>file_bytes || (uint64_t)remain>file_bytes-(uint64_t)cursor){
            fprintf(stderr,"truncated PCAP record data %s\n",path);free(scratch);fclose(f);return -1;
        }
        uint32_t fetched=take;
        uint8_t *full_frame=NULL;
        if(!header_only && e->l7_memory && caplen<=HFX_FP_FRAME_BYTES){
            full_frame=scratch;
            memcpy(full_frame,prefix,take);
            if(remain && fread(full_frame+take,1,remain,f)!=remain){free(scratch);fclose(f);return -1;}
            fetched=caplen;remain=0;
        }
        if(header_only){
            if(remain && fseeko(f,(off_t)remain,SEEK_CUR)){
                fprintf(stderr,"seek failed %s\n",path);free(scratch);fclose(f);return -1;
            }
        }else{
            uint8_t discard[8192];
            while(remain){
                uint32_t count=remain>sizeof discard?(uint32_t)sizeof discard:remain;
                if(fread(discard,1,count,f)!=count){fprintf(stderr,"normal read failed %s\n",path);free(scratch);fclose(f);return -1;}
                remain-=count;fetched+=count;
            }
        }
        ingest(e,full_frame?full_frame:prefix,full_frame?caplen:take,caplen,wire,dlt,capture_ns,worker,0u,utc,mono,header_only,fetched,(uint64_t)frame_off);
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
    uint32_t pre=cap>PREFIX?PREFIX:cap;
    uint64_t utc=nsclock(CLOCK_REALTIME),mono=nsclock(CLOCK_MONOTONIC);
    PacketRecord probe={0};(void)decode(frame,pre,dlt,&probe);
    if(c->state->sections>UINT32_MAX)return false;
    probe.vlan_domain.namespace_id=vlan_namespace(e,(unsigned)c->worker,interface_id,(uint32_t)c->state->sections);
    bool headers=monitor_before_read(&e->monitor,&probe,monitor_event_ns(&e->monitor,capture_ns,mono));
    uint32_t take=e->l7_memory&&!headers?cap:pre;
    if(c->state->sections>UINT32_MAX)return false;
    ingest_section(e,frame,take,cap,wire,dlt,capture_ns,c->worker,interface_id,utc,mono,headers,cap,frame_off,(uint32_t)c->state->sections,NULL);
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
#ifdef __linux__
static int capture_live(Engine *e,int worker){
    int fd=socket(AF_PACKET,SOCK_RAW|SOCK_NONBLOCK,htons(ETH_P_ALL));
    if(fd<0){perror("AF_PACKET (CAP_NET_RAW needed)");return -1;}
    int aux_on=1;if(setsockopt(fd,SOL_PACKET,PACKET_AUXDATA,&aux_on,sizeof aux_on)){perror("PACKET_AUXDATA");close(fd);return -1;}
    unsigned ifindex=if_nametoindex(e->iface);if(!ifindex){perror("interface");close(fd);return -1;}
    struct sockaddr_ll sa={.sll_family=AF_PACKET,.sll_protocol=htons(ETH_P_ALL),.sll_ifindex=(int)ifindex};
    if(bind(fd,(void*)&sa,sizeof sa)<0){perror("bind AF_PACKET");close(fd);return -1;}
    if(e->capture_workers>1){
        unsigned fanout=(unsigned)(getpid()&0xffffu)|((unsigned)PACKET_FANOUT_HASH<<16);
        if(setsockopt(fd,SOL_PACKET,PACKET_FANOUT,&fanout,sizeof fanout)<0){perror("PACKET_FANOUT");close(fd);return -1;}
    }
    uint64_t begin=nsclock(CLOCK_MONOTONIC);uint8_t prefix[PREFIX];
    uint8_t *frame=e->l7_memory?malloc(HFX_FP_FRAME_BYTES):NULL;
    if(e->l7_memory&&!frame){close(fd);return -1;}
    while(nsclock(CLOCK_MONOTONIC)-begin<(uint64_t)e->live_seconds*UINT64_C(1000000000)){
        /* Peek only headers to choose the attack-scoped acquisition mode. */
        HfxVlanRx peek_rx,rx;
        ssize_t peek=hfx_vlan_recv(fd,prefix,sizeof prefix,MSG_PEEK|MSG_TRUNC,&peek_rx);
        if(peek<0){if(errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR){idle();continue;}perror("packet peek");free(frame);close(fd);return -1;}
        uint64_t utc=nsclock(CLOCK_REALTIME),mono=nsclock(CLOCK_MONOTONIC);
        PacketRecord probe={0};(void)decode_vlan(prefix,(size_t)peek<PREFIX?(size_t)peek:PREFIX,1,&probe,&peek_rx);
        bool header_only=monitor_before_read(&e->monitor,&probe,mono);
        size_t requested=(e->l7_memory&&!header_only)?HFX_FP_FRAME_BYTES:sizeof prefix;
        uint8_t *data=(e->l7_memory&&!header_only)?frame:prefix;
        ssize_t wire=hfx_vlan_recv(fd,data,requested,MSG_TRUNC,&rx);
        if(wire<0){if(errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR){idle();continue;}perror("packet recv");free(frame);close(fd);return -1;}
        uint32_t take=(uint32_t)((size_t)wire<requested?(size_t)wire:requested);
        if(!hfx_vlan_rx_equal(peek_rx,rx)||peek!=wire)rx.valid=false;
        ingest_section(e,data,take,(uint32_t)wire,(uint32_t)wire,1,0,worker,0u,utc,mono,header_only,take,0,0,&rx);
    }
    free(frame);
    struct tpacket_stats stats; socklen_t slen=sizeof stats;
    if(getsockopt(fd,SOL_PACKET,PACKET_STATISTICS,&stats,&slen)<0||slen<sizeof stats){
        fprintf(stderr,"PACKET_STATISTICS unavailable or short\n");close(fd);return -1;
    }
    atomic_fetch_add(&e->live_loss_kernel,stats.tp_drops);
    close(fd);return 0;
}
#endif
static void *capture_worker(void *arg){
    CaptureArg *c=arg;Engine *e=c->e;int rc;
    if(e->iface){
#ifdef __linux__
        rc=capture_live(e,c->index);
#else
        rc=-1;
#endif
    }else if(capture_is_pcapng(e->capture_paths[c->index]))
        rc=capture_pcapng(e,e->capture_paths[c->index],c->index);
    else rc=capture_pcap(e,e->capture_paths[c->index],c->index);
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
        else if(!strcmp(argv[i],"--l7"))e->l7_enabled=true;
        else if(!strcmp(argv[i],"--l7-memory")){e->l7_enabled=true;e->l7_memory=true;}
        else if(!strcmp(argv[i],"--frame-slots")&&i+1<argc){if(!uint_arg(argv[++i],&e->frame_capacity))return 2;}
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
        else if(!strcmp(argv[i],"--reorder-ms")&&i+1<argc){uint32_t v;if(!uint_arg(argv[++i],&v))return 2;e->reorder_ns[0]=(uint64_t)v*1000000u;e->reorder_ns[1]=(uint64_t)(v+5)*1000000u;}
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
    if(mode.mode!=HFX_INGRESS_FAST){fprintf(stderr,"HOLD: forensic-default engine binding not yet qualified; explicit --mode fast only\n");return 2;}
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
    for(unsigned i=0;i<e->n_shards;i++){
        e->occupied[i]=calloc(e->bitmap_words,sizeof *e->occupied[i]);
        if(!e->occupied[i]){perror("slab directory allocation");return 2;}
    }
    for(unsigned shard=0;shard<e->n_shards;shard++)for(unsigned sec=0;sec<TIME_BUCKETS;sec++){
        TimeBucket *b=&e->wheel[shard][sec];
        b->bits=calloc(e->bitmap_words,sizeof *b->bits);
        b->summary=calloc(e->summary_words,sizeof *b->summary);
        if(!b->bits || !b->summary){perror("wheel slab allocation");return 2;}
    }
    if(!hfx_history_init(&e->history)){fprintf(stderr,"history slab allocation failed\n");return 2;}
    if(e->monitor.candidate_gates && !hfx_ai_init(&e->attack_index)){fprintf(stderr,"attack index slabs unavailable\n");return 2;}
    e->monitor.attack_index=&e->attack_index;
    if(e->monitor.candidate_gates)memcpy(e->attack_index.run_nonce,nonce,16);
    if(e->monitor.candidate_gates &&
       (!atomic_is_lock_free(&e->attack_index.targets[0].control) ||
        !atomic_is_lock_free(&e->attack_index.sources[0].control) ||
        !atomic_is_lock_free(&e->attack_index.sources[0].last_ns))){
        fprintf(stderr,"attack-index control/counter atomics not lock-free on this CPU\n");return 2;
    }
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
    e->slots=calloc(e->cap,sizeof *e->slots);
    e->monitor.entries=calloc(NDR_MONITOR_CAP,sizeof *e->monitor.entries);
    e->monitor.episodes=calloc(NDR_MAX_EPISODES,sizeof *e->monitor.episodes);
    if(!e->slots || !e->monitor.entries || !e->monitor.episodes){perror("slot/monitor allocation");return 2;}
    if(!atomic_is_lock_free(&e->monitor.entries[0].current_epoch_rate)){
        fprintf(stderr,"scope rate atomics not lock-free\n");return 2;
    }
    if(!atomic_is_lock_free(&e->slots[0].state)){fprintf(stderr,"slot states not lock-free on this CPU\n");return 2;}
#ifdef HFX_CONTROL_ENABLED
    if(e->control_socket){
        e->control=calloc(1,sizeof *e->control);
        if(!e->control||!hfx_ctrl_start(e->control,&e->attack_index,e->control_socket,
          e->control_journal,e->control_root,e->control_pubkey,e->claim_socket,e->runtime_key)){
            fprintf(stderr,"cold control initialization failed (fail closed)\n");return 2;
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
    for(uint32_t i=0;i<e->cap;i++)if(atomic_load_explicit(&e->slots[i].state,memory_order_acquire)!=CAP_FREE)unrecycled++;
    uint64_t pkt[TRACKS]={0},wire[TRACKS]={0},syn[TRACKS]={0},bad[TRACKS]={0},sumcheck[TRACKS]={0};
    for(unsigned t=0;t<TRACKS;t++)for(unsigned sh=0;sh<e->n_shards;sh++){
        Analysis *a=&e->results[t][sh];
        pkt[t]+=a->packets;wire[t]+=a->wire_bytes;syn[t]+=a->syn;bad[t]+=a->regressions;sumcheck[t]^=a->checksum;
    }
    const HfxVlanRunGate completion={
        .capture_errors=atomic_load(&e->session_skips),.clock_failures=atomic_load(&e->clock_failures),
        .pool_drops=atomic_load(&e->dropped),.kernel_drops=atomic_load(&e->live_loss_kernel),
        .unrecycled=unrecycled,.retire_errors=atomic_load(&e->retire_errors),
        .rejected_l2=atomic_load(&e->vlan_rejected),.rejected_ip=atomic_load(&e->vlan_invalid_ip),
        .accepted=atomic_load(&e->accepted),.immediate_packets=atomic_load(&e->immediate.packets),
        .immediate_bytes=atomic_load(&e->immediate.bytes),.packets={pkt[0],pkt[1]},
        .bytes={wire[0],wire[1]},.track_check={sumcheck[0],sumcheck[1]}
    };
    const unsigned completion_failures=hfx_vlan_run_failures(&completion);
    printf("{\"status\":\"%s\",\"pipeline\":\"lock_free_fixed_slot_pool\",\"capture_workers\":%d,\"sort_workers\":%u,\"analyze_workers\":%u,\"slots\":%u,",
        completion_failures?"INCOMPLETE":"COMPLETE",ncap,2*e->n_shards,2*e->n_shards,e->cap);
    printf("\"completion_failures\":%u,",completion_failures);
    printf("\"pool_index\":\"sparse_64_second_time_wheel_with_fallback\",\"pool_bitmap_words_scanned\":%" PRIu64 ",",atomic_load(&e->bitmap_scans));
    printf("\"time_directory\":{\"seconds\":%u,\"assigned\":%" PRIu64 ",\"bucket_reuses\":%" PRIu64 ","
           "\"fallback_assignments\":%" PRIu64 ",\"slot_words_scanned\":%" PRIu64 ",\"summary_words_scanned\":%" PRIu64 "},",
        TIME_BUCKETS,atomic_load(&e->wheel_assignments),atomic_load(&e->wheel_reuses),
        atomic_load(&e->wheel_fallbacks),atomic_load(&e->wheel_reads),atomic_load(&e->wheel_summary_reads));
    printf("\"retirement\":{\"incomplete_slots_at_eof\":%" PRIu64 ",\"errors\":%" PRIu64 "},",unrecycled,atomic_load(&e->retire_errors));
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
            HfxTcpSession *ss=&e->l7[sh].sessions[j];if(!ss->used)continue;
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
            HfxTcpSession *ss=&e->l7[sh].sessions[j];if(!ss->used||ss->l7_protocol!=2)continue;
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
            HfxHttpEvent *evt=&e->l7[sh].events[j];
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
    uint64_t active=0,scopes=0,byvector[5]={0},episode_count=0;
    for(uint32_t i=0;i<NDR_MONITOR_CAP;i++){
        MonitorScope *scope=&e->monitor.entries[i];
        if(atomic_load_explicit(&scope->initialized,memory_order_acquire)!=NDR_MONITOR_READY)continue;
        scopes++;if(scope->key.vector<5)byvector[scope->key.vector]++;
        if(atomic_load_explicit(&scope->mode,memory_order_acquire)==NDR_MONITOR_HEADERS)active++;
        episode_count+=atomic_load_explicit(&scope->episodes,memory_order_relaxed);
    }
    printf("],\"attack_monitor\":{\"gate\":\"%s\",\"test_threshold_pps\":%u,\"rate_clock\":\"%s\","
           "\"candidate_config\":{\"enabled\":%s,\"min_pps\":%u,\"min_bytes_per_second\":%u,\"min_peer_bitmap_bits\":%u,\"candidate_checks\":%" PRIu64 ",\"candidate_rejected\":%" PRIu64 ",\"candidate_openings\":%" PRIu64 "},"
           "\"scope_capacity\":%u,\"allocated_scopes\":%" PRIu64 ",\"scope_overflows\":%" PRIu64 ","
           "\"scope_registration_races\":%" PRIu64 ",\"rate_late_records\":%" PRIu64 ","
           "\"alarm_openings\":%" PRIu64 ",\"episode_count\":%" PRIu64 ","
           "\"first_alarm_receive_monotonic_ns\":%" PRIu64 ",\"alarm_before_last_ingest\":%s,"
           "\"recoveries\":%" PRIu64 ",\"active_scopes_at_end\":%" PRIu64 ","
           "\"header_only_packets\":%" PRIu64 ",\"normal_packets\":%" PRIu64 ","
           "\"source_bytes_fetched\":%" PRIu64 ",\"source_bytes_skipped\":%" PRIu64 ","
           "\"scope_counts\":{\"g01\":%" PRIu64 ",\"g02\":%" PRIu64 ",\"g04\":%" PRIu64 "},"
           "\"episode_record_capacity\":%u,\"episode_record_overflows\":%" PRIu64 ",\"episodes_sample\":[",

           e->monitor.candidate_gates?"MULTI_SIGNAL_EVIDENCE_CANDIDATE_NOT_QUALIFIED":
               (e->monitor.threshold_pps?"EXPERIMENTAL_RATE_ONLY":"DISABLED"),
           e->monitor.threshold_pps,e->monitor.rate_clock_capture?"original_pcap_timestamp":"local_receive_monotonic",
           e->monitor.candidate_gates?"true":"false",e->monitor.candidate_min_pps,
           e->monitor.candidate_min_bytes,e->monitor.candidate_min_peer_bits,
           atomic_load(&e->monitor.candidate_checks),atomic_load(&e->monitor.candidate_rejected),
           atomic_load(&e->monitor.candidate_openings),
           NDR_MONITOR_CAP,scopes,atomic_load(&e->monitor.overflows),atomic_load(&e->monitor.registration_races),
           atomic_load(&e->monitor.late_rate_records),atomic_load(&e->monitor.transitions_open),episode_count,
           atomic_load(&e->monitor.first_alarm_receive_monotonic_ns),
           atomic_load(&e->monitor.first_alarm_receive_monotonic_ns)!=0 &&
               atomic_load(&e->monitor.first_alarm_receive_monotonic_ns)<atomic_load(&e->last_ingest_ns)?"true":"false",
           atomic_load(&e->monitor.transitions_close),active,atomic_load(&e->monitor.total_header_packets),
           atomic_load(&e->monitor.total_full_packets),atomic_load(&e->monitor.total_bytes_fetched),
           atomic_load(&e->monitor.total_bytes_skipped),byvector[1],byvector[2],byvector[4],
           NDR_MAX_EPISODES,atomic_load(&e->monitor.episode_overflows));
    uint64_t nepisodes=atomic_load(&e->monitor.episode_cursor);
    if(nepisodes>NDR_MAX_EPISODES)nepisodes=NDR_MAX_EPISODES;
    if(nepisodes>64)nepisodes=64;
    for(uint64_t j=0;j<nepisodes;j++){
        MonitorEpisode *ep=&e->monitor.episodes[j];
        unsigned state=atomic_load_explicit(&ep->state,memory_order_acquire);
        if(j)printf(",");
        MonitorScope *scope=&e->monitor.entries[ep->scope_id];
        uint64_t end=state==2?ep->ended_ns:atomic_load(&scope->last_observed_ns);
        uint64_t h=state==2?ep->end_headers:atomic_load(&scope->header_packets);
        uint64_t w=state==2?ep->end_header_wire:atomic_load(&scope->header_wire_bytes);
        uint64_t skipped=state==2?ep->end_skipped:atomic_load(&scope->header_skipped_bytes);
        printf("{\"scope_id\":%u,\"vector\":%u,\"port\":%u,\"start_ns\":%" PRIu64 ","
               "\"last_observed_ns\":%" PRIu64 ",\"observed_duration_ns\":%" PRIu64 ","
               "\"end_type\":\"%s\",\"header_packets\":%" PRIu64 ",\"header_wire_bytes\":%" PRIu64 ","
               "\"source_bytes_skipped\":%" PRIu64 "",
               ep->scope_id,ep->vector,ep->port,ep->started_ns,end,
               end>=ep->started_ns?end-ep->started_ns:0,
               state==2?"QUIET_HOLDDOWN":"OPEN_AT_EOF",
               h>=ep->base_headers?h-ep->base_headers:0,
               w>=ep->base_header_wire?w-ep->base_header_wire:0,
               skipped>=ep->base_skipped?skipped-ep->base_skipped:0);
        hfx_vlan_report_domain(&scope->key.domain);printf("}");
    }
    printf("]},\"equal_track_count\":%s,",pkt[0]==pkt[1]?"true":"false");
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
    hfx_ai_report(&e->attack_index);
    hfx_history_report(&e->history);
    printf("}\n");
    int rc=completion_failures?1:0;
    for(unsigned i=0;i<e->n_shards;i++){
        free(e->occupied[i]);
        for(unsigned b=0;b<TIME_BUCKETS;b++){
            free(e->wheel[i][b].bits);
            free(e->wheel[i][b].summary);
        }
    }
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
    hfx_ai_destroy(&e->attack_index);
    if(e->l7_memory)hfx_fp_destroy(&e->frame_pool);
    free(e->monitor.episodes);free(e->monitor.entries);free(e->slots);free(e);return rc;
}
