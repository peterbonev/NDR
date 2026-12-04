/* HF-X NDR V11.9: bounded 600-second service/host statistics, C11 atomics.
 * No packet buffering, no queues, no per-packet heap allocation, no mutex.
 * A fixed eight-way-associative table tracks exact destination services.
 * Every valid packet also contributes to its host+IP-protocol parent even if
 * the exact-service table is saturated. All admission misses are explicit.
 * Port fanout is a 64-register HLL ESTIMATE, never an exact count or verdict.
 * This header is included after PacketRecord and the standard C headers.
 */
#ifndef NDR_SERVICE_HISTORY_H
#define NDR_SERVICE_HISTORY_H
#include <math.h>
#define HFX_HIST_SECS 617u /* 600-second query + 15 seconds late margin + 2 */
#define HFX_HIST_WINDOW 600u
#define HFX_HIST_WAYS 8u
#define HFX_HIST_HOST_CAP 512u
#define HFX_HIST_SVC_CAP 1024u
#define HFX_HLL_REGS 64u
#define HFX_HIST_EMPTY 0u
#define HFX_HIST_INIT 1u
#define HFX_HIST_READY 2u
#define HFX_HIST_STATE_MASK UINT64_C(3)
#define HFX_HIST_REF UINT64_C(4)
#define HFX_HIST_EPOCH_BUSY UINT64_MAX
#define HFX_HIST_RETRY_LIMIT 1024u

static const unsigned hfx_hist_windows[5]={1u,5u,10u,60u,600u};
typedef struct {
    uint8_t ver,proto,ip[16];
    uint16_t port;
    HfxVlanDomain domain;
} HfxHistKey;
typedef struct {
    atomic_uint_fast64_t epoch;
    atomic_uint writers;
    atomic_uint_fast64_t packets,bytes,syn,synack,rst,fragments;
} HfxHistBucket;
typedef struct {
    atomic_uint_fast64_t *directory; /* eight lanes in a single CAS word */
    unsigned shift;
    HfxHistKey key;
    atomic_uint_fast64_t last_sec;
    HfxHistBucket *buckets;
    atomic_uchar *hll; /* only host scopes have this auxiliary ring */
} HfxHistScope;
typedef struct {
    HfxHistScope *hosts,*services;
    HfxHistBucket *host_buckets,*service_buckets;
    atomic_uchar *host_hll;
    atomic_uint_fast64_t host_directory[HFX_HIST_HOST_CAP/HFX_HIST_WAYS];
    atomic_uint_fast64_t service_directory[HFX_HIST_SVC_CAP/HFX_HIST_WAYS];
    atomic_uint_fast64_t host_packets,service_packets,host_bytes,service_bytes;
    atomic_uint_fast64_t host_misses,service_misses;
    atomic_uint_fast64_t registration_races,late_buckets,epoch_contention;
    atomic_uint_fast64_t recycled_hosts,recycled_services;
    atomic_uint_fast64_t missing_port_headers,non_ip_records,invalid_clock_records;
    atomic_uint_fast64_t directory_retries,bucket_retries,directory_retry_exhausted,bucket_retry_exhausted;
    bool capture_clock;
} HfxHistory;
static uint64_t hfx_history_hash(const HfxHistKey *k){
    uint64_t v=UINT64_C(14695981039346656037);
    uint8_t meta[4]={k->ver,k->proto,(uint8_t)(k->port>>8),(uint8_t)k->port};
    for(size_t i=0;i<sizeof meta;i++){v^=meta[i];v*=UINT64_C(1099511628211);}
    for(size_t i=0;i<sizeof k->ip;i++){v^=k->ip[i];v*=UINT64_C(1099511628211);}
    return hfx_vlan_mix(v,&k->domain);
}
static bool hfx_history_equal(const HfxHistKey *a,const HfxHistKey *b){
    return a->ver==b->ver && a->proto==b->proto && a->port==b->port &&
        memcmp(a->ip,b->ip,sizeof a->ip)==0&&hfx_vlan_equal(&a->domain,&b->domain);
}
static void hfx_history_max(atomic_uint_fast64_t *a,uint64_t sec){
    uint64_t old=atomic_load_explicit(a,memory_order_relaxed);
    while(sec>old && !atomic_compare_exchange_weak_explicit(a,&old,sec,memory_order_relaxed,memory_order_relaxed)){}
}
static void hfx_history_zero_scope(HfxHistScope *s,const HfxHistKey *key){
    /* Only the CAS INIT owner is allowed to reset this scope, with users==0. */
    s->key=*key;
    atomic_store_explicit(&s->last_sec,0,memory_order_relaxed);
    for(unsigned i=0;i<HFX_HIST_SECS;i++){
        HfxHistBucket *b=&s->buckets[i];
        atomic_store_explicit(&b->epoch,0,memory_order_relaxed);
        atomic_store_explicit(&b->writers,0,memory_order_relaxed);
        atomic_store_explicit(&b->packets,0,memory_order_relaxed);
        atomic_store_explicit(&b->bytes,0,memory_order_relaxed);
        atomic_store_explicit(&b->syn,0,memory_order_relaxed);
        atomic_store_explicit(&b->synack,0,memory_order_relaxed);
        atomic_store_explicit(&b->rst,0,memory_order_relaxed);
        atomic_store_explicit(&b->fragments,0,memory_order_relaxed);
        if(s->hll)for(unsigned r=0;r<HFX_HLL_REGS;r++)
            atomic_store_explicit(&s->hll[(size_t)i*HFX_HLL_REGS+r],0,memory_order_relaxed);
    }
}
static bool hfx_history_init(HfxHistory *h){
    h->hosts=calloc(HFX_HIST_HOST_CAP,sizeof *h->hosts);
    h->services=calloc(HFX_HIST_SVC_CAP,sizeof *h->services);
    h->host_buckets=calloc((size_t)HFX_HIST_HOST_CAP*HFX_HIST_SECS,sizeof *h->host_buckets);
    h->service_buckets=calloc((size_t)HFX_HIST_SVC_CAP*HFX_HIST_SECS,sizeof *h->service_buckets);
    h->host_hll=calloc((size_t)HFX_HIST_HOST_CAP*HFX_HIST_SECS*HFX_HLL_REGS,sizeof *h->host_hll);
    if(!h->hosts||!h->services||!h->host_buckets||!h->service_buckets||!h->host_hll)return false;
    for(unsigned i=0;i<HFX_HIST_HOST_CAP/HFX_HIST_WAYS;i++)atomic_init(&h->host_directory[i],0);
    for(unsigned i=0;i<HFX_HIST_SVC_CAP/HFX_HIST_WAYS;i++)atomic_init(&h->service_directory[i],0);
    if(!atomic_is_lock_free(&h->host_directory[0])||!atomic_is_lock_free(&h->service_directory[0])||
       !atomic_is_lock_free(&h->host_buckets[0].epoch)||!atomic_is_lock_free(&h->host_buckets[0].writers)||
       !atomic_is_lock_free(&h->host_hll[0]))return false;
    for(unsigned i=0;i<HFX_HIST_HOST_CAP;i++){
        h->hosts[i].directory=&h->host_directory[i/HFX_HIST_WAYS];h->hosts[i].shift=8u*(i%HFX_HIST_WAYS);
        h->hosts[i].buckets=h->host_buckets+(size_t)i*HFX_HIST_SECS;
        h->hosts[i].hll=h->host_hll+(size_t)i*HFX_HIST_SECS*HFX_HLL_REGS;
    }
    for(unsigned i=0;i<HFX_HIST_SVC_CAP;i++){
        h->services[i].directory=&h->service_directory[i/HFX_HIST_WAYS];h->services[i].shift=8u*(i%HFX_HIST_WAYS);
        h->services[i].buckets=h->service_buckets+(size_t)i*HFX_HIST_SECS;
    }
    return true;
}
static void hfx_history_destroy(HfxHistory *h){
    free(h->hosts);free(h->services);free(h->host_buckets);free(h->service_buckets);free(h->host_hll);
}
/* A directory lane has two state bits and six reference-count bits.
 * A lookup pins all READY lanes in one CAS before reading any key. While
 * pinned, READY keys cannot be reset. A miss can reserve exactly one lane
 * only against that same pinned directory snapshot. Any new publication
 * invalidates the reservation, even when it occupies a different lane.
 * Retry only before observation accounting; stable capacity and late events
 * are terminal. Every retry budget is finite. */
static unsigned hfx_history_lane(uint64_t word,unsigned way){return (unsigned)((word>>(8u*way))&255u);}
static unsigned hfx_history_state(const HfxHistScope *s){return (unsigned)((atomic_load(s->directory)>>s->shift)&HFX_HIST_STATE_MASK);}
static void hfx_history_release(HfxHistScope *s){atomic_fetch_sub(s->directory,HFX_HIST_REF<<s->shift);}
static HfxHistScope *hfx_history_find_once(HfxHistory *h,HfxHistScope *table,unsigned cap,
                                      const HfxHistKey *key,uint64_t sec,bool host,bool *retry){
    *retry=false;
    unsigned start=(unsigned)(hfx_history_hash(key)%(cap/HFX_HIST_WAYS))*HFX_HIST_WAYS;
    atomic_uint_fast64_t *dir=table[start].directory;
    uint64_t observed=atomic_load(dir),pins=0,pinned=0;
    for(unsigned attempt=0;;attempt++){
        pins=0;
        for(unsigned way=0;way<HFX_HIST_WAYS;way++){
            unsigned lane=hfx_history_lane(observed,way);
            if((lane&HFX_HIST_STATE_MASK)==HFX_HIST_READY){
                if(lane>255u-HFX_HIST_REF)goto contention;
                pins|=HFX_HIST_REF<<(8u*way);
            }
        }
        pinned=observed+pins;
        if(atomic_compare_exchange_strong(dir,&observed,pinned))break;
        if(attempt==7u)goto contention;
    }
    unsigned vacant=HFX_HIST_WAYS,expired=HFX_HIST_WAYS;bool initializing=false,pinned_expired=false;
    for(unsigned way=0;way<HFX_HIST_WAYS;way++){
        HfxHistScope *scope=&table[start+way];unsigned lane=hfx_history_lane(observed,way);
        if((lane&HFX_HIST_STATE_MASK)==HFX_HIST_READY){
            if(hfx_history_equal(&scope->key,key)){
                atomic_fetch_sub(dir,pins-(HFX_HIST_REF<<(8u*way)));return scope;
            }
            uint64_t last=atomic_load_explicit(&scope->last_sec,memory_order_acquire);
            if(last&&sec>last&&sec-last>HFX_HIST_SECS+15u){
                if(lane==HFX_HIST_READY&&expired==HFX_HIST_WAYS)expired=way;
                else if(lane!=HFX_HIST_READY)pinned_expired=true;
            }
        }else if(lane==HFX_HIST_EMPTY&&vacant==HFX_HIST_WAYS)vacant=way;
        else if((lane&HFX_HIST_STATE_MASK)==HFX_HIST_INIT)initializing=true;
    }
    unsigned way=vacant!=HFX_HIST_WAYS?vacant:expired;
    if(initializing||way==HFX_HIST_WAYS){atomic_fetch_sub(dir,pins);if(initializing||pinned_expired)goto contention;return NULL;}
    HfxHistScope *scope=&table[start+way];unsigned shift=scope->shift;
    uint64_t lane=(uint64_t)hfx_history_lane(observed,way);
    uint64_t desired=(observed&~(UINT64_C(255)<<shift))|((uint64_t)HFX_HIST_INIT<<shift);
    /* The reservation drops all our temporary pins in the SAME CAS. */
    if(!atomic_compare_exchange_strong(dir,&pinned,desired)){atomic_fetch_sub(dir,pins);goto contention;}
    if(lane==HFX_HIST_READY){
        /* A transient pin can have updated last_sec and disappeared before
         * the CAS. Recheck under exclusive INIT before destroying the key. */
        uint64_t last=atomic_load_explicit(&scope->last_sec,memory_order_acquire);
        if(!last||sec<=last||sec-last<=HFX_HIST_SECS+15u){
            atomic_fetch_add(dir,(uint64_t)(HFX_HIST_READY-HFX_HIST_INIT)<<shift);goto contention;
        }
        atomic_fetch_add_explicit(host?&h->recycled_hosts:&h->recycled_services,1,memory_order_relaxed);
    }
    hfx_history_zero_scope(scope,key);
    atomic_fetch_add(dir,(uint64_t)(HFX_HIST_READY+HFX_HIST_REF-HFX_HIST_INIT)<<shift);
    return scope;
contention:
    atomic_fetch_add_explicit(&h->registration_races,1,memory_order_relaxed);*retry=true;return NULL;
}
/* Bounded local backoff, no scheduler, sleep, mutex, or allocation. */
static inline void hfx_history_backoff(unsigned attempt){
    unsigned n=1u<<(attempt<8u?attempt:8u);
    for(unsigned i=0;i<n;i++)atomic_signal_fence(memory_order_seq_cst);
}
static HfxHistScope *hfx_history_find(HfxHistory *h,HfxHistScope *table,unsigned cap,
                                      const HfxHistKey *key,uint64_t sec,bool host){
    for(unsigned i=0;i<HFX_HIST_RETRY_LIMIT;i++){
        bool retry=false;HfxHistScope *s=hfx_history_find_once(h,table,cap,key,sec,host,&retry);
        if(s||!retry)return s;
        if(i+1u<HFX_HIST_RETRY_LIMIT){atomic_fetch_add_explicit(&h->directory_retries,1,memory_order_relaxed);hfx_history_backoff(i);}
    }
    atomic_fetch_add_explicit(&h->directory_retry_exhausted,1,memory_order_relaxed);return NULL;
}
static uint64_t hfx_port_mix(uint16_t port){
    uint64_t x=(uint64_t)port+UINT64_C(0x9e3779b97f4a7c15);
    x=(x^(x>>30))*UINT64_C(0xbf58476d1ce4e5b9);
    x=(x^(x>>27))*UINT64_C(0x94d049bb133111eb);
    return x^(x>>31);
}
static void hfx_hll_add(atomic_uchar *hll,uint16_t port){
    uint64_t h=hfx_port_mix(port);
    unsigned ix=(unsigned)(h&63u);
    uint64_t tail=h>>6;
    unsigned rank=tail?(unsigned)__builtin_clzll(tail)-6u+1u:59u;
    if(rank>59)rank=59;
    unsigned char old=atomic_load_explicit(&hll[ix],memory_order_relaxed);
    while(old<rank && !atomic_compare_exchange_weak_explicit(&hll[ix],&old,(unsigned char)rank,
        memory_order_relaxed,memory_order_relaxed)){}
}
static bool hfx_history_bucket_once(HfxHistory *h,HfxHistScope *s,uint64_t sec,
                               const PacketRecord *p,bool port_sketch,bool *retry){
    *retry=false;
    HfxHistBucket *b=&s->buckets[sec%HFX_HIST_SECS];
    uint64_t ep=atomic_load(&b->epoch);
    if(ep!=sec){
        if(ep==HFX_HIST_EPOCH_BUSY){atomic_fetch_add_explicit(&h->epoch_contention,1,memory_order_relaxed);*retry=true;return false;}
        if(ep>sec){atomic_fetch_add_explicit(&h->late_buckets,1,memory_order_relaxed);return false;}
        uint64_t wanted=ep;
        if(!atomic_compare_exchange_strong_explicit(&b->epoch,&wanted,HFX_HIST_EPOCH_BUSY,
            memory_order_seq_cst,memory_order_seq_cst)){
            atomic_fetch_add_explicit(&h->epoch_contention,1,memory_order_relaxed);*retry=true;return false;
        }
        if(atomic_load(&b->writers)!=0){
            atomic_store(&b->epoch,ep);
            atomic_fetch_add_explicit(&h->epoch_contention,1,memory_order_relaxed);
            *retry=true;return false;
        }
        atomic_store_explicit(&b->packets,0,memory_order_relaxed);
        atomic_store_explicit(&b->bytes,0,memory_order_relaxed);
        atomic_store_explicit(&b->syn,0,memory_order_relaxed);
        atomic_store_explicit(&b->synack,0,memory_order_relaxed);
        atomic_store_explicit(&b->rst,0,memory_order_relaxed);
        atomic_store_explicit(&b->fragments,0,memory_order_relaxed);
        if(port_sketch)for(unsigned r=0;r<HFX_HLL_REGS;r++)
            atomic_store_explicit(&s->hll[(sec%HFX_HIST_SECS)*HFX_HLL_REGS+r],0,memory_order_relaxed);
        atomic_store(&b->epoch,sec);
    }
    atomic_fetch_add(&b->writers,1);
    if(atomic_load(&b->epoch)!=sec){
        atomic_fetch_sub(&b->writers,1);
        atomic_fetch_add_explicit(&h->epoch_contention,1,memory_order_relaxed);*retry=true;return false;
    }
    atomic_fetch_add_explicit(&b->packets,1,memory_order_relaxed);
    atomic_fetch_add_explicit(&b->bytes,p->wire_bytes,memory_order_relaxed);
    if(p->protocol==6){
        if((p->tcp_flags&18u)==2u)atomic_fetch_add_explicit(&b->syn,1,memory_order_relaxed);
        if((p->tcp_flags&18u)==18u)atomic_fetch_add_explicit(&b->synack,1,memory_order_relaxed);
        if(p->tcp_flags&4u)atomic_fetch_add_explicit(&b->rst,1,memory_order_relaxed);
    }
    if(p->fragment)atomic_fetch_add_explicit(&b->fragments,1,memory_order_relaxed);
    if(port_sketch && p->have_ports)hfx_hll_add(s->hll+(sec%HFX_HIST_SECS)*HFX_HLL_REGS,p->dport);
    hfx_history_max(&s->last_sec,sec);
    atomic_fetch_sub(&b->writers,1);
    return true;
}
/* Every false retry outcome precedes packet/byte increments. Never replay a
 * successful accounting operation, including the independent host path. */
static bool hfx_history_bucket(HfxHistory *h,HfxHistScope *s,uint64_t sec,
                               const PacketRecord *p,bool port_sketch){
    for(unsigned i=0;i<HFX_HIST_RETRY_LIMIT;i++){
        bool retry=false;bool ok=hfx_history_bucket_once(h,s,sec,p,port_sketch,&retry);
        if(ok||!retry)return ok;
        if(i+1u<HFX_HIST_RETRY_LIMIT){atomic_fetch_add_explicit(&h->bucket_retries,1,memory_order_relaxed);hfx_history_backoff(i);}
    }
    atomic_fetch_add_explicit(&h->bucket_retry_exhausted,1,memory_order_relaxed);return false;
}
static void hfx_history_account(HfxHistory *h,const PacketRecord *p,uint64_t event_ns){
    if(p->ip_version!=4 && p->ip_version!=6){atomic_fetch_add(&h->non_ip_records,1);return;}
    if(!p->have_ports)atomic_fetch_add_explicit(&h->missing_port_headers,1,memory_order_relaxed);
    uint64_t sec=event_ns/SECOND_NS;
    if(!sec || sec==HFX_HIST_EPOCH_BUSY){
        atomic_fetch_add(&h->invalid_clock_records,1);
        atomic_fetch_add(&h->host_misses,1);
        if(p->have_ports)atomic_fetch_add(&h->service_misses,1);
        return;
    }
    HfxHistKey k={0};k.ver=p->ip_version;k.proto=p->protocol;k.domain=p->vlan_domain;memcpy(k.ip,p->dst,16);
    HfxHistScope *s=hfx_history_find(h,h->hosts,HFX_HIST_HOST_CAP,&k,sec,true);
    if(!s || !hfx_history_bucket(h,s,sec,p,true))atomic_fetch_add_explicit(&h->host_misses,1,memory_order_relaxed);
    else{atomic_fetch_add_explicit(&h->host_packets,1,memory_order_relaxed);
         atomic_fetch_add_explicit(&h->host_bytes,p->wire_bytes,memory_order_relaxed);}
    if(s)hfx_history_release(s);
    if(!p->have_ports)return; /* unportioned fragments remain in host statistics */
    k.port=p->dport;
    s=hfx_history_find(h,h->services,HFX_HIST_SVC_CAP,&k,sec,false);
    if(!s || !hfx_history_bucket(h,s,sec,p,false))atomic_fetch_add_explicit(&h->service_misses,1,memory_order_relaxed);
    else{atomic_fetch_add_explicit(&h->service_packets,1,memory_order_relaxed);
         atomic_fetch_add_explicit(&h->service_bytes,p->wire_bytes,memory_order_relaxed);}
    if(s)hfx_history_release(s);
}
/* Cold post-join gate: every full-flow admission requires both statistics. */
static inline bool hfx_history_complete(const HfxHistory *h,uint64_t full_flow){
    return atomic_load(&h->host_packets)==full_flow&&atomic_load(&h->service_packets)==full_flow&&
        !atomic_load(&h->host_misses)&&!atomic_load(&h->service_misses)&&!atomic_load(&h->invalid_clock_records);
}
static double hfx_hll_estimate(const unsigned char regs[HFX_HLL_REGS]){
    double inv=0.0;unsigned zero=0;
    for(unsigned i=0;i<HFX_HLL_REGS;i++){inv+=ldexp(1.0,-(int)regs[i]);if(!regs[i])zero++;}
    double raw=(0.709*HFX_HLL_REGS*HFX_HLL_REGS)/inv;
    if(raw<=2.5*HFX_HLL_REGS && zero)return HFX_HLL_REGS*log((double)HFX_HLL_REGS/zero);
    return raw;
}
typedef struct {
    uint64_t pkts[5],bytes[5],syn[5],synack[5],rst[5],frag[5];
    double ports_est;
    uint64_t anchor_sec;
} HfxHistTotals;
/* Snapshot after the capture-worker join: no concurrent modifications. */
static HfxHistTotals hfx_history_roll_at(const HfxHistScope *s,bool is_host,uint64_t anchor_sec){
    HfxHistTotals t={0};
    t.anchor_sec=anchor_sec;
    unsigned char merged[HFX_HLL_REGS]={0};
    for(unsigned age=0;age<HFX_HIST_WINDOW;age++){
        if(t.anchor_sec<age)break;
        uint64_t sec=t.anchor_sec-age;
        const HfxHistBucket *b=&s->buckets[sec%HFX_HIST_SECS];
        if(atomic_load_explicit(&b->epoch,memory_order_acquire)!=sec)continue;
        uint64_t pk=atomic_load(&b->packets),by=atomic_load(&b->bytes),sy=atomic_load(&b->syn);
        uint64_t sa=atomic_load(&b->synack),rs=atomic_load(&b->rst),fr=atomic_load(&b->fragments);
        for(unsigned w=0;w<5;w++)if(age<hfx_hist_windows[w]){
            t.pkts[w]+=pk;t.bytes[w]+=by;t.syn[w]+=sy;t.synack[w]+=sa;t.rst[w]+=rs;t.frag[w]+=fr;
        }
        if(is_host)for(unsigned j=0;j<HFX_HLL_REGS;j++){
            unsigned char v=atomic_load_explicit(&s->hll[(sec%HFX_HIST_SECS)*HFX_HLL_REGS+j],memory_order_relaxed);
            if(v>merged[j])merged[j]=v;
        }
    }
    if(is_host)t.ports_est=hfx_hll_estimate(merged);
    return t;
}
static HfxHistTotals hfx_history_roll(const HfxHistScope *s,bool is_host){
    return hfx_history_roll_at(s,is_host,atomic_load_explicit(&s->last_sec,memory_order_acquire));
}
static void hfx_history_output_profile(const HfxHistScope *s,unsigned id,bool host,HfxHistTotals t){
    printf("{\"scope_id\":%u,\"protocol\":%u",id,(unsigned)s->key.proto);
    if(!host)printf(",\"port\":%u",(unsigned)s->key.port);
    hfx_vlan_report_domain(&s->key.domain);
    printf(",\"anchor_second\":%" PRIu64 ",\"packets\":[",t.anchor_sec);
    for(unsigned w=0;w<5;w++){if(w)printf(",");printf("%" PRIu64,t.pkts[w]);}
    printf("],\"wire_bytes\":[");
    for(unsigned w=0;w<5;w++){if(w)printf(",");printf("%" PRIu64,t.bytes[w]);}
    printf("],\"syn_600\":%" PRIu64 ",\"synack_600\":%" PRIu64 ",\"rst_600\":%" PRIu64 ",\"fragments_600\":%" PRIu64,
        t.syn[4],t.synack[4],t.rst[4],t.frag[4]);
    if(host)printf(",\"distinct_dst_ports_hll64_est_600\":%.1f",t.ports_est);
    printf("}");
}
static void hfx_history_report(HfxHistory *h){
    struct timespec snapshot={0};
    if(!h->capture_clock && clock_gettime(CLOCK_MONOTONIC,&snapshot))snapshot.tv_sec=0;
    uint64_t live_anchor=(uint64_t)snapshot.tv_sec;
    printf("\"service_history\":{\"clock\":\"%s\",\"statistical_retention_s\":%u,\"time_buckets\":%u,"
           "\"window_s\":[1,5,10,60,600],\"hll_registers\":%u,\"service_capacity\":%u,\"host_capacity\":%u,",
        h->capture_clock?"original_pcap_timestamp_offline_only":"local_receive_monotonic",HFX_HIST_WINDOW,HFX_HIST_SECS,
        HFX_HLL_REGS,HFX_HIST_SVC_CAP,HFX_HIST_HOST_CAP);
    printf("\"host_wire_bytes\":%" PRIu64 ",\"service_wire_bytes\":%" PRIu64 ",\"invalid_clock_records\":%" PRIu64 ",",
        atomic_load(&h->host_bytes),atomic_load(&h->service_bytes),atomic_load(&h->invalid_clock_records));
    printf("\"host_packets\":%" PRIu64 ",\"host_missed_packets\":%" PRIu64 ",\"service_packets\":%" PRIu64 ","
           "\"service_missed_packets\":%" PRIu64 ",\"missing_port_headers\":%" PRIu64 ","
           "\"non_ip_records\":%" PRIu64 ",\"registration_contention\":%" PRIu64 ","
           "\"bucket_late\":%" PRIu64 ",\"bucket_contention\":%" PRIu64 ","
           "\"recycled_hosts\":%" PRIu64 ",\"recycled_services\":%" PRIu64 ",",
        atomic_load(&h->host_packets),atomic_load(&h->host_misses),atomic_load(&h->service_packets),
        atomic_load(&h->service_misses),atomic_load(&h->missing_port_headers),atomic_load(&h->non_ip_records),
        atomic_load(&h->registration_races),atomic_load(&h->late_buckets),atomic_load(&h->epoch_contention),
        atomic_load(&h->recycled_hosts),atomic_load(&h->recycled_services));
    printf("\"directory_retries\":%" PRIu64 ",\"bucket_retries\":%" PRIu64 ",\"directory_retry_exhausted\":%" PRIu64 ",\"bucket_retry_exhausted\":%" PRIu64 ",",
        atomic_load(&h->directory_retries),atomic_load(&h->bucket_retries),atomic_load(&h->directory_retry_exhausted),atomic_load(&h->bucket_retry_exhausted));
    /* Intra-kind top eight in 600-second packets. Stable ties by slot number. */
    const HfxHistScope *tables[2]={h->hosts,h->services};
    unsigned caps[2]={HFX_HIST_HOST_CAP,HFX_HIST_SVC_CAP};
    const char *names[2]={"host_profiles_top","service_profiles_top"};
    for(unsigned kind=0;kind<2;kind++){
        uint64_t best_pk[8]={0};unsigned best_i[8]={0};
        unsigned active=0;
        for(unsigned i=0;i<caps[kind];i++){
            const HfxHistScope *s=&tables[kind][i];
            if(hfx_history_state(s)!=HFX_HIST_READY)continue;
            active++;
            HfxHistTotals t=h->capture_clock?hfx_history_roll(s,kind==0):hfx_history_roll_at(s,kind==0,live_anchor);
            if(!t.pkts[4])continue;
            for(unsigned j=0;j<8;j++)if(t.pkts[4]>best_pk[j]){
                for(unsigned q=7;q>j;q--){best_pk[q]=best_pk[q-1];best_i[q]=best_i[q-1];}
                best_pk[j]=t.pkts[4];best_i[j]=i;break;
            }
        }
        printf("\"%s\":[",names[kind]);
        unsigned emitted=0;
        for(unsigned j=0;j<8&&best_pk[j];j++){
            if(emitted++)printf(",");
            unsigned ix=best_i[j];
            hfx_history_output_profile(&tables[kind][ix],ix,kind==0,
                h->capture_clock?hfx_history_roll(&tables[kind][ix],kind==0):
                hfx_history_roll_at(&tables[kind][ix],kind==0,live_anchor));
        }
        printf("],\"%s_active\":%u",kind==0?"host_scopes":"service_scopes",active);
        if(kind==0)printf(",");
    }
    printf("}");
}
#endif
