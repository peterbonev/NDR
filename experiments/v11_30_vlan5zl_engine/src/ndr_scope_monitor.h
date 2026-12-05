/* HF-X NDR V11.7 — lock-free, bounded, per-target high-rate evidence monitor.
 * Include AFTER PacketRecord and Engine forward declaration in ndr_live_pools.c.
 * No memory allocation, mutexes, dispatchers, or work queues in packet path.
 * Experimental rate trigger ONLY; NOT a verified malicious-traffic verdict.
 */
#ifndef NDR_SCOPE_MONITOR_H
#define NDR_SCOPE_MONITOR_H
#define NDR_MONITOR_CAP 32768u
#define NDR_MONITOR_EMPTY 0u
#define NDR_MONITOR_WRITING 1u
#define NDR_MONITOR_READY 2u
#define NDR_MONITOR_FULL 0u
#define NDR_MONITOR_HEADERS 1u
#define NDR_MONITOR_FINISHING 2u
#define NDR_MONITOR_OPENING 3u
#define NDR_MAX_EPISODES 4096u
#define NDR_G01 1u
#define NDR_G02 2u
#define NDR_G04 4u

typedef struct {
    uint8_t ip_version,protocol,vector,ip[16];
    uint16_t port;
    HfxVlanDomain domain;
} MonitorKey;
typedef struct {
    atomic_uint initialized;
    MonitorKey key;
    atomic_uint mode;
    atomic_uint_fast64_t current_epoch_rate; /* sec in high 32 bits; matched packets in low */
    /* Conservative atomic per-second evidence. Independent packed epochs reject
     * inconsistent samples; no IP list or payload is retained. */
    atomic_uint_fast64_t evidence_all, evidence_wire64, evidence_peers, evidence_tcp_ack;
    atomic_uint_fast64_t last_observed_ns;
    atomic_uint_fast64_t opened_at_ns;
    atomic_uint_fast64_t closed_at_ns;
    atomic_uint_fast64_t episodes;
    atomic_uint_fast64_t normal_packets;
    atomic_uint_fast64_t header_packets;
    atomic_uint_fast64_t normal_capture_bytes;
    atomic_uint_fast64_t header_capture_bytes;
    atomic_uint_fast64_t header_skipped_bytes;
    atomic_uint_fast64_t header_wire_bytes;
    atomic_uint episode_slot; /* episode index+1, 0 if no record */
} MonitorScope;
typedef struct {
    atomic_uint state; /* 0 unallocated, 1 open, 2 complete */
    uint32_t scope_id;
    uint8_t vector;
    uint16_t port;
    uint64_t started_ns,ended_ns;
    uint64_t base_headers,base_header_wire,base_skipped;
    uint64_t end_headers,end_header_wire,end_skipped;
} MonitorEpisode;
typedef struct {
    HfxAttackIndex *attack_index;
    MonitorScope *entries;
    MonitorEpisode *episodes;
    atomic_uint_fast64_t episode_cursor;
    atomic_uint_fast64_t episode_overflows;
    atomic_uint_fast64_t overflows;
    atomic_uint_fast64_t registration_races; /* no spinning/waiting on another writer */
    atomic_uint_fast64_t late_rate_records;
    atomic_uint_fast64_t transitions_open;
    atomic_uint_fast64_t first_alarm_receive_monotonic_ns;
    atomic_uint_fast64_t transitions_close;
    atomic_uint_fast64_t total_header_packets;
    atomic_uint_fast64_t total_full_packets;
    atomic_uint_fast64_t total_bytes_skipped;
    atomic_uint_fast64_t total_bytes_fetched;
    uint32_t threshold_pps,recover_s;
    bool candidate_gates;
    uint32_t candidate_min_pps,candidate_min_bytes,candidate_min_peer_bits;
    atomic_uint_fast64_t candidate_checks,candidate_rejected,candidate_openings;
    bool rate_clock_capture;
} Monitor;
static bool port_response_hint(uint16_t port){
    switch(port){case 53:case 123:case 161:case 1900:case 389:case 11211:case 19:case 3702:case 10001:case 80:return true;
    default:return false;}
}
static bool monitor_key_for(const PacketRecord *p,MonitorKey *k){
    if(p->ip_version!=4 && p->ip_version!=6)return false;
    memset(k,0,sizeof *k);k->ip_version=p->ip_version;k->protocol=p->protocol;k->domain=p->vlan_domain;
    memcpy(k->ip,p->dst,16);
    if(p->have_ports && port_response_hint(p->sport)){
        k->port=p->sport;k->vector=NDR_G04;
    }else if(p->protocol==6 && p->have_ports){
        k->port=p->dport;k->vector=NDR_G02;
    }else{
        k->port=p->have_ports?p->dport:0;k->vector=NDR_G01;
    }
    return true;
}
static uint64_t monitor_hash_key(const MonitorKey *k){
    const uint8_t c[5]={k->ip_version,k->protocol,k->vector,(uint8_t)(k->port>>8),(uint8_t)k->port};
    uint64_t h=UINT64_C(14695981039346656037);
    for(size_t i=0;i<sizeof c;i++){h^=c[i];h*=UINT64_C(1099511628211);}
    for(size_t i=0;i<sizeof k->ip;i++){h^=k->ip[i];h*=UINT64_C(1099511628211);}
    return hfx_vlan_mix(h,&k->domain);
}
static bool monitor_same_key(const MonitorKey *a,const MonitorKey *b){
    return a->ip_version==b->ip_version && a->protocol==b->protocol &&
        a->vector==b->vector && a->port==b->port &&
        memcmp(a->ip,b->ip,sizeof a->ip)==0&&hfx_vlan_equal(&a->domain,&b->domain);
}
/* State 1 owner populates immutable key, state 2 publishes key with release. */
static MonitorScope *monitor_scope(Monitor *m,const MonitorKey *k,bool create){
    uint32_t pos=(uint32_t)(monitor_hash_key(k)&(NDR_MONITOR_CAP-1u));
    for(uint32_t tries=0;tries<NDR_MONITOR_CAP;tries++,pos=(pos+1u)&(NDR_MONITOR_CAP-1u)){
        MonitorScope *s=&m->entries[pos];
        unsigned state=atomic_load_explicit(&s->initialized,memory_order_acquire);
        if(state==NDR_MONITOR_EMPTY){
            if(!create)return NULL;
            unsigned expected=NDR_MONITOR_EMPTY;
            if(atomic_compare_exchange_strong_explicit(&s->initialized,&expected,NDR_MONITOR_WRITING,memory_order_acq_rel,memory_order_relaxed)){
                s->key=*k;
                atomic_store_explicit(&s->initialized,NDR_MONITOR_READY,memory_order_release);
                return s;
            }
            /* Another writer owns this cell. Never wait: report temporarily
             * unattributable packet; retry on subsequent packets. */
            atomic_fetch_add_explicit(&m->registration_races,1,memory_order_relaxed);
            return NULL;
        }
        if(state==NDR_MONITOR_WRITING){
            atomic_fetch_add_explicit(&m->registration_races,1,memory_order_relaxed);
            return NULL;
        }
        if(state==NDR_MONITOR_READY && monitor_same_key(&s->key,k))return s;
    }
    if(create)atomic_fetch_add_explicit(&m->overflows,1,memory_order_relaxed);
    return NULL;
}
static uint64_t monitor_event_ns(const Monitor *m,uint64_t original_ns,uint64_t local_mono_ns){
    return m->rate_clock_capture?original_ns:local_mono_ns;
}
static void monitor_max_ns(atomic_uint_fast64_t *field,uint64_t candidate){
    uint64_t old=atomic_load_explicit(field,memory_order_relaxed);
    while(old<candidate && !atomic_compare_exchange_weak_explicit(field,&old,candidate,memory_order_relaxed,memory_order_relaxed)){}
}
static void monitor_episode_open(Monitor *m,MonitorScope *s,uint64_t started_ns){
    uint64_t id=atomic_fetch_add_explicit(&m->episode_cursor,1,memory_order_relaxed);
    if(id>=NDR_MAX_EPISODES){
        atomic_fetch_add_explicit(&m->episode_overflows,1,memory_order_relaxed);
        atomic_store_explicit(&s->episode_slot,0,memory_order_release);
        return;
    }
    MonitorEpisode *r=&m->episodes[id];
    r->scope_id=(uint32_t)(s-m->entries);
    r->vector=s->key.vector;
    r->port=s->key.port;
    r->started_ns=started_ns;
    r->base_headers=atomic_load(&s->header_packets);
    r->base_header_wire=atomic_load(&s->header_wire_bytes);
    r->base_skipped=atomic_load(&s->header_skipped_bytes);
    atomic_store_explicit(&r->state,1,memory_order_release);
    atomic_store_explicit(&s->episode_slot,(unsigned)id+1u,memory_order_release);
}
static void monitor_episode_close(Monitor *m,MonitorScope *s,uint64_t ended_ns){
    unsigned slot=atomic_exchange_explicit(&s->episode_slot,0,memory_order_acq_rel);
    if(!slot)return;
    MonitorEpisode *r=&m->episodes[slot-1u];
    r->ended_ns=ended_ns;
    r->end_headers=atomic_load(&s->header_packets);
    r->end_header_wire=atomic_load(&s->header_wire_bytes);
    r->end_skipped=atomic_load(&s->header_skipped_bytes);
    atomic_store_explicit(&r->state,2,memory_order_release);
}
static void monitor_recover(Monitor *m,MonitorScope *s,uint64_t event_ns){
    if(!atomic_load_explicit(&s->mode,memory_order_acquire))return;
    uint64_t last=atomic_load_explicit(&s->last_observed_ns,memory_order_acquire);
    uint64_t gap=(uint64_t)m->recover_s*UINT64_C(1000000000);
    if(event_ns<=last || event_ns-last<=gap)return;
    unsigned expected=NDR_MONITOR_HEADERS;
    if(atomic_compare_exchange_strong_explicit(&s->mode,&expected,NDR_MONITOR_FINISHING,memory_order_acq_rel,memory_order_relaxed)){
        monitor_episode_close(m,s,last);
        atomic_store_explicit(&s->closed_at_ns,last,memory_order_release);
        atomic_fetch_add_explicit(&m->transitions_close,1,memory_order_relaxed);
        atomic_store_explicit(&s->mode,NDR_MONITOR_FULL,memory_order_release);
    }
}
/* Called by capture worker after first PREFIX bytes, before reading remainder.
 * Never creates a scope. A concurrent alarm can arrive just after this check;
 * at most one already-in-flight packet per capture worker is extra-full-read.
 */
static bool monitor_before_read(Monitor *m,const PacketRecord *pre,uint64_t event_ns){
    if(!m->threshold_pps && !m->candidate_gates)return false;
    MonitorKey key;if(!monitor_key_for(pre,&key))return false;
    MonitorScope *s=monitor_scope(m,&key,false);
    if(!s)return false;
    monitor_recover(m,s,event_ns);
    bool active=atomic_load_explicit(&s->mode,memory_order_acquire)==NDR_MONITOR_HEADERS;
    if(m->candidate_gates && !active)hfx_ai_target_recovered(m->attack_index,pre,s->key.vector);
    return active;
}
/* Lock-free 1-second counter. No counter reset race: epoch and count share CAS word. */
static uint32_t monitor_tick_rate(Monitor *m,MonitorScope *s,uint64_t ns,bool qualifies){
    if(!qualifies)return 0;
    uint64_t sec=ns/UINT64_C(1000000000);
    if(sec>UINT32_MAX){atomic_fetch_add(&m->late_rate_records,1);return 0;}
    for(;;){
        uint64_t old=atomic_load_explicit(&s->current_epoch_rate,memory_order_acquire);
        uint32_t epoch=(uint32_t)(old>>32),count=(uint32_t)old;
        if((uint32_t)sec<epoch){atomic_fetch_add(&m->late_rate_records,1);return 0;}
        uint32_t nextcount=(uint32_t)sec==epoch?(count==UINT32_MAX?UINT32_MAX:count+1u):1u;
        uint64_t next=((uint64_t)(uint32_t)sec<<32)|nextcount;
        if(atomic_compare_exchange_weak_explicit(&s->current_epoch_rate,&old,next,memory_order_acq_rel,memory_order_relaxed))return nextcount;
    }
}
/* V11.10: these are independent packet-header evidence gates, NOT a proof of
 * DoS or reflection. A 32-bit source bitmap lower-bounds distinct peers; its
 * fixed hash collisions can only lower this diversity estimate. */
static uint64_t monitor_tick_packed(Monitor *m,atomic_uint_fast64_t *field,uint64_t ns,
                                    uint32_t amount,bool bitwise){
    uint64_t sec=ns/UINT64_C(1000000000);
    if(sec>UINT32_MAX){atomic_fetch_add(&m->late_rate_records,1);return 0;}
    uint64_t prev=atomic_load_explicit(field,memory_order_acquire);
    for(;;){
        uint32_t epoch=(uint32_t)(prev>>32),value=(uint32_t)prev;
        if((uint32_t)sec<epoch){atomic_fetch_add(&m->late_rate_records,1);return 0;}
        uint32_t n=bitwise?(((uint32_t)sec==epoch?value:0u)|amount):
             ((uint32_t)sec==epoch?(UINT32_MAX-value<amount?UINT32_MAX:value+amount):amount);
        uint64_t next=((uint64_t)(uint32_t)sec<<32)|n;
        if(atomic_compare_exchange_weak_explicit(field,&prev,next,memory_order_acq_rel,memory_order_relaxed))return next;
    }
}
static bool monitor_evidence_gate(Monitor *m,MonitorScope *s,const PacketRecord *p,
                                  uint64_t event_ns,uint32_t candidate_rate){
    if(candidate_rate<m->candidate_min_pps)return false;
    atomic_fetch_add_explicit(&m->candidate_checks,1,memory_order_relaxed);
    /* Attack target lookup precedes the expensive multi-signal candidate evaluation. */
    hfx_ai_candidate_probe(m->attack_index,p,s->key.vector,event_ns);
    uint64_t sec=event_ns/UINT64_C(1000000000);
    uint64_t all=atomic_load_explicit(&s->evidence_all,memory_order_acquire);
    uint64_t bytes=atomic_load_explicit(&s->evidence_wire64,memory_order_acquire);
    uint64_t peers=atomic_load_explicit(&s->evidence_peers,memory_order_acquire);
    uint64_t ack=atomic_load_explicit(&s->evidence_tcp_ack,memory_order_acquire);
    bool epoch_ok=(all>>32)==sec&&(bytes>>32)==sec&&(peers>>32)==sec;
    uint32_t count=(uint32_t)all;
    uint32_t peer_bits=(uint32_t)peers;
    unsigned diversity=(unsigned)__builtin_popcount(peer_bits);
    bool high_rate=(uint64_t)candidate_rate>=UINT64_C(4)*m->candidate_min_pps;
    bool diverse=(diversity>=m->candidate_min_peer_bits)||high_rate;
    /* Each unit is ceil(wire_bytes / 64); comparison remains conservative
     * because the estimate is intentionally coarse. */
    bool volume=((uint64_t)(uint32_t)bytes*64u >= m->candidate_min_bytes);
    bool accepted=false;
    if(epoch_ok && diverse){
        if(s->key.vector==NDR_G01)
            accepted=p->protocol!=6 && volume;
        else if(s->key.vector==NDR_G02){
            /* SYN/total >=90%, no generic TCP ACK-only rate alarms. */
            bool ratio=count!=0 && (uint64_t)candidate_rate*100u>=90u*(uint64_t)count;
            accepted=(p->protocol==6 && p->have_ports && ratio &&
                      ((ack>>32)!=sec || ((uint32_t)ack*20u<=(uint64_t)candidate_rate)));
        }else if(s->key.vector==NDR_G04){
            /* Source service-port concentration is a reflection HINT only.
             * Generic TCP/80 ACK traffic MUST NOT trigger a reflection gate. */
            accepted=volume && (p->protocol==17 ||
                        (p->protocol==6 && (p->tcp_flags&18u)==18u));
        }
    }
    if(!accepted)atomic_fetch_add_explicit(&m->candidate_rejected,1,memory_order_relaxed);
    return accepted;
}
static void monitor_account(Monitor *m,const PacketRecord *p,bool header_only,uint64_t event_ns,uint64_t arrival_mono_ns,uint32_t read_bytes){
    if(header_only){atomic_fetch_add(&m->total_header_packets,1);}
    else{atomic_fetch_add(&m->total_full_packets,1);}
    atomic_fetch_add(&m->total_bytes_fetched,read_bytes);
    if(p->captured_bytes>read_bytes)atomic_fetch_add(&m->total_bytes_skipped,(uint64_t)p->captured_bytes-read_bytes);
    if(!m->threshold_pps && !m->candidate_gates)return;
    MonitorKey key;if(!monitor_key_for(p,&key))return;
    MonitorScope *s=monitor_scope(m,&key,true);
    if(!s)return;
    monitor_recover(m,s,event_ns);
    if(m->candidate_gates && atomic_load_explicit(&s->mode,memory_order_acquire)==NDR_MONITOR_FULL)
        hfx_ai_target_recovered(m->attack_index,p,s->key.vector);
    monitor_max_ns(&s->last_observed_ns,event_ns);
    if(header_only){
        atomic_fetch_add(&s->header_packets,1);
        atomic_fetch_add(&s->header_capture_bytes,read_bytes);
        atomic_fetch_add(&s->header_wire_bytes,p->wire_bytes);
        if(p->captured_bytes>read_bytes)atomic_fetch_add(&s->header_skipped_bytes,(uint64_t)p->captured_bytes-read_bytes);
    }else{
        atomic_fetch_add(&s->normal_packets,1);
        atomic_fetch_add(&s->normal_capture_bytes,read_bytes);
    }
    if(m->candidate_gates && atomic_load_explicit(&s->mode,memory_order_acquire)==NDR_MONITOR_HEADERS)
        hfx_ai_after_monitor(m->attack_index,p,s->key.vector,true,event_ns);
    bool qualifies=s->key.vector==NDR_G01 ||
        (s->key.vector==NDR_G04 && (p->protocol==17 ||
             (p->protocol==6 && (p->tcp_flags&18u)==18u))) ||
        (s->key.vector==NDR_G02 && (p->tcp_flags&18u)==2u);
    /* Preserve V11.9 test-gate semantics when candidate gates are disabled. */
    if(!m->candidate_gates)qualifies=s->key.vector==NDR_G01 || s->key.vector==NDR_G04 ||
                                     (s->key.vector==NDR_G02 && (p->tcp_flags&18u)==2u);
    uint32_t rate=monitor_tick_rate(m,s,event_ns,qualifies);
    if(m->candidate_gates){
        uint64_t secs=event_ns/UINT64_C(1000000000);
        monitor_tick_packed(m,&s->evidence_all,event_ns,1,false);
        /* Quantize bytes to units of 64; maximum 256 GiB/s per scope. */
        uint32_t units=(uint32_t)(((uint64_t)p->wire_bytes+63u)/64u);
        monitor_tick_packed(m,&s->evidence_wire64,event_ns,units,false);
        uint64_t hash=UINT64_C(14695981039346656037);
        for(unsigned j=0;j<(p->ip_version==4?4u:16u);j++){
            hash^=p->src[j];hash*=UINT64_C(1099511628211);
        }
        monitor_tick_packed(m,&s->evidence_peers,event_ns,UINT32_C(1)<<(hash&31u),true);
        if(p->protocol==6 && p->have_ports && (p->tcp_flags&16u))
            monitor_tick_packed(m,&s->evidence_tcp_ack,event_ns,1,false);
        if(secs>UINT32_MAX || !monitor_evidence_gate(m,s,p,event_ns,rate))return;
    }else if(rate<m->threshold_pps)return;
    unsigned expected=NDR_MONITOR_FULL;
    if(atomic_compare_exchange_strong_explicit(&s->mode,&expected,NDR_MONITOR_OPENING,memory_order_acq_rel,memory_order_relaxed)){
        atomic_fetch_add(&s->episodes,1);
        atomic_store_explicit(&s->opened_at_ns,event_ns,memory_order_release);
        monitor_episode_open(m,s,event_ns);
        atomic_fetch_add_explicit(&m->transitions_open,1,memory_order_relaxed);
        if(m->candidate_gates)atomic_fetch_add_explicit(&m->candidate_openings,1,memory_order_relaxed);
        uint64_t zero=0;
        atomic_compare_exchange_strong_explicit(&m->first_alarm_receive_monotonic_ns,&zero,arrival_mono_ns,memory_order_acq_rel,memory_order_relaxed);
        atomic_store_explicit(&s->mode,NDR_MONITOR_HEADERS,memory_order_release);
        if(m->candidate_gates)hfx_ai_after_monitor(m->attack_index,p,s->key.vector,true,event_ns);
    }
}
#endif
