/* Offline-only engine candidate. Rate evidence has no alarm authority.
 * Include after the exact PacketRecord declaration. The 5h journal/epoch is
 * the only lifecycle authority. Legacy proof control is not supported. */
#ifndef NDR_VLAN5I_MONITOR_H
#define NDR_VLAN5I_MONITOR_H
#include <stdio.h>
#include <inttypes.h>
#include "ndr_vlan5i_ingress.h"
#include "ndr_vlan5k_rate.h"
#define NDR_MONITOR_CAP 32768u
#define NDR_MAX_EPISODES 4096u
#define NDR_G01 1u
#define NDR_G02 2u
#define NDR_G04 4u
#define M5I_COMPLETION (1u<<10)
typedef struct {
    Ndr5i ingress;
    ndr5_Arena rates;
    bool enabled,candidate_gates,rate_clock_capture;
    uint32_t threshold_pps,recover_s,candidate_min_pps,candidate_min_bytes,candidate_min_peer_bits;
    atomic_bool loss;
    atomic_uint_fast64_t overflows,registration_races,late_rate_records,candidate_checks,candidate_rejected,candidate_openings;
    atomic_uint_fast64_t first_alarm_receive_monotonic_ns,total_header_packets,total_full_packets,total_bytes_fetched,total_bytes_skipped,total_captured,unmonitored_non_ip,unmonitored_policy;
    atomic_uint_fast64_t trigger_accounts,trigger_sources,trigger_failures,binding_errors,trigger_stale,rate_retries,rate_exhausted,rate_updates;
} Monitor;
static inline void m5i_loss(Monitor *m){atomic_store(&m->loss,true);}
static inline void m5i_add(Monitor *m,atomic_uint_fast64_t *field,uint64_t n){uint_fast64_t old=atomic_load(field);for(;;){if(UINT64_MAX-old<n){m5i_loss(m);return;}if(atomic_compare_exchange_weak(field,&old,old+n))return;}}
static inline bool monitor_init(Monitor *m,unsigned buckets,unsigned journal){
    m->enabled=m->threshold_pps||m->candidate_gates;
    atomic_init(&m->loss,false);
#define M5I_INIT(f) atomic_init(&m->f,0)
    M5I_INIT(overflows);M5I_INIT(registration_races);M5I_INIT(late_rate_records);M5I_INIT(candidate_checks);M5I_INIT(candidate_rejected);M5I_INIT(candidate_openings);M5I_INIT(first_alarm_receive_monotonic_ns);M5I_INIT(total_header_packets);M5I_INIT(total_full_packets);M5I_INIT(total_bytes_fetched);M5I_INIT(total_bytes_skipped);M5I_INIT(total_captured);M5I_INIT(unmonitored_non_ip);M5I_INIT(unmonitored_policy);M5I_INIT(trigger_accounts);M5I_INIT(trigger_sources);M5I_INIT(trigger_failures);M5I_INIT(binding_errors);M5I_INIT(trigger_stale);M5I_INIT(rate_retries);M5I_INIT(rate_exhausted);M5I_INIT(rate_updates);
#undef M5I_INIT
    if(!atomic_is_lock_free(&m->loss)||!atomic_is_lock_free(&m->total_full_packets))return false;
    if(!m->enabled)return true;
    if(i_init(&m->ingress,buckets,journal)!=ndr5_OK)return false;
    if(ndr5_arena_init(&m->rates,NDR_MONITOR_CAP,K_WORDS)!=ndr5_OK){i_end(&m->ingress);return false;}
    return true;
}
static inline bool monitor_register(Monitor *m,unsigned w){return !m->enabled||i_register(&m->ingress,w);}
static inline void monitor_cancel(Monitor *m,unsigned w){if(!m->enabled)return;ndr5_Status s=i_cancel(&m->ingress,w);if(s!=ndr5_MISSING){m5i_add(m,&m->binding_errors,1);m5i_loss(m);}}
static inline bool monitor_unregister(Monitor *m,unsigned w){if(!m->enabled)return true;monitor_cancel(m,w);return i_unregister(&m->ingress,w)==ndr5_OK;}
static inline bool monitor_destroy(Monitor *m){if(!m->enabled)return true;ndr5_Status s=i_end(&m->ingress);if(s!=ndr5_OK)return false;ndr5_destroy(&m->rates);memset(&m->rates,0,sizeof m->rates);return true;}
static inline uint64_t monitor_event_ns(const Monitor *m,uint64_t original_ns,uint64_t local_mono_ns){return m->rate_clock_capture?original_ns:local_mono_ns;}
static inline bool monitor_before_read(Monitor *m,unsigned w,const PacketRecord *p,IOrigin origin,uint64_t offset,uint64_t ns){
    if(!m->enabled||(p->ip_version!=4&&p->ip_version!=6))return false;
    bool header=false;ndr5_Status rc=i_begin(&m->ingress,w,p,origin,offset,ns,(uint64_t)m->recover_s*UINT64_C(1000000000),&header);
    if(rc!=ndr5_OK){m5i_add(m,&m->binding_errors,1);m5i_loss(m);return false;}return header;
}
/* Evidence is evaluated from the exact snapshot committed by this packet.
 * A late packet is globally accounted but never modifies a newer window. */
static inline bool m5i_gate(Monitor *m,unsigned w,const ndr5_Key *key,unsigned v,const PacketRecord *p,uint64_t ns){
    bool qualifies=v==0||(v==1&&(p->tcp_flags&18u)==2u)||(v==2&&(!m->candidate_gates||p->protocol==17||(p->protocol==6&&(p->tcp_flags&18u)==18u)));
    uint64_t hash=UINT64_C(14695981039346656037);for(unsigned j=0;j<(p->ip_version==4?4u:16u);j++){hash^=p->src[j];hash*=UINT64_C(1099511628211);}
    KRate r;uint64_t retries=0;
    ndr5_Status rc=k_rate_update(&m->rates,w,*key,v,ns/UINT64_C(1000000000),qualifies,(uint32_t)(((uint64_t)p->wire_bytes+63u)/64u),UINT32_C(1)<<(hash&31u),p->protocol==6&&p->have_ports&&(p->tcp_flags&16u),&r,&retries);
    if(retries)m5i_add(m,&m->rate_retries,retries);
    if(rc==ndr5_UNCHANGED){m5i_add(m,&m->late_rate_records,1);return false;}
    if(rc!=ndr5_OK){m5i_add(m,rc==ndr5_FULL?&m->overflows:&m->rate_exhausted,1);m5i_loss(m);return false;}
    m5i_add(m,&m->rate_updates,1);
    uint64_t rate=r.v[K_RATE],count=r.v[K_ALL];
    if(!qualifies)return false;
    if(!m->candidate_gates)return rate>=m->threshold_pps;
    if(rate<m->candidate_min_pps)return false;
    m5i_add(m,&m->candidate_checks,1);
    bool diverse=(unsigned)__builtin_popcount((uint32_t)r.v[K_PEERS])>=m->candidate_min_peer_bits||rate>=UINT64_C(4)*m->candidate_min_pps;
    bool volume=r.v[K_WIRE64]*64u>=m->candidate_min_bytes;bool accepted=false;
    if(diverse){if(v==0)accepted=p->protocol!=6&&volume;else if(v==1)accepted=p->protocol==6&&p->have_ports&&count&&rate*100u>=90u*count&&r.v[K_ACK]*20u<=rate;else if(v==2)accepted=volume&&(p->protocol==17||(p->protocol==6&&(p->tcp_flags&18u)==18u));}
    if(!accepted)m5i_add(m,&m->candidate_rejected,1);
    return accepted;
}
/* Only the CAS winner can count the triggering packet into the new episode.
 * Unbound in-flight packets from other workers never join that epoch. */
static inline void m5i_open(Monitor *m,unsigned w,const PacketRecord *p,const HTicket *ticket,uint64_t ns){
    Ndr5h *g=&m->ingress.authority;ndr5_Token t,s;HState state;
    /* Absence requires the exact non-repeating structural root. Even unrelated
     * bucket changes conservatively suppress this trigger; a later packet retries.
     * Existing targets must match the prefix generation and inactive epoch. */
    ndr5_Status rc=ticket->observed?h_pin(g,w,ticket->key,0,false,&t):h_pin_checked(g,w,ticket->key,ns,true,&t,&ticket->absent_root,NULL);
    if(rc==ndr5_STALE||rc==ndr5_MISSING){m5i_add(m,&m->trigger_stale,1);return;}
    if(rc!=ndr5_OK){m5i_loss(m);return;}
    if(ticket->observed&&(t.r.slot!=ticket->ref.slot||t.r.generation!=ticket->ref.generation))rc=ndr5_STALE;
    else rc=h_apply(g,w,t,ticket->vec,H_OPEN_ACCOUNT,ticket->epoch,ns,0,false,p->wire_bytes,p->captured_bytes,p->actual_read_bytes,NULL,&state);
    if(rc==ndr5_OK){
        if(m->candidate_gates)m5i_add(m,&m->candidate_openings,1);
        uint_fast64_t zero=0;atomic_compare_exchange_strong(&m->first_alarm_receive_monotonic_ns,&zero,p->receive_monotonic_ns);
        m5i_add(m,&m->trigger_accounts,1);rc=ndr5_packet_source(&g->p,w,t,p,ns,&s);
        if(rc==ndr5_OK){rc=ndr5_source_add(&g->p,w,t,s,ns,p->wire_bytes);ndr5_Status end=ndr5_source_release(&g->p,w,s);if(end!=ndr5_OK)rc=end;}
        if(rc==ndr5_OK)m5i_add(m,&m->trigger_sources,1);
        else{m5i_add(m,&m->trigger_failures,1);m5i_loss(m);}
    }else if(rc==ndr5_STALE)m5i_add(m,&m->trigger_stale,1);
    else m5i_loss(m);
    if(h_unpin(g,w,t)!=ndr5_OK)m5i_loss(m);
}
static inline void monitor_account(Monitor *m,unsigned w,const PacketRecord *p,IOrigin origin,uint64_t offset,uint64_t ns,NbClass cls){
    m5i_add(m,p->header_only?&m->total_header_packets:&m->total_full_packets,1);m5i_add(m,&m->total_bytes_fetched,p->actual_read_bytes);m5i_add(m,&m->total_captured,p->captured_bytes);
    if(p->actual_read_bytes>p->captured_bytes)m5i_loss(m);else m5i_add(m,&m->total_bytes_skipped,(uint64_t)p->captured_bytes-p->actual_read_bytes);
    if(!m->enabled){
        if(cls==NB_NON_IP||cls==NB_POLICY_HOLD)m5i_add(m,cls==NB_NON_IP?&m->unmonitored_non_ip:&m->unmonitored_policy,1);
        return;
    }
    if(w>=ndr5_W||!i_worker(&m->ingress,w)){m5i_loss(m);return;}
    if(cls==NB_NON_IP||cls==NB_POLICY_HOLD){
        if(p->header_only||m->ingress.pending[w].pending){monitor_cancel(m,w);m5i_loss(m);return;}
        m5i_add(m,cls==NB_NON_IP?&m->unmonitored_non_ip:&m->unmonitored_policy,1);return;
    }
    ndr5_Key key;unsigned vec;
    if((cls!=NB_ENDPOINT_ONLY&&cls!=NB_FULL_FLOW)||p->vlan_status!=HFX_VLAN_OK||!ndr5_packet_key(p,&key,&vec)){
        monitor_cancel(m,w);m5i_loss(m);return;
    }
    IPending *pending=&m->ingress.pending[w];if(!pending->pending){m5i_add(m,&m->binding_errors,1);m5i_loss(m);return;}
    HTicket ticket=pending->ticket;
    if(i_finish(&m->ingress,w,p,origin,offset,ns)!=ndr5_OK){m5i_add(m,&m->binding_errors,1);m5i_loss(m);return;}
    bool accepted=m5i_gate(m,w,&key,vec,p,ns);if(accepted&&!ticket.bound)m5i_open(m,w,p,&ticket,ns);
}
static inline bool monitor_summary(Monitor *m,uint64_t accepted,ISummary *out){
    memset(out,0,sizeof *out);if(m->enabled){if(i_summary(&m->ingress,out)!=ndr5_OK)return false;}
    uint64_t h=atomic_load(&m->total_header_packets),f=atomic_load(&m->total_full_packets);
    uint64_t cap=atomic_load(&m->total_captured),fetched=atomic_load(&m->total_bytes_fetched),skip=atomic_load(&m->total_bytes_skipped),non_ip=atomic_load(&m->unmonitored_non_ip);
    return !atomic_load(&m->loss)&&h<=accepted&&f==accepted-h&&cap>=fetched&&cap-fetched==skip&&(!m->enabled||(out->complete&&nb_conserved(accepted,non_ip,atomic_load(&m->unmonitored_policy),out->finished)));
}
/* Report schema is explicitly versioned. Old independent scope/episode fields
 * are not synthesized; episode_wire_bytes includes triggering/full packets. */
static inline void m5i_sample(const uint64_t *key,unsigned slot,unsigned vec,const uint64_t *v,bool active){
    printf("{\"scope_id\":%u,\"vector\":%u,\"port\":%u,\"generation\":%" PRIu64 ",\"epoch\":%" PRIu64 ",\"start_ns\":%" PRIu64 ",\"last_observed_ns\":%" PRIu64 ",\"end_type\":\"%s\",\"header_packets\":%" PRIu64 ",\"episode_wire_bytes\":%" PRIu64 ",\"source_bytes_skipped\":%" PRIu64 ",\"vlan_domain\":{\"namespace_id\":%" PRIu64 ",\"tags\":[",slot,1u<<vec,(unsigned)(uint16_t)(key[5]>>32),v[H_GEN],v[H_EPOCH],v[H_OPENED],v[H_LAST],active?"OPEN_AT_EOF":"QUIET_HOLDDOWN",v[H_HEADERS],v[H_BYTES],v[H_SKIPPED],key[0]);
    unsigned tags=(unsigned)(key[5]&255u);for(unsigned i=0;i<tags&&i<4;i++){uint32_t t=(uint32_t)(key[1+i/2]>>(32*(i%2)));if(i)printf(",");printf("{\"tpid\":%u,\"vid\":%u}",t>>16,t&4095u);}printf("]}}");
}
static inline unsigned m5i_emit_records(Monitor *m,const ISummary *s,unsigned limit){
    unsigned n=0;if(m->enabled){Ndr5h *g=&m->ingress.authority;uint64_t rec[H_JWORDS],b[ndr5_WAYS*ndr5_SW];HState state;
        for(unsigned id=1;id<=s->allocated&&n<limit;id++)if(h_record(g,id,rec)==ndr5_OK){if(n++)printf(",");m5i_sample(rec,(unsigned)rec[ndr5_KW],(unsigned)rec[ndr5_KW+1],rec+ndr5_KW+2,false);}
        ndr5_Pool *p=&g->p.target;for(unsigned r=0;r<p->structural.roots&&n<limit;r++){ndr5_read_state(&p->structural,r,b);for(unsigned j=0;j<ndr5_WAYS&&n<limit;j++){uint64_t *k=b+j*ndr5_SW;unsigned slot=r*ndr5_WAYS+j;if(!k[ndr5_SG])continue;for(unsigned v=0;v<3&&n<limit;v++){ndr5_read_state(&p->hot,slot*3+v,state.v);if(state.v[H_GEN]==k[ndr5_SG]&&state.v[H_ACTIVE]){if(n++)printf(",");m5i_sample(k,slot,v,state.v,true);}}}}
    }
    return n;
}
static inline void monitor_report(Monitor *m,const ISummary *s,bool complete,uint64_t last_ingest){
    uint64_t scopes=0,byvector[3]={0};if(m->enabled)for(unsigned i=0;i<m->rates.roots;i++){KRate r;ndr5_read_state(&m->rates,i,r.v);if(r.v[K_USED]>=1&&r.v[K_USED]<=3){scopes++;byvector[r.v[K_USED]-1]++;}}
    uint64_t first=atomic_load(&m->first_alarm_receive_monotonic_ns);
    printf("\"attack_monitor\":{\"schema\":\"VLAN.5k-candidate\",\"complete\":%s,\"gate\":\"%s\",\"test_threshold_pps\":%u,\"rate_clock\":\"%s\",\"candidate_config\":{\"enabled\":%s,\"min_pps\":%u,\"min_bytes_per_second\":%u,\"min_peer_bitmap_bits\":%u,\"candidate_checks\":%" PRIuFAST64 ",\"candidate_rejected\":%" PRIuFAST64 ",\"candidate_openings\":%" PRIuFAST64 "},",complete?"true":"false",m->candidate_gates?"MULTI_SIGNAL_EVIDENCE_CANDIDATE_NOT_QUALIFIED":m->threshold_pps?"EXPERIMENTAL_RATE_ONLY":"DISABLED",m->threshold_pps,m->rate_clock_capture?"original_pcap_timestamp":"local_receive_monotonic",m->candidate_gates?"true":"false",m->candidate_min_pps,m->candidate_min_bytes,m->candidate_min_peer_bits,atomic_load(&m->candidate_checks),atomic_load(&m->candidate_rejected),atomic_load(&m->candidate_openings));
    printf("\"scope_capacity\":%u,\"allocated_scopes\":%" PRIu64 ",\"scope_overflows\":%" PRIuFAST64 ",\"scope_registration_races\":%" PRIuFAST64 ",\"rate_late_records\":%" PRIuFAST64 ",\"alarm_openings\":%u,\"episode_count\":%u,\"recoveries\":%u,\"active_scopes_at_end\":%u,\"first_alarm_receive_monotonic_ns\":%" PRIu64 ",\"alarm_before_last_ingest\":%s,",NDR_MONITOR_CAP,scopes,atomic_load(&m->overflows),atomic_load(&m->registration_races),atomic_load(&m->late_rate_records),s->committed+s->active,s->committed+s->active,s->committed,s->active,first,first&&first<last_ingest?"true":"false");
    printf("\"header_only_packets\":%" PRIuFAST64 ",\"normal_packets\":%" PRIuFAST64 ",\"source_bytes_fetched\":%" PRIuFAST64 ",\"source_bytes_skipped\":%" PRIuFAST64 ",\"scope_counts\":{\"g01\":%" PRIu64 ",\"g02\":%" PRIu64 ",\"g04\":%" PRIu64 "},\"episode_record_capacity\":%u,\"episode_record_overflows\":%" PRIu64 ",\"journal_abandoned\":%u,\"journal_stranded\":%u,\"binding_errors\":%" PRIuFAST64 ",\"trigger_failures\":%" PRIuFAST64 ",\"episodes_sample\":[",atomic_load(&m->total_header_packets),atomic_load(&m->total_full_packets),atomic_load(&m->total_bytes_fetched),atomic_load(&m->total_bytes_skipped),byvector[0],byvector[1],byvector[2],m->enabled?m->ingress.authority.capacity:0,s->journal_full,s->abandoned,s->stranded,atomic_load(&m->binding_errors),atomic_load(&m->trigger_failures));
    unsigned samples=m5i_emit_records(m,s,64);
    printf("],\"sample_count\":%u,\"trigger_stale\":%" PRIuFAST64 ",\"rate_cas_retries\":%" PRIuFAST64 ",\"rate_exhausted\":%" PRIuFAST64 ",\"rate_updates\":%" PRIuFAST64 ",\"journal_records\":[",samples,atomic_load(&m->trigger_stale),atomic_load(&m->rate_retries),atomic_load(&m->rate_exhausted),atomic_load(&m->rate_updates));
    unsigned records=m5i_emit_records(m,s,m->enabled?m->ingress.authority.capacity:0);
    printf("],\"journal_records_emitted\":%u,\"unmonitored_non_ip\":%" PRIuFAST64 ",\"source_bytes_captured\":%" PRIuFAST64 ",\"journal_durable\":false,\"unmonitored_policy\":%" PRIuFAST64,records,atomic_load(&m->unmonitored_non_ip),atomic_load(&m->total_captured),atomic_load(&m->unmonitored_policy));
    printf("},\"attack_index\":{\"enabled\":%s,\"schema\":\"VLAN.5k-candidate\",\"source_role\":\"temporary_observation_not_proof\",\"proven_attacker_count\":0,\"pattern_qualified_count\":0,\"source_observations\":%" PRIu64 ",\"trigger_source_observations\":%" PRIuFAST64 ",\"source_misses\":%" PRIu64 "},",m->enabled?"true":"false",s->source_accounted,atomic_load(&m->trigger_sources),s->source_failed);
}
#endif
