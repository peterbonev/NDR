/* Standalone component qualification against materialized VLAN headers.
 * Synthetic PacketRecord metadata only; no raw sockets or traffic. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "../src/ndr_vlan.h"
typedef struct {
    uint8_t ip_version,protocol,src[16],dst[16];
    uint16_t sport,dport;
    uint8_t have_ports,tcp_flags;
    uint32_t wire_bytes,captured_bytes;
    HfxVlanDomain vlan_domain;
} PacketRecord;
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "../src/ndr_attack_index.h"
#include "../src/ndr_scope_monitor.h"
#pragma GCC diagnostic pop
#define SEC UINT64_C(1000000000)

static HfxVlanDomain domain(unsigned variant,unsigned pcp){
    uint8_t f[23]={0};
    const uint8_t tags[4][8]={{0x88,0xa8,0,100,0x81,0,0,200},
        {0x81,0,0,200,0x88,0xa8,0,100},
        {0x88,0xa8,0,100,0x81,0,0,201},
        {0x88,0xa8,0,100,0x81,0,0,0}};
    unsigned ix=variant==4?0:variant;
    assert(ix<4);memcpy(f+12,tags[ix],8);f[14]|=(uint8_t)(pcp<<5);
    if(pcp)f[18]|=0x10;
    f[20]=8;f[22]=0x45;
    HfxVlanView v=hfx_vlan_parse(f,sizeof f,1,NULL);assert(v.status==HFX_VLAN_OK);
    v.domain.namespace_id=hfx_vlan_namespace(false,false,variant==4?1:0,0,1);
    return v.domain;
}
static PacketRecord packet(unsigned version,unsigned vector,HfxVlanDomain d){
    PacketRecord p={.ip_version=(uint8_t)version,.protocol=vector==NDR_G02?6:17,
        .sport=vector==NDR_G04?53:50000,.dport=12345,.have_ports=1,
        .tcp_flags=vector==NDR_G02?2:0,.wire_bytes=200,.captured_bytes=200,.vlan_domain=d};
    p.src[0]=10;p.src[version==4?3:15]=1;
    p.dst[0]=10;p.dst[version==4?3:15]=2;return p;
}
static MonitorScope *scope(Monitor *m,const PacketRecord *p){
    MonitorKey k;assert(monitor_key_for(p,&k));
    MonitorScope *s=monitor_scope(m,&k,false);assert(s);return s;
}
static HfxTarget *target(HfxAttackIndex *a,const PacketRecord *p){
    HfxTargetKey k;assert(hfx_ai_target_key(p,&k));
    HfxTarget *t=hfx_ai_target_find(a,&k,false);assert(t);return t;
}
static void feed(Monitor *m,const PacketRecord *p,uint64_t t,bool header){
    bool actual=monitor_before_read(m,p,t);assert(actual==header);
    monitor_account(m,p,actual,monitor_event_ns(m,t,t),t,actual?64:p->captured_bytes);
}
static unsigned source_count(const HfxAttackIndex *a,const HfxTarget *t,uint64_t packets){
    unsigned n=0;
    for(unsigned i=0;i<HFX_SOURCE_CAP;i++){
        const HfxSource *s=&a->sources[i];
        if(atomic_load(&s->control)!=HFX_AT_READY||s->key.target_slot!=(uint32_t)(t-a->targets)||s->key.target_generation!=t->generation)continue;
        assert(atomic_load(&s->packets)==packets&&atomic_load(&s->wire_bytes)==packets*200);n++;
    }
    return n;
}
static void lifecycle(unsigned version,unsigned vector,unsigned variant,bool candidate){
    HfxAttackIndex index={0};assert(hfx_ai_init(&index));
    Monitor m={.attack_index=&index,.threshold_pps=candidate?0:3,.recover_s=2,
        .candidate_gates=candidate,.candidate_min_pps=3,.candidate_min_bytes=64,
        .candidate_min_peer_bits=1,.rate_clock_capture=true};
    m.entries=calloc(NDR_MONITOR_CAP,sizeof *m.entries);m.episodes=calloc(NDR_MAX_EPISODES,sizeof *m.episodes);
    assert(m.entries&&m.episodes);
    PacketRecord a=packet(version,vector,domain(0,0)),ap=packet(version,vector,domain(0,7)),b=packet(version,vector,domain(variant,0));
    assert(hfx_vlan_equal(&a.vlan_domain,&ap.vlan_domain)&&!hfx_vlan_equal(&a.vlan_domain,&b.vlan_domain));
    uint64_t t=100*SEC;
    feed(&m,&a,t,false);feed(&m,&b,t+1,false);feed(&m,&a,t+2,false);feed(&m,&b,t+3,false);
    MonitorScope *sa=scope(&m,&a),*sb=scope(&m,&b);assert(sa!=sb&&scope(&m,&ap)==sa);
    assert(sa->key.vector==vector&&sb->key.vector==vector&&atomic_load(&m.transitions_open)==0);
    feed(&m,&a,t+4,false);assert(atomic_load(&sa->mode)==NDR_MONITOR_HEADERS&&atomic_load(&sb->mode)==NDR_MONITOR_FULL);
    feed(&m,&ap,t+5,true);feed(&m,&b,t+6,false);feed(&m,&b,t+7,true);
    assert(atomic_load(&m.transitions_open)==2&&atomic_load(&m.transitions_close)==0);
    feed(&m,&b,t+SEC,true);feed(&m,&b,t+2*SEC,true);
    assert(!monitor_before_read(&m,&a,t+3*SEC)&&monitor_before_read(&m,&b,t+3*SEC));
    assert(atomic_load(&sa->mode)==NDR_MONITOR_FULL&&atomic_load(&sb->mode)==NDR_MONITOR_HEADERS);
    assert(atomic_load(&m.transitions_close)==1&&atomic_load(&sa->closed_at_ns)==t+5);
    assert(atomic_load(&m.episodes[0].state)==2&&m.episodes[0].ended_ns==t+5);
    assert(m.episodes[0].end_headers-m.episodes[0].base_headers==1&&atomic_load(&m.episodes[1].state)==1);
    unsigned vi=vector==NDR_G01?0u:vector==NDR_G02?1u:2u;
    if(candidate){
        HfxTarget *ta=target(&index,&a),*tb=target(&index,&b);
        assert(ta!=tb&&atomic_load(&ta->episode_state[vi])==2&&atomic_load(&tb->episode_state[vi])==3);
        assert(atomic_load(&ta->active_vectors)==0&&atomic_load(&tb->active_vectors)==vector);
        assert(source_count(&index,ta,2)==1&&source_count(&index,tb,4)==1);
        hfx_ai_target_unpin(ta);hfx_ai_target_unpin(tb);
    }
    feed(&m,&a,t+3*SEC+1,false);feed(&m,&ap,t+3*SEC+2,false);feed(&m,&a,t+3*SEC+3,false);feed(&m,&ap,t+3*SEC+4,true);
    assert(atomic_load(&m.transitions_open)==3&&atomic_load(&m.transitions_close)==1);
    assert(atomic_load(&sa->episodes)==2&&atomic_load(&sb->episodes)==1);
    assert(atomic_load(&sa->normal_packets)==6&&atomic_load(&sa->header_packets)==2);
    assert(atomic_load(&sb->normal_packets)==3&&atomic_load(&sb->header_packets)==3);
    assert(atomic_load(&m.total_header_packets)==5&&atomic_load(&m.total_full_packets)==9);
    assert(atomic_load(&m.total_bytes_skipped)==5*136u&&atomic_load(&m.total_bytes_fetched)==9*200u+5*64u);
    if(candidate){
        HfxTarget *ta=target(&index,&ap),*tb=target(&index,&b);
        assert(ta!=tb&&atomic_load(&ta->episode_state[vi])==5&&atomic_load(&tb->episode_state[vi])==3);
        assert(atomic_load(&ta->incident_epoch[vi])==2&&atomic_load(&tb->incident_epoch[vi])==1);
        assert(source_count(&index,ta,4)==1&&source_count(&index,tb,4)==1);
        assert(atomic_load(&index.source_creates)==2&&atomic_load(&index.source_observations)==8);
        assert(atomic_load(&index.candidate_openings)==3&&atomic_load(&ta->proven_epoch[vi])==0&&atomic_load(&tb->proven_epoch[vi])==0);
        hfx_ai_target_unpin(ta);hfx_ai_target_unpin(tb);
    }else assert(atomic_load(&index.target_creates)==0&&atomic_load(&index.source_creates)==0);
    assert(atomic_load(&index.proof_accepted)==0&&atomic_load(&m.overflows)==0&&atomic_load(&m.registration_races)==0);
    free(m.episodes);free(m.entries);hfx_ai_destroy(&index);
}
static void collisions(void){
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    PacketRecord p=packet(4,NDR_G01,domain(0,0));
    HfxTargetKey keys[9],k;assert(hfx_ai_target_key(&p,&k));keys[0]=k;
    uint64_t bucket=hfx_ai_target_hash(&k)%(HFX_TARGET_CAP/HFX_TARGET_WAYS);
    unsigned n=1;
    for(uint64_t ns=1;ns<1000000&&n<9;ns++){
        k.domain.namespace_id=ns;
        if(!hfx_ai_target_equal(&k,&keys[0])&&hfx_ai_target_hash(&k)%(HFX_TARGET_CAP/HFX_TARGET_WAYS)==bucket)keys[n++]=k;
    }
    assert(n==9);HfxTarget *old=NULL;uint64_t gen=0;
    for(unsigned i=0;i<8;i++){
        HfxTarget *t=hfx_ai_target_find_at(&a,&keys[i],true,SEC);assert(t&&hfx_ai_target_equal(&t->key,&keys[i]));
        if(i==0){old=t;gen=t->generation;hfx_ai_source_observe(&a,t,&p,SEC);assert(source_count(&a,t,1)==1);}
        else assert(t!=old);
        hfx_ai_target_unpin(t);
    }
    assert(!hfx_ai_target_find_at(&a,&keys[8],true,2*SEC));
    HfxTarget *t=hfx_ai_target_find_at(&a,&keys[8],true,SEC+HFX_TARGET_TTL_NS+1);
    assert(t==old&&t->generation==gen+1&&hfx_ai_target_equal(&t->key,&keys[8]));
    assert(source_count(&a,t,0)==0);
    p.vlan_domain=keys[8].domain;hfx_ai_source_observe(&a,t,&p,SEC+HFX_TARGET_TTL_NS+1);
    assert(source_count(&a,t,1)==1&&atomic_load(&a.target_recycles)==1);hfx_ai_target_unpin(t);
    assert(!hfx_ai_target_find(&a,&keys[0],false));
    for(unsigned i=1;i<9;i++){t=hfx_ai_target_find(&a,&keys[i],false);assert(t&&hfx_ai_target_equal(&t->key,&keys[i]));hfx_ai_target_unpin(t);}
    hfx_ai_destroy(&a);
    Monitor m={0};m.entries=calloc(NDR_MONITOR_CAP,sizeof *m.entries);assert(m.entries);
    MonitorKey x,y;assert(monitor_key_for(&p,&x));y=x;bool found=false;
    for(uint64_t ns=1;ns<1000000;ns++){
        y.domain.namespace_id=ns;
        if(!monitor_same_key(&x,&y)&&(monitor_hash_key(&x)&(NDR_MONITOR_CAP-1u))==(monitor_hash_key(&y)&(NDR_MONITOR_CAP-1u))){found=true;break;}
    }
    assert(found);MonitorScope *sx=monitor_scope(&m,&x,true),*sy=monitor_scope(&m,&y,true);
    assert(sx&&sy&&sx!=sy&&monitor_scope(&m,&x,false)==sx&&monitor_scope(&m,&y,false)==sy);free(m.entries);
}
int main(void){
    unsigned cases=0;
    for(unsigned version=4;version<=6;version+=2)for(unsigned vector=1;vector<=4;vector*=2)
        for(unsigned variant=1;variant<=4;variant++)for(unsigned candidate=0;candidate<2;candidate++){
            lifecycle(version,vector,variant,candidate!=0);cases++;
        }
    collisions();printf("PASS %u lifecycle cases, target set collision/recycle, source generation isolation, monitor collision\n",cases);
    return 0;
}
