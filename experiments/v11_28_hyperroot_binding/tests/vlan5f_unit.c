/* Offline metadata-only component test; PacketRecord fixture, not engine ABI. */
#include <stdio.h>
#include <pthread.h>
#include "../src/ndr_vlan.h"
typedef struct {uint8_t ip_version,protocol,src[16],dst[16];uint16_t sport,dport;uint8_t have_ports;HfxVlanDomain vlan_domain;} PacketRecord;
#include "../src/ndr_vlan5_packet.h"
#define CHECK(x) do {if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);abort();}} while(0)
#define OK(x) CHECK((x)==ndr5_OK)
static PacketRecord pkt(unsigned vid,unsigned ver,unsigned proto,unsigned sport){
    PacketRecord p={.ip_version=(uint8_t)ver,.protocol=(uint8_t)proto,.sport=(uint16_t)sport,.dport=443,.have_ports=1,.vlan_domain={.namespace_id=9,.count=2,.tpid={0x88a8,0x8100},.vid={100,(uint16_t)vid}}};
    p.src[0]=192;p.src[ver==4?3:15]=2;p.dst[0]=10;p.dst[ver==4?3:15]=1;return p;
}
static ndr5_Key key(PacketRecord p){ndr5_Key k;unsigned v;CHECK(ndr5_packet_key(&p,&k,&v));return k;}
static void cases(void){
    ndr5_Pair q;ndr5_Token t,s,u;uint64_t v[ndr5_EW],b[ndr5_WAYS*ndr5_SW];unsigned vector;
    CHECK(ndr5_pair_init(&q,0)==ndr5_INVALID);CHECK(ndr5_pair_init(&q,UINT32_MAX)==ndr5_INVALID);OK(ndr5_pair_init(&q,1));
    PacketRecord a=pkt(200,6,6,49152),other=pkt(201,6,6,49152),invalid=a;ndr5_Key k=key(a);
    CHECK(ndr5_target_find(&q,0,k,&t)==ndr5_STALE);CHECK(ndr5_register_worker(&q,0));CHECK(!ndr5_register_worker(&q,0));
    CHECK(ndr5_target_find(&q,0,k,&t)==ndr5_MISSING);OK(ndr5_target_acquire(&q,0,k,1,&t));
    CHECK(ndr5_packet_key(&a,&k,&vector)&&vector==1);CHECK(ndr5_packet_source(&q,0,t,&other,1,&s)==ndr5_STALE);
    invalid.vlan_domain.vid[1]=4095;CHECK(ndr5_packet_source(&q,0,t,&invalid,1,&s)==ndr5_INVALID);
    OK(ndr5_packet_source(&q,0,t,&a,1,&s));CHECK(ndr5_target_release(&q,0,t)==ndr5_STALE);CHECK(ndr5_unregister_worker(&q,0)==ndr5_STALE);CHECK(ndr5_pair_end(&q)==ndr5_STALE);
    OK(ndr5_source_add(&q,0,t,s,2,200));OK(ndr5_inspect(&q.source,0,s,0,v));CHECK(v[ndr5_COUNT]==1&&v[ndr5_BYTES]==200);
    OK(ndr5_source_release(&q,0,s));CHECK(ndr5_source_add(&q,0,t,s,3,200)==ndr5_STALE);
    PacketRecord alt=a;alt.sport++;OK(ndr5_packet_source(&q,0,t,&alt,3,&u));CHECK(u.r.slot!=s.r.slot);OK(ndr5_inspect(&q.source,0,u,0,v));CHECK(v[ndr5_COUNT]==0);OK(ndr5_source_release(&q,0,u));
    OK(ndr5_operate(&q.target,0,t,1,ndr5_OPEN,0,2,0,0));OK(ndr5_operate(&q.target,0,t,1,ndr5_RECOVER,1,5,2,0));OK(ndr5_target_release(&q,0,t));
    for(unsigned i=1;i<8;i++){OK(ndr5_target_acquire(&q,0,key(pkt(200+i,6,6,49152)),ndr5_TARGET_TTL+10,&u));OK(ndr5_target_release(&q,0,u));}
    OK(ndr5_target_find(&q,0,k,&u));CHECK(u.serial!=t.serial);ndr5_read_state(&q.target.structural,0,b);CHECK(b[(u.r.slot%8)*ndr5_SW+ndr5_SL]==1);OK(ndr5_target_release(&q,0,u));
    CHECK(ndr5_target_acquire(&q,0,key(pkt(300,6,6,49152)),ndr5_TARGET_TTL+2,&u)==ndr5_FULL);
    OK(ndr5_target_acquire(&q,0,key(pkt(300,6,6,49152)),ndr5_TARGET_TTL+3,&u));CHECK(u.r.slot==t.r.slot&&u.r.generation==2);CHECK(ndr5_operate(&q.target,0,t,1,ndr5_OPEN,0,9,0,0)==ndr5_STALE);OK(ndr5_target_release(&q,0,u));
    OK(ndr5_unregister_worker(&q,0));CHECK(ndr5_register_worker(&q,0));CHECK(ndr5_target_find(&q,0,k,&u)==ndr5_MISSING);OK(ndr5_unregister_worker(&q,0));OK(ndr5_pair_end(&q));
    puts("PASS lifecycle, IPv6/TCP source port, cross-domain denial, no-refresh lookup, exact TTL, generation reuse");
}
typedef struct {ndr5_Pair *q;unsigned w;} Job;
static void *worker(void *arg){Job *j=arg;PacketRecord p=pkt(200+j->w%2,4,17,53);ndr5_Token t,s;CHECK(ndr5_register_worker(j->q,j->w));
    for(unsigned i=0;i<500;i++){OK(ndr5_target_acquire(j->q,j->w,key(p),1,&t));OK(ndr5_packet_source(j->q,j->w,t,&p,1,&s));OK(ndr5_source_add(j->q,j->w,t,s,2,200));OK(ndr5_source_release(j->q,j->w,s));OK(ndr5_target_release(j->q,j->w,t));}
    OK(ndr5_unregister_worker(j->q,j->w));return NULL;
}
static void concurrent(void){ndr5_Pair q;OK(ndr5_pair_init(&q,4));pthread_t th[8];Job job[8];
    for(unsigned i=0;i<8;i++){job[i]=(Job){&q,i};CHECK(!pthread_create(&th[i],NULL,worker,&job[i]));}
    for(unsigned i=0;i<8;i++)CHECK(!pthread_join(th[i],NULL));
    CHECK(ndr5_register_worker(&q,0));
    for(unsigned i=0;i<2;i++){PacketRecord p=pkt(200+i,4,17,53);ndr5_Token t,s;uint64_t v[ndr5_EW];OK(ndr5_target_find(&q,0,key(p),&t));OK(ndr5_packet_source(&q,0,t,&p,3,&s));OK(ndr5_inspect(&q.source,0,s,0,v));CHECK(v[ndr5_COUNT]==2000&&v[ndr5_BYTES]==400000);OK(ndr5_source_release(&q,0,s));OK(ndr5_target_release(&q,0,t));}
    OK(ndr5_unregister_worker(&q,0));OK(ndr5_pair_end(&q));puts("PASS 4000 per-packet observations; 2 independent VLANs; 800000 bytes");
}
int main(void){cases();concurrent();return 0;}
