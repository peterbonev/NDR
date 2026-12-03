#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include "../src/ndr_vlan.h"
typedef struct {uint8_t ip_version,protocol,src[16],dst[16];uint16_t sport,dport;uint8_t have_ports;HfxVlanDomain vlan_domain;} PacketRecord;
#include "../src/ndr_vlan5g_authority.h"
#define CHECK(x) do {if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);abort();}} while(0)
#define OK(x) CHECK((x)==ndr5_OK)
static PacketRecord pkt(unsigned vid){PacketRecord p={.ip_version=4,.protocol=17,.sport=40000,.dport=443,.have_ports=1,.vlan_domain={.namespace_id=9,.count=2,.tpid={0x88a8,0x8100},.vid={100,(uint16_t)vid}}};p.src[0]=192;p.dst[0]=10;return p;}
static ndr5_Key key(unsigned vid){PacketRecord p=pkt(vid);ndr5_Key k;unsigned v;CHECK(ndr5_packet_key(&p,&k,&v)&&v==0);return k;}
static ndr5_Status apply(Ndr5g *g,unsigned w,ndr5_Token t,GOp op,uint64_t epoch,uint64_t ns,GState *s){return g_apply(g,w,t,0,op,epoch,ns,2,true,200,200,64,s);}
static void cases(void){Ndr5g g;ndr5_Token t,u,source;GState s;bool head;PacketRecord p=pkt(200),q=pkt(201);
    CHECK(g_init(&g,0)==ndr5_INVALID);OK(g_init(&g,1));CHECK(g_register(&g,0));OK(g_before(&g,0,&p,1,2,&head));CHECK(!head);
    CHECK(g_pin(&g,0,key(200),0,false,&t)==ndr5_MISSING);OK(g_pin(&g,0,key(200),1,true,&t));
    OK(apply(&g,0,t,G_OPEN,0,1,&s));CHECK(s.v[G_ACTIVE]&&s.v[G_EPOCH]==1&&s.v[G_OPENED]==1);OK(apply(&g,0,t,G_ACCOUNT,1,2,&s));
    OK(ndr5_packet_source(&g.p,0,t,&p,2,&source));CHECK(g_unpin(&g,0,t)==ndr5_STALE);OK(ndr5_source_add(&g.p,0,t,source,2,200));OK(ndr5_source_release(&g.p,0,source));
    OK(apply(&g,0,t,G_PROVE,1,2,&s));CHECK(s.v[G_PROVEN]==1&&s.v[G_COUNT]==1&&s.v[G_HEADERS]==1&&s.v[G_BYTES]==200&&s.v[G_FETCHED]==64&&s.v[G_SKIPPED]==136);
    CHECK(apply(&g,0,t,G_PROVE,1,2,NULL)==ndr5_UNCHANGED);CHECK(apply(&g,0,t,G_RECOVER,1,4,NULL)==ndr5_UNCHANGED);
    OK(g_unpin(&g,0,t));OK(g_before(&g,0,&q,100,2,&head));CHECK(!head);OK(g_before(&g,0,&p,4,2,&head));CHECK(head);OK(g_before(&g,0,&p,5,2,&head));CHECK(!head);
    OK(g_pin(&g,0,key(200),0,false,&u));OK(g_read(&g,0,u,0,&s));CHECK(!s.v[G_ACTIVE]&&!s.v[G_PROVEN]&&s.v[G_CLOSED]==2&&s.v[G_COUNT]==1);
    CHECK(apply(&g,0,u,G_ACCOUNT,1,6,NULL)==ndr5_STALE);CHECK(apply(&g,0,u,G_PROVE,1,6,NULL)==ndr5_STALE);OK(apply(&g,0,u,G_OPEN,1,6,&s));CHECK(s.v[G_EPOCH]==2&&!s.v[G_COUNT]&&!s.v[G_PROVEN]);CHECK(apply(&g,0,u,G_REVOKE,1,7,NULL)==ndr5_STALE);CHECK(apply(&g,0,u,G_RECOVER,1,100,NULL)==ndr5_STALE);
    OK(apply(&g,0,u,G_RECOVER,2,9,NULL));OK(g_unpin(&g,0,u));
    for(unsigned i=1;i<8;i++){OK(g_pin(&g,0,key(200+i),ndr5_TARGET_TTL+10,true,&u));OK(g_unpin(&g,0,u));}
    CHECK(g_pin(&g,0,key(300),ndr5_TARGET_TTL+6,true,&u)==ndr5_FULL);OK(g_pin(&g,0,key(300),ndr5_TARGET_TTL+7,true,&u));CHECK(u.r.slot==t.r.slot&&u.r.generation==2);OK(g_read(&g,0,u,0,&s));CHECK(s.v[G_GEN]==2&&!s.v[G_EPOCH]&&!s.v[G_COUNT]);CHECK(apply(&g,0,t,G_OPEN,0,100,NULL)==ndr5_STALE);OK(g_unpin(&g,0,u));OK(g_unregister(&g,0));OK(g_end(&g));puts("PASS no-create lookup, TTL, proof-epoch clearing, stale account/recovery, source pin, generation reset");}
typedef struct {Ndr5g *g;unsigned w;GOp op;uint64_t epoch,ns;ndr5_Status rc;pthread_barrier_t *bar;} Job;
static void *race(void *arg){Job *j=arg;ndr5_Token t;CHECK(g_register(j->g,j->w));OK(g_pin(j->g,j->w,key(200),0,false,&t));int rc=pthread_barrier_wait(j->bar);CHECK(rc==0||rc==PTHREAD_BARRIER_SERIAL_THREAD);j->rc=apply(j->g,j->w,t,j->op,j->epoch,j->ns,NULL);OK(g_unpin(j->g,j->w,t));OK(g_unregister(j->g,j->w));return NULL;}
static void pair(Ndr5g *g,Job *a,Job *b){pthread_t th[2];pthread_barrier_t bar;CHECK(!pthread_barrier_init(&bar,NULL,2));a->g=b->g=g;a->w=1;b->w=2;a->bar=b->bar=&bar;CHECK(!pthread_create(&th[0],NULL,race,a));CHECK(!pthread_create(&th[1],NULL,race,b));CHECK(!pthread_join(th[0],NULL));CHECK(!pthread_join(th[1],NULL));CHECK(!pthread_barrier_destroy(&bar));}
static void races(void){Ndr5g g;ndr5_Token t;GState s;OK(g_init(&g,2));CHECK(g_register(&g,0));OK(g_pin(&g,0,key(200),1,true,&t));
    for(unsigned i=0;i<100;i++){uint64_t e=i+1,ns=10+i*20;Job a={.op=G_OPEN,.epoch=e-1,.ns=ns},b=a;pair(&g,&a,&b);CHECK((a.rc==ndr5_OK&&b.rc==ndr5_STALE)||(b.rc==ndr5_OK&&a.rc==ndr5_STALE));
        a=(Job){.op=G_ACCOUNT,.epoch=e,.ns=ns+4};b=(Job){.op=G_RECOVER,.epoch=e,.ns=ns+4};pair(&g,&a,&b);OK(g_read(&g,0,t,0,&s));
        if(a.rc==ndr5_OK){CHECK(b.rc==ndr5_UNCHANGED&&s.v[G_ACTIVE]&&s.v[G_COUNT]==1&&s.v[G_LAST]==ns+4);OK(apply(&g,0,t,G_RECOVER,e,ns+7,NULL));}else CHECK(a.rc==ndr5_STALE&&b.rc==ndr5_OK&&!s.v[G_ACTIVE]&&!s.v[G_COUNT]);
        CHECK(apply(&g,0,t,G_PROVE,e,ns+8,NULL)==ndr5_STALE);
    }
    for(unsigned i=0;i<100;i++){uint64_t e=101+i,ns=2010+i*20;OK(apply(&g,0,t,G_OPEN,e-1,ns,NULL));Job a={.op=G_PROVE,.epoch=e,.ns=ns+4},b={.op=G_RECOVER,.epoch=e,.ns=ns+4};pair(&g,&a,&b);CHECK(b.rc==ndr5_OK&&(a.rc==ndr5_OK||a.rc==ndr5_STALE));OK(g_read(&g,0,t,0,&s));CHECK(!s.v[G_ACTIVE]&&!s.v[G_PROVEN]&&s.v[G_CLOSED]==ns);}
    OK(g_unpin(&g,0,t));OK(g_unregister(&g,0));OK(g_end(&g));puts("PASS 300 double-open/account-recover/prove-recover races");}
static void *count(void *arg){Job *j=arg;ndr5_Token t;CHECK(g_register(j->g,j->w));OK(g_pin(j->g,j->w,key(200+j->w%2),0,false,&t));for(unsigned i=0;i<500;i++)OK(apply(j->g,j->w,t,G_ACCOUNT,1,2,NULL));OK(g_unpin(j->g,j->w,t));OK(g_unregister(j->g,j->w));return NULL;}
static void counters(void){Ndr5g g;ndr5_Token t;GState s;OK(g_init(&g,4));CHECK(g_register(&g,0));for(unsigned i=0;i<2;i++){OK(g_pin(&g,0,key(200+i),1,true,&t));OK(apply(&g,0,t,G_OPEN,0,1,NULL));OK(g_unpin(&g,0,t));}OK(g_unregister(&g,0));pthread_t th[8];Job j[8];for(unsigned i=0;i<8;i++){j[i]=(Job){.g=&g,.w=i};CHECK(!pthread_create(&th[i],NULL,count,&j[i]));}for(unsigned i=0;i<8;i++)CHECK(!pthread_join(th[i],NULL));CHECK(g_register(&g,0));for(unsigned i=0;i<2;i++){OK(g_pin(&g,0,key(200+i),0,false,&t));OK(g_read(&g,0,t,0,&s));CHECK(s.v[G_COUNT]==2000&&s.v[G_HEADERS]==2000&&s.v[G_BYTES]==400000&&s.v[G_FETCHED]==128000&&s.v[G_SKIPPED]==272000);OK(g_read(&g,0,t,1,&s));CHECK(!s.v[G_ACTIVE]&&!s.v[G_COUNT]);OK(g_unpin(&g,0,t));}OK(g_unregister(&g,0));OK(g_end(&g));puts("PASS 4000 concurrent episode accounts, 800000 wire bytes, two VLANs, independent vectors");}
int main(void){cases();races();counters();return 0;}
