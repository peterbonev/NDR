#include <assert.h>
#include <pthread.h>
#include "binding.h"
#include "ndr_vlan5i_monitor.h"
#define NS UINT64_C(1000000000)
#define WORKERS 4u
#define REPS 1000u
static void b16(uint8_t *p,unsigned v){p[0]=(uint8_t)(v>>8);p[1]=(uint8_t)v;}
static size_t udp(uint8_t *b,unsigned vid){
    memset(b,0,80);b16(b+12,0x8100);b16(b+14,vid);b16(b+16,0x0800);
    b[18]=0x45;b16(b+20,36);b[26]=64;b[27]=17;b[30]=192;b[33]=1;b[34]=198;b[37]=2;
    b16(b+38,1234);b16(b+40,9000);b16(b+42,16);return 54;
}
static NzVerdict fixture(PacketRecord *p,NdrSlotToken t,unsigned w,uint64_t seq,uint64_t ns,unsigned vid,unsigned kind,uint64_t scope){
    uint8_t b[80],copy[80];size_t wire=udp(b,vid),cap=wire;
    if(kind==1)cap--;
    if(kind==2)b16(b+42,7);
    if(kind==3)b16(b+16,0x0806);
    if(kind==4)b16(b+24,0x2000);
    memcpy(copy,b,sizeof b);
    *p=(PacketRecord){.sequence=seq,.source_capture=(uint16_t)w,.receive_realtime_ns=ns+1,.receive_monotonic_ns=ns,.original_capture_ns=ns};
    NzVerdict v=nb_full(t,p,b,cap,cap,wire,1,scope);
    assert(!memcmp(b,copy,sizeof b));return v;
}
/* Same order and call contract as the staged engine; full read only. */
static bool send(Monitor *m,unsigned w,uint64_t seq,uint64_t ns,unsigned vid,unsigned kind,uint64_t scope,NbClass expected){
    PacketRecord p;NdrSlotLease slot;NdrSlotToken t;assert(ns_init(&slot));assert(ns_reserve(&slot,&t)==NS_OK);
    NzVerdict v=fixture(&p,t,w,seq,ns,vid,kind,scope);
    assert(nb_class(&v,t)==expected);
    bool header=false;uint64_t off=40+seq*80;
    if(nb_endpoint(&v,t))header=monitor_before_read(m,w,&p,I_PCAP,off,ns);
    monitor_account(m,w,&p,I_PCAP,off,ns,nb_class(&v,t));
    assert(!p.header_only);assert(p.actual_read_bytes==p.captured_bytes);
    assert(ns_publish(&slot,t)==NS_OK);
    for(unsigned k=0;k<2;k++){assert(ns_claim(&slot,t,k)==NS_OK);assert(nb_class(&v,t)==expected);assert(ns_complete(&slot,t,k)==(k?NS_FINALIZE:NS_OK));}
    assert(ns_recycle(&slot,t)==NS_OK);return header;
}
static Monitor *start(unsigned threshold){Monitor *m=calloc(1,sizeof *m);assert(m);m->threshold_pps=threshold;m->recover_s=5;assert(monitor_init(m,32,128));return m;}
static void done(Monitor *m){assert(monitor_destroy(m));free(m);}
static void mixed(unsigned threshold){
    Monitor *m=start(threshold);assert(monitor_register(m,0));
    assert(!send(m,0,1,NS,1,0,7,NB_FULL_FLOW));
    assert(send(m,0,2,NS+1,1,0,7,NB_FULL_FLOW)==(threshold==1));
    assert(send(m,0,3,NS+2,1,0,7,NB_FULL_FLOW)==(threshold==1));
    assert(send(m,0,4,NS+3,1,1,7,NB_ENDPOINT_ONLY)==(threshold==1));
    assert(!send(m,0,5,NS+4,0,0,7,NB_POLICY_HOLD));
    assert(!send(m,0,6,NS+5,1,3,7,NB_NON_IP));
    assert(!send(m,0,7,NS+6,1,2,7,NB_POLICY_HOLD));
    assert(!send(m,0,8,NS+7,1,4,7,NB_POLICY_HOLD));
    assert(monitor_unregister(m,0));ISummary s;assert(monitor_summary(m,8,&s));
    assert(atomic_load(&m->total_captured)==431);assert(atomic_load(&m->total_bytes_fetched)==431);
    assert(atomic_load(&m->total_bytes_skipped)==0);assert(atomic_load(&m->unmonitored_non_ip)==1);assert(atomic_load(&m->unmonitored_policy)==3);
    assert(atomic_load(&m->rate_updates)==(threshold?4:0));assert(s.finished==(threshold?4:0));
    assert(s.active==(threshold==1));assert(s.source_accounted==(threshold==1?3:0));assert(atomic_load(&m->trigger_sources)==(threshold==1));
    printf("PASS mixed threshold=%u captures=8 tickets=%" PRIu64 " active=%u\n",threshold,s.finished,s.active);done(m);
}
static void recovery(void){
    Monitor *m=start(1);assert(monitor_register(m,0));
    assert(!send(m,0,1,NS,1,0,7,NB_FULL_FLOW));
    assert(send(m,0,2,NS+1,1,0,7,NB_FULL_FLOW));
    /* Different VID and namespace must open independent incidents. */
    assert(!send(m,0,3,NS+2,2,0,7,NB_FULL_FLOW));
    assert(!send(m,0,4,NS+3,1,0,8,NB_FULL_FLOW));
    assert(!send(m,0,5,7*NS,1,0,7,NB_FULL_FLOW));
    assert(send(m,0,6,7*NS+1,1,0,7,NB_FULL_FLOW));
    assert(monitor_unregister(m,0));ISummary s;assert(monitor_summary(m,6,&s));
    assert(s.committed==1&&s.active==3&&s.allocated==4&&s.source_accounted==2);
    uint64_t row[H_JWORDS];assert(h_record(&m->ingress.authority,1,row)==ndr5_OK);assert(row[0]==7);assert(row[ndr5_KW+2+H_COUNT]==2);assert(row[ndr5_KW+2+H_BYTES]==108);
    printf("PASS recovery captures=6 tickets=%" PRIu64 " closed=%u active=%u\n",s.finished,s.committed,s.active);done(m);
}
typedef struct{Monitor*m;unsigned w;} Arg;
static void *worker(void *vp){Arg*a=vp;assert(monitor_register(a->m,a->w));for(unsigned i=0;i<REPS;i++)assert(send(a->m,a->w,2+i,NS+10,1,0,7,NB_FULL_FLOW));assert(monitor_unregister(a->m,a->w));return NULL;}
static void concurrent(void){Monitor*m=start(1);assert(monitor_register(m,0));assert(!send(m,0,1,NS,1,0,7,NB_FULL_FLOW));assert(monitor_unregister(m,0));pthread_t th[WORKERS];Arg arg[WORKERS];for(unsigned w=0;w<WORKERS;w++){arg[w]=(Arg){m,w};assert(!pthread_create(&th[w],NULL,worker,&arg[w]));}for(unsigned w=0;w<WORKERS;w++)assert(!pthread_join(th[w],NULL));ISummary s;assert(monitor_summary(m,1+WORKERS*REPS,&s));assert(s.finished==1+WORKERS*REPS);assert(s.source_accounted==WORKERS*REPS);assert(s.active==1);assert(atomic_load(&m->trigger_sources)==1);assert(atomic_load(&m->rate_updates)==s.finished);assert(s.wire==54*s.finished);
    assert(monitor_register(m,0));PacketRecord p;NdrSlotToken t={1};NzVerdict v=fixture(&p,t,0,REPS+2,NS+20,1,0,7);assert(nb_endpoint(&v,t));ndr5_Key key;unsigned vec;assert(ndr5_packet_key(&p,&key,&vec));ndr5_Token tok;HState state;assert(h_pin(&m->ingress.authority,0,key,0,false,&tok)==ndr5_OK);assert(h_read(&m->ingress.authority,0,tok,vec,&state)==ndr5_OK);assert(state.v[H_COUNT]==s.finished);assert(state.v[H_BYTES]==s.wire);assert(state.v[H_HEADERS]==0);assert(state.v[H_FETCHED]==s.wire);assert(state.v[H_SKIPPED]==0);assert(h_unpin(&m->ingress.authority,0,tok)==ndr5_OK);assert(monitor_unregister(m,0));
    printf("PASS concurrent workers=%u captures=%" PRIu64 " bound=%" PRIu64 " retries=%" PRIuFAST64 "\n",WORKERS,s.finished,s.source_accounted,atomic_load(&m->rate_retries));done(m);
}
static void negative(void){
    /* Mismatched original offset and duplicate ticket completion must fail. */
    Monitor*m=start(1);assert(monitor_register(m,0));PacketRecord p;NdrSlotToken t={1};NzVerdict v=fixture(&p,t,0,1,NS,1,0,7);assert(nb_endpoint(&v,t));assert(!monitor_before_read(m,0,&p,I_PCAP,40,NS));monitor_account(m,0,&p,I_PCAP,41,NS,nb_class(&v,t));assert(atomic_load(&m->loss));assert(atomic_load(&m->binding_errors)==1);assert(!m->ingress.pending[0].pending);assert(monitor_unregister(m,0));ISummary s;assert(!monitor_summary(m,1,&s));done(m);
    m=start(1);assert(monitor_register(m,0));v=fixture(&p,t,0,1,NS,1,0,7);assert(!monitor_before_read(m,0,&p,I_PCAP,40,NS));monitor_account(m,0,&p,I_PCAP,40,NS,nb_class(&v,t));monitor_account(m,0,&p,I_PCAP,40,NS,nb_class(&v,t));assert(atomic_load(&m->loss));assert(atomic_load(&m->binding_errors)==1);assert(monitor_unregister(m,0));assert(!monitor_summary(m,2,&s));done(m);
    m=start(1);assert(monitor_register(m,0));v=fixture(&p,t,0,1,NS,1,0,7);assert(!monitor_before_read(m,0,&p,I_PCAP,40,NS));monitor_account(m,0,&p,I_PCAP,40,NS,NB_POLICY_HOLD);assert(atomic_load(&m->loss));assert(!m->ingress.pending[0].pending);assert(monitor_unregister(m,0));assert(!monitor_summary(m,1,&s));done(m);
    puts("PASS 3 negative incident cases (offset, duplicate completion, quarantined outstanding ticket)");
}
/* Synchronize all first-use tickets before any worker completes. No scheduler
 * or queue is added to the engine: this barrier is solely a test control. */
typedef struct{Monitor*m;unsigned w;atomic_uint *ready;atomic_bool *go;} RaceArg;
static void *race_worker(void *vp){
    RaceArg *a=vp;Monitor*m=a->m;unsigned w=a->w;
    assert(monitor_register(m,w));PacketRecord p;NdrSlotToken t={1};NzVerdict v=fixture(&p,t,w,1,NS,1,0,7);assert(nb_endpoint(&v,t));
    assert(!monitor_before_read(m,w,&p,I_PCAP,40,NS));
    assert(m->ingress.pending[w].pending&&!m->ingress.pending[w].ticket.bound);
    atomic_fetch_add(a->ready,1);while(!atomic_load(a->go)){}
    monitor_account(m,w,&p,I_PCAP,40,NS,nb_class(&v,t));
    assert(monitor_unregister(m,w));return NULL;
}
static void first_open_race(void){
    Monitor*m=start(1);pthread_t th[WORKERS];RaceArg arg[WORKERS];atomic_uint ready;atomic_bool go;
    atomic_init(&ready,0);atomic_init(&go,false);
    for(unsigned w=0;w<WORKERS;w++){arg[w]=(RaceArg){m,w,&ready,&go};assert(!pthread_create(&th[w],NULL,race_worker,&arg[w]));}
    while(atomic_load(&ready)!=WORKERS){}
    atomic_store(&go,true);
    for(unsigned w=0;w<WORKERS;w++)assert(!pthread_join(th[w],NULL));
    ISummary s;assert(monitor_summary(m,WORKERS,&s));
    assert(s.finished==WORKERS&&s.active==1&&s.source_accounted==0&&s.allocated==1);
    assert(atomic_load(&m->trigger_accounts)==1&&atomic_load(&m->trigger_sources)==1&&atomic_load(&m->trigger_stale)==WORKERS-1);
    assert(monitor_register(m,0));assert(send(m,0,2,NS+1,1,0,7,NB_FULL_FLOW));assert(monitor_unregister(m,0));
    assert(monitor_summary(m,WORKERS+1,&s));assert(s.source_accounted==1);
    printf("PASS simultaneous first-open workers=%u one activation, %u stale triggers, subsequent bound ticket\n",WORKERS,WORKERS-1);done(m);
}
static void stale_epoch(void){
    Monitor*m=start(1);assert(monitor_register(m,0));assert(monitor_register(m,1));
    assert(!send(m,0,1,NS,1,0,7,NB_FULL_FLOW));
    PacketRecord p;NdrSlotToken t={1};NzVerdict v=fixture(&p,t,0,2,NS+1,1,0,7);assert(nb_endpoint(&v,t));
    assert(monitor_before_read(m,0,&p,I_PCAP,40,NS+1));HTicket old=m->ingress.pending[0].ticket;
    assert(!send(m,1,1,7*NS,1,0,7,NB_FULL_FLOW));
    monitor_account(m,0,&p,I_PCAP,40,NS+1,nb_class(&v,t));
    assert(atomic_load(&m->loss)&&atomic_load(&m->binding_errors)==1);
    assert(m->ingress.stats[0].account_errors==1&&m->ingress.stats[0].source_attempts==0);
    ndr5_Token tok;HState state;assert(h_pin(&m->ingress.authority,0,old.key,0,false,&tok)==ndr5_OK);assert(h_read(&m->ingress.authority,0,tok,old.vec,&state)==ndr5_OK);
    assert(state.v[H_EPOCH]==old.epoch+1&&state.v[H_COUNT]==1&&state.v[H_BYTES]==54);
    assert(h_unpin(&m->ingress.authority,0,tok)==ndr5_OK);
    assert(monitor_unregister(m,0));assert(monitor_unregister(m,1));ISummary s;assert(!monitor_summary(m,3,&s));assert(s.committed==1&&s.active==1);
    puts("PASS stale epoch ticket denied without altering the replacement incident");done(m);
}
int main(void){mixed(0);mixed(1000000);mixed(1);recovery();concurrent();negative();first_open_race();stale_epoch();return 0;}
