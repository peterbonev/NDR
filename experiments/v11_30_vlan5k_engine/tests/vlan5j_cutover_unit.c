#define _GNU_SOURCE
#include <stdio.h>
#include <pthread.h>
#include "../src/ndr_vlan.h"
#include "packet_record_3b.inc"
#include "../src/ndr_vlan5i_monitor.h"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);return_fail();}}while(0)
static void return_fail(void){exit(1);}
#define SEC UINT64_C(1000000000)
#define OK(x) CHECK((x)==ndr5_OK)
static PacketRecord pkt(unsigned w,unsigned vid,unsigned seq,uint64_t ns){
    PacketRecord p={.receive_realtime_ns=ns+1,.receive_monotonic_ns=ns+2,.original_capture_ns=ns,.sequence=seq,.source_capture=(uint16_t)w,.ip_version=4,.protocol=17,.vlan_domain={.namespace_id=9,.count=2,.tpid={0x88a8,0x8100},.vid={100,(uint16_t)vid}},.vlan_status=HFX_VLAN_OK,.sport=40000,.dport=443,.have_ports=1,.wire_bytes=200,.captured_bytes=180,.prefix_bytes=64,.actual_read_bytes=180};
    p.src[0]=192;p.dst[0]=10;return p;
}
static uint64_t offset(const PacketRecord *p){return 40+200*p->sequence;}
static ndr5_Key key(const PacketRecord *p){ndr5_Key k;unsigned v;CHECK(ndr5_packet_key(p,&k,&v)&&v==0);return k;}
static bool begin(Monitor *m,PacketRecord *p){bool h=monitor_before_read(m,p->source_capture,p,I_PCAP,offset(p),p->original_capture_ns);p->header_only=h;p->actual_read_bytes=h?64:180;return h;}
static void finish(Monitor *m,PacketRecord *p){monitor_account(m,p->source_capture,p,I_PCAP,offset(p),p->original_capture_ns);}
static void feed(Monitor *m,PacketRecord p,bool expected){CHECK(begin(m,&p)==expected);finish(m,&p);}
static HState read_state(Monitor *m,unsigned w,PacketRecord p){ndr5_Token t;HState s;OK(h_pin(&m->ingress.authority,w,key(&p),0,false,&t));OK(h_read(&m->ingress.authority,w,t,0,&s));OK(h_unpin(&m->ingress.authority,w,t));return s;}
static void close_episode(Monitor *m,unsigned w,PacketRecord p,uint64_t epoch,uint64_t ns){ndr5_Token t;OK(h_pin(&m->ingress.authority,w,key(&p),0,false,&t));OK(h_apply(&m->ingress.authority,w,t,0,H_RECOVER,epoch,ns,2*SEC,false,0,0,0,NULL,NULL));OK(h_unpin(&m->ingress.authority,w,t));}
static void delayed(bool observed){
    Monitor m={.threshold_pps=1,.recover_s=2,.rate_clock_capture=true};CHECK(monitor_init(&m,1,8)&&monitor_register(&m,0)&&monitor_register(&m,1));
    unsigned initial=0;uint64_t t=100*SEC;
    if(observed){PacketRecord q=pkt(1,200,1,t-10*SEC);feed(&m,q,false);close_episode(&m,1,q,1,t-5*SEC);initial=1;}
    PacketRecord old=pkt(0,200,1,t+5);CHECK(!begin(&m,&old));
    PacketRecord win=pkt(1,200,initial+1,t+1);feed(&m,win,false);close_episode(&m,1,win,initial+1,t+3*SEC);
    finish(&m,&old);HState s=read_state(&m,1,win);
    CHECK(!s.v[H_ACTIVE]&&s.v[H_EPOCH]==initial+1&&s.v[H_COUNT]==1&&s.v[H_BYTES]==200);
    CHECK(atomic_load(&m.trigger_accounts)==initial+1);
    PacketRecord fresh=pkt(0,200,2,t+4*SEC);feed(&m,fresh,false);s=read_state(&m,1,fresh);CHECK(s.v[H_ACTIVE]&&s.v[H_EPOCH]==initial+2&&s.v[H_COUNT]==1&&s.v[H_BYTES]==200&&s.v[H_FETCHED]==180);
    CHECK(monitor_unregister(&m,0)&&monitor_unregister(&m,1));ISummary a;CHECK(monitor_summary(&m,initial+3,&a));CHECK(a.committed==initial+1&&a.active==1);CHECK(monitor_destroy(&m));
    printf("PASS delayed %s prefix cannot reopen intervening closed epoch; fresh trigger succeeds\n",observed?"existing inactive":"absent");
}
static void bucket_change(void){Monitor m={.threshold_pps=1,.recover_s=2};CHECK(monitor_init(&m,1,8)&&monitor_register(&m,0)&&monitor_register(&m,1));PacketRecord p=pkt(0,200,1,100*SEC),q=pkt(1,201,1,100*SEC);CHECK(!begin(&m,&p));feed(&m,q,false);finish(&m,&p);ndr5_Token t;CHECK(h_pin(&m.ingress.authority,0,key(&p),0,false,&t)==ndr5_MISSING);p=pkt(0,200,2,100*SEC+1);feed(&m,p,false);CHECK(read_state(&m,0,p).v[H_ACTIVE]);CHECK(monitor_unregister(&m,0)&&monitor_unregister(&m,1));ISummary s;CHECK(monitor_summary(&m,3,&s)&&s.active==2);CHECK(monitor_destroy(&m));puts("PASS unrelated bucket change conservatively suppresses absent trigger; next packet succeeds");}
#ifdef VLAN5J_EXTENDED
static void recycle(void){Monitor m={.threshold_pps=1,.recover_s=2};CHECK(monitor_init(&m,1,16)&&monitor_register(&m,0)&&monitor_register(&m,1));uint64_t t=100*SEC;PacketRecord p=pkt(1,200,1,t);feed(&m,p,false);close_episode(&m,1,p,1,t+3*SEC);PacketRecord delayed=pkt(0,200,1,t+4*SEC);CHECK(!begin(&m,&delayed));
    for(unsigned i=1;i<8;i++){PacketRecord q=pkt(1,200+i,i+1,t+ndr5_TARGET_TTL+10);ndr5_Token x;OK(h_pin(&m.ingress.authority,1,key(&q),t+ndr5_TARGET_TTL+10,true,&x));OK(h_unpin(&m.ingress.authority,1,x));}
    PacketRecord q=pkt(1,300,9,t+ndr5_TARGET_TTL+1);ndr5_Token x;OK(h_pin(&m.ingress.authority,1,key(&q),t+ndr5_TARGET_TTL+1,true,&x));CHECK(x.r.generation==2);OK(h_unpin(&m.ingress.authority,1,x));finish(&m,&delayed);CHECK(h_pin(&m.ingress.authority,1,key(&p),0,false,&x)==ndr5_MISSING);CHECK(atomic_load(&m.trigger_stale)==1);CHECK(monitor_unregister(&m,0)&&monitor_unregister(&m,1));ISummary s;CHECK(monitor_summary(&m,2,&s)&&s.committed==1&&s.active==0);CHECK(monitor_destroy(&m));puts("PASS delayed inactive prefix after target recycle cannot readmit or reopen old generation");}
typedef struct {Monitor *m;unsigned w;pthread_barrier_t *bar;} Job;
static void *worker(void *v){Job *j=v;CHECK(monitor_register(j->m,j->w));int rc=pthread_barrier_wait(j->bar);CHECK(rc==0||rc==PTHREAD_BARRIER_SERIAL_THREAD);for(unsigned n=3;n<=502;n++){PacketRecord p=pkt(j->w,200+j->w%2,n,100*SEC);begin(j->m,&p);finish(j->m,&p);}CHECK(monitor_unregister(j->m,j->w));return NULL;}
static void stress(void){Monitor m={.threshold_pps=2,.recover_s=2};CHECK(monitor_init(&m,16,32)&&monitor_register(&m,0));feed(&m,pkt(0,200,1,100*SEC),false);feed(&m,pkt(0,201,2,100*SEC),false);CHECK(monitor_unregister(&m,0));pthread_t th[8];pthread_barrier_t bar;Job j[8];CHECK(!pthread_barrier_init(&bar,NULL,8));for(unsigned w=0;w<8;w++){j[w]=(Job){&m,w,&bar};CHECK(!pthread_create(&th[w],NULL,worker,&j[w]));}for(unsigned w=0;w<8;w++)CHECK(!pthread_join(th[w],NULL));CHECK(!pthread_barrier_destroy(&bar));ISummary s;CHECK(monitor_summary(&m,4002,&s));CHECK(s.active==2&&s.committed==0&&s.finished==4002&&atomic_load(&m.trigger_accounts)==2&&atomic_load(&m.trigger_sources)==2&&s.source_accounted==s.headers);CHECK(s.wire==800400&&s.captured==720360&&s.captured==s.fetched+s.skipped);CHECK(monitor_register(&m,0));uint64_t count=0;for(unsigned i=0;i<2;i++){HState state=read_state(&m,0,pkt(0,200+i,1,100*SEC));CHECK(state.v[H_EPOCH]==1&&state.v[H_COUNT]==state.v[H_HEADERS]+1&&state.v[H_BYTES]==state.v[H_COUNT]*200);count+=state.v[H_COUNT];}CHECK(count==s.source_accounted+2);CHECK(monitor_unregister(&m,0));CHECK(monitor_destroy(&m));printf("PASS 4000 concurrent monitor packets plus 2 prewarm, 2 VLANs, 8 workers; accounted=%" PRIu64 ", suppressed triggers=%" PRIuFAST64 "\n",count,atomic_load(&m.trigger_stale));}
#endif
int main(int argc,char **argv){if(argc>1){if(!strcmp(argv[1],"observed"))delayed(true);else if(!strcmp(argv[1],"bucket"))bucket_change();else delayed(false);return 0;}delayed(false);delayed(true);bucket_change();
#ifdef VLAN5J_EXTENDED
recycle();stress();
#endif
return 0;}
