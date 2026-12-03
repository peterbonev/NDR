#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <inttypes.h>
#include "../src/ndr_vlan.h"
#include "packet_record_3b.inc"
#include "../src/ndr_vlan5i_ingress.h"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);abort();}}while(0)
#define OK(x) CHECK((x)==ndr5_OK)
static PacketRecord packet(unsigned w,unsigned vid,IOrigin origin,uint64_t serial){
    PacketRecord p={.receive_realtime_ns=1000+serial,.receive_monotonic_ns=2000+serial,.original_capture_ns=origin==I_LIVE?0:100,.sequence=serial,.source_capture=(uint16_t)w,.source_interface=origin==I_PCAPNG?2:0,.source_section=origin==I_PCAPNG?1:0,.ip_version=4,.protocol=17,.vlan_domain={.namespace_id=9,.count=2,.tpid={0x88a8,0x8100},.vid={100,(uint16_t)vid}},.vlan_status=HFX_VLAN_OK,.sport=40000,.dport=443,.have_ports=1,.wire_bytes=200,.captured_bytes=180,.prefix_bytes=64,.actual_read_bytes=180};
    p.src[0]=192;p.dst[0]=10;return p;
}
static ndr5_Key key(const PacketRecord *p){ndr5_Key k;unsigned vec;CHECK(ndr5_packet_key(p,&k,&vec)&&vec==0);return k;}
static void open_alarm(Ndr5i *g,unsigned w,const PacketRecord *p){ndr5_Token t;OK(h_pin(&g->authority,w,key(p),1,true,&t));OK(h_apply(&g->authority,w,t,0,H_OPEN,0,1,0,false,0,0,0,NULL,NULL));OK(h_unpin(&g->authority,w,t));}
static void success(void){Ndr5i g;OK(i_init(&g,4,8));CHECK(i_register(&g,0));PacketRecord p=packet(0,200,I_PCAP,1);bool header;
    OK(i_begin(&g,0,&p,I_PCAP,40,1,100,&header));CHECK(!header);OK(i_finish(&g,0,&p,I_PCAP,40,1));
    open_alarm(&g,0,&p);p=packet(0,200,I_PCAP,2);OK(i_begin(&g,0,&p,I_PCAP,236,2,100,&header));CHECK(header);p.header_only=1;p.actual_read_bytes=64;OK(i_finish(&g,0,&p,I_PCAP,236,2));
    p=packet(0,200,I_PCAPNG,3);OK(i_begin(&g,0,&p,I_PCAPNG,88,3,100,&header));CHECK(header);p.header_only=1;p.frame_mem_ref=1;p.frame_offset=9999;OK(i_finish(&g,0,&p,I_PCAPNG,88,3));
    p=packet(0,200,I_LIVE,4);OK(i_begin(&g,0,&p,I_LIVE,0,4,100,&header));CHECK(header);OK(i_finish(&g,0,&p,I_LIVE,0,4));
    CHECK(i_finish(&g,0,&p,I_LIVE,0,4)==ndr5_STALE);
    ndr5_Token t,s;uint64_t v[ndr5_EW];HState e;OK(h_pin(&g.authority,0,key(&p),0,false,&t));OK(h_read(&g.authority,0,t,0,&e));CHECK(e.v[H_COUNT]==3&&e.v[H_BYTES]==600&&e.v[H_HEADERS]==2&&e.v[H_FETCHED]==424&&e.v[H_SKIPPED]==116);OK(ndr5_packet_source(&g.authority.p,0,t,&p,4,&s));OK(ndr5_inspect(&g.authority.p.source,0,s,0,v));CHECK(v[ndr5_COUNT]==3&&v[ndr5_BYTES]==600);OK(ndr5_source_release(&g.authority.p,0,s));OK(h_unpin(&g.authority,0,t));
    ISummary a;CHECK(i_summary(&g,&a)==ndr5_STALE);OK(i_unregister(&g,0));OK(i_summary(&g,&a));CHECK(a.complete&&a.started==4&&a.finished==4&&a.active==1&&a.committed==0&&a.source_accounted==3&&a.captured==720&&a.fetched==604&&a.skipped==116);OK(i_end(&g));puts("PASS exact PacketRecord ABI, classic PCAP/PCAPNG/live metadata, full-read fallback, source counters, active-at-EOF");}
static void rejects(void){Ndr5i g;OK(i_init(&g,1,2));CHECK(i_register(&g,0)&&i_register(&g,1));PacketRecord p=packet(0,200,I_PCAPNG,1),q;bool header;open_alarm(&g,0,&p);
    for(unsigned n=0;n<9;n++){p=packet(0,200,I_PCAPNG,n+1);OK(i_begin(&g,0,&p,I_PCAPNG,100,2,10,&header));CHECK(header);q=p;uint64_t off=100;
        switch(n){case 0:q.source_capture=1;break;case 1:q.source_interface++;break;case 2:q.source_section++;break;case 3:q.receive_monotonic_ns++;break;case 4:q.receive_realtime_ns++;break;case 5:q.original_capture_ns++;break;case 6:off++;break;case 7:q.wire_bytes++;break;case 8:q.sport++;break;}
        CHECK(i_finish(&g,0,&q,I_PCAPNG,off,2)==ndr5_INVALID);CHECK(i_finish(&g,0,&p,I_PCAPNG,100,2)==ndr5_STALE);}
    p=packet(0,200,I_PCAPNG,10);OK(i_begin(&g,0,&p,I_PCAPNG,100,2,10,&header));OK(i_cancel(&g,0));CHECK(i_cancel(&g,0)==ndr5_MISSING);
    p=packet(0,200,I_PCAPNG,11);OK(i_begin(&g,0,&p,I_PCAPNG,100,2,10,&header));ndr5_Token t;OK(h_pin(&g.authority,1,key(&p),0,false,&t));OK(h_apply(&g.authority,1,t,0,H_RECOVER,1,20,10,false,0,0,0,NULL,NULL));OK(h_apply(&g.authority,1,t,0,H_OPEN,1,21,0,false,0,0,0,NULL,NULL));OK(h_unpin(&g.authority,1,t));p.header_only=1;p.actual_read_bytes=64;CHECK(i_finish(&g,0,&p,I_PCAPNG,100,21)==ndr5_STALE);
    p=packet(0,200,I_PCAPNG,12);OK(i_begin(&g,0,&p,I_PCAPNG,100,21,10,&header));OK(i_finish(&g,0,&p,I_PCAPNG,100,21));OK(i_begin(&g,0,&p,I_PCAPNG,100,21,10,&header));CHECK(i_finish(&g,0,&p,I_PCAPNG,100,21)==ndr5_INVALID);
    p.vlan_status=HFX_VLAN_RESERVED;CHECK(i_begin(&g,0,&p,I_PCAPNG,100,21,10,&header)==ndr5_INVALID&&!header);
    OK(i_unregister(&g,0));OK(i_unregister(&g,1));ISummary a;OK(i_summary(&g,&a));CHECK(!a.complete&&a.started==13&&a.finished==2&&a.cancelled==11&&a.rejected==10&&a.account_errors==1&&a.begin_errors==1&&a.committed==1&&a.active==1&&a.source_accounted==1);OK(i_end(&g));puts("PASS nine metadata mismatches, replay sequence, explicit cancellation, stale epoch and incomplete run gate");}
static void source_failure(void){Ndr5i g;OK(i_init(&g,1,2));CHECK(i_register(&g,0));PacketRecord p=packet(0,200,I_PCAP,1);open_alarm(&g,0,&p);bool header;
    for(unsigned n=0;n<9;n++){p=packet(0,200,I_PCAP,n+1);p.sport=(uint16_t)(40000+n);OK(i_begin(&g,0,&p,I_PCAP,40+200*n,2,10,&header));CHECK(header);ndr5_Status rc=i_finish(&g,0,&p,I_PCAP,40+200*n,2);CHECK(rc==(n<8?ndr5_OK:ndr5_FULL));}
    OK(i_unregister(&g,0));ISummary a;OK(i_summary(&g,&a));CHECK(!a.complete&&a.finished==9&&a.source_attempts==9&&a.source_accounted==8&&a.source_failed==1&&!a.account_errors);OK(i_end(&g));puts("PASS source capacity loss is explicit; incident account is not replayed");}
typedef struct{Ndr5i *g;unsigned w;} Job;
static void *worker(void *arg){Job *j=arg;CHECK(i_register(j->g,j->w));for(unsigned n=1;n<=500;n++){PacketRecord p=packet(j->w,200+j->w%2,I_PCAP,n);bool header;OK(i_begin(j->g,j->w,&p,I_PCAP,40+200*n,2,10,&header));CHECK(header);p.header_only=1;p.actual_read_bytes=64;OK(i_finish(j->g,j->w,&p,I_PCAP,40+200*n,2));}OK(i_unregister(j->g,j->w));return NULL;}
static void concurrency(void){Ndr5i g;OK(i_init(&g,4,8));CHECK(i_register(&g,0));for(unsigned v=0;v<2;v++){PacketRecord p=packet(0,200+v,I_PCAP,1);open_alarm(&g,0,&p);}OK(i_unregister(&g,0));pthread_t th[8];Job job[8];for(unsigned w=0;w<8;w++){job[w]=(Job){&g,w};CHECK(!pthread_create(&th[w],NULL,worker,&job[w]));}for(unsigned w=0;w<8;w++)CHECK(!pthread_join(th[w],NULL));CHECK(i_register(&g,0));
    for(unsigned v=0;v<2;v++){PacketRecord p=packet(0,200+v,I_PCAP,1);ndr5_Token t,s;HState state;uint64_t z[ndr5_EW];OK(h_pin(&g.authority,0,key(&p),0,false,&t));OK(h_read(&g.authority,0,t,0,&state));CHECK(state.v[H_COUNT]==2000&&state.v[H_BYTES]==400000);OK(ndr5_packet_source(&g.authority.p,0,t,&p,2,&s));OK(ndr5_inspect(&g.authority.p.source,0,s,0,z));CHECK(z[ndr5_COUNT]==2000&&z[ndr5_BYTES]==400000);OK(ndr5_source_release(&g.authority.p,0,s));OK(h_apply(&g.authority,0,t,0,H_RECOVER,1,20,10,false,0,0,0,NULL,NULL));OK(h_unpin(&g.authority,0,t));}
    OK(i_unregister(&g,0));ISummary a;OK(i_summary(&g,&a));CHECK(a.complete&&a.finished==4000&&a.source_accounted==4000&&a.committed==2&&a.active==0&&a.headers==4000&&a.wire==800000&&a.captured==720000&&a.fetched==256000&&a.skipped==464000);OK(i_end(&g));puts("PASS 4000 actual-ABI tickets and source observations, 800000 wire bytes, two VLANs, eight workers");}
int main(void){success();rejects();source_failure();concurrency();return 0;}
