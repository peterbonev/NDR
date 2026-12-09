#include "ndr_ioc_owner_span.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
/* Exact native delivery function is patched at test build time. All other
 * dependencies below are controlled fixtures, not a native engine build. */
typedef struct {uint64_t offset;uint32_t seq,len;int fd;} HfxSegmentRef;
typedef struct {uint32_t next_seq;bool disabled;HfxSegmentRef last_delivered;uint64_t delivered,retrans,overlap,conflicts;HfxIocSpanCursor ioc_span;} HfxTcpDirection;
typedef struct {uint64_t id;bool midstream;HfxTcpDirection dir[2];} HfxTcpSession;
typedef struct {HfxIocSpanObserver ioc_span;} HfxL7Engine;
typedef struct {uint64_t overlap_conflicts,retrans,overlaps,read_errors;} HfxL7Stats;
static const char data[4][16]={"abcd","cdefgh","abcdefgh","xx"};
static bool read_ok=true,retain_ok=true,map_ok=true;static unsigned held[4],map_calls;
static bool hfx_compare_refs(HfxSegmentRef a,HfxSegmentRef b,uint32_t ao,uint32_t bo,uint32_t n){
    return memcmp(data[a.fd]+a.offset+ao,data[b.fd]+b.offset+bo,n)==0;
}
static bool hfx_read_payload(HfxL7Engine *e,HfxTcpSession *s,int dir,HfxSegmentRef r,uint32_t off,uint32_t n,HfxL7Stats *st){
    (void)e;(void)s;(void)dir;(void)st;assert(r.fd>=0&&r.fd<4&&r.offset+off+n<=16);return read_ok;
}
static bool hfx_ref_hold(int fd,uint64_t offset){(void)offset;if(!retain_ok)return false;held[fd]++;return true;}
static void hfx_ref_drop(int fd,uint64_t offset){(void)offset;assert(held[fd]);held[fd]--;}
static void hfx_l7_ioc_hold(HfxL7Engine *e,HfxTcpSession *s,int dir){hfx_ioc_span_hold(&e->ioc_span,&s->dir[dir].ioc_span,s->id,(unsigned)dir);}
#include "deliver_patched.h"
static bool mapper(void *ctx,int fd,uint64_t off,uint32_t n,HfxIocOwnerRef *out){
    (void)ctx;assert(fd>=0&&fd<4&&held[fd]);map_calls++;
    if(!map_ok||off+n>16)return false;
    *out=(HfxIocOwnerRef){.capture=9,.sequence=(uint64_t)fd+1,.frame_offset=1000+(uint64_t)fd*100,.section=2,.interface=3,.packet_offset=(uint32_t)off+54};return true;
}
static void setup(HfxL7Engine *e,HfxTcpSession *s,HfxL7Stats *st,HfxIocOwnerLog *l,HfxIocOwnerRecord *r,size_t cap){
    memset(held,0,sizeof held);read_ok=retain_ok=map_ok=true;map_calls=0;
    *l=(HfxIocOwnerLog){r,cap,0,mapper,NULL};*e=(HfxL7Engine){{hfx_ioc_owner_log,l,false}};
    *s=(HfxTcpSession){.id=17};*st=(HfxL7Stats){0};s->dir[0].next_seq=UINT32_MAX-1u;
}
static void seal(HfxL7Engine *e,HfxTcpSession *s,bool incomplete){hfx_ioc_span_seal(&e->ioc_span,&s->dir[0].ioc_span,s->id,0,incomplete);}
int main(void){
    HfxL7Engine e;HfxTcpSession s;HfxL7Stats st;HfxIocOwnerRecord r[16];HfxIocOwnerLog l;
    setup(&e,&s,&st,&l,r,16);
    hfx_tcp_deliver(&e,&s,0,(HfxSegmentRef){0,UINT32_MAX-1u,4,0},&st);
    assert(l.used==1&&r[0].length==4&&r[0].stream_offset==0&&r[0].ref.sequence==1&&r[0].ref.packet_offset==54&&s.dir[0].next_seq==2);
    hfx_tcp_deliver(&e,&s,0,(HfxSegmentRef){0,0,6,1},&st);
    assert(l.used==2&&r[1].length==4&&r[1].seq==2&&r[1].stream_offset==4&&r[1].ref.packet_offset==56&&s.dir[0].next_seq==6);
    assert(held[0]==0&&held[1]==1&&map_calls==2);
    hfx_tcp_deliver(&e,&s,0,(HfxSegmentRef){2,2,4,1},&st);
    assert(l.used==2&&st.retrans==1);
    hfx_tcp_deliver(&e,&s,0,(HfxSegmentRef){0,UINT32_MAX-1u,8,2},&st);
    assert(l.used==3&&r[2].kind==HFX_IOC_HOLD&&r[2].stream_offset==8&&!s.dir[0].disabled);
    seal(&e,&s,false);seal(&e,&s,false);assert(l.used==4&&r[3].kind==HFX_IOC_SEAL&&!e.ioc_span.failed);
    hfx_ioc_span_selected(&e.ioc_span,&s.dir[0].ioc_span,s.id,0,8,6,1,6,1);assert(e.ioc_span.failed);
    puts("PASS selected trimmed ranges, exact retransmission suppression, wrap, older overlap HOLD, seal and late-data poisoning");
    setup(&e,&s,&st,&l,r,16);hfx_tcp_deliver(&e,&s,0,(HfxSegmentRef){0,UINT32_MAX-1u,4,0},&st);
    hfx_tcp_deliver(&e,&s,0,(HfxSegmentRef){0,0,2,3},&st);
    assert(s.dir[0].disabled&&l.used==2&&r[1].kind==HFX_IOC_HOLD&&st.overlap_conflicts==1);
    puts("PASS conflicting overlap HOLD before native return");
    setup(&e,&s,&st,&l,r,16);read_ok=false;hfx_tcp_deliver(&e,&s,0,(HfxSegmentRef){0,UINT32_MAX-1u,4,0},&st);assert(l.used==1&&r[0].kind==HFX_IOC_HOLD&&map_calls==0&&s.dir[0].disabled);
    setup(&e,&s,&st,&l,r,16);retain_ok=false;hfx_tcp_deliver(&e,&s,0,(HfxSegmentRef){0,UINT32_MAX-1u,4,0},&st);assert(l.used==1&&r[0].kind==HFX_IOC_HOLD&&map_calls==0&&s.dir[0].disabled);
    puts("PASS read and retention failure HOLD without selected record");
    setup(&e,&s,&st,&l,r,16);map_ok=false;hfx_tcp_deliver(&e,&s,0,(HfxSegmentRef){0,UINT32_MAX-1u,4,0},&st);assert(l.used==0&&e.ioc_span.failed&&s.dir[0].ioc_span.held&&!s.dir[0].disabled);
    setup(&e,&s,&st,&l,r,1);hfx_tcp_deliver(&e,&s,0,(HfxSegmentRef){0,UINT32_MAX-1u,4,0},&st);seal(&e,&s,false);assert(l.used==1&&e.ioc_span.failed);
    puts("PASS missing source map and bounded pool overflow poison epoch");
    setup(&e,&s,&st,&l,r,16);s.midstream=true;hfx_tcp_deliver(&e,&s,0,(HfxSegmentRef){0,UINT32_MAX-1u,4,0},&st);assert(l.used==1&&r[0].kind==HFX_IOC_HOLD&&map_calls==0);
    setup(&e,&s,&st,&l,r,16);hfx_tcp_deliver(&e,&s,0,(HfxSegmentRef){0,UINT32_MAX-1u,4,0},&st);seal(&e,&s,true);assert(l.used==3&&r[1].kind==HFX_IOC_HOLD&&r[2].kind==HFX_IOC_SEAL);
    setup(&e,&s,&st,&l,r,16);e.ioc_span=(HfxIocSpanObserver){0};hfx_tcp_deliver(&e,&s,0,(HfxSegmentRef){0,UINT32_MAX-1u,4,0},&st);assert(l.used==0&&s.dir[0].delivered==4&&!s.dir[0].disabled);
    puts("PASS midstream/incomplete HOLD, disabled observer preserves native delivery");
    return 0;
}
