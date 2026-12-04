#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <inttypes.h>
#include "ndr_frame_pool.h"
#include "ndr_sort_key.h"
#include "ndr_flow_pool.h"
#include "ndr_udp_checksum.h"
static uint64_t rng=UINT64_C(0x9e3779b97f4a7c15);
static uint32_t rand32(void){rng^=rng<<13;rng^=rng>>7;rng^=rng<<17;return (uint32_t)rng;}
static int independent(const void *av,const void *bv){const NdrSortKey*a=av,*b=bv;return a->event_ns==b->event_ns?(a->sequence>b->sequence)-(a->sequence<b->sequence):(a->event_ns>b->event_ns)-(a->event_ns<b->event_ns);}
static void sort_test(void){
    NdrSortKey all[1200],heap[1200];uint64_t offered=0,checked=0;
    for(unsigned trial=0;trial<1024;trial++){
        unsigned n=1+rand32()%1200,cap=rand32()%1201,got=0;
        if(trial==0){n=1200;cap=1024;}if(trial==1){n=1200;cap=0;}
        for(unsigned j=0;j<n;j++){all[j]=(NdrSortKey){rand32()%32,j+1,{j+1},j};ndr_key_offer(heap,&got,cap,all[j]);offered++;}
        qsort(all,n,sizeof *all,independent);qsort(heap,got,sizeof *heap,ndr_key_cmp);assert(got==(n<cap?n:cap));
        for(unsigned j=0;j<got;j++){assert(independent(&all[j],&heap[j])==0);NdrBatchRef r=ndr_key_ref(heap[j]);assert(r.index==all[j].index&&r.token.generation==all[j].token.generation);checked++;}
    }
    NdrSlotLease s;NdrSlotToken a,b;assert(ns_init(&s));assert(ns_reserve(&s,&a)==NS_OK);assert(ns_publish(&s,a)==NS_OK);NdrSlotToken pin;assert(ns_pin(&s,&pin)==NS_OK);NdrSortKey stale={1,1,pin,0};assert(ns_unpin(&s,pin)==NS_OK);
    for(unsigned j=0;j<2;j++){assert(ns_claim(&s,a,j)==NS_OK);assert(ns_complete(&s,a,j)==(j?NS_FINALIZE:NS_OK));}assert(ns_recycle(&s,a)==NS_OK);assert(ns_reserve(&s,&b)==NS_OK);assert(ns_publish(&s,b)==NS_OK);assert(ns_claim(&s,ndr_key_ref(stale).token,0)==NS_DENY);
    for(unsigned j=0;j<2;j++){assert(ns_claim(&s,b,j)==NS_OK);assert(ns_complete(&s,b,j)==(j?NS_FINALIZE:NS_OK));}assert(ns_recycle(&s,b)==NS_OK);
    printf("PASS sorter trials=1024 offered=%" PRIu64 " selected=%" PRIu64 " stale=denied\n",offered,checked);
}
#define LANES 4u
#define REPS 3000u
#define LEN 257u
typedef struct{atomic_uint phase;atomic_uint held,done;uint64_t ref;unsigned number;} Lane;
typedef struct{HfxFramePool pool;Lane lanes[LANES];} Shared;
typedef struct{Shared *s;unsigned lane;} Arg;
static void bytes(unsigned char *b,unsigned lane,unsigned n){for(unsigned j=0;j<LEN;j++)b[j]=(unsigned char)(j*31u+lane*19u+n*7u);}
static void *producer(void *vp){Arg*a=vp;Lane*l=&a->s->lanes[a->lane];HfxFramePool*p=&a->s->pool;unsigned char b[LEN];uint64_t old=0;
    for(unsigned n=0;n<REPS;n++){
        bytes(b,a->lane,n);uint64_t t=hfx_fp_store(p,b,LEN);assert(t);if(old){assert(t!=old);assert(!hfx_fp_hold(p,old));assert(!hfx_fp_drop(p,old));}old=t;
        l->ref=t;l->number=n;atomic_store(&l->held,0);atomic_store(&l->done,0);atomic_store(&l->phase,2*n+1);
        while(atomic_load(&l->held)!=2){sched_yield();}assert(hfx_fp_drop(p,t));atomic_store(&l->phase,2*n+2);
        while(atomic_load(&l->done)!=2)sched_yield();
    }return NULL;
}
static void *reader(void *vp){Arg*a=vp;Lane*l=&a->s->lanes[a->lane];hfx_fp_active=&a->s->pool;unsigned char expected[LEN],actual[LEN];
    for(unsigned n=0;n<REPS;n++){
        while(atomic_load(&l->phase)!=2*n+1){sched_yield();}uint64_t t=l->ref;assert(l->number==n);assert(hfx_ref_hold(HFX_FP_VFD,t));atomic_fetch_add(&l->held,1);
        while(atomic_load(&l->phase)!=2*n+2){sched_yield();}bytes(expected,a->lane,n);assert(hfx_ref_pread(HFX_FP_VFD,actual,LEN,(off_t)t)==LEN);assert(!memcmp(expected,actual,LEN));assert(hfx_ref_pread(HFX_FP_VFD,actual,LEN-17,(off_t)(t+17))==LEN-17);assert(!memcmp(expected+17,actual,LEN-17));hfx_ref_drop(HFX_FP_VFD,t);atomic_fetch_add(&l->done,1);
    }return NULL;
}
static void frame_test(void){Shared *s=calloc(1,sizeof *s);assert(s&&hfx_fp_init(&s->pool,16));pthread_t p[LANES],r[LANES][2];Arg arg[LANES];
    for(unsigned j=0;j<LANES;j++){atomic_init(&s->lanes[j].phase,0);atomic_init(&s->lanes[j].held,0);atomic_init(&s->lanes[j].done,0);arg[j]=(Arg){s,j};assert(!pthread_create(&p[j],NULL,producer,&arg[j]));for(unsigned k=0;k<2;k++)assert(!pthread_create(&r[j][k],NULL,reader,&arg[j]));}
    for(unsigned j=0;j<LANES;j++){assert(!pthread_join(p[j],NULL));for(unsigned k=0;k<2;k++)assert(!pthread_join(r[j][k],NULL));}
    assert(atomic_load(&s->pool.live_blocks)==0);assert(atomic_load(&s->pool.free_count)==16);assert(atomic_load(&s->pool.stored)==LANES*REPS);assert(atomic_load(&s->pool.holds)==2*LANES*REPS);assert(atomic_load(&s->pool.acquire_fail)==0);assert(atomic_load(&s->pool.read_fail)==0);hfx_fp_destroy(&s->pool);free(s);
    HfxFramePool q;assert(hfx_fp_init(&q,1));unsigned char b[LEN]={0},v[LEN];uint64_t first=hfx_fp_store(&q,b,LEN);assert(first);assert(!hfx_fp_store(&q,b,LEN));assert(hfx_fp_drop(&q,first));uint64_t next=hfx_fp_store(&q,b,LEN);assert(next&&next!=first);assert(!hfx_fp_hold(&q,first));assert(hfx_fp_read(&q,v,1,first)==-1);assert(hfx_fp_read(&q,v,2,next+LEN-1)==-1);assert(hfx_fp_drop(&q,next));atomic_store(&q.blocks[0].generation,HFX_FP_MAX_GENERATION);assert(!hfx_fp_store(&q,b,LEN));assert(atomic_load(&q.retired_blocks)==1&&atomic_load(&q.free_count)==0);hfx_fp_destroy(&q);
    printf("PASS frame retention frames=%u independent readers=%u byte reads=%u stale/saturation/exhaustion=denied\n",LANES*REPS,2*LANES*REPS,4*LANES*REPS);
}
static void flow_test(void){HfxFlow *p=calloc(HFX_L7_FLOWS,sizeof *p);assert(p);uint64_t next=0;HfxSessionKey k={.ipver=4,.ip={{192,0,2,1},{198,51,100,1}},.port={1234,53}};k.domain.count=1;k.domain.tpid[0]=0x8100;k.domain.vid[0]=1;uint64_t h=9;
    assert(hfx_flow_put(p,&next,&k,17,h,0,100,42)==HFX_FLOW_NEW);assert(hfx_flow_put(p,&next,&k,17,h,1,102,43)==HFX_FLOW_HIT);assert(hfx_flow_put(p,&next,&k,17,h,0,101,44)==HFX_FLOW_LATE);
    HfxFlow *f=NULL;for(unsigned i=0;i<HFX_L7_FLOWS;i++)if(p[i].used)f=&p[i];assert(f&&f->last_ns==102&&f->packets[0]==2&&f->packets[1]==1&&f->bytes[0]==86&&f->bytes[1]==43);
    for(unsigned j=2;j<=16;j++){k.domain.vid[0]=(uint16_t)j;assert(hfx_flow_put(p,&next,&k,17,h,0,103,42)==HFX_FLOW_NEW);}k.domain.vid[0]=17;assert(hfx_flow_put(p,&next,&k,17,h,0,104,42)==HFX_FLOW_FULL);assert(next==16);
    k.domain.namespace_id=3;assert(hfx_flow_put(p,&next,&k,17,h,0,UINT64_C(60000000105),42)==HFX_FLOW_REUSE);assert(next==17);free(p);puts("PASS flow domain, direction, late record, 16-way saturation and expired reuse");
}
typedef struct{uint8_t b[2048];uint32_t len;bool fail;} Datagram;
static bool read_udp(const void *ctx,uint32_t off,uint32_t n,uint8_t *out){const Datagram*d=ctx;if(off>d->len||n>d->len-off||(d->fail&&off>=512))return false;memcpy(out,d->b+off,n);return true;}
static uint16_t oracle(const Datagram*d,const uint8_t*src,const uint8_t*dst,unsigned ver){uint64_t sum=17+d->len;unsigned al=ver==4?4:16;for(unsigned i=0;i<al;i+=2)sum+=256u*src[i]+src[i+1]+256u*dst[i]+dst[i+1];for(unsigned i=0;i<d->len;i+=2)sum+=256u*d->b[i]+(i+1<d->len?d->b[i+1]:0);while(sum>>16)sum=(sum&65535)+(sum>>16);uint16_t c=(uint16_t)~sum;return c?c:65535;}
static void udp_test(void){uint8_t a[16]={192,0,2,1},b[16]={198,51,100,1};Datagram d;HfxUdpDatagram u;uint64_t cases=0;
    for(unsigned ver=4;ver<=6;ver+=2)for(unsigned n=8;n<=2048;n++){
        d=(Datagram){.len=n};for(unsigned j=0;j<n;j++)d.b[j]=(uint8_t)rand32();d.b[4]=(uint8_t)(n>>8);d.b[5]=(uint8_t)n;d.b[6]=d.b[7]=0;uint16_t c=oracle(&d,a,b,ver);d.b[6]=(uint8_t)(c>>8);d.b[7]=(uint8_t)c;
        assert(hfx_udp_checksum(&d,read_udp,ver,a,b,n,&u)==HFX_UDP_CSUM_VALID);assert(u.payload_bytes==n-8);cases++;
        d.b[0]^=1;assert(hfx_udp_checksum(&d,read_udp,ver,a,b,n,&u)==HFX_UDP_CSUM_BAD);cases++;d.b[0]^=1;
        d.b[6]=d.b[7]=0;assert(hfx_udp_checksum(&d,read_udp,ver,a,b,n,&u)==(ver==4?HFX_UDP_CSUM_ABSENT:HFX_UDP_CSUM_STRUCTURE_HOLD));cases++;
        d.b[6]=(uint8_t)(c>>8);d.b[7]=(uint8_t)c;if(n>512){d.fail=true;assert(hfx_udp_checksum(&d,read_udp,ver,a,b,n,&u)==HFX_UDP_CSUM_READ_HOLD);cases++;}
    }
    for(unsigned end=0;end<64;end++)for(unsigned total=0;total<64;total++)for(unsigned more=0;more<2;more++){assert(hfx_fragment_boundary(true,total,end,more)==(more?end<total:end==total));assert(hfx_fragment_boundary(false,total,end,more));cases+=2;}
    printf("PASS UDP checksum and boundary checks=%" PRIu64 "\n",cases);
}
int main(void){sort_test();frame_test();flow_test();udp_test();return 0;}
