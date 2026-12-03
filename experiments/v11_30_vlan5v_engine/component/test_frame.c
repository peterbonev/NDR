#define _POSIX_C_SOURCE 200809L
#include "ndr_sort_key.h"
#include <assert.h>
#include <stdio.h>
#include <pthread.h>
#include <sched.h>
#include <string.h>
#define TIME_BUCKETS 64u
#define TIME_BUSY UINT64_MAX
#define SECOND_NS UINT64_C(1000000000)
#define MAX_BATCH 1024u
#define SH 2u
#define CAP 128u
#define TOTAL 60000u
/* Exact extracted functions plus exact frame-pool header; reduced engine ABI. */
typedef struct {uint64_t receive_monotonic_ns,event_order_ns,sequence,directory_epoch,frame_offset;unsigned shard;uint8_t directory_bucket,frame_mem_ref;} PacketRecord;
typedef struct {NdrSlotLease lease;PacketRecord r;} Slot;
typedef struct {atomic_uint_fast64_t epoch;atomic_uint writers,readers,active;atomic_uint_fast64_t *bits,*summary;} TimeBucket;
#include "ndr_frame_pool.h"
typedef HfxFramePool FramePool;
typedef struct {Slot slots[CAP];TimeBucket wheel[SH][TIME_BUCKETS];atomic_uint_fast64_t *occupied[SH];atomic_uint_fast64_t pending[2][SH],fallback_active[SH],wheel_reuses,wheel_assignments,wheel_fallbacks,retire_errors,lease_pin_exhausted,lease_claim_denied,wheel_summary_reads,wheel_reads,bitmap_scans;unsigned bitmap_words,summary_words,cap;bool sort_by_capture;FramePool frame_pool;} Engine;
typedef struct {Engine *e;unsigned shard,track;} Worker;
#ifdef BASELINE
#include "wheel_baseline.h"
#include "sorter_baseline.h"
#else
#include "wheel_candidate.h"
#include "sorter_candidate.h"
#endif
static Engine e;
static atomic_uint seen[2][TOTAL],produced,finished,stop;
static atomic_uint_fast64_t words[SH][TIME_BUCKETS][CAP/64],summ[SH][TIME_BUCKETS][1],fallback[SH][CAP/64];
static void init(void){assert(hfx_fp_init(&e.frame_pool,512));for(unsigned i=0;i<CAP;i++)assert(ns_init(&e.slots[i].lease));e.cap=CAP;e.bitmap_words=CAP/64;e.summary_words=1;for(unsigned sh=0;sh<SH;sh++){e.occupied[sh]=fallback[sh];for(unsigned j=0;j<TIME_BUCKETS;j++){e.wheel[sh][j].bits=words[sh][j];e.wheel[sh][j].summary=summ[sh][j];}}}
static void *producer(void *arg){unsigned id=*(unsigned*)arg,cur=id;for(unsigned i=id;i<TOTAL;i+=2){unsigned ix;NdrSlotToken tok;for(;;){ix=cur++%CAP;if(ns_reserve(&e.slots[ix].lease,&tok)==NS_OK)break;sched_yield();}Slot *s=&e.slots[ix];unsigned sh=(i/3+tok.generation)%SH;uint64_t sec=1+(uint64_t)(i/128)*64+(i%3);if(i%7==0&&sec>64)sec-=64; uint64_t data[2]={i+1,~(uint64_t)(i+1)};uint64_t ref=hfx_fp_store(&e.frame_pool,data,sizeof data);assert(ref);s->r=(PacketRecord){sec*SECOND_NS,sec*SECOND_NS+i,i+1,0,ref,sh,0,1};publish_slot(&e,s,ix,tok);atomic_fetch_add(&produced,1);}return NULL;}
static void *reader(void *arg){Worker *w=arg;NdrSortKey keys[2*MAX_BATCH];while(!atomic_load(&stop)){unsigned n=choose_wheel(w,UINT64_MAX,true,keys);n+=choose_fallback(w,UINT64_MAX,true,keys+n);if(!n){sched_yield();continue;}qsort(keys,n,sizeof *keys,ndr_key_cmp);for(unsigned j=0;j<n;j++){NdrSortKey k=keys[j];Slot *s=&e.slots[k.index];const PacketRecord *p=&s->r;assert(p->sequence==k.sequence&&p->event_order_ns==k.event_ns&&p->shard==w->shard&&p->sequence>0&&p->sequence<=TOTAL);assert(atomic_fetch_add(&seen[w->track][p->sequence-1],1)==0);uint64_t token=p->frame_offset,seq=p->sequence,got[2];hfx_fp_active=&e.frame_pool;assert(hfx_ref_hold(HFX_FP_VFD,token));assert(hfx_ref_pread(HFX_FP_VFD,got,sizeof got,(off_t)token)==sizeof got);assert(got[0]==seq&&got[1]==~seq);NdrSlotResult r=ns_complete(&s->lease,k.token,w->track);assert(r==NS_OK||r==NS_FINALIZE);if(r==NS_FINALIZE)retire_slot(&e,s,k.index,k.token);assert(hfx_ref_pread(HFX_FP_VFD,got,sizeof got,(off_t)token)==sizeof got);assert(got[0]==seq&&got[1]==~seq);hfx_ref_drop(HFX_FP_VFD,token);atomic_fetch_sub(&e.pending[w->track][w->shard],1);atomic_fetch_add(&finished,1);}}return NULL;}
static void forced(void){uint8_t b;uint64_t ep;assert(wheel_enter(&e,0,SECOND_NS,&b,&ep));assert(b==1&&ep==1);assert(!wheel_enter(&e,0,65*SECOND_NS,&b,&ep));atomic_fetch_sub(&e.wheel[0][1].writers,1);atomic_fetch_add(&e.wheel[0][1].readers,1);assert(!wheel_enter(&e,0,65*SECOND_NS,&b,&ep));atomic_fetch_sub(&e.wheel[0][1].readers,1);assert(wheel_enter(&e,0,65*SECOND_NS,&b,&ep));assert(ep==65);atomic_fetch_sub(&e.wheel[0][1].writers,1);assert(!wheel_enter(&e,0,SECOND_NS,&b,&ep));puts("PASS forced epoch rollover, writer/reader exclusion, backward epoch rejection");}
int main(void){init();forced();pthread_t p[2],r[4];unsigned ids[]={0,1};Worker w[4];for(unsigned i=0;i<4;i++){w[i]=(Worker){&e,i%SH,i/SH};assert(!pthread_create(&r[i],NULL,reader,&w[i]));}for(unsigned i=0;i<2;i++)assert(!pthread_create(&p[i],NULL,producer,&ids[i]));for(unsigned i=0;i<2;i++)assert(!pthread_join(p[i],NULL));while(atomic_load(&finished)!=2*TOTAL)sched_yield();atomic_store(&stop,1);for(unsigned i=0;i<4;i++)assert(!pthread_join(r[i],NULL));assert(atomic_load(&produced)==TOTAL);assert(!atomic_load(&e.retire_errors));for(unsigned i=0;i<TOTAL;i++){assert(atomic_load(&seen[0][i])==1&&atomic_load(&seen[1][i])==1);}for(unsigned i=0;i<CAP;i++)assert(ns_phase(atomic_load(&e.slots[i].lease.word))==NS_FREE);for(unsigned sh=0;sh<SH;sh++){assert(!atomic_load(&e.fallback_active[sh]));for(unsigned i=0;i<CAP/64;i++)assert(!atomic_load(&fallback[sh][i]));for(unsigned t=0;t<2;t++)assert(!atomic_load(&e.pending[t][sh]));for(unsigned b=0;b<TIME_BUCKETS;b++){TimeBucket *x=&e.wheel[sh][b];assert(!atomic_load(&x->active)&&!atomic_load(&x->writers)&&!atomic_load(&x->readers));for(unsigned j=0;j<CAP/64;j++)assert(!atomic_load(&x->bits[j]));/* Summary can have harmless stale positive bits. */}}
assert(atomic_load(&e.frame_pool.stored)==TOTAL&&atomic_load(&e.frame_pool.holds)==2*TOTAL&&atomic_load(&e.frame_pool.live_blocks)==0&&atomic_load(&e.frame_pool.free_count)==512&&atomic_load(&e.frame_pool.read_fail)==0&&atomic_load(&e.frame_pool.acquire_fail)==0);hfx_fp_destroy(&e.frame_pool);
printf("PASS actual frame pool + extracted wheel: %u records %u reads %u stored frames; wheel=%llu fallback=%llu reuses=%llu claim_denied=%llu\n",TOTAL,2*TOTAL,TOTAL,(unsigned long long)atomic_load(&e.wheel_assignments),(unsigned long long)atomic_load(&e.wheel_fallbacks),(unsigned long long)atomic_load(&e.wheel_reuses),(unsigned long long)atomic_load(&e.lease_claim_denied));return 0;}
