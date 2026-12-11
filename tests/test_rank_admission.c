#define _POSIX_C_SOURCE 200809L
#include "ndr_rank_admission.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#ifdef NATIVE_LEASE
#include "ndr_slot_lease.h"
#endif
#define W 64u
#define N 20000u
typedef struct {uint64_t rank,value; atomic_uint done;
#ifdef NATIVE_LEASE
 NdrSlotLease lease; NdrSlotToken token;
#endif
} Record;
typedef struct {XiRankGate g;XiRankCell cells[W];Record rec[W];unsigned producers,mode;_Atomic uint64_t waits,produced,retired,visits[2];atomic_bool blocked;} Run;
typedef struct {Run*r;unsigned lane;} Arg;
static uint64_t value(uint64_t r){return r*UINT64_C(11400714819323198485);}
static void *producer(void*v){Arg*a=v;Run*r=a->r;
 for(uint64_t n=a->lane+1;n<=r->g.count;n+=r->producers){
  XiRankResult s;
  while((s=xi_rank_claim(&r->g,n))==XI_RANK_WAIT){atomic_fetch_add(&r->waits,1);atomic_store(&r->blocked,true);sched_yield();}
  if(s==XI_RANK_STOP)break;
  assert(s==XI_RANK_OK);Record*p=&r->rec[(n-1)&(W-1)];
#ifdef NATIVE_LEASE
  assert(ns_reserve(&p->lease,&p->token)==NS_OK);
#endif
  p->rank=n;p->value=value(n);atomic_store(&p->done,0);
  if(r->mode==1&&n==1){while(!atomic_load(&r->blocked))sched_yield();
#ifdef NATIVE_LEASE
   assert(ns_cancel(&p->lease,p->token)==NS_OK);
#endif
   xi_rank_abort(&r->g);break;}
  if(n%31==1)sched_yield();
#ifdef NATIVE_LEASE
  assert(ns_publish(&p->lease,p->token)==NS_OK);
#endif
  atomic_fetch_add(&r->produced,1);assert(xi_rank_publish(&r->g,n));
 }return NULL;}
static void finish(Run*r,uint64_t n,unsigned t){Record*p=&r->rec[(n-1)&(W-1)];
#ifdef NATIVE_LEASE
 NdrSlotToken token=p->token;assert(ns_claim(&p->lease,token,t)==NS_OK);
#endif
 assert(p->rank==n&&p->value==value(n));
 unsigned bit=1u<<t;unsigned old=atomic_fetch_or(&p->done,bit);assert(!(old&bit));
#ifdef NATIVE_LEASE
 NdrSlotResult result=ns_complete(&p->lease,token,t);assert(result==NS_OK||result==NS_FINALIZE);
 bool final=result==NS_FINALIZE;if(final)assert(ns_recycle(&p->lease,token)==NS_OK);
#else
 bool final=(old|bit)==3;
#endif
 atomic_fetch_add(&r->visits[t],1);if(final){atomic_fetch_add(&r->retired,1);assert(xi_rank_retire(&r->g,n));}}
static void *consumer(void*v){Arg*a=v;Run*r=a->r;
 if(r->mode){while(!atomic_load(&r->g.aborted))sched_yield();return NULL;}
 for(uint64_t n=1;n<=r->g.count;n++){while(xi_rank_advance(&r->g,false)<n)sched_yield();finish(r,n,a->lane);}return NULL;}
static void run(unsigned producers,unsigned mode){Run*r=calloc(1,sizeof *r);assert(r);r->producers=producers;r->mode=mode;assert(xi_rank_init(&r->g,r->cells,W,N));
 atomic_init(&r->waits,0);atomic_init(&r->produced,0);atomic_init(&r->retired,0);atomic_init(&r->blocked,false);
 for(unsigned i=0;i<2;i++)atomic_init(&r->visits[i],0);
 for(unsigned i=0;i<W;i++){atomic_init(&r->rec[i].done,0);
#ifdef NATIVE_LEASE
 assert(ns_init(&r->rec[i].lease));
#endif
 }
 pthread_t p[8],c[2];Arg pa[8],ca[2];for(unsigned i=0;i<2;i++){ca[i]=(Arg){r,i};assert(!pthread_create(&c[i],NULL,consumer,&ca[i]));}
 for(unsigned i=0;i<producers;i++){pa[i]=(Arg){r,i};assert(!pthread_create(&p[i],NULL,producer,&pa[i]));}
 if(mode==2){while(!atomic_load(&r->blocked))sched_yield();xi_rank_abort(&r->g);}
 for(unsigned i=0;i<producers;i++)assert(!pthread_join(p[i],NULL));
 for(unsigned i=0;i<2;i++)assert(!pthread_join(c[i],NULL));
 uint64_t cleanup=0;
 if(mode){assert(!xi_rank_complete(&r->g));assert(xi_rank_claim(&r->g,W+1)==XI_RANK_STOP);
  /* Cold abort: owners joined. Reclaim every published record, even those
   * beyond a missing rank. No analysis output or frontier advancement. */
  for(unsigned i=0;i<W;i++){XiRankCell*x=&r->cells[i];uint64_t n=atomic_load(&x->ready);if(n){Record*z=&r->rec[i];assert(z->rank==n&&z->value==value(n));
#ifdef NATIVE_LEASE
    assert(ns_claim(&z->lease,z->token,0)==NS_OK&&ns_complete(&z->lease,z->token,0)==NS_OK);assert(ns_claim(&z->lease,z->token,1)==NS_OK&&ns_complete(&z->lease,z->token,1)==NS_FINALIZE);assert(ns_recycle(&z->lease,z->token)==NS_OK);
#endif
    cleanup++;}}
  assert(cleanup==atomic_load(&r->produced));assert(!atomic_load(&r->visits[0])&&!atomic_load(&r->visits[1]));
 }else{assert(xi_rank_complete(&r->g));assert(atomic_load(&r->produced)==N&&atomic_load(&r->retired)==N);for(unsigned t=0;t<2;t++)assert(atomic_load(&r->visits[t])==N);}
#ifdef NATIVE_LEASE
 for(unsigned i=0;i<W;i++)assert(ns_phase(atomic_load(&r->rec[i].lease.word))==NS_FREE);
#endif
 printf("producers=%u mode=%u published=%llu retired=%llu cleanup=%llu waits=%llu frontier=%llu\n",producers,mode,(unsigned long long)atomic_load(&r->produced),(unsigned long long)atomic_load(&r->retired),(unsigned long long)cleanup,(unsigned long long)atomic_load(&r->waits),(unsigned long long)atomic_load(&r->g.published));free(r);}
int main(void){XiRankGate g;XiRankCell c[4];assert(!xi_rank_init(&g,c,3,8));assert(xi_rank_init(&g,c,4,8));assert(xi_rank_claim(&g,0)==XI_RANK_INVALID);assert(xi_rank_claim(&g,5)==XI_RANK_WAIT);assert(xi_rank_claim(&g,2)==XI_RANK_OK);assert(xi_rank_claim(&g,2)==XI_RANK_INVALID);assert(xi_rank_publish(&g,2)&&!xi_rank_publish(&g,2));assert(atomic_load(&g.published)==0&&!xi_rank_retire(&g,2));assert(xi_rank_claim(&g,1)==XI_RANK_OK&&xi_rank_publish(&g,1)&&atomic_load(&g.published)==2);assert(xi_rank_retire(&g,2)&&atomic_load(&g.reclaimed)==0);assert(xi_rank_retire(&g,1)&&atomic_load(&g.reclaimed)==2&&!xi_rank_retire(&g,1));assert(xi_rank_claim(&g,5)==XI_RANK_OK);assert(!xi_rank_publish(&g,1));
 run(1,0);run(4,0);run(8,0);run(4,1);run(4,2);run(4,0);puts("PASS rank holes, stale ownership, pressure cancellation, cooperative producer failure, fresh restart");return 0;}
