#include "ndr_sort_key.h"
#include <assert.h>
#include <stdio.h>
#include <pthread.h>
#include <sched.h>
#define N 32u
#define TOTAL 100000u
#define K 8u
#define SHARDS 2u
#define TRACKS 2u
#define DIRS 2u
typedef struct {uint64_t seq,gen,event;unsigned shard,dir;} Record;
typedef struct {NdrSlotLease lease;Record r;} Slot;
typedef struct {_Atomic unsigned state;unsigned n;NdrBatchRef refs[K];NdrSortKey keys[K];} Batch;
static Slot slots[N];static Batch batches[TRACKS][SHARDS];
static _Atomic uint64_t bits[SHARDS][DIRS];
static _Atomic unsigned done,finals,reads[TRACKS],denied,wrong,pins,batch_count,evictions;
static _Atomic unsigned seen[TRACKS][TOTAL];
static void finish(unsigned ix,NdrSlotToken tok,NdrSlotResult rc){
    assert(rc==NS_OK||rc==NS_FINALIZE);if(rc!=NS_FINALIZE)return;
    Slot *s=&slots[ix];assert(s->r.gen==tok.generation);
    uint64_t mask=UINT64_C(1)<<ix;uint64_t prev=atomic_fetch_and(&bits[s->r.shard][s->r.dir],~mask);assert(prev&mask);
    assert(ns_recycle(&s->lease,tok)==NS_OK);atomic_fetch_add(&finals,1);
}
static void *producer(void *arg){unsigned id=*(unsigned*)arg;unsigned cur=id;
    for(unsigned i=id;i<TOTAL;i+=2){unsigned ix;NdrSlotToken t;
        do {ix=cur++%N;if(ns_reserve(&slots[ix].lease,&t)==NS_OK)break;sched_yield();}while(1);
        Slot *s=&slots[ix];unsigned sh=(unsigned)((i^t.generation)%SHARDS),dir=(i/3)%DIRS;
        s->r=(Record){i,t.generation,i%47,sh,dir};atomic_fetch_or(&bits[sh][dir],UINT64_C(1)<<ix);
        assert(ns_publish(&s->lease,t)==NS_OK);
    }return NULL;
}
static void *sorter(void *arg){unsigned id=*(unsigned*)arg,tr=id/SHARDS,sh=id%SHARDS;Batch *b=&batches[tr][sh];
    while(!atomic_load(&done)||atomic_load(&finals)<TOTAL){
        if(atomic_load_explicit(&b->state,memory_order_acquire)){sched_yield();continue;}
        NdrSortKey heap[2*K];unsigned n=0;
        for(unsigned dir=0;dir<DIRS;dir++){
            uint64_t snap=atomic_load(&bits[sh][dir]);sched_yield();
            NdrSortKey tmp[K];unsigned m=0;
            while(snap){unsigned ix=(unsigned)__builtin_ctzll(snap);snap&=snap-1;Slot *s=&slots[ix];NdrSlotToken t;
                if(ns_pin(&s->lease,&t)!=NS_OK)continue;
                Record r=s->r;assert(r.gen==t.generation);atomic_fetch_add(&pins,1);
                uint64_t w=atomic_load(&s->lease.word);bool eligible=r.shard==sh&&r.dir==dir&&ns_track(w,tr)==0;
                if(r.shard!=sh||r.dir!=dir)atomic_fetch_add(&wrong,1);
                finish(ix,t,ns_unpin(&s->lease,t));
                if(eligible){if(m==K)atomic_fetch_add(&evictions,1);ndr_key_offer(tmp,&m,K,(NdrSortKey){r.event,r.seq,t,ix});}
            }
            for(unsigned j=0;j<m;j++){NdrSortKey k=tmp[j];Slot *s=&slots[k.index];sched_yield();
                if(ns_claim(&s->lease,k.token,tr)!=NS_OK){atomic_fetch_add(&denied,1);continue;}
                assert(s->r.gen==k.token.generation&&s->r.seq==k.sequence&&s->r.shard==sh&&s->r.dir==dir);heap[n++]=k;
            }
        }
        if(!n){sched_yield();continue;}qsort(heap,n,sizeof *heap,ndr_key_cmp);unsigned take=n>K?K:n;
        for(unsigned j=take;j<n;j++)assert(ns_unclaim(&slots[heap[j].index].lease,heap[j].token,tr)==NS_OK);
        b->n=take;for(unsigned j=0;j<take;j++){b->keys[j]=heap[j];b->refs[j]=ndr_key_ref(heap[j]);}
        atomic_fetch_add(&batch_count,1);atomic_store_explicit(&b->state,1,memory_order_release);
    }return NULL;
}
static void *analyzer(void *arg){unsigned id=*(unsigned*)arg,tr=id/SHARDS,sh=id%SHARDS;Batch *b=&batches[tr][sh];
    for(;;){if(!atomic_load_explicit(&b->state,memory_order_acquire)){
        if(atomic_load(&done)&&atomic_load(&finals)==TOTAL)break;
        sched_yield();continue;
    }
    for(unsigned j=0;j<b->n;j++){
        if(j)assert(ndr_key_cmp(&b->keys[j-1],&b->keys[j])<=0);
        NdrBatchRef ref=b->refs[j];Slot *s=&slots[ref.index];Record r=s->r;
        assert(r.gen==ref.token.generation&&r.seq==b->keys[j].sequence&&r.event==b->keys[j].event_ns&&r.shard==sh&&r.seq<TOTAL);
        assert(atomic_fetch_add(&seen[tr][r.seq],1)==0);atomic_fetch_add(&reads[tr],1);finish(ref.index,ref.token,ns_complete(&s->lease,ref.token,tr));
    }atomic_store_explicit(&b->state,0,memory_order_release);
    }return NULL;
}
int main(void){pthread_t p[2],s[4],a[4];unsigned ids[]={0,1,2,3};for(unsigned i=0;i<N;i++)assert(ns_init(&slots[i].lease));
    for(unsigned i=0;i<4;i++){assert(!pthread_create(&s[i],NULL,sorter,&ids[i]));assert(!pthread_create(&a[i],NULL,analyzer,&ids[i]));}
    for(unsigned i=0;i<2;i++)assert(!pthread_create(&p[i],NULL,producer,&ids[i]));
    for(unsigned i=0;i<2;i++)assert(!pthread_join(p[i],NULL));
    atomic_store(&done,1);
    for(unsigned i=0;i<4;i++){assert(!pthread_join(s[i],NULL));assert(!pthread_join(a[i],NULL));}
    assert(atomic_load(&finals)==TOTAL);for(unsigned t=0;t<TRACKS;t++){assert(atomic_load(&reads[t])==TOTAL);for(unsigned i=0;i<TOTAL;i++)assert(atomic_load(&seen[t][i])==1);}
    for(unsigned i=0;i<N;i++)assert(ns_phase(atomic_load(&slots[i].lease.word))==NS_FREE);
    for(unsigned sh=0;sh<SHARDS;sh++)for(unsigned d=0;d<DIRS;d++)assert(!atomic_load(&bits[sh][d]));
    printf("PASS modeled bitmap/heap/batch: %u records, %u reads, %u batches, %u pins, %u stale directory hits, %u denied claims, %u full heap offers\n",TOTAL,2*TOTAL,atomic_load(&batch_count),atomic_load(&pins),atomic_load(&wrong),atomic_load(&denied),atomic_load(&evictions));return 0;
}
