#define main fixture_main
#include "test.c"
#undef main
#include <pthread.h>
#include <stdatomic.h>
#include <sched.h>
#define N 32u
#define ITER 100000u
#define CAP_FREE 0u
#define CAP_WRITING 1u
#define CAP_LIVE 2u
#define CAP_RETIRING 3u
#define TRACKS 2u
typedef struct {atomic_uint state;atomic_uint track_claim[TRACKS];atomic_uint completed_tracks;PacketRecord r;} Slot;
static Slot slots[N];static atomic_uint_fast64_t watermark;static atomic_uint finished;
static void max_atomic(atomic_uint_fast64_t *a,uint64_t v){uint_fast64_t old=atomic_load(a);while(old<v&&!atomic_compare_exchange_weak(a,&old,v)){} }
static void *producer(void *arg){(void)arg;uint8_t f[256];for(unsigned i=0;i<ITER;i++){
    Slot *s=&slots[i%N];unsigned expected=CAP_FREE;while(!atomic_compare_exchange_weak_explicit(&s->state,&expected,CAP_WRITING,memory_order_acq_rel,memory_order_relaxed)){expected=CAP_FREE;sched_yield();}
    PacketRecord *p=&s->r;memset(p,0,sizeof *p);p->sequence=i+1;p->event_order_ns=i+1;
    size_t n=make(f,1,i%5,4,6,0,0);assert(direct_decode(f,n,1,p,NULL));assert(p->vlan.count==i%5);p->wire_bytes=(uint32_t)n;
    atomic_store_explicit(&s->track_claim[0],0,memory_order_relaxed);atomic_store_explicit(&s->track_claim[1],0,memory_order_relaxed);atomic_store_explicit(&s->completed_tracks,0,memory_order_relaxed);
    const uint64_t event=p->event_order_ns;atomic_store_explicit(&s->state,CAP_LIVE,memory_order_release);if(!(i%128))sched_yield();max_atomic(&watermark,event);
}return NULL;}
static void *reader(void *arg){unsigned track=*(unsigned*)arg;for(unsigned i=0;i<ITER;i++){
    Slot *s=&slots[i%N];while(atomic_load_explicit(&s->state,memory_order_acquire)!=CAP_LIVE||atomic_load_explicit(&s->track_claim[track],memory_order_acquire)!=0)sched_yield();
    const PacketRecord *p=&s->r;assert(p->sequence==i+1&&p->event_order_ns==i+1&&p->vlan.count==i%5&&p->protocol==6&&p->sport==1234&&p->dport==443);
    atomic_store_explicit(&s->track_claim[track],2,memory_order_release);unsigned previous=atomic_fetch_add_explicit(&s->completed_tracks,1,memory_order_acq_rel);assert(previous<2);
    if(previous==1){unsigned expected=CAP_LIVE;assert(atomic_compare_exchange_strong_explicit(&s->state,&expected,CAP_RETIRING,memory_order_acq_rel,memory_order_acquire));atomic_store_explicit(&s->state,CAP_FREE,memory_order_release);}
}atomic_fetch_add(&finished,1);return NULL;}
int main(void){pthread_t p,r[2];unsigned id[2]={0,1};assert(!pthread_create(&p,NULL,producer,NULL));for(unsigned i=0;i<2;i++)assert(!pthread_create(&r[i],NULL,reader,&id[i]));assert(!pthread_join(p,NULL));for(unsigned i=0;i<2;i++)assert(!pthread_join(r[i],NULL));assert(atomic_load(&finished)==2&&atomic_load(&watermark)==ITER);for(unsigned i=0;i<N;i++)assert(atomic_load(&slots[i].state)==CAP_FREE);printf("PASS modeled publication: %u records, %u track reads, %u slots recycled, watermark=%llu\n",ITER,ITER*2,N,(unsigned long long)atomic_load(&watermark));return 0;}
