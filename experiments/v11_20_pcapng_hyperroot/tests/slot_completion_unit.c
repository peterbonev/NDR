/* V11.19: two-analysis-track completion must never strand a slot.
 * Actual C11 sorter/analyzer retirement function, no network sockets.
 */
#define main ndr_program_entry_not_called
#include "../src/ndr_live_pools.c"
#undef main
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
typedef struct {Engine *e;Slot *slot;pthread_barrier_t begin,end;unsigned rounds;} Job;
static void *complete0(void *arg){
    Job *j=(Job*)arg;
    for(unsigned i=0;i<j->rounds;i++){
        pthread_barrier_wait(&j->begin);
        complete_slot(j->e,j->slot,0,0);
        pthread_barrier_wait(&j->end);
    }
    return NULL;
}
static void *complete1(void *arg){
    Job *j=(Job*)arg;
    for(unsigned i=0;i<j->rounds;i++){
        pthread_barrier_wait(&j->begin);
        complete_slot(j->e,j->slot,0,1);
        pthread_barrier_wait(&j->end);
    }
    return NULL;
}
int main(void){
    Engine *e=calloc(1,sizeof *e);assert(e);
    e->cap=1024u;e->n_shards=1u;e->bitmap_words=16;
    e->occupied[0]=calloc(16,sizeof *e->occupied[0]);
    e->slots=calloc(e->cap,sizeof *e->slots);
    assert(e->slots && e->occupied[0]);
    assert(hfx_fp_init(&e->frame_pool,1));
    Slot *s=&e->slots[0];
    Job job={.e=e,.slot=s,.rounds=5000};
    assert(!pthread_barrier_init(&job.begin,NULL,3));
    assert(!pthread_barrier_init(&job.end,NULL,3));
    pthread_t a,b;assert(!pthread_create(&a,NULL,complete0,&job));
    assert(!pthread_create(&b,NULL,complete1,&job));
    unsigned char frame[60]={1};
    for(unsigned round=0;round<job.rounds;round++){
        uint64_t token=hfx_fp_store(&e->frame_pool,frame,60);assert(token);
        s->r.frame_mem_ref=1;s->r.frame_offset=token;
        s->r.directory_bucket=TIME_BUCKETS;s->r.shard=0;
        atomic_store(&s->state,CAP_LIVE);
        atomic_store(&s->track_claim[0],1);atomic_store(&s->track_claim[1],1);
        atomic_store(&s->completed_tracks,0);
        atomic_store(&e->fallback_active[0],1);
        atomic_store(&e->occupied[0][0],1);
        pthread_barrier_wait(&job.begin);
        pthread_barrier_wait(&job.end);
        assert(atomic_load(&s->state)==CAP_FREE);
        assert(atomic_load(&s->completed_tracks)==2);
        assert(atomic_load(&e->fallback_active[0])==0);
        assert(atomic_load(&e->occupied[0][0])==0);
        assert(atomic_load(&e->frame_pool.live_blocks)==0);
        assert(atomic_load(&e->frame_pool.free_count)==1);
        assert(atomic_load(&e->retire_errors)==0);
        assert(!hfx_fp_hold(&e->frame_pool,token));
    }
    pthread_join(a,NULL);pthread_join(b,NULL);
    pthread_barrier_destroy(&job.begin);pthread_barrier_destroy(&job.end);
    hfx_fp_destroy(&e->frame_pool);
    free(e->occupied[0]);free(e->slots);free(e);
    puts("slot_completion_unit PASS (5000 simultaneous retirements)");return 0;
}
