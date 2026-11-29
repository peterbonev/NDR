/* Standalone C11 audit of the actual wheel implementation, without opening
 * any network socket and without replaying packets. */
#define main ndr_program_entry_not_called
#include "../src/ndr_live_pools.c"
#undef main
#include <assert.h>
static Engine *new_engine(void){
    Engine *e=calloc(1,sizeof *e);
    assert(e);
    e->cap=1024u;e->bitmap_words=16u;e->summary_words=1u;e->n_shards=1u;
    for(unsigned b=0;b<TIME_BUCKETS;b++){
        e->wheel[0][b].bits=calloc(e->bitmap_words,sizeof(atomic_uint_fast64_t));
        e->wheel[0][b].summary=calloc(e->summary_words,sizeof(atomic_uint_fast64_t));
        assert(e->wheel[0][b].bits && e->wheel[0][b].summary);
    }
    return e;
}
int main(void){
    Engine *e=new_engine();
    uint8_t idx=0;uint64_t epoch=0;
    assert(wheel_enter(e,0,SECOND_NS*100u,&idx,&epoch));
    assert(idx==100u%TIME_BUCKETS && epoch==100u);
    TimeBucket *b=&e->wheel[0][idx];
    atomic_store(&b->bits[0],UINT64_C(0xff));
    atomic_store(&b->summary[0],UINT64_C(1));
    atomic_fetch_add(&b->active,1);
    atomic_fetch_sub(&b->writers,1);
    assert(!wheel_enter(e,0,SECOND_NS*164u,&idx,&epoch)); /* no ABA overwrite */
    atomic_fetch_sub(&b->active,1);
    atomic_fetch_add(&b->readers,1);
    assert(!wheel_enter(e,0,SECOND_NS*164u,&idx,&epoch)); /* existing sorter */
    atomic_fetch_sub(&b->readers,1);
    assert(wheel_enter(e,0,SECOND_NS*164u,&idx,&epoch));
    assert(epoch==164u);
    assert(atomic_load(&b->bits[0])==0);
    assert(atomic_load(&b->summary[0])==0);
    assert(atomic_load(&e->wheel_reuses)==1);
    assert(!wheel_enter(e,0,SECOND_NS*228u,&idx,&epoch)); /* old writer holds */
    uint8_t idx2=0;uint64_t ep2=0;
    assert(wheel_enter(e,0,SECOND_NS*164u,&idx2,&ep2));
    assert(idx2==idx && ep2==164u);
    atomic_fetch_sub(&b->writers,2);
    assert(wheel_enter(e,0,SECOND_NS*228u,&idx,&epoch));
    assert(epoch==228u);
    atomic_fetch_sub(&b->writers,1);
    /* stale-second publication is rejected, never silently inserted under
     * the newer epoch. The production caller uses fallback when false. */
    assert(!wheel_enter(e,0,SECOND_NS*164u,&idx,&epoch));
    assert(atomic_load(&e->wheel_reuses)==2);
    /* Forced 64-second collision falls back to the legacy bitmap, while the
     * original bucket still yields its packet for chronological analysis. */
    Engine *f=new_engine();
    f->occupied[0]=calloc(f->bitmap_words,sizeof(atomic_uint_fast64_t));
    f->slots=calloc(f->cap,sizeof *f->slots);
    assert(f->occupied[0] && f->slots);
    Slot *s0=&f->slots[0],*s1=&f->slots[1];
    atomic_store(&s0->state,CAP_WRITING);
    s0->r.shard=0;s0->r.receive_monotonic_ns=SECOND_NS*100u;
    s0->r.event_order_ns=s0->r.receive_monotonic_ns;s0->r.sequence=1;
    publish_slot(f,s0,0);
    atomic_store(&s1->state,CAP_WRITING);
    s1->r.shard=0;s1->r.receive_monotonic_ns=SECOND_NS*164u;
    s1->r.event_order_ns=s1->r.receive_monotonic_ns;s1->r.sequence=2;
    publish_slot(f,s1,1);
    assert(atomic_load(&f->wheel_assignments)==1);
    assert(atomic_load(&f->wheel_fallbacks)==1);
    Worker w={.e=f,.track=0,.shard=0};uint32_t eligible[MAX_BATCH];
    assert(choose_wheel(&w,UINT64_MAX,true,eligible)==1 && eligible[0]==0);
    assert(choose_fallback(&w,UINT64_MAX,true,eligible)==1 && eligible[0]==1);
    puts("TIMEWHEEL_ATOMIC_RECYCLING_PASS");
    return 0;
}
