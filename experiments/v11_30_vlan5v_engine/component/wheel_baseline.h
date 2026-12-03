static bool wheel_enter(Engine *e,unsigned shard,uint64_t mono,uint8_t *out_idx,uint64_t *out_epoch){
    uint64_t sec=mono/SECOND_NS;
    if(sec==0 || sec==TIME_BUSY)return false;
    unsigned ix=(unsigned)(sec%TIME_BUCKETS);
    TimeBucket *b=&e->wheel[shard][ix];
    uint64_t old=atomic_load_explicit(&b->epoch,memory_order_acquire);
    if(old!=sec){
        if(old==0){
            uint64_t expected=0;
            if(!atomic_compare_exchange_strong_explicit(&b->epoch,&expected,sec,memory_order_acq_rel,memory_order_acquire) && expected!=sec)
                return false;
        }else{
            /* Never roll the epoch backward on delayed or stale writers. */
            if(old==TIME_BUSY || old>sec || atomic_load(&b->active) || atomic_load(&b->writers) || atomic_load(&b->readers))return false;
            uint64_t expected=old;
            if(!atomic_compare_exchange_strong_explicit(&b->epoch,&expected,TIME_BUSY,memory_order_acq_rel,memory_order_acquire))return false;
            if(atomic_load(&b->active) || atomic_load(&b->writers) || atomic_load(&b->readers)){
                atomic_store_explicit(&b->epoch,old,memory_order_release);
                return false;
            }
            for(uint32_t w=0;w<e->bitmap_words;w++)atomic_store_explicit(&b->bits[w],0,memory_order_relaxed);
            for(uint32_t w=0;w<e->summary_words;w++)atomic_store_explicit(&b->summary[w],0,memory_order_relaxed);
            atomic_fetch_add_explicit(&e->wheel_reuses,1,memory_order_relaxed);
            atomic_store_explicit(&b->epoch,sec,memory_order_release);
        }
    }
    atomic_fetch_add_explicit(&b->writers,1,memory_order_acq_rel);
    if(atomic_load_explicit(&b->epoch,memory_order_acquire)!=sec){
        atomic_fetch_sub_explicit(&b->writers,1,memory_order_acq_rel);
        return false;
    }
    *out_idx=(uint8_t)ix;*out_epoch=sec;
    return true;
}
static void publish_slot(Engine *e,Slot *s,unsigned index,NdrSlotToken token){
    PacketRecord *p=&s->r;
    unsigned shard=p->shard;
    atomic_fetch_add_explicit(&e->pending[0][shard],1,memory_order_relaxed);
    atomic_fetch_add_explicit(&e->pending[1][shard],1,memory_order_relaxed);
    uint8_t bucket=TIME_BUCKETS;uint64_t epoch=0;
    /* Historical capture-clock diagnostics retain the legacy bitmap, since
     * capture timestamps need not correlate with local receive-time buckets. */
    bool indexed=!e->sort_by_capture && wheel_enter(e,shard,p->receive_monotonic_ns,&bucket,&epoch);
    p->directory_bucket=bucket;p->directory_epoch=epoch;
    if(indexed){
        TimeBucket *b=&e->wheel[shard][bucket];
        atomic_fetch_add_explicit(&b->active,1,memory_order_acq_rel);
        atomic_fetch_or_explicit(&b->bits[index>>6],UINT64_C(1)<<(index&63u),memory_order_release);
        atomic_fetch_or_explicit(&b->summary[(index>>6)>>6],UINT64_C(1)<<((index>>6)&63u),memory_order_release);
        /* Store CAP_LIVE after complete directory publication. */
        if(ns_publish(&s->lease,token)!=NS_OK){fprintf(stderr,"slot publish ownership violation\n");abort();}
        atomic_fetch_sub_explicit(&b->writers,1,memory_order_acq_rel);
        atomic_fetch_add_explicit(&e->wheel_assignments,1,memory_order_relaxed);
    }else{
        atomic_fetch_add_explicit(&e->fallback_active[shard],1,memory_order_relaxed);
        atomic_fetch_or_explicit(&e->occupied[shard][index>>6],UINT64_C(1)<<(index&63u),memory_order_release);
        if(ns_publish(&s->lease,token)!=NS_OK){fprintf(stderr,"slot publish ownership violation\n");abort();}
        if(!e->sort_by_capture)atomic_fetch_add_explicit(&e->wheel_fallbacks,1,memory_order_relaxed);
    }
}
static void retire_slot(Engine *e,Slot *s,uint32_t index,NdrSlotToken token){
    const unsigned shard=s->r.shard;
    if(s->r.directory_bucket<TIME_BUCKETS){
        TimeBucket *b=&e->wheel[shard][s->r.directory_bucket];
        uint32_t word=index>>6;
        uint64_t bit=UINT64_C(1)<<(index&63u);
        uint64_t old=atomic_fetch_and_explicit(&b->bits[word],~bit,memory_order_acq_rel);
        if((old&~bit)==0){
            uint32_t summary_word=word>>6;
            uint64_t summary_bit=UINT64_C(1)<<(word&63u);
            atomic_fetch_and_explicit(&b->summary[summary_word],~summary_bit,memory_order_acq_rel);
            /* Repair publisher/finalizer races. A publisher writes its data
             * bit before its summary bit and before CAP_LIVE. */
            if(atomic_load_explicit(&b->bits[word],memory_order_acquire))
                atomic_fetch_or_explicit(&b->summary[summary_word],summary_bit,memory_order_release);
        }
        atomic_fetch_sub_explicit(&b->active,1,memory_order_acq_rel);
    }else{
        atomic_fetch_and_explicit(&e->occupied[shard][index>>6],~(UINT64_C(1)<<(index&63u)),memory_order_acq_rel);
        atomic_fetch_sub_explicit(&e->fallback_active[shard],1,memory_order_acq_rel);
    }
    if(s->r.frame_mem_ref&&!hfx_fp_drop(&e->frame_pool,s->r.frame_offset))atomic_fetch_add(&e->retire_errors,1);
    if(ns_recycle(&s->lease,token)!=NS_OK)atomic_fetch_add(&e->retire_errors,1);
}
