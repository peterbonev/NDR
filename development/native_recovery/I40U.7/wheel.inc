static bool wheel_enter(Engine *e,unsigned shard,uint64_t mono,uint8_t *out_idx,uint64_t *out_epoch){
    uint64_t sec=mono/SECOND_NS;
    if(sec==0 || sec==TIME_BUSY)return false;
    unsigned ix=(unsigned)(sec%TIME_BUCKETS);
    TimeBucket *b=hfx_sort_bucket(&e->sort[shard],ix);
    uint64_t old=atomic_load_explicit(&b->epoch,memory_order_seq_cst);
    if(old!=sec){
        if(old==0){
            uint64_t expected=0;
            if(!atomic_compare_exchange_strong_explicit(&b->epoch,&expected,sec,memory_order_seq_cst,memory_order_seq_cst) && expected!=sec)
                return false;
        }else{
            /* Never roll the epoch backward on delayed or stale writers. */
            if(old==TIME_BUSY || old>sec || atomic_load(&b->active) || atomic_load(&b->writers) || atomic_load(&b->readers))return false;
            uint64_t expected=old;
            if(!atomic_compare_exchange_strong_explicit(&b->epoch,&expected,TIME_BUSY,memory_order_seq_cst,memory_order_seq_cst))return false;
            if(atomic_load(&b->writers) || atomic_load(&b->readers) || atomic_load(&b->active)){
                atomic_store_explicit(&b->epoch,old,memory_order_seq_cst);
                return false;
            }
            for(uint32_t w=0;w<e->bitmap_words;w++)atomic_store_explicit(&hfx_sort_bits(&e->sort[shard],ix)[w],0,memory_order_relaxed);
            for(uint32_t w=0;w<e->summary_words;w++)atomic_store_explicit(&hfx_sort_summary(&e->sort[shard],ix)[w],0,memory_order_relaxed);
            atomic_fetch_add_explicit(&e->wheel_reuses,1,memory_order_relaxed);
            atomic_store_explicit(&b->epoch,sec,memory_order_seq_cst);
        }
    }
    atomic_fetch_add_explicit(&b->writers,1,memory_order_seq_cst);
    if(atomic_load_explicit(&b->epoch,memory_order_seq_cst)!=sec){
        atomic_fetch_sub_explicit(&b->writers,1,memory_order_seq_cst);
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
        TimeBucket *b=hfx_sort_bucket(&e->sort[shard],bucket);
        atomic_fetch_add_explicit(&b->active,1,memory_order_seq_cst);
        atomic_fetch_or_explicit(&hfx_sort_bits(&e->sort[shard],bucket)[index>>6],UINT64_C(1)<<(index&63u),memory_order_release);
        atomic_fetch_or_explicit(&hfx_sort_summary(&e->sort[shard],bucket)[(index>>6)>>6],UINT64_C(1)<<((index>>6)&63u),memory_order_release);
        /* Store CAP_LIVE after complete directory publication. */
        if(ns_publish(&s->lease,token)!=NS_OK){fprintf(stderr,"slot publish ownership violation\n");abort();}
        atomic_fetch_sub_explicit(&b->writers,1,memory_order_seq_cst);
        atomic_fetch_add_explicit(&e->wheel_assignments,1,memory_order_relaxed);
    }else{
        atomic_fetch_add_explicit(&e->fallback_active[shard],1,memory_order_relaxed);
        atomic_fetch_or_explicit(&hfx_sort_fallback(&e->sort[shard])[index>>6],UINT64_C(1)<<(index&63u),memory_order_release);
        if(ns_publish(&s->lease,token)!=NS_OK){fprintf(stderr,"slot publish ownership violation\n");abort();}
        if(!e->sort_by_capture)atomic_fetch_add_explicit(&e->wheel_fallbacks,1,memory_order_relaxed);
    }
}
static void retire_slot(Engine *e,Slot *s,uint32_t index,NdrSlotToken token){
    const unsigned shard=s->r.shard;
    if(s->r.directory_bucket<TIME_BUCKETS){
        TimeBucket *b=hfx_sort_bucket(&e->sort[shard],s->r.directory_bucket);
        uint32_t word=index>>6;
        uint64_t bit=UINT64_C(1)<<(index&63u);
        uint64_t old=atomic_fetch_and_explicit(&hfx_sort_bits(&e->sort[shard],s->r.directory_bucket)[word],~bit,memory_order_acq_rel);
        if((old&~bit)==0){
            uint32_t summary_word=word>>6;
            uint64_t summary_bit=UINT64_C(1)<<(word&63u);
            atomic_fetch_and_explicit(&hfx_sort_summary(&e->sort[shard],s->r.directory_bucket)[summary_word],~summary_bit,memory_order_acq_rel);
            /* Repair publisher/finalizer races. A publisher writes its data
             * bit before its summary bit and before CAP_LIVE. */
            if(atomic_load_explicit(&hfx_sort_bits(&e->sort[shard],s->r.directory_bucket)[word],memory_order_acquire))
                atomic_fetch_or_explicit(&hfx_sort_summary(&e->sort[shard],s->r.directory_bucket)[summary_word],summary_bit,memory_order_release);
        }
        atomic_fetch_sub_explicit(&b->active,1,memory_order_seq_cst);
    }else{
        atomic_fetch_and_explicit(&hfx_sort_fallback(&e->sort[shard])[index>>6],~(UINT64_C(1)<<(index&63u)),memory_order_acq_rel);
        atomic_fetch_sub_explicit(&e->fallback_active[shard],1,memory_order_acq_rel);
    }
    if(s->r.frame_mem_ref&&!hfx_fp_drop(&e->frame_pool,s->r.frame_offset))atomic_fetch_add(&e->retire_errors,1);
    if(ns_recycle(&s->lease,token)!=NS_OK)atomic_fetch_add(&e->retire_errors,1);
}
static bool sort_candidate(Engine *e,uint32_t ix,unsigned track,unsigned shard,uint64_t end,
                           uint8_t bucket,uint64_t epoch,NdrSortKey *key){
    Slot *s=&hfx_packet_slots(&e->packet)[ix];NdrSlotToken token;
    NdrSlotResult r=ns_pin(&s->lease,&token);
    if(r!=NS_OK){
        if(r==NS_EXHAUSTED)atomic_fetch_add_explicit(&e->lease_pin_exhausted,1,memory_order_relaxed);
        return false;
    }
    const PacketRecord *p=&s->r;
    uint64_t w=atomic_load_explicit(&s->lease.word,memory_order_acquire);
    bool eligible=ns_track(w,track)==0 && p->shard==shard && p->directory_bucket==bucket &&
        p->directory_epoch==epoch && p->event_order_ns<=end;
    if(eligible)*key=(NdrSortKey){p->event_order_ns,p->sequence,token,ix};
    r=ns_unpin(&s->lease,token);
    if(r==NS_FINALIZE)retire_slot(e,s,ix,token);
    else if(r!=NS_OK){atomic_fetch_add(&e->retire_errors,1);return false;}
    return eligible;
}
static unsigned claim_keys(Engine *e,unsigned track,unsigned shard,uint8_t bucket,uint64_t epoch,
                           NdrSortKey *keys,unsigned count){
    unsigned accepted=0;
    for(unsigned j=0;j<count;j++){
        NdrSortKey k=keys[j];Slot *s=&hfx_packet_slots(&e->packet)[k.index];
        if(ns_claim(&s->lease,k.token,track)!=NS_OK){
            atomic_fetch_add_explicit(&e->lease_claim_denied,1,memory_order_relaxed);continue;
        }
        /* The exact-generation claim protects the record. Check the directory
         * identity and copied ordering keys before handing it to analysis. */
        const PacketRecord *p=&s->r;
        if(p->shard==shard&&p->directory_bucket==bucket&&p->directory_epoch==epoch&&
           p->event_order_ns==k.event_ns&&p->sequence==k.sequence){
            keys[accepted++]=k;
        }else{
            atomic_fetch_add(&e->retire_errors,1);
            if(ns_unclaim(&s->lease,k.token,track)!=NS_OK){fprintf(stderr,"claim rollback violation\n");abort();}
        }
    }
    return accepted;
}
/* Scan at most one eligible SECOND bucket per batch. For each bucket, choose
 * the 1,024 earliest packets across all occupied words, not the first 1,024
 * arbitrary slot indices. This preserves intra-bucket chronological batches.
 */
static unsigned choose_wheel(Worker *w,uint64_t end,bool done,NdrSortKey *eligible){
    Engine *e=w->e;unsigned count=0;
    TimeOrder order[TIME_BUCKETS];unsigned n=0;
    for(unsigned i=0;i<TIME_BUCKETS;i++){
        TimeBucket *b=hfx_sort_bucket(&e->sort[w->shard],i);
        if(!atomic_load_explicit(&b->active,memory_order_seq_cst))continue;
        uint64_t ep=atomic_load_explicit(&b->epoch,memory_order_seq_cst);
        if(ep==0||ep==TIME_BUSY||(!done && ep>end/SECOND_NS))continue;
        unsigned j=n++;
        while(j && order[j-1].epoch>ep){order[j]=order[j-1];j--;}
        order[j]=(TimeOrder){.epoch=ep,.index=i};
    }
    for(unsigned pos=0;pos<n;pos++){
        TimeBucket *b=hfx_sort_bucket(&e->sort[w->shard],order[pos].index);
        uint64_t ep=order[pos].epoch;
        atomic_fetch_add_explicit(&b->readers,1,memory_order_seq_cst);
        if(atomic_load_explicit(&b->epoch,memory_order_seq_cst)!=ep){
            atomic_fetch_sub_explicit(&b->readers,1,memory_order_seq_cst);continue;
        }
        for(uint32_t sw=0;sw<e->summary_words;sw++){
            uint64_t mask=atomic_load_explicit(&hfx_sort_summary(&e->sort[w->shard],order[pos].index)[sw],memory_order_acquire);
            atomic_fetch_add_explicit(&e->wheel_summary_reads,1,memory_order_relaxed);
            while(mask){
                unsigned bit=(unsigned)__builtin_ctzll(mask);mask&=mask-1u;
                uint32_t word=(sw<<6)+bit;
                if(word>=e->bitmap_words)continue;
                uint64_t bits=atomic_load_explicit(&hfx_sort_bits(&e->sort[w->shard],order[pos].index)[word],memory_order_acquire);
                atomic_fetch_add_explicit(&e->wheel_reads,1,memory_order_relaxed);
                while(bits){
                    unsigned sb=(unsigned)__builtin_ctzll(bits);bits&=bits-1u;
                    uint32_t ix=(word<<6)+sb;
                    if(ix>=e->cap)continue;
                    NdrSortKey key;
                    if(sort_candidate(e,ix,w->track,w->shard,done?UINT64_MAX:end,
                                      (uint8_t)order[pos].index,ep,&key))
                        ndr_key_offer(eligible,&count,MAX_BATCH,key);
                }
            }
        }
        /* Keep the bucket epoch stable while claiming the selected set. */
        unsigned accepted=claim_keys(e,w->track,w->shard,(uint8_t)order[pos].index,ep,eligible,count);
        atomic_fetch_sub_explicit(&b->readers,1,memory_order_seq_cst);
        if(accepted)return accepted;
        count=0;
    }
    return 0;
}
static unsigned choose_fallback(Worker *w,uint64_t end,bool done,NdrSortKey *eligible){
    Engine *e=w->e;if(!atomic_load_explicit(&e->fallback_active[w->shard],memory_order_acquire))return 0;
    unsigned count=0;
    for(uint32_t word=0;word<e->bitmap_words;word++){
        uint64_t bits=atomic_load_explicit(&hfx_sort_fallback(&e->sort[w->shard])[word],memory_order_acquire);
        atomic_fetch_add_explicit(&e->bitmap_scans,1,memory_order_relaxed);
        while(bits){
            unsigned bit=(unsigned)__builtin_ctzll(bits);bits&=bits-1u;
            uint32_t ix=(word<<6)+bit;
            if(ix>=e->cap)continue;
            NdrSortKey key;
            if(sort_candidate(e,ix,w->track,w->shard,done?UINT64_MAX:end,TIME_BUCKETS,0,&key))
                ndr_key_offer(eligible,&count,MAX_BATCH,key);
        }
    }
    return claim_keys(e,w->track,w->shard,TIME_BUCKETS,0,eligible,count);
}
