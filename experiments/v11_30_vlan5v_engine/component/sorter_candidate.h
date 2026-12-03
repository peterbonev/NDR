typedef struct {uint64_t epoch;unsigned index;} TimeOrder;
/* Pin before every record read, including cross-shard stale bitmap hits.
 * The heap retains only the immutable keys and a generation token. */
static bool sort_candidate(Engine *e,uint32_t ix,unsigned track,unsigned shard,uint64_t end,
                           uint8_t bucket,uint64_t epoch,NdrSortKey *key){
    Slot *s=&e->slots[ix];NdrSlotToken token;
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
        NdrSortKey k=keys[j];Slot *s=&e->slots[k.index];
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
        TimeBucket *b=&e->wheel[w->shard][i];
        if(!atomic_load_explicit(&b->active,memory_order_seq_cst))continue;
        uint64_t ep=atomic_load_explicit(&b->epoch,memory_order_seq_cst);
        if(ep==0||ep==TIME_BUSY||(!done && ep>end/SECOND_NS))continue;
        unsigned j=n++;
        while(j && order[j-1].epoch>ep){order[j]=order[j-1];j--;}
        order[j]=(TimeOrder){.epoch=ep,.index=i};
    }
    for(unsigned pos=0;pos<n;pos++){
        TimeBucket *b=&e->wheel[w->shard][order[pos].index];
        uint64_t ep=order[pos].epoch;
        atomic_fetch_add_explicit(&b->readers,1,memory_order_seq_cst);
        if(atomic_load_explicit(&b->epoch,memory_order_seq_cst)!=ep){
            atomic_fetch_sub_explicit(&b->readers,1,memory_order_seq_cst);continue;
        }
        for(uint32_t sw=0;sw<e->summary_words;sw++){
            uint64_t mask=atomic_load_explicit(&b->summary[sw],memory_order_acquire);
            atomic_fetch_add_explicit(&e->wheel_summary_reads,1,memory_order_relaxed);
            while(mask){
                unsigned bit=(unsigned)__builtin_ctzll(mask);mask&=mask-1u;
                uint32_t word=(sw<<6)+bit;
                if(word>=e->bitmap_words)continue;
                uint64_t bits=atomic_load_explicit(&b->bits[word],memory_order_acquire);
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
        uint64_t bits=atomic_load_explicit(&e->occupied[w->shard][word],memory_order_acquire);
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
