/* V11.12 bounded target reclamation: multiworker contention + stale-source ABA. */
#define main ndr_program_main
#include "../src/ndr_live_pools.c"
#undef main
#include <assert.h>
#include <pthread.h>

#define NS UINT64_C(1000000000)
static PacketRecord pkt(uint16_t port){
    PacketRecord p={0};p.ip_version=4;p.protocol=6;p.have_ports=true;
    p.sport=41000;p.dport=port;p.src[0]=10;p.src[3]=9;
    p.dst[0]=10;p.dst[1]=10;p.dst[2]=10;p.dst[3]=2;
    p.wire_bytes=88;return p;
}
static void key_for(uint16_t port,HfxTargetKey *k){
    PacketRecord p=pkt(port);assert(hfx_ai_target_key(&p,k));
}
static unsigned colliding_ports(uint16_t *ports,unsigned needed){
    HfxTargetKey k;unsigned found=0;uint64_t bucket=UINT64_MAX;
    for(unsigned port=1024;port<65535 && found<needed;port++){
        key_for((uint16_t)port,&k);
        uint64_t b=hfx_ai_target_hash(&k)%(HFX_TARGET_CAP/HFX_TARGET_WAYS);
        if(bucket==UINT64_MAX)bucket=b;
        if(b==bucket)ports[found++]=(uint16_t)port;
    }
    return found;
}
static void reclaim_and_generation(void){
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    uint16_t ports[9]={0};assert(colliding_ports(ports,9)==9);
    HfxTargetKey keys[9];HfxTarget *target[8];
    for(unsigned j=0;j<9;j++)key_for(ports[j],&keys[j]);
    for(unsigned j=0;j<8;j++){
        target[j]=hfx_ai_target_find_at(&a,&keys[j],true,NS);
        assert(target[j]);assert(target[j]->generation==1);
        if(j)atomic_store(&target[j]->active_vectors,HFX_EVID_G01);
    }
    /* Original target stays pinned: cannot be reused even when idle. */
    HfxTarget *overflow=hfx_ai_target_find_at(&a,&keys[8],true,NS+618*NS);
    assert(!overflow);assert(atomic_load(&a.target_misses)>=1);
    HfxSource *old_src=NULL;PacketRecord p=pkt(ports[0]);
    hfx_ai_source_observe(&a,target[0],&p,NS);
    for(unsigned i=0;i<HFX_SOURCE_CAP;i++){
        HfxSource *s=&a.sources[i];
        if(atomic_load(&s->control)==HFX_AT_READY){old_src=s;break;}
    }
    assert(old_src && old_src->key.target_generation==1);
    uint32_t oldslot=(uint32_t)(target[0]-a.targets);
    for(unsigned j=0;j<8;j++)hfx_ai_target_unpin(target[j]);
    /* At exact TTL boundary, no reuse. Other seven targets are active. */
    assert(!hfx_ai_target_find_at(&a,&keys[8],true,NS+617*NS));
    overflow=hfx_ai_target_find_at(&a,&keys[8],true,NS+618*NS);
    assert(overflow && (uint32_t)(overflow-a.targets)==oldslot);
    assert(overflow->generation==2);
    assert(atomic_load(&a.target_recycles)==1);
    assert(!hfx_ai_target_find_at(&a,&keys[0],false,0));
    PacketRecord newp=pkt(ports[8]);
    hfx_ai_source_observe(&a,overflow,&newp,NS+618*NS);
    assert(atomic_load(&a.source_creates)+atomic_load(&a.source_recycles)==2);
    assert(old_src->key.target_generation==1); /* old evidence is not reattributed */
    hfx_ai_target_unpin(overflow);
    for(unsigned j=1;j<8;j++){
        HfxTarget *t=hfx_ai_target_find_at(&a,&keys[j],false,0);
        assert(t);assert(t->generation==1);hfx_ai_target_unpin(t);
    }
    hfx_ai_destroy(&a);
}
static void recycling_refuses_generation_overflow(void){
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    uint16_t ports[9];assert(colliding_ports(ports,9)==9);
    HfxTargetKey keys[9];
    for(unsigned j=0;j<9;j++){
        key_for(ports[j],&keys[j]);
        HfxTarget *t=hfx_ai_target_find_at(&a,&keys[j],true,NS);
        if(j<8){assert(t);if(j)atomic_store(&t->active_vectors,HFX_EVID_G02);hfx_ai_target_unpin(t);}
        else assert(!t);
    }
    HfxTarget *t=hfx_ai_target_find_at(&a,&keys[0],false,0);
    assert(t);t->generation=UINT64_MAX;hfx_ai_target_unpin(t);
    assert(!hfx_ai_target_find_at(&a,&keys[8],true,NS+618*NS));
    assert(atomic_load(&a.target_recycle_blocked)>0);
    hfx_ai_destroy(&a);
}
typedef struct {HfxAttackIndex *a;HfxTargetKey k;uint64_t now;atomic_uint *success;} ThreadArg;
static void *racing(void *arg){
    ThreadArg *x=arg;
    for(unsigned i=0;i<500;i++){
        HfxTarget *t=hfx_ai_target_find_at(x->a,&x->k,true,x->now);
        if(t){atomic_fetch_add(x->success,1);hfx_ai_target_unpin(t);}
    }
    return NULL;
}
static void concurrent_same_target_one_identity(void){
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    atomic_uint success=0;ThreadArg arg={.a=&a,.now=NS,.success=&success};key_for(25565,&arg.k);
    pthread_t workers[8];
    for(unsigned i=0;i<8;i++)assert(pthread_create(&workers[i],NULL,racing,&arg)==0);
    for(unsigned i=0;i<8;i++)pthread_join(workers[i],NULL);
    assert(atomic_load(&success)>0);
    assert(atomic_load(&a.target_creates)==1);
    assert(atomic_load(&a.target_recycles)==0);
    hfx_ai_destroy(&a);
}
int main(void){
    reclaim_and_generation();recycling_refuses_generation_overflow();concurrent_same_target_one_identity();
    puts("target_recycle_unit PASS: pinned_reader, TTL_617, active_hold, ABA_generation, collision_chain, overflow, concurrent_identity");
    return 0;
}
