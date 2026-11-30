#define main ndr_program_main
#include "../src/ndr_live_pools.c"
#undef main
#include <assert.h>
#include <pthread.h>

static PacketRecord sample(uint16_t sp,uint16_t dp,uint8_t proto,uint8_t src){
    PacketRecord p={0};p.ip_version=4;p.protocol=proto;p.have_ports=true;p.sport=sp;p.dport=dp;
    p.src[0]=10;p.src[1]=0;p.src[2]=0;p.src[3]=src;
    p.dst[0]=10;p.dst[1]=10;p.dst[2]=10;p.dst[3]=2;p.wire_bytes=550;
    return p;
}
static void key_semantics(void){
    HfxTargetKey a,b,c;
    PacketRecord p=sample(40000,25565,6,1);
    assert(hfx_ai_target_key(&p,&a));assert(a.kind==HFX_KIND_SERVICE && a.port==25565);
    p.dport=443;hfx_ai_target_key(&p,&b);assert(!hfx_ai_target_equal(&a,&b));
    p=sample(53,49000,17,1);hfx_ai_target_key(&p,&a);
    p.dport=49555;hfx_ai_target_key(&p,&c);
    assert(a.kind==HFX_KIND_REFLECTION && a.port==53 && hfx_ai_target_equal(&a,&c));
    p=sample(0,0,1,1);p.have_ports=false;hfx_ai_target_key(&p,&a);
    assert(a.kind==HFX_KIND_PROTOCOL&&a.port==0);
}
static void verify_pool(void){
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    PacketRecord p=sample(41000,25565,6,1);
    hfx_ai_candidate_probe(&a,&p,HFX_EVID_G02,UINT64_C(1000000000));
    HfxTargetKey key;hfx_ai_target_key(&p,&key);
    HfxTarget *t=hfx_ai_target_find(&a,&key,false);assert(t);
    assert(atomic_load(&t->active_vectors)==0);
    assert(atomic_load(&a.candidate_checks)==1);
    assert(!HFX_PATTERN_ROOTS[1].qualified);
    assert(atomic_load(&a.source_creates)==0);
    hfx_ai_after_monitor(&a,&p,HFX_EVID_G02,true,UINT64_C(1000000000));
    assert(atomic_load(&t->active_vectors)==HFX_EVID_G02);
    assert(atomic_load(&a.candidate_openings)==1);
    assert(atomic_load(&a.source_creates)==1);
    hfx_ai_after_monitor(&a,&p,HFX_EVID_G02,true,UINT64_C(2000000000));
    assert(atomic_load(&a.source_hits)==1);
    hfx_ai_target_recovered(&a,&p,HFX_EVID_G02);
    assert(atomic_load(&t->active_vectors)==0);
    /* Observe with different source after 61 sec: safe reuse or admission. */
    p.src[3]=111;p.sport=50000;
    hfx_ai_after_monitor(&a,&p,HFX_EVID_G02,true,UINT64_C(62000000000));
    assert(atomic_load(&a.source_creates)+atomic_load(&a.source_recycles)==2);
    assert(atomic_load(&a.source_misses)==0);
    hfx_ai_target_unpin(t);
    hfx_ai_destroy(&a);
}
typedef struct {HfxAttackIndex *a;HfxTarget *t;PacketRecord p;} Params;
static void *hammer(void *x){
    Params *a=x;
    for(unsigned i=0;i<2000;i++)hfx_ai_source_observe(a->a,a->t,&a->p,UINT64_C(100000000000)+i);
    return NULL;
}
static void multiworker(void){
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    PacketRecord p=sample(40000,25565,6,3);
    HfxTargetKey key;hfx_ai_target_key(&p,&key);
    HfxTarget *t=hfx_ai_target_find(&a,&key,true);assert(t);
    Params arg={&a,t,p};pthread_t th[4];
    for(unsigned i=0;i<4;i++)assert(!pthread_create(&th[i],NULL,hammer,&arg));
    for(unsigned i=0;i<4;i++)pthread_join(th[i],NULL);
    unsigned sources=0;uint64_t total=0;
    for(unsigned i=0;i<HFX_SOURCE_CAP;i++)if(atomic_load(&a.sources[i].control)==HFX_AT_READY){
        sources++;total+=atomic_load(&a.sources[i].packets);
    }
    assert(sources==1);
    assert(total+atomic_load(&a.source_busy)+atomic_load(&a.source_misses)>=8000);
    hfx_ai_target_unpin(t);
    hfx_ai_destroy(&a);
}
static void ttl_and_saturation(void){
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    PacketRecord p=sample(40000,25565,6,3);
    HfxTargetKey key;hfx_ai_target_key(&p,&key);HfxTarget *t=hfx_ai_target_find(&a,&key,true);assert(t);
    /* Find nine distinct source keys hashing to the same eight-way set. */
    unsigned found=0;PacketRecord pool[9];uint64_t set=UINT64_MAX;
    for(unsigned i=1;i<1000000 && found<9;i++){
        PacketRecord q=p;q.src[2]=(uint8_t)(i>>8);q.src[3]=(uint8_t)i;q.sport=(uint16_t)i;
        HfxSourceKey s={0};s.target_slot=(uint32_t)(t-a.targets);s.target_generation=t->generation;s.ip_version=4;s.protocol=6;
        s.source_port=q.sport;memcpy(s.ip,q.src,16);
        uint64_t bucket=hfx_ai_source_hash(&s)%(HFX_SOURCE_CAP/HFX_SOURCE_WAYS);
        if(set==UINT64_MAX)set=bucket;
        if(bucket==set)pool[found++]=q;
    }
    assert(found==9);
    for(unsigned i=0;i<8;i++)hfx_ai_source_observe(&a,t,&pool[i],UINT64_C(100000000000));
    assert(atomic_load(&a.source_creates)==8);
    hfx_ai_source_observe(&a,t,&pool[8],UINT64_C(110000000000));
    assert(atomic_load(&a.source_misses)==1);
    hfx_ai_source_observe(&a,t,&pool[8],UINT64_C(161000000001));
    assert(atomic_load(&a.source_recycles)==1);
    hfx_ai_target_unpin(t);
    hfx_ai_destroy(&a);
}
int main(void){
    key_semantics();verify_pool();multiworker();ttl_and_saturation();
    puts("attack_index_unit PASS: key_semantics, candidate_separation, source_TTL, multiworker, saturation");
    return 0;
}
