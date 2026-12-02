#include "../src/ndr_forensic_pool.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <sched.h>

static HfxForensicMeta meta(uint64_t seq){
    return (HfxForensicMeta){.sequence=seq,.mode_epoch=7,.original_ns=0,.receive_utc_ns=seq,
        .receive_mono_ns=seq,.source=2,.interface_id=3,.section=4,.dlt=1,
        .captured_len=128,.wire_len=128,.available_len=128,.original_present=true,.original_required=true};
}
static void fill(uint8_t b[128],uint64_t seq){for(unsigned i=0;i<128;i++)b[i]=(uint8_t)(seq*13u+i*7u);}
static void check(const HfxForensicLease *l){
    uint8_t expected[128];fill(expected,l->meta.sequence);
    assert(l->meta.available_len<=128&&!memcmp(l->bytes,expected,l->meta.available_len));
    assert(l->meta.mode_epoch==7&&l->meta.original_present&&l->meta.original_ns==0);
    assert(l->meta.source==2&&l->meta.interface_id==3&&l->meta.section==4&&l->meta.dlt==1);
}
static void lifecycle(void){
    HfxForensicPool p;HfxForensicRef a,b;HfxForensicLease n,f;uint8_t bytes[128];
    assert(!hfx_f_init(&p,0,128,1));assert(!hfx_f_init(&p,1,128,2));
    assert(hfx_f_init(&p,1,128,1));HfxForensicMeta m=meta(1);fill(bytes,1);
    assert(hfx_f_publish(&p,&m,bytes,&a));memset(bytes,0,sizeof bytes);
    assert(hfx_f_claim(&p,a,HFX_F_NDR,&n));assert(hfx_f_claim(&p,a,HFX_F_EVIDENCE,&f));
    check(&n);check(&f);assert(n.bytes==f.bytes&&!hfx_f_complete(&p));
    HfxForensicLease denied;assert(!hfx_f_claim(&p,a,HFX_F_NDR,&denied));
    assert(hfx_f_finish(&p,a,HFX_F_NDR,true));assert(!hfx_f_finish(&p,a,HFX_F_NDR,true));check(&f);
    m=meta(2);fill(bytes,2);assert(!hfx_f_publish(&p,&m,bytes,&b));check(&f);
    assert(hfx_f_finish(&p,a,HFX_F_EVIDENCE,true));
    assert(hfx_f_publish(&p,&m,bytes,&b)&&b.slot==a.slot&&b.generation==a.generation+1);
    assert(!hfx_f_claim(&p,a,HFX_F_NDR,&denied)&&!hfx_f_finish(&p,a,HFX_F_EVIDENCE,false));
    assert(hfx_f_claim(&p,b,HFX_F_NDR,&n)&&hfx_f_claim(&p,b,HFX_F_EVIDENCE,&f));check(&n);check(&f);
    assert(hfx_f_finish(&p,b,HFX_F_EVIDENCE,true));check(&n);assert(hfx_f_finish(&p,b,HFX_F_NDR,true));
    assert(atomic_load(&p.integrity)==HFX_F_FULL&&atomic_load(&p.rejected)==1&&atomic_load(&p.lost_bytes)==128);
    assert(atomic_load(&p.durable)==2&&atomic_load(&p.ndr_done)==2&&!hfx_f_complete(&p));hfx_f_destroy(&p);
    puts("PASS immutable copy, dual leases, saturation while held, generation reuse, duplicate/stale rejection, sticky loss");
}
static void integrity(void){
    HfxForensicPool p;HfxForensicRef r;HfxForensicLease n,f;uint8_t bytes[128];
    assert(hfx_f_init(&p,2,128,2));HfxForensicMeta m=meta(3);fill(bytes,3);
    m.wire_len=160;m.available_len=64;m.receive_mono_ns=0;
    assert(hfx_f_publish(&p,&m,bytes,&r));assert(hfx_f_claim(&p,r,HFX_F_NDR,&n));
    assert(hfx_f_claim(&p,r,HFX_F_EVIDENCE,&f));check(&f);
    assert(f.flags==(HFX_F_TRUNCATED|HFX_F_PARTIAL|HFX_F_CLOCK));
    assert(hfx_f_finish(&p,r,HFX_F_EVIDENCE,false));check(&n);assert(hfx_f_finish(&p,r,HFX_F_NDR,true));
    assert(atomic_load(&p.failed)==1&&atomic_load(&p.durable)==0&&atomic_load(&p.lost_bytes)==64);
    assert(atomic_load(&p.integrity)==(HFX_F_TRUNCATED|HFX_F_PARTIAL|HFX_F_CLOCK|HFX_F_STORAGE));
    m=meta(4);m.available_len=129;assert(!hfx_f_publish(&p,&m,bytes,&r));
    hfx_f_loss(&p,HFX_F_CAPTURE_LOSS,0);assert(atomic_load(&p.integrity)&HFX_F_CAPTURE_LOSS);
    assert(!hfx_f_complete(&p));hfx_f_destroy(&p);
    assert(hfx_f_init(&p,1,128,1));m=meta(5);fill(bytes,5);assert(hfx_f_publish(&p,&m,bytes,&r));
    assert(hfx_f_claim(&p,r,HFX_F_NDR,&n)&&hfx_f_claim(&p,r,HFX_F_EVIDENCE,&f));
    assert(hfx_f_finish(&p,r,HFX_F_NDR,true)&&hfx_f_finish(&p,r,HFX_F_EVIDENCE,true));assert(hfx_f_complete(&p));
    /* Force terminal generation only at quiescence. It must not wrap. */
    atomic_store(&p.slots[0].control,HFX_F_GEN_MAX<<5);
    assert(!hfx_f_publish(&p,&m,bytes,&r)&&!hfx_f_complete(&p));hfx_f_destroy(&p);
    puts("PASS preserve available partial bytes, missing clocks, sink failure, oversized rejection, capture loss, clean completion, generation exhaustion");
}
#define PRODUCERS 4u
#define EACH 4000u
#define TOTAL (PRODUCERS*EACH)
typedef struct {HfxForensicPool pool;atomic_uint done;atomic_uint seen[2][TOTAL];} Test;
typedef struct {Test *t;unsigned index;} Arg;
static void *produce(void *arg){
    Arg *a=arg;for(unsigned i=0;i<EACH;i++){
        uint64_t seq=(uint64_t)a->index*EACH+i+1u;HfxForensicMeta m=meta(seq);uint8_t bytes[128];fill(bytes,seq);
        HfxForensicRef ref;assert(hfx_f_publish(&a->t->pool,&m,bytes,&ref));memset(bytes,0,sizeof bytes);
    }
    atomic_fetch_add(&a->t->done,1);return NULL;
}
static void *consume(void *arg){
    Arg *a=arg;Test *t=a->t;unsigned role=a->index%2u;
    for(;;){
        bool done=atomic_load(&t->done)==PRODUCERS,progress=false;
        for(uint32_t i=0;i<t->pool.capacity;i++){
            HfxForensicRef r;HfxForensicLease l;
            if(!hfx_f_pending(&t->pool,i,role,&r)||!hfx_f_claim(&t->pool,r,role,&l))continue;
            check(&l);assert(!l.flags&&l.meta.sequence<=TOTAL&&l.meta.sequence>0);
            assert(atomic_fetch_add(&t->seen[role][l.meta.sequence-1],1)==0);
            assert(hfx_f_finish(&t->pool,r,role,true));progress=true;
        }
        if(done&&!progress)break;
        if(!progress)sched_yield(); /* test harness only */
    }
    return NULL;
}
static void concurrent(void){
    Test *t=calloc(1,sizeof *t);assert(t);atomic_init(&t->done,0);
    for(unsigned r=0;r<2;r++)for(unsigned i=0;i<TOTAL;i++)atomic_init(&t->seen[r][i],0);
    assert(hfx_f_init(&t->pool,TOTAL+1,128,TOTAL+1));
    pthread_t prod[PRODUCERS],cons[4];Arg pa[PRODUCERS],ca[4];
    for(unsigned i=0;i<4;i++){ca[i]=(Arg){t,i};assert(!pthread_create(&cons[i],NULL,consume,&ca[i]));}
    for(unsigned i=0;i<PRODUCERS;i++){pa[i]=(Arg){t,i};assert(!pthread_create(&prod[i],NULL,produce,&pa[i]));}
    for(unsigned i=0;i<PRODUCERS;i++)assert(!pthread_join(prod[i],NULL));
    for(unsigned i=0;i<4;i++)assert(!pthread_join(cons[i],NULL));
    for(unsigned r=0;r<2;r++)for(unsigned i=0;i<TOTAL;i++)assert(atomic_load(&t->seen[r][i])==1);
    assert(hfx_f_complete(&t->pool)&&atomic_load(&t->pool.stored)==TOTAL);
    hfx_f_destroy(&t->pool);free(t);
    printf("PASS %u frames, 4 producers, 4 consumers, %u exact-byte leases, exactly-once role completion\n",TOTAL,2*TOTAL);
}
#define REUSE 20000u
typedef struct {HfxForensicPool pool;atomic_bool done;} Reuse;
typedef struct {Reuse *r;unsigned role;} ReuseArg;
static void *reuse_reader(void *arg){
    ReuseArg *a=arg;uint64_t count=0;
    for(;;){
        bool done=atomic_load(&a->r->done);HfxForensicRef ref;HfxForensicLease l;
        if(hfx_f_pending(&a->r->pool,0,a->role,&ref)&&hfx_f_claim(&a->r->pool,ref,a->role,&l)){
            check(&l);assert(ref.generation==count+1&&l.meta.sequence==count+1);
            count++;assert(hfx_f_finish(&a->r->pool,ref,a->role,true));
        }else if(done)break;
        else sched_yield();
    }
    assert(count==REUSE);return NULL;
}
static void recycle(void){
    Reuse r={0};atomic_init(&r.done,false);assert(hfx_f_init(&r.pool,1,128,1));
    ReuseArg args[2]={{&r,HFX_F_NDR},{&r,HFX_F_EVIDENCE}};pthread_t threads[2];
    for(unsigned i=0;i<2;i++)assert(!pthread_create(&threads[i],NULL,reuse_reader,&args[i]));
    for(uint64_t seq=1;seq<=REUSE;seq++){
        /* Test-only waiting; the production publish API never waits. */
        while(atomic_load(&r.pool.slots[0].control)&HFX_F_MASK)sched_yield();
        HfxForensicMeta m=meta(seq);HfxForensicRef ref;uint8_t bytes[128];fill(bytes,seq);
        assert(hfx_f_publish(&r.pool,&m,bytes,&ref)&&ref.generation==seq);
        if(seq>1){HfxForensicRef stale={0,seq-1};HfxForensicLease l;
            assert(!hfx_f_claim(&r.pool,stale,HFX_F_EVIDENCE,&l)&&!hfx_f_finish(&r.pool,stale,HFX_F_NDR,true));}
    }
    atomic_store(&r.done,true);for(unsigned i=0;i<2;i++)assert(!pthread_join(threads[i],NULL));
    assert(hfx_f_complete(&r.pool)&&atomic_load(&r.pool.stored)==REUSE);hfx_f_destroy(&r.pool);
    printf("PASS %u successive single-slot generations, two concurrent readers, %u exact-byte leases, stale generations denied\n",REUSE,2*REUSE);
}
int main(void){lifecycle();integrity();concurrent();recycle();return 0;}
