#define _POSIX_C_SOURCE 200809L
#include "../src/ndr_frame_pool.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>

typedef struct {HfxFramePool *pool;unsigned id;} Job;
static void *churn(void *arg){
    Job *j=(Job*)arg;
    for(unsigned n=0;n<1500;n++){
        uint8_t bytes[128];memset(bytes,(int)(j->id+1),sizeof bytes);
        uint64_t token=0;
        for(unsigned tries=0;!token && tries<100000u;tries++){
            token=hfx_fp_store(j->pool,bytes,sizeof bytes);
            if(!token)sched_yield();
        }
        assert(token);
        assert(hfx_fp_hold(j->pool,token));
        uint8_t got[128];assert(hfx_fp_read(j->pool,got,sizeof got,token)==(ssize_t)sizeof got);
        assert(!memcmp(got,bytes,sizeof got));
        assert(hfx_fp_drop(j->pool,token));
        assert(hfx_fp_drop(j->pool,token));
        assert(!hfx_fp_hold(j->pool,token));
    }
    return NULL;
}
int main(void){
    HfxFramePool p;uint8_t bytes[100]={7};
    assert(hfx_fp_init(&p,1));hfx_fp_active=&p;
    uint64_t t=hfx_fp_store(&p,bytes,sizeof bytes);assert(t);
    uint8_t sample[2];assert(hfx_ref_pread(HFX_FP_VFD,sample,2,(off_t)t)==2);
    uint64_t visited=atomic_load(&p.claim_word_visits);
    for(unsigned i=0;i<10000;i++)assert(hfx_fp_store(&p,bytes,sizeof bytes)==0);
    assert(atomic_load(&p.claim_word_visits)==visited); /* O(1) saturation reject */
    assert(atomic_load(&p.fast_full_rejects)==10000);
    assert(atomic_load(&p.saturation_events)==1);
    assert(atomic_load(&p.free_count)==0);
    assert(hfx_fp_drop(&p,t));
    assert(atomic_load(&p.free_count)==1);
    assert(atomic_load(&p.recovery_events)==1);
    uint64_t next=hfx_fp_store(&p,bytes,sizeof bytes);assert(next&&next!=t);
    assert(!hfx_fp_hold(&p,t));
    assert(!hfx_fp_drop(&p,t)); /* stale drop must NOT decrement new lease */
    assert((atomic_load(&p.blocks[0].lease)&HFX_FP_REF_MASK)==1);
    assert(hfx_fp_drop(&p,next));
    hfx_fp_destroy(&p);
    assert(hfx_fp_init(&p,8));
    pthread_t workers[8];Job args[8];
    for(unsigned i=0;i<8;i++){args[i]=(Job){.pool=&p,.id=i};assert(!pthread_create(&workers[i],NULL,churn,&args[i]));}
    for(unsigned i=0;i<8;i++)pthread_join(workers[i],NULL);
    assert(atomic_load(&p.stored)==12000);
    assert(atomic_load(&p.live_blocks)==0);
    assert(atomic_load(&p.free_count)==8);
    assert(atomic_load(&p.retired_blocks)==0);
    assert(atomic_load(&p.read_fail)==0);
    hfx_fp_destroy(&p);
    assert(hfx_fp_init(&p,1));
    atomic_store(&p.blocks[0].generation,HFX_FP_MAX_GENERATION);
    assert(!hfx_fp_store(&p,bytes,sizeof bytes));
    assert(atomic_load(&p.retired_blocks)==1);
    assert(atomic_load(&p.free_count)==0);
    assert(atomic_load(&p.blocks[0].state)==HFX_FP_RETIRED);
    hfx_fp_destroy(&p);
    puts("frame_pool_pressure_unit PASS");return 0;
}
