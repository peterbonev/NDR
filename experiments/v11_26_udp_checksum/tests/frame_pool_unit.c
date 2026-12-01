#define _POSIX_C_SOURCE 200809L
#include "../src/ndr_frame_pool.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>

typedef struct {HfxFramePool *pool;uint64_t token;} HoldJob;
static void *hold_worker(void *arg){
    HoldJob *job=arg;hfx_fp_active=job->pool;
    for(int n=0;n<10000;n++){
        assert(hfx_fp_hold(job->pool,job->token));
        uint8_t bytes[12];assert(hfx_ref_pread(HFX_FP_VFD,bytes,12,(off_t)job->token)==12);
        assert(bytes[0]=='A'&&bytes[11]=='L');
        assert(hfx_fp_drop(job->pool,job->token));
    }
    return NULL;
}
int main(void){
    HfxFramePool p;assert(hfx_fp_init(&p,4));hfx_fp_active=&p;
    unsigned char data[20]="ABCDEFGHIJKLmnopqr";
    uint64_t original=hfx_fp_store(&p,data,sizeof data);assert(original);
    uint8_t target[20];assert(hfx_ref_pread(HFX_FP_VFD,target,20,(off_t)original)==20);
    assert(!memcmp(target,data,20));
    assert(hfx_ref_pread(HFX_FP_VFD,target,4,(off_t)(original+19))==-1);
    assert(hfx_ref_pread(HFX_FP_VFD,target,1,(off_t)(original+20))==-1);
    HoldJob j={&p,original};pthread_t threads[4];
    for(int i=0;i<4;i++)assert(!pthread_create(&threads[i],NULL,hold_worker,&j));
    for(int i=0;i<4;i++)pthread_join(threads[i],NULL);
    assert((atomic_load(&p.blocks[0].lease)&HFX_FP_REF_MASK)==1); /* shared ref stays pinned */
    assert(hfx_fp_drop(&p,original));
    assert(!hfx_fp_hold(&p,original));
    assert(hfx_ref_pread(HFX_FP_VFD,target,1,(off_t)original)==-1);
    uint64_t refs[4];for(int i=0;i<4;i++){refs[i]=hfx_fp_store(&p,data,20);assert(refs[i]);}
    assert(!hfx_fp_store(&p,data,20));
    assert(atomic_load(&p.acquire_fail)==1);
    for(int i=0;i<4;i++)assert(hfx_fp_drop(&p,refs[i]));
    assert(atomic_load(&p.live_blocks)==0);
    uint64_t newest=hfx_fp_store(&p,data,20);assert(newest);
    assert(newest!=original);
    assert(hfx_ref_pread(HFX_FP_VFD,target,1,(off_t)original)==-1);
    assert(hfx_fp_drop(&p,newest));
    hfx_fp_destroy(&p);
    HfxFramePool only;assert(hfx_fp_init(&only,1));hfx_fp_active=&only;
    uint64_t stale=hfx_fp_store(&only,data,20);assert(stale);
    assert(hfx_fp_drop(&only,stale));
    uint64_t fresh=hfx_fp_store(&only,data,20);assert(fresh&&fresh!=stale);
    assert(!hfx_fp_hold(&only,stale));
    assert(hfx_fp_read(&only,target,1,stale)==-1);
    assert(hfx_fp_read(&only,target,20,fresh)==20);
    assert(hfx_fp_drop(&only,fresh));
    hfx_fp_destroy(&only);
    puts("frame_pool_unit PASS");return 0;
}
