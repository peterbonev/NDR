#define _POSIX_C_SOURCE 200809L
#include "../src/ndr_forensic_worker.h"
#include <assert.h>
#include <stdio.h>
#include <sched.h>
#include <time.h>

#define N 4096u
#define P 4u
typedef struct {
    atomic_uint_fast64_t frames_pending,frames_done;
    atomic_bool entered,release;
    bool stall,fail_loss;
    uint8_t seen[N]; uint64_t loss_count;
    bool ended;
} Fixture;
static void init(Fixture *f){memset(f,0,sizeof *f);atomic_init(&f->frames_pending,0);atomic_init(&f->frames_done,0);atomic_init(&f->entered,false);atomic_init(&f->release,false);}
static bool drain(void *v){
    Fixture *f=v;uint64_t n=atomic_exchange(&f->frames_pending,0);if(!n)return false;
    if(f->stall){atomic_store(&f->entered,true);while(!atomic_load(&f->release))sched_yield();}
    atomic_fetch_add(&f->frames_done,n);return true;
}
static HfxFwLoss record(uint64_t seq){return (HfxFwLoss){.first_sequence=seq,.last_sequence=seq,.mode_epoch=7+seq%3,.count=1,.lost_bytes=128,.source=(uint32_t)(seq%4),.interface_id=2,.section=3,.flags=16,.sequence_known=true,.bytes_known=true};}
static bool persist(void *v,const HfxFwLoss *l){
    Fixture *f=v;assert(l->first_sequence&&l->first_sequence<=N);HfxFwLoss e=record(l->first_sequence);
    assert(l->last_sequence==e.last_sequence&&l->mode_epoch==e.mode_epoch&&l->count==e.count&&l->lost_bytes==e.lost_bytes&&l->source==e.source&&l->interface_id==e.interface_id&&l->section==e.section&&l->flags==e.flags&&l->sequence_known&&l->bytes_known);
    assert(!f->seen[l->first_sequence-1]);f->seen[l->first_sequence-1]=1;f->loss_count++;return !f->fail_loss;
}
static bool end(void *v){Fixture *f=v;f->ended=true;return true;}
static void frame(HfxForensicWorker *w,Fixture *f){atomic_fetch_add(&f->frames_pending,1);assert(hfx_fw_notify(w));}
static void wait_u64(atomic_uint_fast64_t *a,uint64_t n){struct timespec t={.tv_sec=0,.tv_nsec=1000000};for(unsigned i=0;i<10000;i++){if(atomic_load(a)==n)return;nanosleep(&t,NULL);}assert(0&&"notification timeout");}
static void wait_bool(atomic_bool *a){struct timespec t={.tv_sec=0,.tv_nsec=1000000};for(unsigned i=0;i<10000;i++){if(atomic_load(a))return;nanosleep(&t,NULL);}assert(0&&"stall timeout");}
static void wakeup(void){
    Fixture f;init(&f);HfxForensicWorker w;
    assert(!hfx_fw_start(&w,0,1,drain,persist,end,&f));assert(hfx_fw_start(&w,4,4,drain,persist,end,&f));
    assert(!hfx_fw_destroy(&w));
    /* Wait for every isolated notification to be consumed before producing the next. */
    for(uint64_t i=1;i<=128;i++){frame(&w,&f);wait_u64(&f.frames_done,i);}
    for(unsigned i=0;i<1000;i++)frame(&w,&f);
    assert(hfx_fw_stop(&w)&&w.joined&&w.complete&&!w.worker_error&&f.ended);
    assert(atomic_load(&f.frames_done)==1128&&w.wakeups>0&&!atomic_load(&w.notify_errors));
    assert(!hfx_fw_stop(&w)&&hfx_fw_destroy(&w));puts("PASS 128 isolated wakeups and 1000 burst notifications; shutdown drains all 1128 frame work items");
}
typedef struct {HfxForensicWorker *w;Fixture *f;unsigned i;} Arg;
static void *producer(void *v){Arg *a=v;for(unsigned i=0;i<N/P;i++){uint64_t seq=(uint64_t)a->i*(N/P)+i+1;HfxFwLoss l=record(seq);assert(hfx_fw_submit_loss(a->w,&l));frame(a->w,a->f);}return NULL;}
static void concurrent(void){Fixture f;init(&f);HfxForensicWorker w;assert(hfx_fw_start(&w,N, N,drain,persist,end,&f));pthread_t t[P];Arg a[P];
    for(unsigned i=0;i<P;i++){a[i]=(Arg){&w,&f,i};assert(!pthread_create(&t[i],NULL,producer,&a[i]));}
    for(unsigned i=0;i<P;i++)assert(!pthread_join(t[i],NULL));
    assert(hfx_fw_stop(&w)&&!w.worker_error&&f.ended);
    assert(w.losses.consumed==N&&w.losses.durable==N&&!w.losses.failed&&!atomic_load(&w.losses.overflow)&&!atomic_load(&w.losses.invalid)&&atomic_load(&w.losses.submitted)==N&&f.loss_count==N);
    assert(atomic_load(&f.frames_done)==N);for(unsigned i=0;i<N;i++)assert(f.seen[i]==1);
    assert(hfx_fw_destroy(&w));puts("PASS 4 concurrent producers, 4096 frame work items and 4096 scoped loss records, exact-once delivery");}
static void saturation(bool fail){Fixture f;init(&f);f.stall=true;f.fail_loss=fail;HfxForensicWorker w;assert(hfx_fw_start(&w,2,2,drain,persist,end,&f));frame(&w,&f);wait_bool(&f.entered);
    HfxFwLoss a=record(1),b=record(2),c=record(3),bad=record(4);bad.mode_epoch=0;
    assert(hfx_fw_submit_loss(&w,&a)&&hfx_fw_submit_loss(&w,&b));assert(!hfx_fw_submit_loss(&w,&c)&&!hfx_fw_submit_loss(&w,&bad));
    for(unsigned i=0;i<1000;i++)frame(&w,&f);
    assert(atomic_load(&w.losses.overflow)==1&&atomic_load(&w.losses.invalid)==1&&atomic_load(&f.frames_done)==0);
    atomic_store(&f.release,true);assert(hfx_fw_stop(&w)&&!w.complete&&!w.worker_error&&f.ended);
    assert(w.losses.consumed==2&&w.losses.durable==(fail?0u:2u)&&w.losses.failed==(fail?2u:0u)&&atomic_load(&f.frames_done)==1001);
    assert(hfx_fw_destroy(&w));puts(fail?"PASS failed loss persistence, explicit overflow/invalid accounting, 1001 frame work items drained":"PASS stalled cold consumer, bounded loss pool overflow, invalid scope rejected, ingress work continues");}
/* Test-only eventfd write fault injection, no production hook. */
ssize_t __real_write(int fd,const void *buf,size_t len);
static atomic_int fail_fd=ATOMIC_VAR_INIT(-1);
static atomic_int fault=ATOMIC_VAR_INIT(0);
ssize_t __wrap_write(int fd,const void *buf,size_t len){
    if(fd==atomic_load(&fail_fd)){
        int n=atomic_load(&fault);
        if(n>0){atomic_fetch_sub(&fault,1);errno=EINTR;return -1;}
        if(n<0){errno=EIO;return -1;}
    }return __real_write(fd,buf,len);
}
static void notify_fault(void){
    Fixture f;init(&f);HfxForensicWorker w;assert(hfx_fw_start(&w,2,2,drain,persist,end,&f));
    atomic_store(&fail_fd,w.fd);atomic_store(&fault,1);frame(&w,&f);wait_u64(&f.frames_done,1);
    assert(!atomic_load(&w.notify_errors));
    atomic_store(&fault,-1);atomic_fetch_add(&f.frames_pending,1);
    assert(!hfx_fw_notify(&w)&&atomic_load(&w.notify_errors)==1);
    atomic_store(&fault,0);atomic_store(&fail_fd,-1);
    assert(hfx_fw_stop(&w)&&!w.complete&&!w.worker_error&&atomic_load(&f.frames_done)==2);
    assert(hfx_fw_destroy(&w));puts("PASS one interrupted notification retried; injected wakeup failure is sticky; unconditional shutdown wake drains backlog");
}
int main(void){wakeup();concurrent();saturation(false);saturation(true);notify_fault();return 0;}
