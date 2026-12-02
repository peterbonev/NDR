/* V11.30B.3b: Linux event-driven cold worker and independent loss slots.
 * Single cold consumer; multiple ingress producers. No FIFO, timed polling,
 * crypto or storage in producer path. Stop only after all producers join.
 * Callback contract: drain at most one bounded batch; return true if work
 * was consumed, even if persistence failed. Loss callback commits or fails.
 */
#ifndef NDR_FORENSIC_WORKER_H
#define NDR_FORENSIC_WORKER_H
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <errno.h>
#include <unistd.h>
#include <sys/eventfd.h>
#include <poll.h>
#include <pthread.h>

typedef struct {
    uint64_t first_sequence,last_sequence,mode_epoch,count,lost_bytes;
    uint32_t source,interface_id,section,flags;
    bool sequence_known,bytes_known;
} HfxFwLoss;
enum { HFX_FW_FREE=0,HFX_FW_WRITING=1,HFX_FW_READY=2,HFX_FW_HELD=3 };
typedef struct { atomic_uint state; HfxFwLoss loss; } HfxFwSlot;
typedef struct {
    HfxFwSlot *slots; uint32_t capacity,probes,cursor_read;
    atomic_uint_fast64_t cursor,submitted,overflow,invalid;
    uint64_t consumed,durable,failed;
} HfxFwLossPool;
typedef bool (*HfxFwDrain)(void *);
typedef bool (*HfxFwPersist)(void *,const HfxFwLoss *);
typedef bool (*HfxFwEnd)(void *);
typedef struct {
    HfxFwLossPool losses;
    int fd; pthread_t thread; bool started,joined,complete;
    atomic_bool pending,stop;
    atomic_uint_fast64_t notify_errors;
    bool worker_error;
    HfxFwDrain drain; HfxFwPersist persist; HfxFwEnd end; void *ctx;
    uint64_t wakeups,batches;
} HfxForensicWorker;

static inline bool hfx_fw_loss_valid(const HfxFwLoss *l){
    return l&&l->mode_epoch&&l->count&&l->flags&&!(l->flags&~127u)&&
        (l->sequence_known?(l->first_sequence&&l->last_sequence>=l->first_sequence&&
         l->last_sequence-l->first_sequence==l->count-1):(!l->first_sequence&&!l->last_sequence))&&
        (l->bytes_known||!l->lost_bytes);
}
static inline bool hfx_fw_pool_init(HfxFwLossPool *p,uint32_t cap,uint32_t probes){
    if(!p||!cap||cap>65536u||!probes||probes>cap)return false;
    memset(p,0,sizeof *p);p->slots=calloc(cap,sizeof *p->slots);if(!p->slots)return false;
    p->capacity=cap;p->probes=probes;
    for(uint32_t i=0;i<cap;i++)atomic_init(&p->slots[i].state,HFX_FW_FREE);
    atomic_init(&p->cursor,0);atomic_init(&p->submitted,0);atomic_init(&p->overflow,0);atomic_init(&p->invalid,0);
    if(!atomic_is_lock_free(&p->slots[0].state)||!atomic_is_lock_free(&p->cursor)){
        free(p->slots);p->slots=NULL;return false;
    }return true;
}
/* Bounded probes, no pointer/reference escapes, no waits or system calls. */
static inline bool hfx_fw_loss_put(HfxFwLossPool *p,const HfxFwLoss *l){
    if(!p||!p->slots)return false;
    if(!hfx_fw_loss_valid(l)){atomic_fetch_add_explicit(&p->invalid,1,memory_order_relaxed);return false;}
    uint32_t start=(uint32_t)(atomic_fetch_add_explicit(&p->cursor,1,memory_order_relaxed)%p->capacity);
    for(uint32_t j=0;j<p->probes;j++){
        HfxFwSlot *s=&p->slots[(start+j)%p->capacity];unsigned expected=HFX_FW_FREE;
        if(!atomic_compare_exchange_strong_explicit(&s->state,&expected,HFX_FW_WRITING,memory_order_acq_rel,memory_order_relaxed))continue;
        s->loss=*l;atomic_fetch_add_explicit(&p->submitted,1,memory_order_relaxed);
        atomic_store_explicit(&s->state,HFX_FW_READY,memory_order_release);return true;
    }
    atomic_fetch_add_explicit(&p->overflow,1,memory_order_relaxed);return false;
}
/* Single consumer keeps slot occupied until persistence outcome accounted. */
static inline bool hfx_fw_loss_one(HfxFwLossPool *p,HfxFwPersist persist,void *ctx){
    for(uint32_t j=0;j<p->capacity;j++){
        uint32_t i=p->cursor_read;p->cursor_read=(i+1u)%p->capacity;HfxFwSlot *s=&p->slots[i];
        unsigned expected=HFX_FW_READY;
        if(!atomic_compare_exchange_strong_explicit(&s->state,&expected,HFX_FW_HELD,memory_order_acq_rel,memory_order_relaxed))continue;
        bool ok=persist(ctx,&s->loss);p->consumed++;if(ok)p->durable++;else p->failed++;
        atomic_store_explicit(&s->state,HFX_FW_FREE,memory_order_release);return true;
    }return false;
}
/* Producer publishes before notifying. The consumer clears pending BEFORE
 * scanning, using an acquire/release exchange. A producer racing the clear
 * either contributes to that scan or writes a new eventfd notification.
 * EAGAIN means the eventfd already contains a wakeup. Unexpected failures
 * are sticky and invalidate completeness; a later producer may retry. */
static inline bool hfx_fw_notify(HfxForensicWorker *w){
    if(atomic_exchange_explicit(&w->pending,true,memory_order_acq_rel))return true;
    uint64_t one=1;
    for(unsigned i=0;i<2;i++){
        ssize_t n=write(w->fd,&one,sizeof one);
        if(n==(ssize_t)sizeof one||(n<0&&errno==EAGAIN))return true;
        if(n<0&&errno==EINTR)continue;
        break;
    }
    atomic_fetch_add_explicit(&w->notify_errors,1,memory_order_relaxed);
    atomic_store_explicit(&w->pending,false,memory_order_release);return false;
}
static inline bool hfx_fw_submit_loss(HfxForensicWorker *w,const HfxFwLoss *l){
    bool ok=hfx_fw_loss_put(&w->losses,l);(void)hfx_fw_notify(w);return ok;
}
static inline void hfx_fw_drain_all(HfxForensicWorker *w){
    for(;;){
        bool frame=w->drain(w->ctx);if(frame)w->batches++;
        bool loss=hfx_fw_loss_one(&w->losses,w->persist,w->ctx);
        if(!frame&&!loss)return;
    }
}
static inline void *hfx_fw_run(void *arg){
    HfxForensicWorker *w=arg;
    for(;;){
        struct pollfd p={.fd=w->fd,.events=POLLIN};int n;
        do{n=poll(&p,1,-1);}while(n<0&&errno==EINTR);
        if(n!=1||!(p.revents&POLLIN)||(p.revents&(POLLERR|POLLHUP|POLLNVAL))){w->worker_error=true;return NULL;}
        uint64_t counter;ssize_t k;
        do{k=read(w->fd,&counter,sizeof counter);}while(k<0&&errno==EINTR);
        if(k!=(ssize_t)sizeof counter){w->worker_error=true;return NULL;}
        w->wakeups++;
        (void)atomic_exchange_explicit(&w->pending,false,memory_order_acq_rel);
        hfx_fw_drain_all(w);
        if(atomic_load_explicit(&w->stop,memory_order_acquire)){
            /* stop can arrive after last empty scan; drain AGAIN after acquire. */
            hfx_fw_drain_all(w);bool ended=w->end(w->ctx);
            HfxFwLossPool *l=&w->losses;
            w->complete=ended&&!atomic_load(&w->notify_errors)&&!atomic_load(&l->invalid)&&
                !atomic_load(&l->overflow)&&!l->failed&&l->consumed==atomic_load(&l->submitted)&&l->durable==l->consumed;
            return NULL;
        }
    }
}
static inline bool hfx_fw_start(HfxForensicWorker *w,uint32_t cap,uint32_t probes,
        HfxFwDrain drain,HfxFwPersist persist,HfxFwEnd end,void *ctx){
    if(!w||!drain||!persist||!end)return false;
    memset(w,0,sizeof *w);w->fd=-1;
    if(!hfx_fw_pool_init(&w->losses,cap,probes))return false;
    atomic_init(&w->pending,false);atomic_init(&w->stop,false);atomic_init(&w->notify_errors,0);
    w->drain=drain;w->persist=persist;w->end=end;w->ctx=ctx;
    if(!atomic_is_lock_free(&w->pending)||!atomic_is_lock_free(&w->notify_errors))goto fail;
    w->fd=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);if(w->fd<0)goto fail;
    if(pthread_create(&w->thread,NULL,hfx_fw_run,w))goto fail;
    w->started=true;return true;
fail:if(w->fd>=0)close(w->fd);w->fd=-1;free(w->losses.slots);w->losses.slots=NULL;return false;
}
/* Unconditional wake at stop, independent of pending state. Cold caller only.
 * False on signal/join failure: caller must not free live worker resources. */
static inline bool hfx_fw_stop(HfxForensicWorker *w){
    if(!w||!w->started||w->joined)return false;
    atomic_store_explicit(&w->stop,true,memory_order_release);uint64_t one=1;ssize_t k;
    do{k=write(w->fd,&one,sizeof one);}while(k<0&&errno==EINTR);
    if(k!=(ssize_t)sizeof one&&!(k<0&&errno==EAGAIN))return false;
    if(pthread_join(w->thread,NULL))return false;
    w->joined=true;return true;
}
static inline bool hfx_fw_destroy(HfxForensicWorker *w){
    if(!w||!w->started||!w->joined)return false;
    close(w->fd);w->fd=-1;free(w->losses.slots);w->losses.slots=NULL;w->started=false;return true;
}
#endif
