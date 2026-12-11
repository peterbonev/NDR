#ifndef NDR_INDEX_MERGE_H
#define NDR_INDEX_MERGE_H
#ifndef XI_WRITE
#define XI_WRITE pwrite
#endif
/* Each lane owns disjoint groups (and output offsets) for the entire pass.
 * No shared FILE cursor. Join all started workers before abort or publication. */
typedef struct {XiIndex*x;int in,out;uint64_t width,span;unsigned lane;atomic_bool*stop;} XiMerge;
static inline bool xi_write(int fd,uint64_t pos,const XiEntry*e,size_t n){
    size_t bytes=n*sizeof *e;const uint8_t*p=(const uint8_t*)e;off_t off=(off_t)(pos*sizeof *e);
    while(bytes){ssize_t k=XI_WRITE(fd,p,bytes,off);if(k<0&&errno==EINTR)continue;if(k<=0)return false;p+=k;bytes-=(size_t)k;off+=k;}return true;
}
static inline void *xi_merge_lane(void*v){
    XiMerge*m=v;XiIndex*x=m->x;XiRun runs[XI_FAN];XiEntry buf[XI_BUF];
    uint64_t groups=1+(x->count-1)/m->span;
    for(uint64_t g=m->lane;g<groups;g+=x->workers){
        uint64_t start=g*m->span,end=start;unsigned n=0;
        while(n<XI_FAN&&end<x->count){uint64_t len=x->count-end;if(len>m->width)len=m->width;runs[n++]=(XiRun){.pos=end,.end=end+len};end+=len;}
        size_t used=0;uint64_t at=start;
        for(uint64_t i=start;i<end;i++){
            XI_MERGE_CHECK(x);if(xi_cancelled(x)||atomic_load(m->stop))goto fail;
            unsigned best=n;
            for(unsigned j=0;j<n;j++){XiRun*r=&runs[j];if(!xi_refill(m->in,r))goto fail;if(r->at<r->n&&(best==n||xi_cmp(&r->buf[r->at],&runs[best].buf[runs[best].at])<0))best=j;}
            if(best==n)goto fail;
            XiRun*r=&runs[best];buf[used++]=r->buf[r->at++];
            if(used==XI_BUF||i+1==end){if(!xi_write(m->out,at,buf,used))goto fail;at+=used;used=0;}
        }
    }return NULL;
fail:atomic_store(m->stop,true);return NULL;
}
static inline bool xi_finish(XiIndex*x){
    if(x->sealed)return !x->failed;
    if(!xi_flush(x)||fflush(x->out)){x->failed=true;return false;}
    for(uint64_t width=x->slice;width<x->count;){
        FILE*next=tmpfile();if(!next){x->failed=true;return false;}
        atomic_bool stop=false;pthread_t threads[XI_THREADS];XiMerge lanes[XI_THREADS];unsigned started=0;
        uint64_t span=width>(x->count-1)/XI_FAN?x->count:width*XI_FAN;
        for(unsigned j=0;j<x->workers&&j<1+(x->count-1)/span;j++){
            lanes[j]=(XiMerge){x,fileno(x->out),fileno(next),width,span,j,&stop};
            if(XI_CREATE(&threads[j],NULL,xi_merge_lane,&lanes[j])){atomic_store(&stop,true);break;}started++;
        }
        for(unsigned j=0;j<started;j++)if(pthread_join(threads[j],NULL))abort();
        if(atomic_load(&stop)||xi_cancelled(x)){fclose(next);x->failed=true;return false;}
        fclose(x->out);x->out=next;x->passes++;if(span==x->count)break;width=span;
    }
    if(xi_cancelled(x)||fseeko(x->out,0,SEEK_SET)){x->failed=true;return false;}x->sealed=true;return true;
}
#endif
