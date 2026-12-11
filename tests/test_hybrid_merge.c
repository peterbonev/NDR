#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
static unsigned created, fail_create;
static atomic_uint writes, ticks;
static unsigned fail_write, cancel_tick;
static int create_test(pthread_t*t,const pthread_attr_t*a,void*(*f)(void*),void*v){if(++created==fail_create)return EAGAIN;return pthread_create(t,a,f,v);}
static ssize_t write_test(int fd,const void*p,size_t n,off_t off){if(atomic_fetch_add(&writes,1)+1==fail_write){errno=ENOSPC;return -1;}return pwrite(fd,p,n,off);}
#define XI_CREATE create_test
#define XI_WRITE write_test
#define XI_MERGE_CHECK(x) do {if(atomic_fetch_add(&ticks,1)+1==cancel_tick)atomic_store((atomic_bool*)(x)->cancel,true);}while(0)
#include "ndr_external_index.h"
static void sort_test(void){
    const size_t sizes[]={0,1,2,3,19,20,21,63,64,65,127,128,129,2048,8193};
    XiEntry*a=malloc(8193*sizeof *a),*b=malloc(8193*sizeof *b);assert(a&&b);uint64_t cases=0,records=0;
    for(unsigned z=0;z<sizeof sizes/sizeof sizes[0];z++)for(unsigned kind=0;kind<8;kind++)for(unsigned rep=0;rep<12;rep++){
        size_t n=sizes[z];uint64_t r=rep+1;
        for(size_t i=0;i<n;i++){r=r*UINT64_C(6364136223846793005)+1;uint64_t k=kind==0?r:kind==1?i:kind==2?n-i:kind==3?(i<n/2?i:n-i):kind==4?i%5:kind==5?UINT64_MAX-i:kind==6?0:r%3;
            a[i]=(XiEntry){k,kind==6?1:i+1,kind==6?0:i*64,kind==6?0:i%4,0,0,1,60,60};}
        memcpy(b,a,n*sizeof *a);qsort(b,n,sizeof *b,xi_cmp);xi_hybrid(a,n);assert(!memcmp(a,b,n*sizeof *a));
        /* Force the depth-limit fallback independently. */
        for(size_t i=0;i<n/2;i++)xi_swap(a+i,a+n-1-i);
        xi_intro(a,n,0);assert(!memcmp(a,b,n*sizeof *a));cases+=2;records+=2*n;
    }
    free(a);free(b);printf("sort_cases=%llu record_comparisons=%llu\n",(unsigned long long)cases,(unsigned long long)records);
}
static void fill(XiIndex*x){for(unsigned i=0;i<4099;i++){XiEntry e={4099-i,i+1,i*64,i%4,0,0,1,60,60};assert(xi_push(x,e));}assert(xi_flush(x));}
static void merge_test(unsigned workers){
    atomic_bool cancelled=false;XiIndex x={0};
    for(unsigned kind=0;kind<4;kind++){
        assert(xi_init(&x,32,workers,&cancelled));fill(&x);atomic_store(&ticks,0);atomic_store(&writes,0);
        if(kind==0)fail_create=created+(workers>1?2:1);
        if(kind==1)fail_write=3;
        if(kind==2)cancel_tick=200;
        if(kind<3){assert(!xi_finish(&x)&&!x.sealed&&x.failed);XiEntry e;uint64_t rank;assert(xi_next(&x,&e,&rank)==-1);}
        else{assert(xi_finish(&x));for(unsigned i=0;i<4099;i++){XiEntry e;uint64_t rank;assert(xi_next(&x,&e,&rank)==1&&rank==i+1&&e.ns==i+1&&e.ordinal==4099-i);}XiEntry e;uint64_t rank;assert(xi_next(&x,&e,&rank)==0);}
        xi_close(&x);fail_create=fail_write=cancel_tick=0;atomic_store(&cancelled,false);
    }printf("workers=%u merge creation failure, ENOSPC, cancellation, clean restart PASS\n",workers);
}
int main(void){sort_test();merge_test(1);merge_test(4);return 0;}
