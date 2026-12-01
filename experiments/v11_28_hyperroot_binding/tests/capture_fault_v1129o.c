#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
/* Test-only wrappers: simulate a read error at the first classic PCAP
 * record header and a failure of the first packet's realtime clock. */
size_t __real_fread(void *,size_t,size_t,FILE *);
int __real_ferror(FILE *);
int __real_clock_gettime(clockid_t,struct timespec *);
static _Thread_local FILE *failed_stream;
static _Thread_local int clock_failed;
size_t __wrap_fread(void *ptr,size_t size,size_t n,FILE *f){
    const char *mode=getenv("NDR_TEST_FAULT");
    if(mode&&!strcmp(mode,"read")&&size==1&&n==16&&ftell(f)==24){failed_stream=f;errno=EIO;return 0;}
    return __real_fread(ptr,size,n,f);
}
int __wrap_ferror(FILE *f){return f==failed_stream?1:__real_ferror(f);}
int __wrap_clock_gettime(clockid_t id,struct timespec *ts){
    const char *mode=getenv("NDR_TEST_FAULT");
    if(mode&&!strcmp(mode,"clock")&&id==CLOCK_REALTIME&&!clock_failed){clock_failed=1;errno=EIO;return -1;}
    return __real_clock_gettime(id,ts);
}
