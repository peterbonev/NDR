#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <time.h>
#include "ndr_vlan5m_rate.h"
static ndr5_Arena a;
static atomic_uint_fast64_t retries;
static ndr5_Key key(unsigned k){return (ndr5_Key){{k,0,0,0,0,0}};}
static ndr5_Status put(unsigned w,unsigned k,uint64_t sec,MResult *r){uint64_t n=0;ndr5_Status s=m_update(&a,w,key(k),0,sec,true,2,1,false,r,&n);atomic_fetch_add(&retries,n);return s;}
static void *worker(void *p){unsigned w=*(unsigned*)p;for(unsigned i=0;i<128;i++){MResult r;assert(put(w,42,1,&r)==ndr5_OK);assert(r.rate.v[K_RATE]==r.rate.v[K_ALL]&&r.rate.v[K_WIRE64]==2*r.rate.v[K_ALL]&&r.gen==1);}return NULL;}
static double now(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return t.tv_sec+t.tv_nsec/1e9;}
int main(void){assert(m_init(&a,16)==ndr5_OK);pthread_t t[8];unsigned ids[8];double start=now();for(unsigned i=0;i<8;i++){ids[i]=i;assert(!pthread_create(t+i,NULL,worker,ids+i));}for(unsigned i=0;i<8;i++)assert(!pthread_join(t[i],NULL));double elapsed=now()-start;uint64_t v[M_WORDS];unsigned shard=m_hash(key(42),0)%a.roots;ndr5_read_state(&a,shard,v);unsigned found=0;for(unsigned i=0;i<M_SLOTS;i++){uint64_t *x=v+1+i*M_STRIDE;if(x[K_USED]&&x[0]==42){found++;assert(x[K_ALL]==1024&&x[K_WIRE64]==2048);}}assert(found==1);MResult r;assert(put(0,42,2,&r)==ndr5_OK&&r.rate.v[K_ALL]==1);assert(put(0,42,1,&r)==ndr5_UNCHANGED);printf("PASS 1024 concurrent observations, unique key, exact counts, late rejection, retries=%llu concurrent_ops_s=%.0f\n",(unsigned long long)atomic_load(&retries),1024/elapsed);start=now();for(unsigned i=0;i<1024;i++)assert(put(0,42,2,&r)==ndr5_OK);printf("snapshot_bytes=%zu single_worker_ops_s=%.0f\n",sizeof v,1024/(now()-start));ndr5_destroy(&a);return 0;}
