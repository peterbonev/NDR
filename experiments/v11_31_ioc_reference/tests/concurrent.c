#define _POSIX_C_SOURCE 200809L
#include "ioc_root.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdatomic.h>
#include <pthread.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>
#ifndef N
#define N 1000000u
#endif
#define HOT 64u
static int distribution;
static hr_store *s;static atomic_int stop,ready,errors;static atomic_uint_fast64_t reads,retries;static uint8_t d[32];
static uint64_t mix(uint64_t x){x^=x>>30;x*=UINT64_C(0xbf58476d1ce4e5b9);x^=x>>27;x*=UINT64_C(0x94d049bb133111eb);return x^(x>>31);}
static void key(uint8_t k[17],uint64_t i){memset(k,0,17);k[0]=6;k[1]=0x20;k[2]=1;k[3]=0x0d;k[4]=0xb8;if(distribution)i=mix(i);for(unsigned j=0;j<8;j++)k[(distribution==2?13:16)-j]=(uint8_t)(i>>(8*j));if(distribution==2){k[14]=1;k[15]=2;k[16]=3;}}
static void *reader(void *arg){uintptr_t x=(uintptr_t)arg+1;int id=hr_reader_acquire(s);assert(id>=0);atomic_fetch_add(&ready,1);while(!atomic_load(&stop)){uint8_t k[64][17];hr_query q[64];hr_batch_hit h[64];unsigned which[64];for(unsigned j=0;j<64;j++){x=x*UINT64_C(6364136223846793005)+1;which[j]=(unsigned)(x>>16)%3;uint64_t i=which[j]==0?x%N:which[j]==1?N+x%HOT:N+HOT+x%1000;key(k[j],i);q[j]=(hr_query){1,k[j],17,15};}if(!hr_lookup_batch(s,(unsigned)id,q,h,64)){atomic_fetch_add(&retries,1);continue;}for(unsigned j=0;j<64;j++){int r=h[j].result;unsigned n=h[j].hits.n;if(h[j].hits.generation!=h[0].hits.generation||(which[j]==0&&(r!=1||n!=1))||(which[j]==1&&!((r==1&&n==2)||(r==0&&!n)))||(which[j]==2&&(r!=0||n)))atomic_fetch_add(&errors,1);}atomic_fetch_add(&reads,64);}hr_reader_release(s,(unsigned)id);return NULL;}
int main(int argc,char **argv){if(argc>1)distribution=atoi(argv[1]);assert(distribution>=0&&distribution<=2);uint32_t cap=1;while(cap<N+HOT*2)cap*=2;uint32_t caps[7]={cap};const char *p="concurrent.journal";unlink(p);size_t arena=128+(size_t)N*81+1000000;uint8_t k[17];s=hr_open(p,1,arena,caps);assert(s&&hr_begin(s));for(unsigned i=0;i<N;i++){key(k,i);assert(hr_add(s,1,k,17,1,1,10,20,1,d));}for(unsigned i=0;i<HOT;i++){key(k,N+i);for(unsigned j=1;j<=2;j++)assert(hr_add(s,1,k,17,j,1,10,20,0,d));}assert(hr_end(s,1));hr_reclaim_quiescent(s);uint32_t before,free0;assert(hr_page_stats(s,&before,&free0));pthread_t th[4];for(uintptr_t i=0;i<4;i++)assert(!pthread_create(&th[i],NULL,reader,(void*)i));while(atomic_load(&ready)!=4){}unsigned rev[HOT];for(unsigned i=0;i<HOT;i++)rev[i]=1;for(unsigned i=0;i<1000;i++){unsigned j=i%HOT;key(k,N+j);assert(hr_begin(s));++rev[j];for(unsigned src=1;src<=2;src++)assert(hr_add(s,1,k,17,src,rev[j],10,20,rev[j]%2==0,d));assert(hr_end(s,1));}atomic_store(&stop,1);for(unsigned i=0;i<4;i++)assert(!pthread_join(th[i],NULL));hr_reclaim_quiescent(s);uint32_t after,free1;assert(hr_page_stats(s,&after,&free1));assert(!atomic_load(&errors)&&atomic_load(&reads)>0);assert(after-before<=64);assert(after-free1==before-free0);printf("distribution=%d ",distribution);printf("PASS %u corpus: 1000 two-source commits, %llu completed reader lookups, %llu retry-limit returns, 0 mixed results; page high-water %u -> %u, reusable %u -> %u, active pages %u\n",N,(unsigned long long)atomic_load(&reads),(unsigned long long)atomic_load(&retries),before,after,free0,free1,after-free1);hr_close(s);s=hr_open(p,0,arena,caps);assert(s&&!hr_readonly(s));for(unsigned j=0;j<HOT;j++){key(k,N+j);hr_hits h;unsigned on=rev[j]%2==0;assert(hr_lookup(s,1,k,17,15,&h)==(int)on&&h.n==2*on);}hr_close(s);unlink(p);printf("PASS %u corpus recovery and all 64 updated keys\n",N);}
