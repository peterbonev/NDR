#define _POSIX_C_SOURCE 200809L
#include "ioc_root.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#define B 64u
#define GROUPS 4096u
#define Q (B*GROUPS)
static uint8_t keys[Q][17];static double times[GROUPS];
static double ns(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return t.tv_sec*1e9+t.tv_nsec;}
static uint64_t mix(uint64_t x){x^=x>>30;x*=UINT64_C(0xbf58476d1ce4e5b9);x^=x>>27;x*=UINT64_C(0x94d049bb133111eb);return x^(x>>31);}
static void key(uint8_t *k,uint64_t i,int mode){memset(k,0,17);k[0]=6;k[1]=0x20;k[2]=1;k[3]=0xd;k[4]=0xb8;if(mode)i=mix(i);for(unsigned j=0;j<8;j++)k[(mode==2?13:16)-j]=(uint8_t)(i>>(8*j));if(mode==2){k[14]=1;k[15]=2;k[16]=3;}}
static int cmp(const void *a,const void *b){double x=*(const double*)a,y=*(const double*)b;return (x>y)-(x<y);}
int main(int argc,char **argv){assert(argc==3);unsigned n=(unsigned)strtoul(argv[1],0,10),mode=(unsigned)atoi(argv[2]);assert(n&&n<=10000000&&mode<=2);uint32_t cap=1;while(cap<n*3u)cap*=2;uint32_t caps[7]={cap};unlink("batchbench.journal");hr_store *s=hr_open("batchbench.journal",1,128+(size_t)n*81,caps);uint8_t k[17],d[32]={0};assert(s&&hr_begin(s));for(unsigned i=0;i<n;i++){key(k,i,mode);assert(hr_add(s,1,k,17,1,1,1,100,1,d));}assert(hr_end(s,1));hr_reclaim_quiescent(s);
#ifndef BASE_D
 int id=hr_reader_acquire(s);assert(id>=0);
#endif
 for(unsigned miss=0;miss<2;miss++){for(unsigned i=0;i<Q;i++)key(keys[i],miss?n+i:(i*UINT64_C(2654435761))%n,mode);
#ifdef HR_BATCH_MAX
 for(unsigned method=0;method<2;method++){
#else
 for(unsigned method=0;method<1;method++){
#endif
 double sum=0;for(unsigned g=0;g<GROUPS;g++){
#ifdef HR_BATCH_MAX
 hr_query q[B];hr_batch_hit h[B];for(unsigned j=0;j<B;j++)q[j]=(hr_query){1,keys[g*B+j],17,50};
#endif
 double a=ns();
#ifdef HR_BATCH_MAX
 if(method){assert(hr_lookup_batch(s,(unsigned)id,q,h,B));for(unsigned j=0;j<B;j++)assert(h[j].result==(int)!miss&&h[j].hits.n==(unsigned)!miss); }else
#endif
 {for(unsigned j=0;j<B;j++){hr_hits one;
#ifdef BASE_D
 int r=hr_lookup(s,1,keys[g*B+j],17,50,&one);
#else
 int r=hr_lookup_reader(s,(unsigned)id,1,keys[g*B+j],17,50,&one);
#endif
 assert(r==(int)!miss&&one.n==(unsigned)!miss);}}
 double b=ns();times[g]=(b-a)/B;sum+=times[g];}qsort(times,GROUPS,sizeof *times,cmp);printf("n=%u mode=%u miss=%u method=%s avg_ns=%.1f p50_group_ns_per_item=%.1f p95=%.1f p99=%.1f checked=%u\n",n,mode,miss,method?"wave8":"single",sum/GROUPS,times[GROUPS/2],times[GROUPS*95/100],times[GROUPS*99/100],Q);fflush(stdout);}}
#ifndef BASE_D
 hr_reader_release(s,(unsigned)id);
#endif
 hr_close(s);unlink("batchbench.journal");}
