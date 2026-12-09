#define _POSIX_C_SOURCE 200809L
#include "ioc_root.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <assert.h>
#include <time.h>
#include <unistd.h>
#include <sys/resource.h>
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec/1e9;}
/* Synthetic IPv6 keys: documentation prefix 2001:db8::/32, no real IOCs. */
static void key(uint8_t k[17],uint64_t i){for(unsigned j=0;j<17;j++)k[j]=0;k[0]=6;k[1]=0x20;k[2]=1;k[3]=0x0d;k[4]=0xb8;for(unsigned j=0;j<8;j++)k[16-j]=(uint8_t)(i>>(8*j));}
int main(int argc,char **argv){assert(argc==2);uint64_t n=strtoull(argv[1],NULL,10);assert(n&&n<=10000000);uint32_t cap=1;while(cap<n*3)cap*=2;uint32_t caps[7]={cap};size_t arena=128+(size_t)n*81+200000;const char *p="bench.journal";unlink(p);uint8_t d[32]={0},k[17];hr_hits h;double a=now();hr_store *s=hr_open(p,1,arena,caps);assert(s&&hr_begin(s));for(uint64_t i=0;i<n;i++){key(k,i);if(!hr_add(s,1,k,17,1,1,1,100,1,d)){fprintf(stderr,"admission failed at %llu\n",(unsigned long long)i);return 1;}}assert(hr_end(s,1));double b=now();hr_reclaim_quiescent(s);uint64_t hit=0,miss=0,q=200000;double c=now();for(uint64_t j=0;j<q;j++){uint64_t i=(j*UINT64_C(2654435761))%n;key(k,i);int r=hr_lookup(s,1,k,17,50,&h);if(r==1&&h.n==1)hit++;else return 2;}double e=now();for(uint64_t j=0;j<q;j++){key(k,n+j);int r=hr_lookup(s,1,k,17,50,&h);if(r==0)miss++;else return 3;}double f=now();double upd0=now();for(unsigned i=0;i<100;i++){key(k,(uint64_t)i*n/100);assert(hr_begin(s));assert(hr_add(s,1,k,17,1,2,1,100,0,d));assert(hr_end(s,1));assert(hr_lookup(s,1,k,17,50,&h)==0);}double upd1=now();uint64_t bytes=hr_bytes(s);hr_close(s);double g=now();s=hr_open(p,0,arena,caps);assert(s&&!hr_readonly(s));double z=now();key(k,n-1);assert(hr_lookup(s,1,k,17,50,&h)==1);struct rusage u;getrusage(RUSAGE_SELF,&u);printf("records=%llu capacity=%u journal_bytes=%llu build_s=%.3f hit_ns=%.1f miss_ns=%.1f replay_s=%.3f incremental_us=%.1f peak_rss_KiB=%ld hits=%llu misses=%llu\n",(unsigned long long)n,cap,(unsigned long long)bytes,b-a,(e-c)*1e9/q,(f-e)*1e9/q,z-g,(upd1-upd0)*1e6/100,u.ru_maxrss,(unsigned long long)hit,(unsigned long long)miss);hr_close(s);unlink(p);}
