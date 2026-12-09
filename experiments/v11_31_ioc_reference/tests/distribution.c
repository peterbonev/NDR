#define _POSIX_C_SOURCE 200809L
#include "ioc_root.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/resource.h>
static double now(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return t.tv_sec+t.tv_nsec/1e9;}
/* Bijective on 64-bit inputs, then embedded in the IPv6 documentation prefix. */
static uint64_t mix(uint64_t x){x^=x>>30;x*=UINT64_C(0xbf58476d1ce4e5b9);x^=x>>27;x*=UINT64_C(0x94d049bb133111eb);return x^(x>>31);}
static void key(uint8_t k[17],uint64_t i,int collision){memset(k,0,17);k[0]=6;k[1]=0x20;k[2]=1;k[3]=0x0d;k[4]=0xb8;uint64_t x=mix(i);for(unsigned j=0;j<8;j++)k[(collision?13:16)-j]=(uint8_t)(x>>(8*j));if(collision){k[14]=1;k[15]=2;k[16]=3;}}
int main(int argc,char **argv){assert(argc==3);uint64_t n=strtoull(argv[1],0,10);int collision=atoi(argv[2]);assert(n&&n<=10000000);uint32_t cap=1;while(cap<n*3)cap*=2;uint32_t caps[7]={cap};size_t arena=128+(size_t)n*81;const char *p="distribution.journal";unlink(p);uint8_t d[32]={0},k[17];hr_hits h;double a=now();hr_store *s=hr_open(p,1,arena,caps);assert(s&&hr_begin(s));for(uint64_t i=0;i<n;i++){key(k,i,collision);assert(hr_add(s,1,k,17,1,1,1,100,1,d));}assert(hr_end(s,1));hr_reclaim_quiescent(s);double b=now();uint64_t q=200000;for(uint64_t j=0;j<q;j++){key(k,(j*UINT64_C(2654435761))%n,collision);assert(hr_lookup(s,1,k,17,50,&h)==1&&h.n==1);}double e=now();for(uint64_t j=0;j<q;j++){key(k,n+j,collision);assert(hr_lookup(s,1,k,17,50,&h)==0);}double f=now();struct rusage u;getrusage(RUSAGE_SELF,&u);printf("records=%llu distribution=%s build_s=%.3f hit_ns=%.1f miss_ns=%.1f peak_rss_KiB=%ld hits=%llu misses=%llu\n",(unsigned long long)n,collision?"same-selector":"scattered",b-a,(e-b)*1e9/q,(f-e)*1e9/q,u.ru_maxrss,(unsigned long long)q,(unsigned long long)q);hr_close(s);unlink(p);}
