#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <time.h>
#include "ndr_vlan5l_rate.h"
static double now(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return t.tv_sec+t.tv_nsec/1e9;}
int main(void){unsigned pct[]={25,50,75,90,100};for(unsigned p=0;p<5;p++){ndr5_Arena a;assert(ndr5_arena_init(&a,8192,L_WORDS)==ndr5_OK);unsigned target=32768*pct[p]/100,ok=0,full=0,attempt=0;uint64_t retries=0;LResult r;double start=now();while(ok<target&&attempt<1000000){ndr5_Key k={{++attempt,0,0,0,0,0}};ndr5_Status s=l_update(&a,0,k,0,1,true,1,1,false,&r,&retries);if(s==ndr5_OK)ok++;else {assert(s==ndr5_FULL);full++;}}double elapsed=now()-start;printf("target=%u%% admitted=%u attempts=%u bucket_full=%u admission_ops_s=%.0f\n",pct[p],ok,attempt,full,attempt/elapsed);assert(ok==target);ndr5_destroy(&a);}return 0;}
