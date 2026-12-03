#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include "ndr_vlan5l_rate.h"
static ndr5_Arena a;
static atomic_uint_fast64_t retries;
static ndr5_Key key(unsigned k){return (ndr5_Key){{k,0,0,0,0,0}};}
static ndr5_Status put(unsigned w,unsigned k,uint64_t sec,LResult *r){uint64_t n=0;ndr5_Status s=l_update(&a,w,key(k),0,sec,true,2,1,false,r,&n);atomic_fetch_add(&retries,n);return s;}
static void *worker(void *p){unsigned w=*(unsigned*)p;for(unsigned i=0;i<2000;i++){LResult r;assert(put(w,5,619,&r)==ndr5_OK);assert(r.rate.v[K_RATE]==r.rate.v[K_ALL]);assert(r.rate.v[K_WIRE64]==2*r.rate.v[K_ALL]);assert(r.generation==2);}return NULL;}
int main(void){assert(ndr5_arena_init(&a,1,L_WORDS)==ndr5_OK);LResult r;for(unsigned i=1;i<=4;i++)assert(put(0,i,1,&r)==ndr5_OK);assert(put(0,5,618,&r)==ndr5_FULL);pthread_t t[8];unsigned ids[8];for(unsigned i=0;i<8;i++){ids[i]=i;assert(!pthread_create(t+i,NULL,worker,ids+i));}for(unsigned i=0;i<8;i++)assert(!pthread_join(t[i],NULL));uint64_t v[L_WORDS];ndr5_read_state(&a,0,v);unsigned found=0;for(unsigned i=0;i<L_WAYS;i++){uint64_t *x=v+1+i*L_STRIDE;if(x[0]==5){found++;assert(x[K_ALL]==16000&&x[K_WIRE64]==32000&&x[L_GEN]==2);}}assert(found==1);assert(put(0,1,618,&r)==ndr5_UNCHANGED);assert(put(0,2,1,&r)==ndr5_UNCHANGED);assert(put(0,5,618,&r)==ndr5_UNCHANGED);assert(put(0,5,620,&r)==ndr5_OK&&r.rate.v[K_ALL]==1&&r.generation==2);printf("PASS 16000 concurrent observations; TTL boundary, stale admission and reset; retries=%llu\n",(unsigned long long)atomic_load(&retries));ndr5_destroy(&a);return 0;}
