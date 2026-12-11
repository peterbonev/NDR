#define _POSIX_C_SOURCE 200809L
#include "ndr_ioc.h"
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sched.h>
#include <inttypes.h>
#define READERS 8u
#define TX 128u
#define KEYS 32u
static const uint32_t caps[7]={512,512,64,64,64,64,64};
static hr_store *store;
static _Atomic unsigned ready, stop;
static _Atomic uint64_t seen[READERS];
typedef struct {unsigned id;uint64_t batches,holds,packets,transitions;} Stats;
static void key(unsigned i,uint8_t k[5]){k[0]=4;k[1]=192;k[2]=0;k[3]=2;k[4]=(uint8_t)i;}
static void publish(unsigned tx){uint8_t d[32]={1},k[5];assert(hr_begin(store));for(unsigned i=0;i<KEYS;i++){key(i,k);assert(hr_add(store,1,k,5,1,tx,10,20,tx%2,d));}assert(hr_end(store,tx%5!=0));}
static void *reader(void *arg){Stats *s=arg;ni_worker w={0};assert(ni_open(&w,store));ni_packet p[16]={0};ni_result r[16];for(unsigned i=0;i<16;i++){p[i].ref=(ni_ref){s->id+1,i+1,100+i,1,2};p[i].utc_sec=15;p[i].ip_version=4;p[i].protocol=6;p[i].have_ports=1;p[i].sport=1234;p[i].dport=443;uint8_t a[5],b[5];key(2*i,a);key(2*i+1,b);memcpy(p[i].src,a+1,4);memcpy(p[i].dst,b+1,4);}atomic_fetch_add(&ready,1);uint64_t last=0;
 do {int ok=ni_packets(&w,p,r,16);if(!ok){s->holds++;for(unsigned i=0;i<16;i++)assert(r[i].status==NI_HOLD);continue;}uint64_t g=r[0].generation;assert(g>=last&&g<=TX&&g%5!=0);for(unsigned i=0;i<16;i++){assert(r[i].generation==g&&r[i].evaluated_mask==15&&r[i].count==4);assert(r[i].ref.capture==p[i].ref.capture&&r[i].ref.sequence==p[i].ref.sequence&&r[i].ref.frame_offset==p[i].ref.frame_offset&&r[i].ref.section==1&&r[i].ref.interface==2);assert(r[i].status==(g%2?NI_CANDIDATE:NI_MISS));for(unsigned j=0;j<4;j++){unsigned hit=j<2&&g%2;assert(r[i].match[j].result==(int)hit&&r[i].match[j].hits.n==hit&&r[i].match[j].hits.generation==g);if(hit)assert(r[i].match[j].hits.offsets[0]>=64);}}s->batches++;s->packets+=16;if(g!=last){s->transitions++;last=g;atomic_store(&seen[s->id],g);}sched_yield();}while(!atomic_load(&stop));ni_close(&w);return NULL;}
int main(int argc,char **argv){assert(argc==2);store=hr_open(argv[1],1,4<<20,caps);assert(store&&hr_lockfree(store));publish(1);pthread_t th[READERS];Stats stats[READERS]={0};for(unsigned i=0;i<READERS;i++){stats[i].id=i;assert(!pthread_create(&th[i],NULL,reader,&stats[i]));}while(atomic_load(&ready)!=READERS)sched_yield();unsigned commits=1,aborts=0;for(unsigned tx=1;tx<=TX;tx++){if(tx>1){publish(tx);if(tx%5==0){aborts++;continue;}commits++;}for(unsigned i=0;i<READERS;i++)while(atomic_load(&seen[i])<tx)sched_yield();}atomic_store(&stop,1);uint64_t b=0,h=0,p=0,t=0;for(unsigned i=0;i<READERS;i++){assert(!pthread_join(th[i],NULL));assert(stats[i].transitions==commits);b+=stats[i].batches;h+=stats[i].holds;p+=stats[i].packets;t+=stats[i].transitions;}uint32_t alloc,free_pages;hr_reclaim_quiescent(store);assert(hr_page_stats(store,&alloc,&free_pages)&&alloc>=free_pages);hr_close(store);store=hr_open_history(argv[1],4<<20,caps,TX);assert(store&&hr_is_history(store));uint8_t k[5];key(1,k);hr_hits hit;assert(hr_lookup(store,1,k,5,15,&hit)==0&&hit.generation==TX);hr_close(store);printf("{\"commits\":%u,\"aborts\":%u,\"readers\":%u,\"generation_observations\":%"PRIu64",\"batches\":%"PRIu64",\"packets\":%"PRIu64",\"pin_fail_batches\":%"PRIu64",\"pages_allocated\":%u,\"pages_reusable\":%u}\n",commits,aborts,READERS,t,b,p,h,alloc,free_pages);return 0;}
