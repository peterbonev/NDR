#define _POSIX_C_SOURCE 200809L
/* Synthetic metadata bench only. No packet generation onto a network. */
#include "ndr_ioc.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#define NQ 262144u
#define BINS 1001u
static uint64_t ticks(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;}
static uint64_t mix(uint64_t x){x^=x>>30;x*=UINT64_C(0xbf58476d1ce4e5b9);x^=x>>27;x*=UINT64_C(0x94d049bb133111eb);return x^(x>>31);}
static void key(uint8_t *k,uint64_t i,unsigned profile){memset(k,0,17);k[0]=6;k[1]=0x20;k[2]=1;k[3]=0x0d;k[4]=0xb8;uint64_t z=mix(i);for(unsigned j=0;j<8;j++)k[(profile?13:16)-j]=(uint8_t)(z>>(8*j));if(profile){k[14]=1;k[15]=2;k[16]=3;}}
typedef struct {hr_store*s;const ni_packet*p;unsigned width;pthread_barrier_t*bar;uint64_t begin,end,ns,h[BINS],checks;} Work;
static void waitbar(pthread_barrier_t *b){int v=pthread_barrier_wait(b);assert(v==0||v==PTHREAD_BARRIER_SERIAL_THREAD);}
static void*worker(void*arg){Work*w=arg;ni_worker r={0};assert(ni_open(&r,w->s));ni_result out[NI_MAX_PACKETS];waitbar(w->bar);w->begin=ticks();for(unsigned i=0;i<NQ;i+=w->width){unsigned n=w->width;uint64_t a=ticks();assert(ni_packets(&r,w->p+i,out,n));uint64_t dt=ticks()-a;w->ns+=dt;w->h[dt>=100000?1000:dt/100]++;for(unsigned j=0;j<n;j++){unsigned hit=(i+j)%2==0;assert(out[j].status==(hit?NI_CANDIDATE:NI_MISS)&&out[j].generation==1&&out[j].count==4&&out[j].match[0].result==(int)hit&&out[j].ref.sequence==i+j+1);w->checks++;}}w->end=ticks();ni_close(&r);return NULL;}
static unsigned quant(const uint64_t*h,uint64_t n,unsigned p){uint64_t want=(n*p+99)/100,acc=0;for(unsigned i=0;i<BINS;i++){acc+=h[i];if(acc>=want)return i;}assert(0);return 0;}
int main(int argc,char**argv){assert(argc==3);unsigned n=(unsigned)strtoul(argv[1],0,10),profile=(unsigned)atoi(argv[2]);assert(n&&n<=1000000&&profile<=1);uint32_t cap=1;while(cap<n*3u)cap*=2;uint32_t caps[7]={cap};size_t bytes=128+(size_t)n*81;const char*path="i40t-worker.journal";unlink(path);hr_store*s=hr_open(path,1,bytes,caps);uint8_t k[17],digest[32]={1};assert(s&&hr_begin(s));for(unsigned i=0;i<n;i++){key(k,i,profile);assert(hr_add(s,1,k,17,1,1,1,100,1,digest));}assert(hr_end(s,1));hr_close(s);s=hr_open_history(path,bytes,caps,1);assert(s);
 ni_packet*p=calloc(4u*NQ,sizeof(*p));assert(p);for(unsigned w=0;w<4;w++)for(unsigned i=0;i<NQ;i++){uint64_t j=mix(i+UINT64_C(0x1234)+(uint64_t)w*NQ)%n;if(i%2)j+=n;key(k,j,profile);p[w*NQ+i]=(ni_packet){.ref={1,i+1,0,0,0},.utc_sec=50,.ip_version=6,.protocol=6,.have_ports=1,.sport=1234,.dport=443,.dst={0x20,1,0x0d,0xb8,0xff}};memcpy(p[w*NQ+i].src,k+1,16);}
 unsigned widths[]={1,4,8,16};for(unsigned rep=0;rep<3;rep++)for(unsigned workers=1;workers<=4;workers*=2)for(unsigned j=0;j<4;j++){unsigned width=widths[rep==1?3-j:j];pthread_barrier_t bar;assert(!pthread_barrier_init(&bar,NULL,workers));pthread_t t[4];Work w[4]={0};for(unsigned i=0;i<workers;i++){w[i]=(Work){.s=s,.p=p+i*NQ,.width=width,.bar=&bar};assert(!pthread_create(t+i,NULL,worker,w+i));}uint64_t first=UINT64_MAX,last=0,ns=0,checks=0,h[BINS]={0};for(unsigned i=0;i<workers;i++){assert(!pthread_join(t[i],NULL));if(w[i].begin<first)first=w[i].begin;if(w[i].end>last)last=w[i].end;ns+=w[i].ns;checks+=w[i].checks;for(unsigned z=0;z<BINS;z++)h[z]+=w[i].h[z];}assert(!pthread_barrier_destroy(&bar));uint64_t calls=checks/width;assert(checks==(uint64_t)workers*NQ);printf("corpus=%u profile=%u rep=%u workers=%u width=%u packets=%"PRIu64" throughput_pps=%.0f mean_lookup_ns_per_packet=%.1f p50_bin=%u p95_bin=%u p99_bin=%u bin_ns=100 overflow_bin=1000\n",n,profile,rep+1,workers,width,checks,(double)checks*1e9/(last-first),(double)ns/checks,quant(h,calls,50),quant(h,calls,95),quant(h,calls,99));fflush(stdout);}
 free(p);hr_close(s);assert(!unlink(path));return 0;}
