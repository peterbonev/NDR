#define _POSIX_C_SOURCE 200809L
/* Offline reference screen. No sockets, replay, alarm or retention authority. */
#include "ndr_ioc.h"
#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
static uint32_t u32(const unsigned char *p,int little){uint32_t x=0;for(unsigned i=0;i<4;i++)x=(x<<8)|p[little?3-i:i];return x;}
static unsigned u16(const unsigned char *p,int little){return little?(unsigned)p[0]+256u*p[1]:(unsigned)p[1]+256u*p[0];}
static int number(const char *s,uint64_t *v){char *e=NULL;errno=0;if(!s||*s<'0'||*s>'9')return 0;unsigned long long x=strtoull(s,&e,10);if(errno||*e||!x)return 0;*v=x;return 1;}
static uint64_t ticks(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return 0;return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;}
/* Fixed 100ns bins, last bin includes >=100us. No allocation per batch.
 * Quantiles describe lookup-call latency, never individual packet latency. */
#define LAT_BINS 1001u
typedef struct {uint64_t bins[LAT_BINS],n,max;} Latency;
static void record(Latency *l,uint64_t ns){unsigned b=ns>=100000u?1000u:(unsigned)(ns/100u);l->bins[b]++;l->n++;if(ns>l->max)l->max=ns;}
static unsigned percentile(const Latency*l,unsigned p){if(!l->n)return 0;uint64_t rank=(l->n/100u)*p+((l->n%100u)*p+99u)/100u,acc=0;for(unsigned i=0;i<LAT_BINS;i++){acc+=l->bins[i];if(acc>=rank)return i;}return LAT_BINS-1;}
static const char *names[]={"skip","miss","candidate","hold"};
typedef struct {ni_packet p;uint64_t ns;unsigned cap,wire;int parse;} Item;
static int flush(ni_worker *w,Item *x,unsigned n,uint64_t generation,uint64_t totals[4],uint64_t *work,Latency *lat){
 ni_packet p[NI_MAX_PACKETS];ni_result r[NI_MAX_PACKETS];for(unsigned i=0;i<n;i++)p[i]=x[i].p;
 uint64_t before=ticks();int ok=ni_packets(w,p,r,n);uint64_t after=ticks();if(!ok||!before||after<before)return 0;*work+=after-before;record(lat,after-before);
 for(unsigned i=0;i<n;i++){ni_status status=x[i].parse<0?NI_HOLD:x[i].parse==0?NI_SKIP:r[i].status;char a[INET6_ADDRSTRLEN]="",b[INET6_ADDRSTRLEN]="";if(x[i].parse>0){int af=p[i].ip_version==4?AF_INET:AF_INET6;if(!inet_ntop(af,p[i].src,a,sizeof a)||!inet_ntop(af,p[i].dst,b,sizeof b)||(p[i].utc_sec&&r[i].generation!=generation))return 0;}
  if(status>NI_HOLD)return 0;
  totals[status]++;if(printf("%"PRIu64",%"PRIu64",%"PRIu64",%u,%u,%u,%u,%s,%u,%s,%u,%u,%s,%"PRIu64"\n",p[i].ref.sequence,p[i].ref.frame_offset,x[i].ns,x[i].cap,x[i].wire,p[i].ip_version,p[i].protocol,a,p[i].sport,b,p[i].dport,p[i].have_ports,names[status],x[i].parse>0?r[i].generation:0)<0)return 0;
 }return 1;
}
int main(int argc,char **argv){
 if(argc!=7){fprintf(stderr,"usage: %s CAPTURE.pcap JOURNAL GENERATION UNIFORM_CAPACITY ARENA_BYTES BATCH_WIDTH\n",argv[0]);return 2;}
 uint64_t gen,cap,arena,width;if(!number(argv[3],&gen)||!number(argv[4],&cap)||cap>UINT32_MAX||!number(argv[5],&arena)||arena>SIZE_MAX||!number(argv[6],&width)||width>NI_MAX_PACKETS)return 2;
 uint32_t caps[7];for(unsigned i=0;i<7;i++)caps[i]=(uint32_t)cap;
 FILE *f=fopen(argv[1],"rb");if(!f){perror("pcap");return 2;}
 unsigned char h[24];int little=0,nano=0,rc=2;hr_store *s=NULL;ni_worker w={0};unsigned char *buf=NULL;
 if(fread(h,1,24,f)!=24)goto done;
 if(!memcmp(h,"\xd4\xc3\xb2\xa1",4))little=1;else if(!memcmp(h,"\xa1\xb2\xc3\xd4",4))little=0;else if(!memcmp(h,"\x4d\x3c\xb2\xa1",4))little=nano=1;else if(!memcmp(h,"\xa1\xb2\x3c\x4d",4))nano=1;else goto done;
 uint32_t snap=u32(h+16,little);if(u16(h+4,little)!=2||u16(h+6,little)!=4||u32(h+20,little)!=1||!snap||snap>16777216u)goto done;
 buf=malloc(snap);s=hr_open_history(argv[2],(size_t)arena,caps,gen);if(!buf||!s||!ni_open(&w,s))goto done;
 if(puts("sequence,frame_offset,ts_ns,caplen,wirelen,ip_version,protocol,src,sport,dst,dport,have_ports,status,generation")==EOF)goto done;
 Item items[NI_MAX_PACKETS];unsigned n=0;uint64_t seq=0,offset=24,totals[4]={0},work=0,start=ticks();Latency lat={0};
 for(;;){size_t got=fread(h,1,16,f);if(!got&&feof(f)&&!ferror(f))break;if(got!=16)goto done;uint32_t sec=u32(h,little),sub=u32(h+4,little),len=u32(h+8,little),wire=u32(h+12,little);
  if(sub>=(nano?1000000000u:1000000u)||len>snap||len>wire||offset>UINT64_MAX-16u-len||seq==UINT64_MAX||fread(buf,1,len,f)!=len)goto done;
  Item *v=&items[n++];*v=(Item){.p={.ref={1,++seq,offset+16,0,0},.utc_sec=sec},.ns=(uint64_t)sec*UINT64_C(1000000000)+(uint64_t)sub*(nano?1u:1000u),.cap=len,.wire=wire};
  v->parse=ni_ethernet(buf,len,&v->p);
  /* Do not silently classify unsupported IPv6 extension/fragment layouts as negative. */
  if(v->parse>0&&v->p.ip_version==6&&(v->p.protocol==0||v->p.protocol==43||v->p.protocol==44||v->p.protocol==50||v->p.protocol==51||v->p.protocol==60||v->p.protocol==135||v->p.protocol==139||v->p.protocol==140)){v->parse=-1;v->p.ip_version=0;}
  offset+=16u+len;if(n==width){if(!flush(&w,items,n,gen,totals,&work,&lat))goto done;n=0;}
 }
 if(n&&!flush(&w,items,n,gen,totals,&work,&lat))goto done;
 if(fflush(stdout)||ferror(stdout)||!start||ticks()<start)goto done;
 fprintf(stderr,"reference_screen packets=%"PRIu64" skip=%"PRIu64" miss=%"PRIu64" candidate=%"PRIu64" hold=%"PRIu64" lookup_ns=%"PRIu64" total_ns=%"PRIu64" generation=%"PRIu64" authority=false\n",seq,totals[0],totals[1],totals[2],totals[3],work,ticks()-start,gen);
 fprintf(stderr,"batch_latency width=%"PRIu64" calls=%"PRIu64" bin_ns=100 overflow_bin=1000 p50_bin=%u p95_bin=%u p99_bin=%u max_ns=%"PRIu64"\n",width,lat.n,percentile(&lat,50),percentile(&lat,95),percentile(&lat,99),lat.max);rc=0;
 done: if(rc)fprintf(stderr,"HOLD: incomplete/unsupported capture, history or output; discard partial CSV\n");ni_close(&w);if(s)hr_close(s);free(buf);fclose(f);return rc;
}
