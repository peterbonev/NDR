#define _POSIX_C_SOURCE 200809L
#include "ioc_root.h"
#include <assert.h>
#include <stdio.h>
#include <stdatomic.h>
#include <pthread.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
static const uint32_t caps[7]={256,256,256,256,256,256,256};
static const uint8_t dig[32]={1};
static const uint8_t ip[]={4,192,0,2,1};
static const uint8_t ip6[]={6,0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1};
static const uint8_t endpoint[]={4,192,0,2,1,0,80};
static const uint8_t hash[32]={3};
static const char *path="test.journal",*copy="test.copy";
static hr_store *s;
static atomic_int stop, errors, ready;
static atomic_uint_fast64_t reads;
static void add(unsigned t,const void *k,unsigned n,unsigned src,uint64_t rev,int active){assert(hr_add(s,t,k,n,src,rev,10,20,active,dig));}
static void check(unsigned t,const void *k,unsigned n,uint64_t now,unsigned want){hr_hits h;assert(hr_lookup(s,t,k,n,now,&h)==(want?1:0));assert(h.n==want);for(unsigned i=0;i<h.n;i++)assert(h.offsets[i]>=64);}
static void *reader(void *arg){(void)arg;int id=hr_reader_acquire(s);assert(id>=0);atomic_fetch_add(&ready,1);while(!atomic_load(&stop)){hr_hits h;int r=hr_lookup_reader(s,(unsigned)id,1,ip,sizeof ip,15,&h);if(r<0||(h.n!=0&&h.n!=2))atomic_fetch_add(&errors,1);atomic_fetch_add(&reads,1);}hr_reader_release(s,(unsigned)id);return NULL;}
static void prefix(const uint8_t *p,size_t n){int f=open(copy,O_WRONLY|O_CREAT|O_TRUNC,0600);assert(f>=0);assert(write(f,p,n)==(ssize_t)n);assert(!close(f));}
int main(void){unlink(path);unlink(copy);s=hr_open(path,1,1<<20,caps);assert(s&&hr_lockfree(s));check(1,ip,sizeof ip,15,0);assert(hr_begin(s));add(1,ip,sizeof ip,1,1,1);add(1,ip,sizeof ip,2,1,1);add(1,ip6,sizeof ip6,1,1,1);add(2,endpoint,sizeof endpoint,1,1,1);add(3,"example.test",12,1,1,1);add(4,"https://example.test/a",22,1,1,1);add(5,hash,32,1,1,1);add(6,hash,20,1,1,1);add(7,hash,16,1,1,1);check(1,ip,sizeof ip,15,0);assert(hr_end(s,1));uint64_t first=hr_bytes(s);check(1,ip,sizeof ip,10,2);check(1,ip,sizeof ip,20,0);check(1,ip,sizeof ip,9,0);check(1,ip6,sizeof ip6,15,1);check(2,endpoint,sizeof endpoint,15,1);check(3,"example.test",12,15,1);check(4,"https://example.test/a",22,15,1);check(5,hash,32,15,1);check(6,hash,20,15,1);check(7,hash,16,15,1);puts("PASS seven types, dual stack, atomic initial publication, expiry bounds");
assert(hr_begin(s));add(1,ip,sizeof ip,1,1,1);assert(hr_end(s,1));assert(hr_bytes(s)==first+64);assert(hr_begin(s));assert(!hr_add(s,1,ip,sizeof ip,1,1,10,20,0,dig));assert(!hr_end(s,1));check(1,ip,sizeof ip,15,2);puts("PASS idempotence, conflicting revision, automatic abort");
assert(hr_begin(s));add(1,ip,sizeof ip,1,2,0);add(1,ip,sizeof ip,2,2,0);assert(hr_end(s,0));check(1,ip,sizeof ip,15,2);puts("PASS explicit abort");
assert(hr_begin(s));add(1,ip,sizeof ip,1,2,0);add(1,ip,sizeof ip,2,2,0);assert(hr_end(s,1));check(1,ip,sizeof ip,15,0);assert(hr_begin(s));assert(!hr_add(s,1,ip,sizeof ip,1,1,10,20,1,dig));assert(!hr_end(s,1));check(1,ip,sizeof ip,15,0);puts("PASS tombstone and stale revision rejection");
hr_reclaim_quiescent(s);pthread_t th[4];for(unsigned i=0;i<4;i++)assert(!pthread_create(&th[i],NULL,reader,NULL));while(atomic_load(&ready)!=4){}for(uint64_t rev=3;rev<=102;rev++){assert(hr_begin(s));add(1,ip,sizeof ip,1,rev,rev%2);add(1,ip,sizeof ip,2,rev,rev%2);assert(hr_end(s,1));}atomic_store(&stop,1);for(unsigned i=0;i<4;i++)assert(!pthread_join(th[i],NULL));assert(!atomic_load(&errors)&&atomic_load(&reads)>0);printf("PASS concurrent publication: %llu reader lookups, 0 mixed results; automatic retired-root collection\n",(unsigned long long)atomic_load(&reads));hr_reclaim_quiescent(s);assert(hr_begin(s));add(1,ip,sizeof ip,1,103,1);add(1,ip,sizeof ip,2,103,1);assert(hr_end(s,1));check(1,ip,sizeof ip,15,2);size_t last=(size_t)hr_bytes(s);hr_close(s);s=hr_open(path,0,1<<20,caps);assert(s&&!hr_readonly(s)&&hr_bytes(s)==last);check(1,ip,sizeof ip,15,2);hr_close(s);puts("PASS journal replay and generation reclamation");
uint8_t *data=malloc(last);assert(data);FILE *f=fopen(path,"rb");assert(f&&fread(data,1,last,f)==last);fclose(f);/* Last committed transaction has two 69-byte records + 64-byte framing. */size_t boundary=last-202;unsigned tested=0;for(size_t cut=boundary;cut<=last;cut++){prefix(data,cut);s=hr_open(copy,0,1<<20,caps);assert(s);assert(hr_readonly(s)==(cut!=boundary&&cut!=last));check(1,ip,sizeof ip,15,cut==last?2:0);if(hr_readonly(s))assert(!hr_begin(s));hr_close(s);tested++;}printf("PASS every final-transaction truncation boundary: %u\n",tested);
for(size_t i=boundary;i<last;i++){data[i]^=1;prefix(data,last);s=hr_open(copy,0,1<<20,caps);assert(s&&hr_readonly(s));check(1,ip,sizeof ip,15,0);hr_close(s);data[i]^=1;}printf("PASS single-bit mutation at each final-transaction byte: %zu\n",last-boundary);
free(data);unlink(path);unlink(copy);puts("ALL functional groups PASS");}
