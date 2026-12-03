/* Reduced offline VLAN.5d: worker-owned spare exchange; no slot reuse yet. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <inttypes.h>
#include <time.h>
#define W 32u
#define WAYS 8u
#define KW 6u
#define HW 5u
#define MASK UINT64_C(65535)
#define VMAX (UINT64_MAX>>16)
typedef _Atomic uint64_t A64;
typedef struct {unsigned roots,words; A64 *root,*node; unsigned spare[W];} Arena;
typedef enum {OK,FULL,STALE,UNCHANGED,EXHAUSTED} Status;
typedef struct {uint64_t w[KW];} Key;
typedef struct {unsigned slot; uint64_t generation;} Ref;
static _Thread_local void (*hook)(void);
static void init(Arena *a,unsigned roots,unsigned words){
    assert(roots&&roots+W<=MASK+1&&words&&words<=WAYS*(KW+1));
    a->roots=roots;a->words=words;a->root=calloc(roots,sizeof *a->root);
    a->node=calloc((size_t)(roots+W)*words,sizeof *a->node);assert(a->root&&a->node);
    for(unsigned i=0;i<roots;i++)atomic_init(&a->root[i],i);
    for(size_t i=0;i<(size_t)(roots+W)*words;i++)atomic_init(&a->node[i],0);
    for(unsigned i=0;i<W;i++)a->spare[i]=roots+i;
    assert(atomic_is_lock_free(a->root)&&atomic_is_lock_free(a->node));
}
static void destroy(Arena *a){free(a->root);free(a->node);}
static A64 *node(Arena *a,unsigned i){return a->node+(size_t)i*a->words;}
static uint64_t read_state(Arena *a,unsigned r,uint64_t *v){
    assert(r<a->roots);
    for(;;){uint64_t old=atomic_load(&a->root[r]);A64 *n=node(a,(unsigned)(old&MASK));
        for(unsigned j=0;j<a->words;j++)v[j]=atomic_load(&n[j]);
        if(atomic_load(&a->root[r])==old)return old;
    }
}
/* One exclusively registered, non-reentrant worker owns one spare per arena.
 * A successful CAS swaps ownership of the detached node into that spare.
 * All words are SC atomics; readers validate a never-repeating root version. */
static bool publish(Arena *a,unsigned r,unsigned worker,uint64_t old,const uint64_t *v){
    assert(worker<W&&(old>>16)<VMAX);
    unsigned s=a->spare[worker];A64 *n=node(a,s);
    for(unsigned j=0;j<a->words;j++)atomic_store(&n[j],v[j]);
    if(hook){void (*h)(void)=hook;hook=NULL;h();}
    uint64_t next=(((old>>16)+1)<<16)|s;
    if(!atomic_compare_exchange_strong(&a->root[r],&old,next))return false;
    a->spare[worker]=(unsigned)(old&MASK);return true;
}
static void ownership(Arena *a){ /* only at quiescence */
    unsigned *seen=calloc(a->roots+W,sizeof *seen);assert(seen);
    for(unsigned i=0;i<a->roots;i++){unsigned n=(unsigned)(atomic_load(&a->root[i])&MASK);assert(n<a->roots+W);seen[n]++;}
    for(unsigned i=0;i<W;i++){assert(a->spare[i]<a->roots+W);seen[a->spare[i]]++;}
    for(unsigned i=0;i<a->roots+W;i++)assert(seen[i]==1);
    free(seen);
}
static uint64_t be64(const uint8_t *p){uint64_t x=0;for(unsigned i=0;i<8;i++)x=(x<<8)|p[i];return x;}
/* Exact namespace, ordered TPID/VID, address and service identity; PCP/DEI excluded. */
static bool target_key(Key *k,uint64_t ns,unsigned tags,const uint16_t *tpid,const uint16_t *tci,const uint8_t ip[16],unsigned ver,unsigned proto,unsigned kind,unsigned port){
    if(tags>4||(ver!=4&&ver!=6)||proto>255||kind<1||kind>3||port>65535)return false;
    memset(k,0,sizeof *k);k->w[0]=ns;
    for(unsigned i=0;i<tags;i++){
        unsigned vid=tci[i]&4095u;
        if((tpid[i]!=0x8100&&tpid[i]!=0x88a8&&tpid[i]!=0x9100)||vid==4095)return false;
        k->w[1+i/2]|=((uint64_t)tpid[i]<<16|vid)<<(32*(i%2));
    }
    uint8_t addr[16]={0};memcpy(addr,ip,ver==4?4:16);k->w[3]=be64(addr);k->w[4]=be64(addr+8);
    k->w[5]=tags|((uint64_t)ver<<8)|((uint64_t)proto<<16)|((uint64_t)kind<<24)|((uint64_t)port<<32);return true;
}
static Key source_key(Ref t,const uint8_t ip[16],unsigned ver,unsigned proto,unsigned port){
    assert((ver==4||ver==6)&&proto<=255&&port<=65535&&t.generation);
    uint8_t addr[16]={0};memcpy(addr,ip,ver==4?4:16);
    return (Key){{t.slot,t.generation,be64(addr),be64(addr+8),ver|((uint64_t)proto<<8)|((uint64_t)port<<16),0}};
}
static bool eq(const Key *a,const Key *b){return !memcmp(a,b,sizeof *a);}
static unsigned bucket(Arena *a,Key k){uint64_t h=UINT64_C(14695981039346656037);for(unsigned j=0;j<KW;j++)for(unsigned i=0;i<8;i++){h^=(uint8_t)(k.w[j]>>(8*i));h*=UINT64_C(1099511628211);}return (unsigned)(h%a->roots);}
/* No structural CAS for an existing key. This stage never recycles keys;
 * full sets report FULL rather than implementing an unsafe handoff. */
static Status admit(Arena *a,unsigned worker,Key k,Ref *out){
    unsigned r=bucket(a,k);uint64_t v[WAYS*(KW+1)];
    for(;;){uint64_t old=read_state(a,r,v);unsigned freeway=WAYS;
        for(unsigned i=0;i<WAYS;i++){uint64_t *p=v+i*(KW+1);
            if(p[KW]&&!memcmp(p,k.w,sizeof k.w)){*out=(Ref){r*WAYS+i,p[KW]};return OK;}
            if(!p[KW]&&freeway==WAYS)freeway=i;
        }
        if(freeway==WAYS)return FULL;
        if((old>>16)==VMAX)return EXHAUSTED;
        uint64_t *p=v+freeway*(KW+1);memcpy(p,k.w,sizeof k.w);p[KW]=1;
        if(publish(a,r,worker,old,v)){*out=(Ref){r*WAYS+freeway,1};return OK;}
    }
}
enum {LAST,EPOCH,ACTIVE,COUNT,BYTES};
typedef enum {OPEN,OBSERVE,RECOVER,ADD} Op;
/* Distinct per-vector roots. Permanent structural admission is a prerequisite;
 * generation=1 is a deliberate restricted contract, not recycling support. */
static Status hot(Arena *a,unsigned worker,Ref r,unsigned vector,unsigned stride,Op op,uint64_t epoch,uint64_t ns,uint64_t gap,uint64_t bytes){
    if(r.generation!=1||(op==ADD?stride!=1:stride!=3)||vector>=stride||r.slot>=a->roots/stride)return STALE;
    unsigned i=r.slot*stride+vector;uint64_t v[HW];
    for(;;){uint64_t old=read_state(a,i,v);
        if(op!=ADD&&v[EPOCH]!=epoch)return STALE;
        if(op==OPEN){if(v[ACTIVE]||ns<v[LAST])return STALE;if(v[EPOCH]==UINT64_MAX)return EXHAUSTED;v[EPOCH]++;v[ACTIVE]=1;v[LAST]=ns;}
        else if(op==RECOVER){if(!v[ACTIVE])return STALE;if(ns<=v[LAST]||ns-v[LAST]<=gap)return UNCHANGED;v[ACTIVE]=0;}
        else if(op==OBSERVE){if(!v[ACTIVE])return STALE;if(ns<=v[LAST])return UNCHANGED;v[LAST]=ns;}
        else {if(v[COUNT]==UINT64_MAX||UINT64_MAX-v[BYTES]<bytes)return EXHAUSTED;v[COUNT]++;v[BYTES]+=bytes;if(ns>v[LAST])v[LAST]=ns;}
        if((old>>16)==VMAX)return EXHAUSTED;
        if(publish(a,i,worker,old,v))return OK;
    }
}
static Key key(unsigned vid){Key k;uint16_t tp[2]={0x88a8,0x8100},tc[2]={100,(uint16_t)vid};uint8_t ip[16]={10,0,0,1};assert(target_key(&k,7,2,tp,tc,ip,4,17,1,443));return k;}
static void keys(void){Key a=key(200),b,c;uint16_t tp[4]={0x88a8,0x8100,0x9100,0x8100},tc[4]={100,200,0,4094};uint8_t ip[16]={10,0,0,1};
    tc[0]|=0xf000;assert(target_key(&b,7,2,tp,tc,ip,4,17,1,443)&&eq(&a,&b));
    assert(target_key(&b,8,2,tp,tc,ip,4,17,1,443)&&!eq(&a,&b));
    assert(target_key(&b,7,4,tp,tc,ip,4,17,1,443)&&!eq(&a,&b));
    assert(target_key(&c,7,4,tp,tc,ip,6,17,1,443)&&!eq(&b,&c));ip[15]=1;
    assert(target_key(&b,7,4,tp,tc,ip,6,17,1,443)&&!eq(&b,&c));
    tc[3]=4095;assert(!target_key(&b,7,4,tp,tc,ip,6,17,1,443));
    tc[1]=0;assert(target_key(&b,7,2,tp,tc,ip,4,17,1,443)&&!eq(&a,&b));
    uint16_t tr[2]={0x8100,0x88a8},cr[2]={200,100};assert(target_key(&b,7,2,tr,cr,ip,4,17,1,443)&&!eq(&a,&b));
    b=source_key((Ref){7,1},ip,6,17,53);c=source_key((Ref){7,2},ip,6,17,53);assert(!eq(&b,&c));
    puts("PASS exact VLAN/IPv4/IPv6/service/source generation keys");
}
static void meet(pthread_barrier_t *b){int x=pthread_barrier_wait(b);assert(x==0||x==PTHREAD_BARRIER_SERIAL_THREAD);}
typedef struct {Arena *t,*s,*h;pthread_barrier_t *bar;unsigned id,n;} Job;
static void *worker(void *arg){Job *j=arg;Ref t,s;uint8_t ip[16]={192,0,2,1};meet(j->bar);
    for(unsigned i=0;i<j->n;i++){
        assert(admit(j->t,j->id,key(200),&t)==OK);
        assert(admit(j->s,j->id,source_key(t,ip,4,17,53),&s)==OK);
        assert(hot(j->h,j->id,s,0,1,ADD,0,10,0,200)==OK);
    }return NULL;
}
static void stress(unsigned n,unsigned loops){Arena t,s,h;init(&t,2,WAYS*(KW+1));init(&s,2,WAYS*(KW+1));init(&h,16,HW);pthread_barrier_t bar;pthread_t th[W];Job jobs[W];assert(!pthread_barrier_init(&bar,NULL,n));
    struct timespec begin,end;clock_gettime(CLOCK_MONOTONIC,&begin);
    for(unsigned i=0;i<n;i++){jobs[i]=(Job){&t,&s,&h,&bar,i,loops};assert(!pthread_create(&th[i],NULL,worker,&jobs[i]));}
    for(unsigned i=0;i<n;i++)assert(!pthread_join(th[i],NULL));
    clock_gettime(CLOCK_MONOTONIC,&end);assert(!pthread_barrier_destroy(&bar));uint64_t v[HW],count=0,bytes=0;
    for(unsigned i=0;i<h.roots;i++){read_state(&h,i,v);count+=v[COUNT];bytes+=v[BYTES];}
    unsigned nt=0,ns=0;uint64_t b[WAYS*(KW+1)];for(unsigned r=0;r<t.roots;r++){read_state(&t,r,b);for(unsigned i=0;i<WAYS;i++)nt+=!!b[i*(KW+1)+KW];read_state(&s,r,b);for(unsigned i=0;i<WAYS;i++)ns+=!!b[i*(KW+1)+KW];}
    assert(nt==1&&ns==1&&count==(uint64_t)n*loops&&bytes==count*200);ownership(&t);ownership(&s);ownership(&h);
    double sec=(end.tv_sec-begin.tv_sec)+(end.tv_nsec-begin.tv_nsec)/1e9;
    printf("PASS workers=%u count=%" PRIu64 " bytes=%" PRIu64 " seconds=%.6f ops/s=%.0f\n",n,count,bytes,sec,count/sec);destroy(&t);destroy(&s);destroy(&h);
}
static pthread_barrier_t paused;
static void pause_hook(void){meet(&paused);meet(&paused);}
static void *stall(void *p){Arena *a=p;Ref r;hook=pause_hook;assert(admit(a,0,key(200),&r)==OK);return NULL;}
static void stall_test(void){Arena a;init(&a,1,WAYS*(KW+1));pthread_t th;assert(!pthread_barrier_init(&paused,NULL,2));assert(!pthread_create(&th,NULL,stall,&a));meet(&paused);Ref r;
    for(unsigned i=0;i<WAYS;i++)assert(admit(&a,1,key(200+i),&r)==OK);
    assert(admit(&a,1,key(300),&r)==FULL);meet(&paused);assert(!pthread_join(th,NULL));assert(!pthread_barrier_destroy(&paused));ownership(&a);destroy(&a);puts("PASS stalled structural publisher; eight competing admissions; explicit saturation");}
typedef struct {Arena *a;Ref r;Op op;unsigned worker;uint64_t epoch,ns;Status rc;pthread_barrier_t *bar;} Race;
static void *race(void *p){Race *j=p;meet(j->bar);j->rc=hot(j->a,j->worker,j->r,0,3,j->op,j->epoch,j->ns,2,0);return NULL;}
static void alarm(void){Arena a;init(&a,6,HW);Ref r={0,1},other={1,1};uint64_t v[HW];assert(hot(&a,0,other,0,3,OPEN,0,1,0,0)==OK);assert(hot(&a,0,r,1,3,OPEN,0,1,0,0)==OK);
    pthread_barrier_t bar;pthread_t th[2];uint64_t e=0;
    for(unsigned i=0;i<200;i++){uint64_t t=10+10*i;assert(hot(&a,0,r,0,3,OPEN,e,t,0,0)==OK);e++;
        assert(!pthread_barrier_init(&bar,NULL,2));Race j[2]={{&a,r,OBSERVE,0,e,t+4,STALE,&bar},{&a,r,RECOVER,1,e,t+4,STALE,&bar}};
        for(unsigned k=0;k<2;k++)assert(!pthread_create(&th[k],NULL,race,&j[k]));
        for(unsigned k=0;k<2;k++)assert(!pthread_join(th[k],NULL));
        assert(!pthread_barrier_destroy(&bar));
        if(j[0].rc==OK){assert(j[1].rc==UNCHANGED);assert(hot(&a,0,r,0,3,RECOVER,e,t+7,2,0)==OK);}else assert(j[0].rc==STALE&&j[1].rc==OK);
        assert(hot(&a,0,r,0,3,RECOVER,e-1,t+100,2,0)==STALE);
        assert(hot(&a,0,r,0,3,OBSERVE,e,t+100,0,0)==STALE);
        read_state(&a,3,v);assert(v[ACTIVE]&&v[EPOCH]==1);read_state(&a,1,v);assert(v[ACTIVE]&&v[EPOCH]==1);
    }ownership(&a);destroy(&a);puts("PASS 200 concurrent observe/recovery races; other VLAN/vector unaffected");}
static void exhaustion(void){Arena a;init(&a,3,HW);Ref r={0,1};uint64_t v[HW];
    assert(hot(&a,0,r,0,3,ADD,0,10,0,1)==STALE);
    assert(hot(&a,0,(Ref){0,2},0,3,OPEN,0,10,0,0)==STALE);
    atomic_store(&a.root[0],VMAX<<16);
    assert(hot(&a,0,r,0,3,OPEN,0,10,0,0)==EXHAUSTED);
    read_state(&a,0,v);assert(!v[ACTIVE]&&!v[EPOCH]);ownership(&a);destroy(&a);
    puts("PASS version exhaustion fail closed; source add cannot refresh alarm; wrong generation rejected");}
static size_t mem(unsigned roots,unsigned words){return ((size_t)roots+(size_t)(roots+W)*words)*sizeof(A64)+sizeof(Arena);}
int main(int argc,char **argv){unsigned loops=argc>1?(unsigned)strtoul(argv[1],NULL,10):500;assert(loops);keys();stall_test();alarm();exhaustion();for(unsigned n=2;n<=W;n*=2)stress(n,loops);
    printf("memory two structural pools + target three-vector hot + source hot = %zu bytes; hot stores=%u structural new-key stores=%u\n",2*mem(2048,WAYS*(KW+1))+mem(16384*3,HW)+mem(16384,HW),HW,WAYS*(KW+1));return 0;}
