#define _GNU_SOURCE
#include "ndr_indexed_arena.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#define N 10000u
#define SZ (NA_HEAD+NA_REF+NA_TAIL)
static NaKey key(unsigned i){NaKey k={.run={7},.tx=(uint64_t)i+1};k.run[15]=(uint8_t)(i%7);return k;}
static Ar a;static _Atomic unsigned ready;
static void *reader(void*v){(void)v;unsigned n;do{n=atomic_load_explicit(&ready,memory_order_acquire);for(unsigned i=0;i<n;i+=31){NaKey k=key(i);assert(ar_find(&a,&k)==i+1);}}while(n<N);return NULL;}
typedef struct{uint8_t b[SZ];} Src;
static Src fixture(unsigned tx){Src s={{0}};uint8_t*h=s.b,*r=h+NA_HEAD,*t=r+NA_REF;memcpy(h,"NDRPRE01",8);h[8]=7;aa_put(h+24,tx);h[32]=1;aa_put(h+40,3);aa_put(h+48,1);r[0]=4;aa_put(r+16,128);aa_put(r+24,5);memcpy(t,"NDRCOM01",8);memcpy(t+8,h+8,24);aa_put(t+32,NA_HEAD+NA_REF);return s;}
static bool read_src(void*v,uint64_t off,uint8_t*b,size_t n){Src*s=v;if(off>SZ||n>SZ-off)return false;memcpy(b,s->b+off,n);return true;}
static void run(Ai*i,Src*s,NaResult want,uint64_t id){NaIdentity o={99,99};assert(na_submit_verified(read_src,s,SZ,ai_publish,i,&o)==want);assert(o.node==id&&o.root==(id?7u:0u));}
int main(void){assert(ar_init(&a,2*N-1));pthread_t th[4];for(unsigned i=0;i<4;i++)assert(!pthread_create(&th[i],NULL,reader,NULL));
    for(unsigned i=0;i<N;i++){NaKey k=key(i);assert(!ar_find(&a,&k));assert(ar_insert(&a,&k,i+1)==1);atomic_store_explicit(&ready,i+1,memory_order_release);}
    for(unsigned i=0;i<4;i++)assert(!pthread_join(th[i],NULL));
    for(unsigned i=0;i<N;i++){NaKey k=key(i);assert(ar_find(&a,&k)==i+1);assert(ar_insert(&a,&k,i+1)==0);assert(ar_insert(&a,&k,i+2)==-1);}
    NaKey absent=key(N);assert(!ar_find(&a,&absent)&&ar_insert(&a,&absent,N+1)==-1);assert(a.used==2*N-1);ar_close(&a);
    char path[]="/tmp/ndr-u23-XXXXXX";assert(mkdtemp(path));int dir=open(path,O_RDONLY|O_DIRECTORY);assert(dir>=0);Aa store;Ai ix;assert(aa_open(&store,dir,"arena",7,100,512,16,true));assert(ai_build(&ix,&store));
    for(unsigned i=0;i<16;i++){Src s=fixture(i+1);run(&ix,&s,NA_CREATED,100+i);}ai_close(&ix);assert(aa_close(&store));assert(aa_open(&store,dir,"arena",7,100,512,16,false));assert(ai_build(&ix,&store));
    for(unsigned i=0;i<16;i++){Src s=fixture(i+1);run(&ix,&s,NA_DUPLICATE,100+i);s.b[NA_HEAD+23]^=1;run(&ix,&s,NA_CONFLICT,0);}Src s=fixture(17);run(&ix,&s,NA_HOLD,0);ai_close(&ix);assert(aa_close(&store));assert(!unlinkat(dir,"arena",0)&&!close(dir)&&!rmdir(path));
    printf("PASS %u keys, 4 concurrent readers, %u radix nodes, 49 persistent operation checks\n",N,2*N-1);return 0;}
