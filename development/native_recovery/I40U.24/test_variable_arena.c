#define _GNU_SOURCE
#include <errno.h>
#include <unistd.h>
#include <assert.h>
#include <stdio.h>
#include <sys/wait.h>
static unsigned sync_count,fail_sync,exit_sync;
static int test_sync(int fd){sync_count++;if(sync_count==exit_sync)_exit(77);if(sync_count==fail_sync){errno=EIO;return -1;}return fsync(fd);}
#define AA_SYNC test_sync
#include "ndr_variable_arena.h"
#define MAXSZ (NA_HEAD+9*NA_REF+NA_TAIL)
typedef struct {uint8_t b[MAXSZ];size_t n;} Src;
static const uint8_t pair[16]={3,9};
static Src fixture(unsigned mode,unsigned tx,unsigned nr){Src s={.n=NA_HEAD+nr*NA_REF+NA_TAIL};uint8_t*h=s.b,*t=h+NA_HEAD+nr*NA_REF;memcpy(h,"NDRPRE01",8);h[8]=7;aa_put(h+24,tx);h[32]=(uint8_t)mode;aa_put(h+40,3);aa_put(h+48,nr);h[56]=(uint8_t)!mode;for(unsigned i=0;i<nr;i++){uint8_t*r=h+NA_HEAD+i*NA_REF;r[0]=4;aa_put(r+16,128+i);aa_put(r+24,i+1);r[32]=(uint8_t)!mode;}memcpy(t,"NDRCOM01",8);memcpy(t+8,h+8,24);aa_put(t+32,NA_HEAD+nr*NA_REF);t[48]=(uint8_t)!mode;return s;}
static bool read_src(void*v,uint64_t off,uint8_t*b,size_t n){Src*s=v;if(off>s->n||n>s->n-off)return false;memcpy(b,s->b+off,n);return true;}
static unsigned checks;
static void run(Va*a,Src*s,NaResult want,uint64_t id){NaIdentity o={99,99};NaResult r=na_submit_verified(read_src,s,s->n,va_publish,a,&o);if(r!=want)fprintf(stderr,"got %d expected %d tx=%llu\n",r,want,(unsigned long long)na_get(s->b+24));assert(r==want&&o.node==id&&o.root==(id?7u:0u));checks++;}
static bool open_store(Va*a,int d,bool create){return va_open(a,d,"desc","refs",pair,7,100,16,create);}
static void reopen(Va*a,int d){assert(va_close(a)&&open_store(a,d,false));checks++;}
static void lookup(Va*a,uint64_t id,Src*s,uint64_t off){AaSource v;assert(va_lookup(a,id,&v)==(s!=NULL));if(s){uint8_t b[MAXSZ];assert(v.off==off&&v.size==s->n&&aa_source(&v,0,b,s->n)&&!memcmp(b,s->b,s->n));}checks++;}
static uint64_t size(int fd){struct stat st;assert(!fstat(fd,&st));return (uint64_t)st.st_size;}
int main(void){char path[]="/tmp/ndr-u24-XXXXXX";assert(mkdtemp(path));int d=open(path,O_RDONLY|O_DIRECTORY);assert(d>=0);Va a,b;assert(open_store(&a,d,true));assert(!open_store(&b,d,false));checks++;
    Src s=fixture(0,1,1),t=fixture(1,2,9);run(&a,&s,NA_CREATED,100);run(&a,&t,NA_CREATED,101);lookup(&a,100,&s,64);lookup(&a,101,&t,64+s.n);assert(size(a.d)==64+2*80&&size(a.r)==64+s.n+t.n);checks++;
    reopen(&a,d);run(&a,&s,NA_DUPLICATE,100);run(&a,&t,NA_DUPLICATE,101);t.b[NA_HEAD+23]^=1;run(&a,&t,NA_CONFLICT,0);t.b[NA_HEAD+23]^=1;
    uint64_t tail=a.end;Src x=fixture(1,3,3);sync_count=0;fail_sync=1;run(&a,&x,NA_UNCERTAIN,0);fail_sync=0;reopen(&a,d);lookup(&a,102,NULL,0);assert(a.end==tail);run(&a,&x,NA_CREATED,103);lookup(&a,103,&x,tail);
    x=fixture(1,4,4);tail=a.end;sync_count=0;fail_sync=2;run(&a,&x,NA_UNCERTAIN,0);fail_sync=0;reopen(&a,d);lookup(&a,104,NULL,0);assert(a.end==tail+x.n);tail=a.end;run(&a,&x,NA_CREATED,105);lookup(&a,105,&x,tail);
    x=fixture(1,5,5);tail=a.end;sync_count=0;fail_sync=3;run(&a,&x,NA_UNCERTAIN,0);fail_sync=0;reopen(&a,d);run(&a,&x,NA_DUPLICATE,106);lookup(&a,106,&x,tail);
    assert(va_close(&a));pid_t p=fork();assert(p>=0);if(!p){assert(open_store(&a,d,false));x=fixture(1,6,6);sync_count=0;exit_sync=2;run(&a,&x,NA_CREATED,107);_exit(1);}int st;assert(waitpid(p,&st,0)==p&&WIFEXITED(st)&&WEXITSTATUS(st)==77);checks++;
    assert(open_store(&a,d,false));lookup(&a,107,NULL,0);tail=a.end;x=fixture(1,6,6);run(&a,&x,NA_CREATED,108);lookup(&a,108,&x,tail);
    assert(aa_write(a.d,(const uint8_t*)"partial",7));reopen(&a,d);lookup(&a,109,NULL,0);
    assert(aa_zero(a.d,VA_BODY)&&aa_write(a.d,va_commit,5));reopen(&a,d);lookup(&a,110,NULL,0);
    for(unsigned i=11;i<16;i++){x=fixture(1,i+10,1+i%9);run(&a,&x,NA_CREATED,100+i);}x=fixture(1,99,1);run(&a,&x,NA_HOLD,0);run(&a,&s,NA_DUPLICATE,100);assert(size(a.d)==64+16*80);checks++;
    assert(va_close(&a));uint8_t wrong[16]={9};assert(!va_open(&a,d,"desc","refs",wrong,7,100,16,false));checks++;
    assert(open_store(&a,d,false));uint64_t len=a.end;assert(va_close(&a));int fd=openat(d,"refs",O_RDWR);assert(fd>=0&&!ftruncate(fd,(off_t)(len-1))&&!close(fd));assert(!open_store(&a,d,false));checks++;
    assert(!unlinkat(d,"desc",0)&&!unlinkat(d,"refs",0)&&!close(d)&&!rmdir(path));printf("PASS %u checks, variable lengths, recovery, faults, orphan bytes, direct IDs\n",checks);return 0;}
