#define _GNU_SOURCE
#include <errno.h>
#include <unistd.h>
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/wait.h>
static unsigned count,fail,crash;
static int test_sync(int fd){count++;if(count==crash)_exit(77);if(count==fail){errno=EIO;return -1;}return fsync(fd);}
#define AA_SYNC test_sync
#include "ndr_absorb_arena.h"
#define SZ (NA_HEAD+NA_REF+NA_TAIL)
typedef struct {uint8_t b[SZ];} Src;
static Src fixture(unsigned mode,unsigned tx){Src s={{0}};uint8_t*h=s.b,*r=h+NA_HEAD,*t=r+NA_REF;memcpy(h,"NDRPRE01",8);h[8]=1;aa_put(h+24,tx);h[32]=(uint8_t)mode;aa_put(h+40,3);aa_put(h+48,1);h[56]=(uint8_t)!mode;r[0]=4;aa_put(r+16,128);aa_put(r+24,5);r[32]=(uint8_t)!mode;memcpy(t,"NDRCOM01",8);memcpy(t+8,h+8,24);aa_put(t+32,NA_HEAD+NA_REF);t[48]=(uint8_t)!mode;return s;}
static bool read_src(void*v,uint64_t off,uint8_t*b,size_t n){Src*s=v;if(off>SZ||n>SZ-off)return false;memcpy(b,s->b+off,n);return true;}
static unsigned checks;
static void run(Aa*a,Src*s,NaResult want,uint64_t id){NaIdentity out={99,99};NaResult r=na_submit_verified(read_src,s,SZ,aa_publish,a,&out);assert(r==want);assert(out.node==id&&out.root==(id?7u:0u));checks++;}
static void reopen(Aa*a,int dir){assert(aa_close(a));assert(aa_open(a,dir,"arena",7,100,512,16,false));checks++;}
static void lookup(Aa*a,uint64_t id,Src*s){AaSource v;bool ok=aa_lookup(a,id,&v);assert(ok==(s!=NULL));if(s){uint8_t b[SZ];assert(v.size==SZ&&aa_source(&v,0,b,sizeof b)&&!memcmp(b,s->b,SZ));}checks++;}
int main(void){char path[]="/tmp/ndr-u22-XXXXXX";assert(mkdtemp(path));int dir=open(path,O_RDONLY|O_DIRECTORY);assert(dir>=0);Aa a,b;assert(aa_open(&a,dir,"arena",7,100,512,16,true));assert(!aa_open(&b,dir,"arena",7,100,512,16,false));checks++;
    Src s=fixture(0,1),t=fixture(1,2);run(&a,&s,NA_CREATED,100);run(&a,&t,NA_CREATED,101);run(&a,&s,NA_DUPLICATE,100);s.b[NA_HEAD+23]^=1;run(&a,&s,NA_CONFLICT,0);s.b[NA_HEAD+23]^=1;reopen(&a,dir);lookup(&a,100,&s);lookup(&a,101,&t);lookup(&a,99,NULL);lookup(&a,102,NULL);
    Src x=fixture(1,3);count=0;fail=1;run(&a,&x,NA_UNCERTAIN,0);fail=0;run(&a,&x,NA_HOLD,0);reopen(&a,dir);lookup(&a,102,NULL);run(&a,&x,NA_CREATED,103);
    x=fixture(1,4);count=0;fail=2;run(&a,&x,NA_UNCERTAIN,0);fail=0;reopen(&a,dir);run(&a,&x,NA_DUPLICATE,104);lookup(&a,104,&x);
    assert(aa_close(&a));pid_t p=fork();assert(p>=0);if(!p){assert(aa_open(&a,dir,"arena",7,100,512,16,false));x=fixture(1,5);count=0;crash=1;run(&a,&x,NA_CREATED,105);_exit(1);}int st;assert(waitpid(p,&st,0)==p&&WIFEXITED(st)&&WEXITSTATUS(st)==77);checks++;
    assert(aa_open(&a,dir,"arena",7,100,512,16,false));lookup(&a,105,NULL);x=fixture(1,5);run(&a,&x,NA_CREATED,106);
    /* Explicitly create a short tail and a partial terminal marker. */
    assert(aa_write(a.fd,(const uint8_t*)"partial",7));reopen(&a,dir);lookup(&a,107,NULL);
    assert(aa_zero(a.fd,AA_HDR+a.cap)&&aa_write(a.fd,aa_commit,5));reopen(&a,dir);lookup(&a,108,NULL);
    for(unsigned i=9;i<16;i++){x=fixture(1,10+i);run(&a,&x,NA_CREATED,100+i);}x=fixture(1,99);run(&a,&x,NA_HOLD,0);run(&a,&s,NA_DUPLICATE,100);
    assert(aa_close(&a));assert(!aa_open(&a,dir,"arena",8,100,512,16,false));checks++;
    assert(aa_open(&a,dir,"arena",7,100,512,16,false));lookup(&a,116,NULL);assert(aa_close(&a));
    int fd=openat(dir,"arena",O_RDWR);assert(fd>=0);uint8_t bad='X';assert(pwrite(fd,&bad,1,AA_BOOT+AA_HDR+512)==1&&!close(fd));assert(!aa_open(&a,dir,"arena",7,100,512,16,false));checks++;
    assert(!unlinkat(dir,"arena",0)&&!close(dir)&&!rmdir(path));printf("PASS %u checks, real arena, direct slots, abandoned IDs, faults and restart\n",checks);return 0;}
