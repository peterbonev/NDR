#define _GNU_SOURCE
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <assert.h>
#include <stdlib.h>
static unsigned sync_count,fail_sync,exit_sync;
static int test_sync(int fd){sync_count++;if(sync_count==exit_sync)_exit(77);if(sync_count==fail_sync){errno=EIO;return -1;}return fsync(fd);}
#define NF_SYNC test_sync
#include "ndr_absorb_fs.h"
#define SZ (NA_HEAD+NA_REF+NA_TAIL)
typedef struct {uint8_t b[SZ];} Src;
static Src fixture(unsigned mode,unsigned tx){Src s={{0}};uint8_t*h=s.b,*r=h+NA_HEAD,*t=r+NA_REF;memcpy(h,"NDRPRE01",8);h[8]=1;nf_put(h+24,tx);h[32]=(uint8_t)mode;nf_put(h+40,3);nf_put(h+48,1);h[56]=(uint8_t)!mode;r[0]=4;nf_put(r+16,128);nf_put(r+24,5);r[32]=(uint8_t)!mode;memcpy(t,"NDRCOM01",8);memcpy(t+8,h+8,24);nf_put(t+32,NA_HEAD+NA_REF);t[48]=(uint8_t)!mode;return s;}
static bool read_src(void*v,uint64_t off,uint8_t*b,size_t n){Src*s=v;if(off>SZ||n>SZ-off)return false;memcpy(b,s->b+off,n);return true;}
static unsigned checks;
static NaIdentity run(NfBackend*c,Src*s,NaResult want){NaIdentity out={99,99};NaResult r=na_submit_verified(read_src,s,SZ,nf_publish,c,&out);if(r!=want)fprintf(stderr,"got %d want %d tx=%llu errno=%d\n",r,want,(unsigned long long)na_get(s->b+24),errno);assert(r==want);assert((r==NA_CREATED||r==NA_DUPLICATE)?nf_id(out):!out.root&&!out.node);checks++;return out;}
static void keyname(Src*s,char name[50]){NaKey k={.tx=na_get(s->b+24)};memcpy(k.run,s->b+8,16);nf_name(&k,name);}
static void crash_at(NfBackend*c,Src*s,unsigned step){pid_t p=fork();assert(p>=0);if(!p){sync_count=0;exit_sync=step;run(c,s,NA_CREATED);_exit(1);}int st;assert(waitpid(p,&st,0)==p&&WIFEXITED(st)&&WEXITSTATUS(st)==77);checks++;}
int main(void){char dirpath[]="/tmp/ndr-u21-XXXXXX";assert(mkdtemp(dirpath));int dir=open(dirpath,O_RDONLY|O_DIRECTORY);assert(dir>=0);NfBackend c={dir,{7,11}};
    for(unsigned m=0;m<2;m++){Src s=fixture(m,m+1);c.proposed.node=11+m;assert(run(&c,&s,NA_CREATED).node==11+m);assert(!close(dir));dir=open(dirpath,O_RDONLY|O_DIRECTORY);assert(dir>=0);c.dir=dir;c.proposed.node=99;assert(run(&c,&s,NA_DUPLICATE).node==11+m);s.b[NA_HEAD+23]^=1;run(&c,&s,NA_CONFLICT);s.b[NA_HEAD+23]^=1;char name[50];keyname(&s,name);assert(!unlinkat(dir,name,0));}
    Src s=fixture(1,3);c.proposed.node=13;sync_count=0;fail_sync=1;run(&c,&s,NA_HOLD);fail_sync=0;run(&c,&s,NA_CREATED);
    s=fixture(1,4);c.proposed.node=14;sync_count=0;fail_sync=2;run(&c,&s,NA_UNCERTAIN);fail_sync=0;assert(run(&c,&s,NA_DUPLICATE).node==14);
    s=fixture(1,5);c.proposed.node=15;crash_at(&c,&s,1);run(&c,&s,NA_CREATED);
    s=fixture(1,6);c.proposed.node=16;crash_at(&c,&s,2);assert(run(&c,&s,NA_DUPLICATE).node==16);
    s=fixture(1,7);pid_t kids[16];for(unsigned i=0;i<16;i++){kids[i]=fork();assert(kids[i]>=0);if(!kids[i]){c.proposed.node=100+i;NaIdentity out;NaResult r=na_submit_verified(read_src,&s,SZ,nf_publish,&c,&out);_exit(r==NA_CREATED?10:r==NA_DUPLICATE?11:12);}}
    unsigned created=0,dup=0;for(unsigned i=0;i<16;i++){int st;assert(waitpid(kids[i],&st,0)==kids[i]&&WIFEXITED(st));created+=WEXITSTATUS(st)==10;dup+=WEXITSTATUS(st)==11;}assert(created==1&&dup==15);checks+=16;
    NaIdentity winner=run(&c,&s,NA_DUPLICATE);assert(winner.node>=100&&winner.node<116);char name[50];keyname(&s,name);int fd=openat(dir,name,O_RDWR);assert(fd>=0&&!ftruncate(fd,10)&&!close(fd));run(&c,&s,NA_HOLD);
    for(unsigned i=3;i<=7;i++){s=fixture(1,i);keyname(&s,name);assert(!unlinkat(dir,name,0));}assert(!close(dir)&&!rmdir(dirpath));printf("PASS %u checks, real files, reopen, sync faults, process exits, 16 publishers\n",checks);return 0;}
