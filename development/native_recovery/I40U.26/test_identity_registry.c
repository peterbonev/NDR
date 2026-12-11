#define _GNU_SOURCE
#include <errno.h>
#include <unistd.h>
#include <assert.h>
#include <stdio.h>
#include <sys/wait.h>
static unsigned count,fail_sync,exit_sync;
static int test_sync(int fd){count++;if(count==exit_sync)_exit(77);if(count==fail_sync){errno=EIO;return -1;}return fsync(fd);}
#define AA_SYNC test_sync
#include "ndr_identity_registry.h"
#define SZ (NA_HEAD+NA_REF+NA_TAIL)
static const uint8_t ns[16]={2,8};
static unsigned checks;
static void key(unsigned i,uint8_t p[16]){memset(p,0,16);p[0]=(uint8_t)i;}
static bool open_reg(Ir*a,int dir,bool create){return ir_open(a,dir,"registry",ns,7,100,8,8,create);}
static void reopen(Ir*a,int dir){assert(ir_close(a)&&open_reg(a,dir,false));checks++;}
static IrGrant reserve(Ir*a,unsigned k,IrResult want,uint32_t root,uint64_t base){uint8_t p[16];key(k,p);IrGrant g={.root=99,.base=99};assert(ir_reserve(a,p,&g)==want);assert(g.root==root&&g.base==base&&g.count==(root?8u:0u));checks++;return g;}
typedef struct {uint8_t b[SZ];} Src;
static bool read_src(void*v,uint64_t off,uint8_t*b,size_t n){Src*s=v;if(off>SZ||n>SZ-off)return false;memcpy(b,s->b+off,n);return true;}
static Src fixture(unsigned tx){Src s={{0}};uint8_t*h=s.b,*r=h+NA_HEAD,*t=r+NA_REF;memcpy(h,"NDRPRE01",8);h[8]=7;aa_put(h+24,tx);h[32]=1;aa_put(h+40,3);aa_put(h+48,1);r[0]=4;aa_put(r+16,128);aa_put(r+24,5);memcpy(t,"NDRCOM01",8);memcpy(t+8,h+8,24);aa_put(t+32,NA_HEAD+NA_REF);return s;}
static void publish(Va*a,unsigned tx,NaResult want,uint64_t id){Src s=fixture(tx);NaIdentity o={99,99};assert(na_submit_verified(read_src,&s,SZ,va_publish,a,&o)==want&&o.node==id&&o.root==(id?a->root:0));checks++;}
int main(void){char path[]="/tmp/ndr-u26-XXXXXX",other[]="/tmp/ndr-u26-alt-XXXXXX";assert(mkdtemp(path)&&mkdtemp(other));int dir=open(path,O_RDONLY|O_DIRECTORY),alt=open(other,O_RDONLY|O_DIRECTORY);assert(dir>=0&&alt>=0);Ir a,b;assert(open_reg(&a,dir,true));assert(!open_reg(&b,dir,false));checks++;
    IrGrant g=reserve(&a,1,IR_NEW,7,100),h=reserve(&a,2,IR_NEW,8,108);reserve(&a,1,IR_EXISTING,7,100);
    Va v,w;assert(!ir_open_arena(&a,&v,alt,&g,true));checks++;IrGrant bad=g;bad.base++;assert(!ir_open_arena(&a,&v,dir,&bad,true));checks++;
    assert(ir_open_arena(&a,&v,dir,&g,true)&&ir_open_arena(&a,&w,dir,&h,true));assert(!ir_open_arena(&a,&(Va){0},dir,&g,true));checks++;
    for(unsigned i=0;i<8;i++){publish(&v,i+1,NA_CREATED,100+i);publish(&w,i+1,NA_CREATED,108+i);}publish(&v,9,NA_HOLD,0);assert(va_close(&v)&&va_close(&w));reopen(&a,dir);
    g=reserve(&a,1,IR_EXISTING,7,100);assert(ir_open_arena(&a,&v,dir,&g,false));publish(&v,1,NA_DUPLICATE,100);assert(va_close(&v));
    count=0;fail_sync=1;reserve(&a,3,IR_UNCERTAIN,0,0);fail_sync=0;reserve(&a,3,IR_HOLD,0,0);reopen(&a,dir);reserve(&a,3,IR_NEW,10,124);
    count=0;fail_sync=2;reserve(&a,4,IR_UNCERTAIN,0,0);fail_sync=0;reopen(&a,dir);reserve(&a,4,IR_EXISTING,11,132);
    assert(ir_close(&a));pid_t p=fork();assert(p>=0);if(!p){assert(open_reg(&a,dir,false));count=0;exit_sync=1;reserve(&a,5,IR_NEW,12,140);_exit(1);}int st;assert(waitpid(p,&st,0)==p&&WIFEXITED(st)&&WEXITSTATUS(st)==77);checks++;
    assert(open_reg(&a,dir,false));reserve(&a,5,IR_NEW,13,148);assert(aa_write(a.fd,(const uint8_t*)"partial",7));reopen(&a,dir);reserve(&a,6,IR_HOLD,0,0);reserve(&a,2,IR_EXISTING,8,108);
    assert(ir_close(&a));assert(!ir_open(&a,dir,"registry",ns,7,101,8,8,false));checks++;
    int fd=openat(dir,"registry",O_RDWR);assert(fd>=0);uint8_t x='X';assert(pwrite(fd,&x,1,IR_BOOT+IR_BODY)==1&&!close(fd));assert(!open_reg(&a,dir,false));checks++;
    assert(!ir_config(UINT32_MAX-1,100,8,2)&&!ir_config(7,UINT64_MAX-7,8,1));checks++;
    const char*names[]={"registry","node-00000007.desc","node-00000007.refs","node-00000008.desc","node-00000008.refs"};for(size_t i=0;i<sizeof names/sizeof *names;i++)assert(!unlinkat(dir,names[i],0));assert(!close(dir)&&!close(alt)&&!rmdir(path)&&!rmdir(other));printf("PASS %u checks, disjoint roots, 16 persistent Nodes, faults, recovery, capacity\n",checks);return 0;}
