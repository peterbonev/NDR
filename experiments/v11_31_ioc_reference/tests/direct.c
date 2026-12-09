#define _POSIX_C_SOURCE 200809L
#include "ioc_root.h"
#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#define N 1024u
static uint8_t d[32];
static uint8_t keys[N][19];static unsigned lens[N],types[N],rev[N][8],live[N][8];
static uint32_t rng=0x9e3779b9;static uint32_t next(void){rng^=rng<<13;rng^=rng>>17;rng^=rng<<5;return rng;}
static void key(unsigned i){uint8_t *k=keys[i];unsigned group=i/256,j=i%256;k[0]=group==0?4:6;types[i]=group==2?2:1;lens[i]=group==0?5:group==2?19:17;if(group==0){k[1]=(uint8_t)j;k[2]=0;k[3]=2;k[4]=1;}else{k[1]=0x20;k[2]=1;k[3]=0x0d;k[4]=0xb8;k[5]=(uint8_t)group;if(group==1)k[6]=(uint8_t)j;k[14]=0;k[15]=2;k[16]=1;if(group==2){k[17]=1;k[18]=(uint8_t)j;}if(group==3){k[14]=(uint8_t)j;k[15]=(uint8_t)(j*31);k[16]=(uint8_t)(j*17);}}}
static void check(hr_store *s,unsigned id,unsigned k){hr_hits h;unsigned want=0;for(unsigned j=0;j<8;j++)want+=live[k][j];int r=hr_lookup_reader(s,id,types[k],keys[k],lens[k],15,&h);assert(r==(want?1:0)&&h.n==want);}
int main(void){uint32_t caps[7]={8192,8192};const char *p="direct.journal";unlink(p);hr_store *s=hr_open(p,1,16<<20,caps);assert(s);unsigned id=(unsigned)hr_reader_acquire(s);for(unsigned i=0;i<N;i++)key(i);for(unsigned tx=0;tx<512;tx++){assert(hr_begin(s));for(unsigned j=0;j<32;j++){unsigned k=next()%N,src=next()%8,on=next()%2;assert(hr_add(s,types[k],keys[k],lens[k],src+1,++rev[k][src],10,20,(int)on,d));live[k][src]=on;}assert(hr_end(s,1));for(unsigned j=0;j<32;j++)check(s,id,next()%N);}for(unsigned k=0;k<N;k++)check(s,id,k);hr_hits h;uint8_t absent[19];memcpy(absent,keys[256],17);absent[10]=42;assert(hr_lookup_reader(s,id,1,absent,17,15,&h)==0);memcpy(absent,keys[512],19);absent[17]=2;assert(hr_lookup_reader(s,id,2,absent,19,15,&h)==0);assert(hr_lookup_reader(s,id,1,keys[256],17,20,&h)==0);hr_reader_release(s,id);hr_close(s);s=hr_open(p,0,16<<20,caps);assert(s&&!hr_readonly(s));id=(unsigned)hr_reader_acquire(s);for(unsigned k=0;k<N;k++)check(s,id,k);hr_reader_release(s,id);hr_close(s);unlink(p);puts("PASS direct oracle: 16,384 edits, 18,432 model checks, shared IPv4/IPv6 selector, port collisions, sparse directories, exact negatives, expiry, recovery");}
