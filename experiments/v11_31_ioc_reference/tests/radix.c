#define _POSIX_C_SOURCE 200809L
#include "ioc_root.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
static uint32_t rng=0x9e3779b9;static uint32_t next(void){rng^=rng<<13;rng^=rng>>17;rng^=rng<<5;return rng;}
#define N 2048
static char keys[N][32];static unsigned lens[N];static unsigned rev[N][8],live[N][8];
static uint8_t digest[32];
static void check(hr_store *s,unsigned id,unsigned k){hr_hits h;unsigned want=0;for(unsigned j=0;j<8;j++)want+=live[k][j];int r=hr_lookup_reader(s,id,3,keys[k],lens[k],15,&h);assert(r==(want?1:0)&&h.n==want);}
int main(void){uint32_t caps[7]={0,0,32768,0,0,0,0};const char *p="radix.journal";unlink(p);hr_store *s=hr_open(p,1,16<<20,caps);assert(s);int ids[HR_READERS];for(unsigned j=0;j<HR_READERS;j++){ids[j]=hr_reader_acquire(s);assert(ids[j]>=0);}assert(hr_reader_acquire(s)<0);for(unsigned j=1;j<HR_READERS;j++)hr_reader_release(s,(unsigned)ids[j]);unsigned id=(unsigned)ids[0];for(unsigned k=0;k<N;k++){int n=snprintf(keys[k],sizeof keys[k],"%u.example.test",k);assert(n>0);lens[k]=(unsigned)n;}for(unsigned tx=0;tx<512;tx++){assert(hr_begin(s));for(unsigned j=0;j<32;j++){unsigned k=next()%N,src=next()%8,on=next()%2;assert(hr_add(s,3,keys[k],lens[k],src+1,++rev[k][src],10,20,(int)on,digest));live[k][src]=on;}assert(hr_end(s,1));for(unsigned j=0;j<32;j++)check(s,id,next()%N);}for(unsigned k=0;k<N;k++)check(s,id,k);hr_reader_release(s,id);hr_close(s);s=hr_open(p,0,16<<20,caps);assert(s&&!hr_readonly(s));id=(unsigned)hr_reader_acquire(s);for(unsigned k=0;k<N;k++)check(s,id,k);hr_hits h;assert(hr_lookup_reader(s,id,3,"example.test",12,15,&h)==0);assert(hr_lookup_reader(s,id,3,"0.example.tes",13,15,&h)==0);hr_reader_release(s,id);hr_close(s);unlink(p);puts("PASS radix oracle: 16,384 multi-source edits, 20,480 model comparisons, 64 reader slots, exact prefix rejection, recovery");}
