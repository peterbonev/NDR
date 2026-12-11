/* V11.31I40U.3 reference-only transaction and dense lookup regression. */
#include "ioc_root.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static unsigned checks;
#define CHECK(x) do { ++checks; assert(x); } while (0)
static void key(unsigned i,uint8_t k[5]){k[0]=4;k[1]=192;k[2]=0;k[3]=2;k[4]=(uint8_t)i;}
static void lookup(hr_store *s,unsigned i,uint64_t t,unsigned n,uint64_t gen){uint8_t k[5];hr_hits h;key(i,k);CHECK(hr_lookup(s,1,k,5,t,&h)==(n?1:0));CHECK(h.n==n);CHECK(h.generation==gen);for(unsigned j=0;j<h.n;j++)CHECK(h.offsets[j]>64&&h.offsets[j]<hr_bytes(s));}
static void batches(hr_store *s,unsigned n,uint64_t gen){int id=hr_reader_acquire(s);CHECK(id>=0);uint8_t k[64][5];hr_query q[64];hr_batch_hit h[64];for(unsigned start=0;start<256;start+=64){for(unsigned j=0;j<64;j++){key(start+j,k[j]);q[j]=(hr_query){1,k[j],5,15};}CHECK(hr_lookup_batch(s,(unsigned)id,q,h,64));for(unsigned j=0;j<64;j++){unsigned expected=start+j<n?1:0;CHECK(h[j].result==(int)expected);CHECK(h[j].hits.n==expected);CHECK(h[j].hits.generation==gen);}}hr_reader_release(s,(unsigned)id);}
int main(int argc,char **argv){CHECK(argc==2);uint32_t caps[7]={512,512,64,64,64,64,64};uint8_t d[32]={1},k[5];hr_store*s=hr_open(argv[1],1,1<<20,caps);CHECK(s);CHECK(hr_lockfree(s));CHECK(!hr_readonly(s));CHECK(hr_begin(s));for(unsigned i=0;i<256;i++){key(i,k);CHECK(hr_add(s,1,k,5,1,1,10,20,1,d));}CHECK(hr_end(s,1));batches(s,256,1);uint32_t high[4],unused[4];uint64_t reserved;CHECK(hr_page_classes(s,high,unused,&reserved));for(unsigned c=0;c<4;c++)CHECK(high[c]>0);CHECK(reserved>0);lookup(s,0,9,0,1);lookup(s,0,10,1,1);lookup(s,0,19,1,1);lookup(s,0,20,0,1);
 uint64_t before=hr_bytes(s);key(0,k);CHECK(hr_begin(s));CHECK(hr_add(s,1,k,5,1,2,10,20,0,d));lookup(s,0,15,1,1);CHECK(hr_end(s,0));CHECK(hr_bytes(s)>before);lookup(s,0,15,1,1);
 before=hr_bytes(s);CHECK(hr_begin(s));CHECK(hr_add(s,1,k,5,1,2,10,20,0,d));CHECK(hr_end(s,1));CHECK(hr_bytes(s)>before);lookup(s,0,15,0,3);lookup(s,1,15,1,3);
 CHECK(hr_begin(s));for(unsigned src=2;src<=8;src++)CHECK(hr_add(s,1,k,5,src,1,10,20,1,d));CHECK(hr_end(s,1));lookup(s,0,15,7,4);
 CHECK(hr_begin(s));CHECK(!hr_add(s,1,k,5,1,1,10,20,1,d));CHECK(!hr_end(s,1));lookup(s,0,15,7,4);hr_close(s);
 for(unsigned gen=1;gen<=5;gen++){s=hr_open_history(argv[1],1<<20,caps,gen);if(gen==2||gen==5){CHECK(!s);continue;}CHECK(s);CHECK(hr_is_history(s));CHECK(hr_readonly(s));CHECK(!hr_begin(s));const uint8_t *p;size_t len;uint64_t g;CHECK(hr_history_prefix(s,&p,&len,&g));CHECK(p&&len==hr_bytes(s)&&g==gen);lookup(s,0,15,gen==1?1:gen==3?0:7,gen);lookup(s,255,15,1,gen);hr_close(s);}
 s=hr_open(argv[1],0,1<<20,caps);CHECK(s);lookup(s,0,15,7,4);hr_close(s);printf("PASS reference transaction and dense lookup: %u checks\n",checks);return 0;}
