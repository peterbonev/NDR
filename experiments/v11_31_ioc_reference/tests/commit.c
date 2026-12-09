#define _POSIX_C_SOURCE 200809L
#include "ndr_ioc_commit.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
static const uint8_t dns[]={0,1,1,0,0,1,0,0,0,0,0,0,7,'E','x','a','m','p','l','e',4,'T','e','s','t',0,0,1,0,1};
typedef struct{const uint8_t*b;size_t n;nj_span span[2];} fixture;
static int resolve(void*v,const nj_span*s,uint64_t session,unsigned direction,nk_frame*out){fixture*f=v;if(session!=9||direction||s->packet.sequence<1||s->packet.sequence>2)return 0;unsigned i=(unsigned)s->packet.sequence-1;const nj_span*r=f->span+i;if(s->offset!=r->offset||memcmp(s->slab,r->slab,16)||s->packet.frame_offset!=r->packet.frame_offset)return 0;*out=(nk_frame){f->b+r->stream_offset,r->length,0,r->length};return 1;}
static void setup(fixture*f,const uint8_t*b,size_t n){f->b=b;f->n=n;unsigned cut=(unsigned)n/2;f->span[0]=(nj_span){.slab={1},.offset=100,.packet={7,1,100,2,3},.length=cut};f->span[1]=(nj_span){.slab={1},.offset=200,.packet={7,2,200,2,3},.stream_offset=cut,.length=(uint32_t)n-cut};}
typedef struct {hr_store*h;nm_identity id;} trust;
static int verify(void*v,const uint8_t*w,const nj_binding*b){trust*t=v;return nm_attest_check(t->h,&t->id,NK_DNS_QUERY,b,w,NM_ATTEST_BYTES);}
int main(void){
 uint32_t caps[7]={128,128,128,128,128,128,128};uint8_t dig[32]={1},id[16]={2};hr_store*s=hr_open("ioc.bin",1,1<<22,caps);assert(s&&hr_begin(s)&&hr_add(s,3,"example.test",12,1,1,10,20,1,dig)&&hr_end(s,1));ni_worker w={0};assert(ni_open(&w,s));nj_query q={7,10,9,15,0,3,12,(const uint8_t*)"example.test"};nj_candidate c;assert(nj_lookup(&w,&q,&c,1)&&c.status==NI_CANDIDATE);ni_close(&w);hr_close(s);s=hr_open_history("ioc.bin",1<<22,caps,1);trust t={.h=s};assert(s&&nm_identity_measure(s,id,&t.id));
 fixture f;setup(&f,dns,sizeof dns);nk_ledger l={7,10,9,15,f.n,0,2,f.span};nj_object o={7,10,9,15,f.n,2,0,f.span,&c};nj_binding loc,orphan;int b=open("b.bin",O_RDWR|O_CREAT|O_EXCL|O_APPEND,0600),a=open("a.bin",O_RDWR|O_CREAT|O_EXCL|O_APPEND,0600);assert(a>=0&&b>=0);uint64_t bytes,records;
 assert(!no_publish(b,b,&o,&l,NK_DNS_QUERY,resolve,&f,s,&t.id,&loc));assert(no_publish(b,a,&o,&l,NK_DNS_QUERY,resolve,&f,s,&t.id,&loc));assert(no_recover(b,a,verify,&t,&bytes,&records)==NK_SCAN_OK&&bytes==160&&records==1);
 assert(nl_append_verified(b,&o,&l,NK_DNS_QUERY,resolve,&f,s,&orphan));assert(no_recover(b,a,verify,&t,&bytes,&records)==NK_SCAN_OK&&records==1);assert(no_publish(b,a,&o,&l,NK_DNS_QUERY,resolve,&f,s,&t.id,&loc)&&loc.offset>orphan.offset);assert(no_recover(b,a,verify,&t,&bytes,&records)==NK_SCAN_OK&&records==2&&bytes==320);
 close(a);a=open("a.bin",O_RDWR);assert(a>=0);uint8_t wire[160];assert(pread(a,wire,160,160)==160);for(unsigned i=0;i<160;i++){uint8_t x=wire[i]^1;assert(pwrite(a,&x,1,160+i)==1);assert(no_recover(b,a,verify,&t,&bytes,&records)==NK_SCAN_CORRUPT&&records==1&&bytes==160);assert(pwrite(a,wire+i,1,160+i)==1);}
 for(unsigned i=1;i<160;i++){assert(ftruncate(a,160+i)==0);assert(no_recover(b,a,verify,&t,&bytes,&records)==NK_SCAN_TORN&&records==1&&bytes==160);assert(pwrite(a,wire,160,160)==160);}
 assert(!no_recover(b,a,verify,&t,&bytes,&records)&&records==2);t.id.journal_id[0]^=1;assert(no_recover(b,a,verify,&t,&bytes,&records)==NK_SCAN_CORRUPT&&!records);t.id.journal_id[0]^=1;
 assert(ftruncate(b,(off_t)loc.offset)==0);assert(no_recover(b,a,verify,&t,&bytes,&records)==NK_SCAN_CORRUPT&&records==1);close(a);close(b);hr_close(s);puts("PASS durable publication, orphan exclusion, 160 mutations, 159 torn suffixes, missing binding and wrong identity rejected");return 0;}
