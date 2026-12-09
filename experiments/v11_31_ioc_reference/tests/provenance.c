#define _POSIX_C_SOURCE 200809L
#include "ndr_ioc_provenance.h"
#include <assert.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#define B(s) (const uint8_t *)(s),sizeof(s)-1
/* Independent fixture catalog: three immutable frames stored in a fresh file.
 * Issued offsets, payload boundaries and reconstruction selection are fixed
 * by the fixture owner. Not a native TCP or HyperROOT resolver. */
typedef struct {int fd;uint8_t scratch[256];nj_span issued[3];uint32_t frame_len[3];} fixture;
static int resolve(void *v,const nj_span*s,uint64_t session,unsigned direction,nk_frame*out){fixture*f=v;if(session!=9||direction!=0||s->packet.sequence<1||s->packet.sequence>3)return 0;unsigned i=(unsigned)s->packet.sequence-1;const nj_span*r=&f->issued[i];if(memcmp(s->slab,r->slab,16)||s->offset!=r->offset||s->packet.capture!=r->packet.capture||s->packet.frame_offset!=r->packet.frame_offset||s->packet.section!=r->packet.section||s->packet.interface!=r->packet.interface)return 0;if(pread(f->fd,f->scratch,f->frame_len[i],(off_t)r->offset)!=(ssize_t)f->frame_len[i])return 0;*out=(nk_frame){f->scratch,f->frame_len[i],54,f->frame_len[i]-54};return 1;}
static void put(fixture*f,unsigned i,const uint8_t*p,size_t n,uint64_t stream){uint8_t b[256]={0};assert(n<=sizeof b-54);memcpy(b+54,p,n);uint64_t off=256u*(i+1);assert(pwrite(f->fd,b,n+54,(off_t)off)==(ssize_t)(n+54));f->issued[i]=(nj_span){.slab={1},.offset=off,.packet={7,i+1,off,2,3},.stream_offset=stream,.packet_offset=54,.length=(uint32_t)n};f->frame_len[i]=(uint32_t)n+54;}
static int visit(void*v,const nj_binding*b){nj_binding*expected=v;assert(b->offset==expected->offset&&b->bytes==expected->bytes&&!memcmp(b->digest,expected->digest,32));return 1;}
static int stop(void*v,const nj_binding*b){(void)v;(void)b;return 0;}
int main(void){
 fixture f={0};f.fd=open("frames.bin",O_RDWR|O_CREAT|O_EXCL,0600);assert(f.fd>=0);
 const uint8_t msg[]="GET /a%2Fb?X=Y HTTP/1.1\r\nHost: Example.Test:8080\r\nX-Test: ok\r\n\r\n";size_t bytes=sizeof msg-1;
 put(&f,0,msg,19,0);put(&f,1,msg+19,23,19);put(&f,2,msg+42,bytes-42,42);
 nj_span spans[3];memcpy(spans,f.issued,sizeof spans);nk_ledger ledger={7,10,9,15,bytes,0,3,f.issued};
 uint32_t caps[7]={128,128,128,128,128,128,128};hr_store*s=hr_open("ioc.bin",1,1<<22,caps);uint8_t dig[32]={9},key[HR_MAX_KEY];unsigned len=0;assert(s&&hr_begin(s));assert(nj_http_url(0,B("Example.Test:8080"),B("/a%2Fb?X=Y"),key,&len));assert(hr_add(s,4,key,len,1,1,10,20,1,dig));
 const EVP_MD*md[3]={EVP_sha256(),EVP_sha1(),EVP_md5()};uint8_t hash[3][32];unsigned hn[3];for(unsigned i=0;i<3;i++){assert(EVP_Digest(msg,bytes,hash[i],&hn[i],md[i],NULL)==1&&hr_add(s,i+5,hash[i],hn[i],1,1,10,20,1,dig));}assert(hr_end(s,1));ni_worker w={0};assert(ni_open(&w,s));nj_query q[4]={{7,10,9,15,0,4,len,key}};for(unsigned i=0;i<3;i++)q[i+1]=(nj_query){7,10,9,15,0,i+5,hn[i],hash[i]};nj_candidate c[4];assert(nj_lookup(&w,q,c,4));
 nj_object o={7,10,9,15,bytes,3,0,spans,&c[0]};assert(nk_verify_bytes(&o,&ledger,NK_HTTP_CLEAR,resolve,&f));for(unsigned i=1;i<4;i++){o.candidate=&c[i];assert(nk_verify_bytes(&o,&ledger,NK_OBJECT_HASH,resolve,&f));}o.candidate=&c[0];
 /* Candidate/ledger substitution, foreign session, payload boundary and bytes. */
 c[0].key[10]^=1;assert(!nk_verify_bytes(&o,&ledger,NK_HTTP_CLEAR,resolve,&f));c[0].key[10]^=1;
 spans[1].offset++;assert(!nk_verify_bytes(&o,&ledger,NK_HTTP_CLEAR,resolve,&f));spans[1].offset--;spans[1].packet_offset--;assert(!nk_verify_bytes(&o,&ledger,NK_HTTP_CLEAR,resolve,&f));spans[1].packet_offset++;
 ledger.session++;assert(!nk_verify_bytes(&o,&ledger,NK_HTTP_CLEAR,resolve,&f));ledger.session--;assert(!nk_verify_bytes(&o,&ledger,NK_OBJECT_HASH,resolve,&f));
 /* Mutate every payload byte. Hash verification must reject each mutation. */
 o.candidate=&c[1];unsigned changed=0;for(unsigned i=0;i<3;i++)for(unsigned j=0;j<spans[i].length;j++){off_t pos=(off_t)(spans[i].offset+54+j);uint8_t x,y;assert(pread(f.fd,&x,1,pos)==1);y=x^1;assert(pwrite(f.fd,&y,1,pos)==1&&!nk_verify_bytes(&o,&ledger,NK_OBJECT_HASH,resolve,&f));assert(pwrite(f.fd,&x,1,pos)==1);changed++;}o.candidate=&c[0];
 /* Even matching candidate and ledger are not enough for malformed HTTP. */
 const uint8_t bad[]="GET /a%2Fb?X=Y HTTP/1.1\r\nHost: Example.Test:8080\r\nHost: other.test\r\n\r\n";put(&f,0,bad,19,0);put(&f,1,bad+19,23,19);put(&f,2,bad+42,sizeof bad-1-42,42);memcpy(spans,f.issued,sizeof spans);ledger.bytes=o.bytes=sizeof bad-1;assert(!nk_verify_bytes(&o,&ledger,NK_HTTP_CLEAR,resolve,&f));put(&f,0,msg,19,0);put(&f,1,msg+19,23,19);put(&f,2,msg+42,bytes-42,42);memcpy(spans,f.issued,sizeof spans);ledger.bytes=o.bytes=bytes;
 int fd=open("binding.bin",O_RDWR|O_CREAT|O_EXCL|O_APPEND,0600);assert(fd>=0);nj_binding first,second,fail;assert(nk_append_verified(fd,&o,&ledger,NK_HTTP_CLEAR,resolve,&f,&first));o.candidate=&c[1];assert(nk_append_verified(fd,&o,&ledger,NK_OBJECT_HASH,resolve,&f,&second));o.candidate=&c[0];uint64_t verified,count;assert(nk_scan(fd,stop,NULL,&verified,&count)==NK_SCAN_STOP&&count==1&&verified==first.bytes);assert(nk_scan(fd,NULL,NULL,&verified,&count)==NK_SCAN_OK&&count==2&&verified==first.bytes+second.bytes);
 c[0].key[0]^=1;assert(!nk_append_verified(fd,&o,&ledger,NK_HTTP_CLEAR,resolve,&f,&fail)&&!fail.bytes);c[0].key[0]^=1;assert(nk_scan(fd,NULL,NULL,&verified,&count)==NK_SCAN_OK&&count==2);
 assert(close(fd)==0);fd=open("binding.bin",O_RDWR);assert(fd>=0);uint8_t wire[512];assert(first.bytes==464&&pread(fd,wire,first.bytes,0)==(ssize_t)first.bytes);
 unsigned muts=0;for(unsigned i=0;i<first.bytes;i++){uint8_t x=wire[i]^1;assert(pwrite(fd,&x,1,i)==1&&nk_scan(fd,NULL,NULL,&verified,&count)==NK_SCAN_CORRUPT&&verified==0&&count==0);assert(pwrite(fd,wire+i,1,i)==1);muts++;}
 unsigned tears=0;for(uint64_t n=first.bytes+second.bytes-1;n>first.bytes;n--){assert(!ftruncate(fd,(off_t)n)&&nk_scan(fd,visit,&first,&verified,&count)==NK_SCAN_TORN&&verified==first.bytes&&count==1);tears++;}assert(!ftruncate(fd,(off_t)first.bytes)&&nk_scan(fd,visit,&first,&verified,&count)==NK_SCAN_OK&&count==1);
 printf("PASS HTTP + 3 object digest profiles; exact ledger/ref checks; duplicate Host rejected; %u payload-byte mutations; %u binding-byte mutations; %u torn suffix lengths; committed prefix and visitor stop\n",changed,muts,tears);
 close(fd);close(f.fd);ni_close(&w);hr_close(s);return 0;
}
