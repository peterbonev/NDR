#define _POSIX_C_SOURCE 200809L
#include "ndr_ioc_l7.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#define B(s) (const uint8_t *)(s),sizeof(s)-1
static unsigned calls;
/* Independent fixture reconstruction ownership oracle, not the native resolver. */
static int resolve(void *ctx,const nj_object *o,const nj_span *s){
 (void)ctx;calls++;
 if(o->capture!=7||o->session!=9||o->event!=10||o->direction!=0||o->bytes!=12||o->candidate->type!=3||o->candidate->len!=12||memcmp(o->candidate->key,"example.test",12))return 0;
 return s->slab[0]==1&&s->packet.section==2&&s->packet.interface==3&&s->packet.frame_offset==200*s->packet.sequence&&s->offset==100*s->packet.sequence&&s->packet_offset==42&&s->length==6&&((s->packet.sequence==1&&s->stream_offset==0)||(s->packet.sequence==2&&s->stream_offset==6));
}
int main(void){
 uint8_t k[HR_MAX_KEY];unsigned n=0;
 assert(nj_domain(B("ExAmPle.Test."),k,&n)&&n==12&&!memcmp(k,"example.test",12));
 assert(!nj_domain(B("a..test"),k,&n)&&!nj_domain(B("-a.test"),k,&n)&&!nj_domain(B("a-.test"),k,&n)&&!nj_domain(B("192.0.2.1"),k,&n)&&!nj_domain(B("a.test.."),k,&n)&&!nj_domain(B("a\0.test"),k,&n));
 assert(nj_tls_sni(B("ExAmPle.Test"),1,0,k,&n)&&n==12);assert(!nj_tls_sni(B("ExAmPle.Test"),0,0,k,&n)&&!nj_tls_sni(B("ExAmPle.Test"),1,1,k,&n)&&!nj_tls_sni(B("example.test."),1,0,k,&n));
 assert(nj_http_url(0,B("Example.Test:8080"),B("/a%2Fb?X=Y"),k,&n));assert(n==sizeof("http://Example.Test:8080/a%2Fb?X=Y")-1&&!memcmp(k,"http://Example.Test:8080/a%2Fb?X=Y",n));
 assert(nj_http_url(1,B("[2001:db8::1]:443"),B("/"),k,&n));
 assert(!nj_http_url(2,B("example.test"),B("/"),k,&n)&&!nj_http_url(0,B("example.test:"),B("/"),k,&n)&&!nj_http_url(0,B("example.test:0"),B("/"),k,&n)&&!nj_http_url(0,B("example.test:65536"),B("/"),k,&n)&&!nj_http_url(0,B("user@example.test"),B("/"),k,&n)&&!nj_http_url(0,B("example.test"),B("/a#x"),k,&n)&&!nj_http_url(0,B("example.test"),B("/a\\x"),k,&n)&&!nj_http_url(0,B("example.test"),B("http://example.test/a"),k,&n));
 assert(nj_domain(B("example.test"),k,&n));
 unlink("jroot.bin");uint32_t caps[7]={128,128,128,128,128,128,128};hr_store *s=hr_open("jroot.bin",1,1<<22,caps);uint8_t digest[32]={9};assert(s&&hr_begin(s)&&hr_add(s,3,k,n,1,1,10,20,1,digest)&&hr_end(s,1));ni_worker w={0};assert(ni_open(&w,s));
 nj_query q[4]={{7,10,9,15,0,3,n,k},{7,11,9,20,0,3,n,k},{7,12,9,15,2,3,n,k},{7,13,9,15,0,3,12,(const uint8_t *)"another.test"}};nj_candidate c[4];assert(nj_lookup(&w,q,c,4));assert(c[0].status==NI_CANDIDATE&&c[0].hits.n==1&&c[1].status==NI_MISS&&c[2].status==NI_HOLD&&c[3].status==NI_MISS&&c[0].hits.generation==c[3].hits.generation);
 nj_span spans[2]={ {.slab={1},.offset=100,.packet={7,1,200,2,3},.stream_offset=0,.packet_offset=42,.length=6},{.slab={1},.offset=200,.packet={7,2,400,2,3},.stream_offset=6,.packet_offset=42,.length=6} };nj_object obj={.capture=7,.event=10,.session=9,.utc_sec=15,.bytes=12,.count=2,.direction=0,.spans=spans,.candidate=&c[0]};assert(nj_verify_object(&obj,resolve,NULL)&&calls==2);
 unlink("jbinding.bin");int fd=open("jbinding.bin",O_RDWR|O_CREAT|O_EXCL|O_APPEND,0600);assert(fd>=0);nj_binding first,second,fail;assert(nj_append_binding(fd,&obj,resolve,NULL,&first)&&first.offset==0&&first.bytes==384);assert(nj_append_binding(fd,&obj,resolve,NULL,&second)&&second.offset==first.bytes&&nj_check_binding(fd,&first,&obj,resolve,NULL)&&nj_check_binding(fd,&second,&obj,resolve,NULL));
 /* Revocation after observation cannot erase the historical candidate context. */
 assert(hr_begin(s)&&hr_add(s,3,k,n,1,2,10,20,0,digest)&&hr_end(s,1));nj_candidate revoked;assert(nj_lookup(&w,q,&revoked,1)&&revoked.status==NI_MISS);assert(nj_check_binding(fd,&first,&obj,resolve,NULL));
 spans[1].stream_offset=7;assert(!nj_append_binding(fd,&obj,resolve,NULL,&fail)&&!fail.bytes);spans[1].stream_offset=5;assert(!nj_verify_object(&obj,resolve,NULL));spans[1].stream_offset=6;spans[1].packet.capture=8;assert(!nj_verify_object(&obj,resolve,NULL));spans[1].packet.capture=7;spans[1].offset=201;assert(!nj_verify_object(&obj,resolve,NULL));spans[1].offset=200;obj.count=1;assert(!nj_verify_object(&obj,resolve,NULL));obj.count=2;obj.direction=1;assert(!nj_verify_object(&obj,resolve,NULL));obj.direction=0;obj.candidate=&c[1];assert(!nj_verify_object(&obj,resolve,NULL));obj.candidate=&c[0];
 struct stat st;assert(!fstat(fd,&st)&&st.st_size==768);assert(!close(fd));fd=open("jbinding.bin",O_RDWR);assert(fd>=0);
 uint8_t buf[384];assert(pread(fd,buf,sizeof buf,0)==sizeof buf);
 for(unsigned i=0;i<sizeof buf;i++){uint8_t bad=buf[i]^1;assert(pwrite(fd,&bad,1,i)==1&&!nj_check_binding(fd,&first,&obj,resolve,NULL));assert(pwrite(fd,buf+i,1,i)==1);}
 assert(nj_check_binding(fd,&first,&obj,resolve,NULL));assert(!close(fd));fd=open("jbinding.bin",O_RDONLY);assert(fd>=0&&nj_check_binding(fd,&first,&obj,resolve,NULL));close(fd);
 /* Truncation checks on disposable file, never production truncation. */
 unlink("jtorn.bin");fd=open("jtorn.bin",O_RDWR|O_CREAT|O_EXCL,0600);assert(fd>=0&&write(fd,buf,sizeof buf)==sizeof buf);for(unsigned i=sizeof buf;i>0;i--){assert(!ftruncate(fd,i-1)&&!nj_check_binding(fd,&first,&obj,resolve,NULL));}close(fd);
 ni_close(&w);hr_close(s);unlink("jroot.bin");unlink("jbinding.bin");unlink("jtorn.bin");
 printf("PASS strict DNS/SNI/HTTP key profile; mixed batch and expiry; post-revocation historical binding; exact two-span fixture; gap/overlap/foreign reference/direction rejection; 384 mutations + 384 truncations; immutable metadata append/reopen\n");
 return 0;
}
