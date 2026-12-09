#define _POSIX_C_SOURCE 200809L
#include "ndr_ioc_native_resolver.h"
#include <assert.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
typedef struct {nk_native_entry e[2];unsigned recovered;} catalog;
static int get(void*v,const nj_span*s,nk_native_entry*out){catalog*c=v;if(!s->packet.sequence||s->packet.sequence>2)return 0;*out=c->e[s->packet.sequence-1];return 1;}
static bool visit(void*v,HfxPersistentRef ref,const HfxPsRecord*r,const uint8_t*p){catalog*c=v;unsigned i=c->recovered++;assert(i<2&&ref.offset==c->e[i].ref.offset&&!memcmp(ref.slab_id,c->e[i].ref.slab_id,16)&&r->source_offset==c->e[i].packet.frame_offset&&p[0]==0);return true;}
int main(void){
 int dir=open(".",O_RDONLY|O_DIRECTORY);assert(dir>=0);HfxPsSlab writer,reader;uint8_t run[16]={2},scratch[256],frame[256]={0};catalog cat={0};nj_span spans[2];
 const uint8_t msg[]="GET /sample HTTP/1.1\r\nHost: example.test\r\n\r\n";size_t bytes=sizeof msg-1,parts[]={17,bytes-17};assert(hfx_ps_create(&writer,dir,"native.bin",run,0,HFX_PS_FORENSIC,sizeof frame,1<<20)==HFX_PS_OK);
 uint64_t cursor=0;for(unsigned i=0;i<2;i++){memcpy(frame+54,msg+cursor,parts[i]);HfxPsRecord r={.mono=1+i,.utc=15000000000ULL+i,.original=15000000000ULL+i,.source_offset=100+i*100,.section=2,.wire=54+parts[i],.cap=54+parts[i],.dlt=1,.iface=3};HfxPersistentRef ref;assert(hfx_ps_append(&writer,&r,frame,&ref)==HFX_PS_OK);cat.e[i]=(nk_native_entry){.slab=&reader,.packet={7,i+1,r.source_offset,r.section,r.iface},.ref=ref,.session=9,.direction=0,.payload_offset=54,.payload_len=parts[i]};spans[i]=(nj_span){.offset=ref.offset,.packet=cat.e[i].packet,.stream_offset=cursor,.packet_offset=54,.length=parts[i]};memcpy(spans[i].slab,ref.slab_id,16);cursor+=parts[i];}assert(hfx_ps_close(&writer));assert(hfx_ps_recover(&reader,dir,"native.bin",HFX_PS_FORENSIC,scratch,sizeof scratch,visit,&cat)==HFX_PS_OK&&cat.recovered==2);
 nk_native_context ctx={get,&cat,scratch,sizeof scratch};uint8_t key[HR_MAX_KEY];unsigned len=0;assert(nj_http_url(0,(const uint8_t*)"example.test",12,(const uint8_t*)"/sample",7,key,&len));uint32_t caps[7]={128,128,128,128,128,128,128};hr_store*s=hr_open("ioc.bin",1,1<<22,caps);uint8_t digest[32]={9};assert(s&&hr_begin(s)&&hr_add(s,4,key,len,1,1,10,20,1,digest)&&hr_end(s,1));ni_worker w={0};assert(ni_open(&w,s));nj_query q={7,10,9,15,0,4,len,key};nj_candidate c;assert(nj_lookup(&w,&q,&c,1)&&c.status==NI_CANDIDATE);
 nk_ledger l={7,10,9,15,bytes,0,2,spans};nj_object o={7,10,9,15,bytes,2,0,spans,&c};assert(nk_verify_bytes(&o,&l,NK_HTTP_CLEAR,nk_native_read,&ctx));
 int bfd=open("binding.bin",O_RDWR|O_CREAT|O_EXCL|O_APPEND,0600);nj_binding b;assert(bfd>=0&&nk_append_verified(bfd,&o,&l,NK_HTTP_CLEAR,nk_native_read,&ctx,&b));uint64_t verified,count;assert(nk_scan(bfd,NULL,NULL,&verified,&count)==NK_SCAN_OK&&count==1&&verified==b.bytes);
 cat.e[0].session++;assert(!nk_verify_bytes(&o,&l,NK_HTTP_CLEAR,nk_native_read,&ctx));cat.e[0].session--;cat.e[0].packet.frame_offset++;assert(!nk_verify_bytes(&o,&l,NK_HTTP_CLEAR,nk_native_read,&ctx));cat.e[0].packet.frame_offset--;cat.e[0].payload_len--;assert(!nk_verify_bytes(&o,&l,NK_HTTP_CLEAR,nk_native_read,&ctx));cat.e[0].payload_len++;
 /* Native integrity check rejects tamper even outside selected payload. */
 int edit=open("native.bin",O_RDWR);assert(edit>=0);uint8_t x=1;off_t off=(off_t)(spans[0].offset+HFX_PS_HEAD);assert(pwrite(edit,&x,1,off)==1&&!nk_verify_bytes(&o,&l,NK_HTTP_CLEAR,nk_native_read,&ctx));x=0;assert(pwrite(edit,&x,1,off)==1&&nk_verify_bytes(&o,&l,NK_HTTP_CLEAR,nk_native_read,&ctx));close(edit);
 /* Actual FAST slab is readable by native API but rejected by forensic resolver. */
 HfxPsSlab fast,fastread;assert(hfx_ps_create(&fast,dir,"fast.bin",run,0,HFX_PS_FAST,sizeof frame,1<<20)==HFX_PS_OK);HfxPsRecord fr={.mono=1,.utc=1,.source_offset=100,.section=2,.wire=54+parts[0],.cap=54+parts[0],.dlt=1,.iface=3};HfxPersistentRef fastref;assert(hfx_ps_append(&fast,&fr,frame,&fastref)==HFX_PS_OK&&hfx_ps_close(&fast));assert(hfx_ps_recover(&fastread,dir,"fast.bin",HFX_PS_FAST,scratch,sizeof scratch,NULL,NULL)==HFX_PS_OK);nk_native_entry old=cat.e[0];nj_span saved=spans[0];cat.e[0].slab=&fastread;cat.e[0].ref=fastref;spans[0].offset=fastref.offset;memcpy(spans[0].slab,fastref.slab_id,16);assert(!nk_verify_bytes(&o,&l,NK_HTTP_CLEAR,nk_native_read,&ctx));cat.e[0]=old;spans[0]=saved;assert(hfx_ps_close(&fastread));
 assert(hfx_ps_close(&reader));cat.recovered=0;assert(hfx_ps_recover(&reader,dir,"native.bin",HFX_PS_FORENSIC,scratch,sizeof scratch,visit,&cat)==HFX_PS_OK&&nk_verify_bytes(&o,&l,NK_HTTP_CLEAR,nk_native_read,&ctx));assert(hfx_ps_close(&reader));close(bfd);close(dir);ni_close(&w);hr_close(s);puts("PASS native slab create/append/recover/read; two durable packet refs; HTTP independent re-derivation; metadata mismatches; payload bounds; forensic tamper rejection; actual FAST slab rejection; reopen verification");return 0;
}
