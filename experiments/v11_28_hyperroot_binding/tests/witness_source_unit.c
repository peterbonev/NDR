#define _POSIX_C_SOURCE 200809L
#include "../src/ndr_witness_source.h"
#include <assert.h>
#include <stdlib.h>
#include <sys/types.h>
static const uint8_t pcap[24]={0xd4,0xc3,0xb2,0xa1,2,0,4,0,0,0,0,0,0,0,0,0,255,255,0,0,1,0,0,0};
static void put(const char *p,const uint8_t *b,size_t n){int fd=open(p,O_WRONLY|O_CREAT|O_TRUNC,0600);assert(fd>=0);assert(write(fd,b,n)==(ssize_t)n);assert(!close(fd));}
int main(void){
    char d[]="/tmp/hfx-r2-XXXXXX";assert(mkdtemp(d));char p[256],q[256],link[256],fifo[256];
    assert(snprintf(p,sizeof p,"%s/source",d)>0);assert(snprintf(q,sizeof q,"%s/other",d)>0);
    assert(snprintf(link,sizeof link,"%s/link",d)>0);assert(snprintf(fifo,sizeof fifo,"%s/fifo",d)>0);
    HfxWitnessSource s;put(p,pcap,sizeof pcap);assert(hfx_ws_open(&s,p));
    unsigned len=0;uint8_t expected[32];assert(EVP_Digest(pcap,sizeof pcap,expected,&len,EVP_sha256(),NULL)==1&&len==32);
    assert(!memcmp(expected,s.sha,32));FILE *f=hfx_ws_stream(&s,p);assert(f);uint8_t got[24];assert(fread(got,1,sizeof got,f)==sizeof got&&!memcmp(got,pcap,sizeof got));assert(!fclose(f));assert(hfx_ws_verify(&s,p));hfx_ws_close(&s);
    puts("PASS exact descriptor digest, parser byte identity, unchanged post-read verification");
    assert(hfx_ws_open(&s,p));int fd=open(p,O_WRONLY);assert(fd>=0);uint8_t x=9;assert(pwrite(fd,&x,1,10)==1);close(fd);assert(!hfx_ws_verify(&s,p));hfx_ws_close(&s);put(p,pcap,sizeof pcap);
    assert(hfx_ws_open(&s,p));assert(!rename(p,q));put(p,pcap,sizeof pcap);assert(!hfx_ws_stream(&s,p));assert(!hfx_ws_verify(&s,p));hfx_ws_close(&s);assert(!unlink(q));
    assert(hfx_ws_open(&s,p));assert(!truncate(p,23));assert(!hfx_ws_verify(&s,p));hfx_ws_close(&s);assert(!hfx_ws_open(&s,p));put(p,pcap,sizeof pcap);
    assert(!symlink(p,link));assert(!hfx_ws_open(&s,link));assert(!mkfifo(fifo,0600));assert(!hfx_ws_open(&s,fifo));assert(!hfx_ws_open(&s,d));
    assert(hfx_ws_open(&s,p));assert(!unlink(p));assert(!hfx_ws_verify(&s,p));hfx_ws_close(&s);
    uint8_t ng[24]={10,13,13,10};put(p,ng,sizeof ng);assert(!hfx_ws_open(&s,p));
    assert(!unlink(p)&&!unlink(link)&&!unlink(fifo)&&!rmdir(d));
    puts("PASS same-size modification, replacement, truncation, symlink, FIFO, directory, unlink, unsupported PCAPNG rejected");return 0;
}
