#define _POSIX_C_SOURCE 200809L
#include "../src/ndr_offline_ingress.h"
#include <assert.h>
static bool base(void *v,const HfxIngressFrame *f){unsigned *n=v;(*n)++;assert(f->sequence==1&&f->available_len==1&&f->bytes[0]==0xab);return true;}
int main(void){
    char path[]="/tmp/ndr-fast-XXXXXX";int fd=mkstemp(path);assert(fd>=0);
    const uint8_t input[]={0xd4,0xc3,0xb2,0xa1,2,0,4,0,0,0,0,0,0,0,0,0,255,255,0,0,1,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,1,0,0,0,0xab};
    assert(write(fd,input,sizeof input)==(ssize_t)sizeof input&&!close(fd));unsigned count=0;
    HfxIngressAbi raw=hfx_ingress_abi(base,&count),selected;HfxIngressConfig c={0};assert(hfx_ingress_parse(&c,"fast",false));assert(hfx_ingress_select(&c,&raw,NULL,false,&selected)==HFX_INGRESS_READY&&selected.ingest==raw.ingest);
    HfxOfflineReplay r={.abi=selected,.mode_epoch=1};assert(hfx_off_replay(&r,path)&&count==1&&!hfx_off_complete(&r.report,false,0));assert(!unlink(path));puts("PASS actual classic PCAP FAST-only replay without forensic or crypto linkage");return 0;
}
