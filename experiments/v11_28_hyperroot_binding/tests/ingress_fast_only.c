#include "../src/ndr_ingress_abi.h"
#include <assert.h>
#include <stdio.h>
static bool base(void *p,const HfxIngressFrame *f){(*(unsigned *)p)++;return f->sequence!=0;}
int main(void){unsigned count=0;HfxIngressConfig c={0};HfxIngressAbi b=hfx_ingress_abi(base,&count),a;
    assert(hfx_ingress_parse(&c,"fast",false));assert(hfx_ingress_select(&c,&b,NULL,false,&a)==HFX_INGRESS_READY);
    HfxIngressFrame f={.sequence=1};assert(a.ingest(a.context,&f)&&count==1);puts("PASS standalone fast ABI, no forensic or crypto linkage");return 0;}
