#include "../src/ndr_forensic_decorator.h"
#include <assert.h>
#include <stdio.h>
typedef struct { uint64_t calls,losses; unsigned flag; const uint8_t *expected; HfxForensicPool *pool; bool check_published; } State;
static bool base(void *ctx,const HfxIngressFrame *f){
    State *s=ctx;assert(f->bytes==s->expected);s->calls++;
    if(s->check_published)assert(atomic_load(&s->pool->stored)==1);
    return (f->sequence&1u)!=0;
}
static void loss(void *ctx,const HfxIngressFrame *f,unsigned flag){State *s=ctx;assert(f->source==3&&f->mode_epoch==7);s->losses++;s->flag=flag;}
int main(void){
    HfxIngressConfig c={0};HfxIngressAbi out,raw,decorated;HfxForensicPool p;HfxForensicDecorator d;
    uint8_t bytes[128],saved[128];for(unsigned i=0;i<128;i++)bytes[i]=(uint8_t)(i^0x5a);memcpy(saved,bytes,128);
    State s={.expected=bytes,.pool=&p};raw=hfx_ingress_abi(base,&s);
    assert(hfx_ingress_select(&c,&raw,NULL,false,&out)==HFX_INGRESS_FORENSIC_HOLD&&!out.ingest);
    assert(hfx_ingress_select(&c,&raw,&raw,true,&out)==HFX_INGRESS_FORENSIC_HOLD&&!out.ingest);
    HfxIngressAbi bad=raw;bad.version++;assert(hfx_ingress_select(&c,&bad,NULL,false,&out)==HFX_INGRESS_INVALID);
    bad=raw;bad.size--;assert(hfx_ingress_select(&c,&bad,NULL,false,&out)==HFX_INGRESS_INVALID);
    assert(!hfx_ingress_parse(&c,"off",false)&&!c.specified);
    assert(hfx_ingress_parse(&c,"fast",false)&&!hfx_ingress_parse(&c,"on",true));
    HfxIngressConfig alias={0};assert(hfx_ingress_parse(&alias,"off",true)&&alias.mode==HFX_INGRESS_FAST);
    assert(hfx_f_init(&p,1,128,1));assert(!hfx_fd_init(&d,&raw,&p,NULL,&s,&decorated));
    assert(hfx_fd_init(&d,&raw,&p,loss,&s,&decorated));
    assert(hfx_ingress_select(&c,&raw,&decorated,false,&out)==HFX_INGRESS_READY&&out.ingest==raw.ingest&&out.context==raw.context);
    HfxIngressFrame f={.bytes=bytes,.sequence=1,.mode_epoch=7,.receive_utc_ns=1,.receive_mono_ns=1,.source=3,.captured_len=128,.wire_len=128,.available_len=128,.original_present=true};
    for(uint64_t i=1;i<=65536;i++){f.sequence=i;assert(out.ingest(out.context,&f)==((i&1u)!=0));}
    assert(s.calls==65536&&!s.losses&&!atomic_load(&p.stored)&&!memcmp(bytes,saved,128));
    puts("PASS 65536 direct fast dispatches; zero forensic admissions, identical callback and context, unchanged bytes");
    c=(HfxIngressConfig){0};assert(hfx_ingress_select(&c,&raw,&decorated,false,&out)==HFX_INGRESS_FORENSIC_HOLD&&!out.ingest);
    assert(hfx_ingress_select(&c,&raw,&decorated,true,&out)==HFX_INGRESS_READY&&out.ingest==decorated.ingest);
    f.sequence=1;s.check_published=true;assert(out.ingest(out.context,&f));s.check_published=false;
    HfxForensicRef r;HfxForensicLease l;assert(hfx_f_pending(&p,0,HFX_F_EVIDENCE,&r)&&hfx_f_claim(&p,r,HFX_F_EVIDENCE,&l));
    assert(l.meta.sequence==1&&l.meta.source==3&&l.meta.mode_epoch==7&&!memcmp(l.bytes,saved,128));
    assert(atomic_load(&p.ndr_done)==1&&!atomic_load(&p.durable));
    f.sequence=2;assert(!out.ingest(out.context,&f));assert(s.losses==1&&s.flag==HFX_F_FULL&&s.calls==65538);
    assert(!memcmp(l.bytes,saved,128)&&!memcmp(bytes,saved,128));
    assert(hfx_f_finish(&p,r,HFX_F_EVIDENCE,true));
    f.sequence=0;assert(!out.ingest(out.context,&f));assert(s.losses==2&&s.flag==HFX_F_BAD_INPUT&&s.calls==65539);
    assert(!hfx_f_complete(&p));hfx_f_destroy(&p);
    puts("PASS forensic default, unready HOLD, ABI version/size gates, raw copy before base, pool-full and bad-input fallback preserve NDR result");
    return 0;
}
