#define _POSIX_C_SOURCE 200809L
#include "../src/ndr_offline_ingress.h"
#include "../src/ndr_forensic_worker_binding.h"
#include <assert.h>
#include <stdio.h>
#define N 3u
typedef struct {uint8_t bytes[128];uint32_t cap,wire,n,dlt,iface,section;uint64_t ns,offset;} Expected;
typedef struct {Expected e[N];unsigned n,calls;HfxOfflineReplay *r;uint8_t seen[N];} Fixture;
static void put16(uint8_t *p,uint16_t v,bool le){for(unsigned i=0;i<2;i++)p[le?i:1-i]=(uint8_t)(v>>(i*8));}
static void put32(uint8_t *p,uint32_t v,bool le){for(unsigned i=0;i<4;i++)p[le?i:3-i]=(uint8_t)(v>>(i*8));}
static void put64(uint8_t *p,uint64_t v,bool le){for(unsigned i=0;i<8;i++)p[le?i:7-i]=(uint8_t)(v>>(i*8));}
static void wr(FILE *f,const void *p,size_t n){assert(fwrite(p,1,n,f)==n);}
static FILE *create(const char *path){FILE *f=fopen(path,"wb");assert(f);return f;}
static Expected *ex(Fixture *x,uint32_t cap,uint32_t wire,uint32_t n,uint32_t dlt,uint32_t iface,uint32_t section,uint64_t ns,uint64_t off){
    assert(x->n<N);Expected *e=&x->e[x->n++];*e=(Expected){.cap=cap,.wire=wire,.n=n,.dlt=dlt,.iface=iface,.section=section,.ns=ns,.offset=off};
    for(unsigned i=0;i<n;i++)e->bytes[i]=(uint8_t)(i*11+x->n*17);
    return e;
}
static void classic(const char *path,Fixture *x,bool le,bool ns,bool torn,bool truncated){
    FILE *f=create(path);uint8_t h[24]={0};put32(h,ns?0xa1b23c4d:0xa1b2c3d4,le);put16(h+4,2,le);put16(h+6,4,le);put32(h+16,65535,le);put32(h+20,1,le);wr(f,h,24);
    for(unsigned i=0;i<N;i++){
        uint32_t cap=i==1?0:128,wire=i==1?1:(truncated&&i==2?140:128),n=torn&&i==2?37:cap;
        /* For the clean fixture the zero-caplen frame is represented by 1 byte. */
        if(!truncated&&i==1){cap=wire=n=1;}
        uint32_t sec=i==0?0:123,frac=i==0?0:456+i;uint8_t ph[16];put32(ph,sec,le);put32(ph+4,frac,le);put32(ph+8,cap,le);put32(ph+12,wire,le);wr(f,ph,16);
        Expected *e=ex(x,cap,wire,n,1,0,0,(uint64_t)sec*1000000000u+(uint64_t)frac*(ns?1u:1000u),(uint64_t)ftello(f));wr(f,e->bytes,n);
    }assert(!fclose(f));
}
static void section(FILE *f,bool le){uint8_t h[28]={0};put32(h,0x0a0d0d0a,le);put32(h+4,28,le);put32(h+8,0x1a2b3c4d,le);put16(h+12,1,le);put64(h+16,UINT64_MAX,le);put32(h+24,28,le);wr(f,h,28);}
static void idb(FILE *f,bool le,uint16_t dlt){uint8_t h[20]={0};put32(h,1,le);put32(h+4,20,le);put16(h+8,dlt,le);put32(h+12,65535,le);put32(h+16,20,le);wr(f,h,20);}
static void epb(FILE *f,Fixture *x,bool le,uint32_t dlt,uint32_t iface,uint32_t sec,uint64_t ticks,uint32_t cap,uint32_t wire){
    uint8_t h[28]={0},pad[4]={0};uint32_t padded=(cap+3u)&~3u,total=32+padded;put32(h,6,le);put32(h+4,total,le);put32(h+8,iface,le);put32(h+12,(uint32_t)(ticks>>32),le);put32(h+16,(uint32_t)ticks,le);put32(h+20,cap,le);put32(h+24,wire,le);wr(f,h,28);
    Expected *e=ex(x,cap,wire,cap,dlt,iface,sec,ticks*1000u,(uint64_t)ftello(f));wr(f,e->bytes,cap);wr(f,pad,padded-cap);put32(pad,total,le);wr(f,pad,4);
}
static void ng(const char *path,Fixture *x,bool truncated){FILE *f=create(path);section(f,true);idb(f,true,1);idb(f,true,101);epb(f,x,true,1,0,1,0,125,125);epb(f,x,true,101,1,1,1234567,5,5);section(f,false);idb(f,false,113);epb(f,x,false,113,0,2,98765,128,truncated?140:128);assert(!fclose(f));}
static void compare(const HfxIngressFrame *f,const Expected *e){assert(f->source==9&&f->mode_epoch==7&&f->original_present&&f->original_required&&f->original_ns==e->ns&&f->receive_utc_ns&&f->receive_mono_ns&&f->captured_len==e->cap&&f->wire_len==e->wire&&f->available_len==e->n&&f->dlt==e->dlt&&f->interface_id==e->iface&&f->section==e->section&&!memcmp(f->bytes,e->bytes,e->n));}
static bool base(void *v,const HfxIngressFrame *f){Fixture *x=v;assert(x->calls<x->n&&f->sequence==100+x->calls+1);Expected *e=&x->e[x->calls++];compare(f,e);assert(x->r->report.frame_offset==e->offset);return (f->sequence&1u)!=0;}
static bool visit(void *v,const uint8_t *h,const uint8_t *b,size_t n){Fixture *x=v;if(h[8]==HFX_FS_FRAME){HfxFsMeta m=hfx_fs_decode_meta(h);assert(m.sequence>100&&m.sequence<=100+x->n);unsigned i=(unsigned)(m.sequence-101);assert(!x->seen[i]);x->seen[i]=1;HfxIngressFrame f={.bytes=b,.sequence=m.sequence,.mode_epoch=m.mode_epoch,.original_ns=m.original_ns,.receive_utc_ns=m.receive_utc_ns,.receive_mono_ns=m.receive_mono_ns,.source=m.source,.interface_id=m.interface_id,.section=m.section,.dlt=m.dlt,.captured_len=m.captured_len,.wire_len=m.wire_len,.available_len=m.available_len,.original_present=m.original_present,.original_required=m.original_required};assert(n==m.available_len);compare(&f,&x->e[i]);}return true;}
static size_t read_source(const char *path,uint8_t *b){FILE *f=fopen(path,"rb");assert(f);size_t n=fread(b,1,4096,f);assert(feof(f)&&!ferror(f)&&!fclose(f));return n;}
static void run(int dir,const char *path,Fixture *x,bool parser_ok,bool clean,bool is_ng){
    uint8_t before[4096],after[4096];size_t n=read_source(path,before);
    HfxOfflineReplay r={.source=9,.mode_epoch=7,.sequence_base=100};x->r=&r;HfxIngressAbi raw=hfx_ingress_abi(base,x),selected;
    HfxIngressConfig mode={0};assert(hfx_ingress_parse(&mode,"fast",false));assert(hfx_ingress_select(&mode,&raw,NULL,false,&selected)==HFX_INGRESS_READY&&selected.ingest==raw.ingest);r.abi=selected;
    assert(hfx_off_replay(&r,path)==parser_ok&&r.report.parser_ok==parser_ok&&r.report.source_stable&&x->calls==x->n&&r.report.frames==x->n&&r.report.base_false==1);
    if(is_ng)assert(r.report.sections==2&&r.report.format==HFX_OFF_NG);else assert(r.report.format==HFX_OFF_CLASSIC);
    HfxOfflineReport fast=r.report;x->calls=0;HfxForensicPool p;HfxFsSink a,b;HfxFwBinding bind;HfxIngressAbi wrapped;
    HfxFsIdentity i={{1},{2}},j={{1},{3}};assert(hfx_f_init(&p,8,128,8));assert(hfx_fs_create(&a,dir,"frames",&i)&&hfx_fs_create(&b,dir,"loss",&j));assert(hfx_fwb_start(&bind,&raw,&p,&a,&b,4,8,8,&wrapped));mode=(HfxIngressConfig){0};assert(hfx_ingress_select(&mode,&raw,&wrapped,true,&selected)==HFX_INGRESS_READY);r.abi=selected;
    assert(hfx_off_replay(&r,path)==parser_ok&&x->calls==x->n&&r.report.frames==fast.frames&&r.report.base_false==fast.base_false&&r.report.available_bytes==fast.available_bytes&&r.report.source_truncated==fast.source_truncated&&r.report.partial==fast.partial);
    assert(hfx_fw_stop(&bind.worker)&&bind.worker.complete==clean&&bind.batch.confirmed==x->n&&atomic_load(&p.durable)==x->n);assert(hfx_off_complete(&r.report,bind.worker.complete,bind.batch.confirmed)==(parser_ok&&clean));assert(hfx_fw_destroy(&bind.worker));hfx_fs_close(&a);hfx_fs_close(&b);HfxFsScan scan=hfx_fs_scan(dir,"frames",visit,x);assert(scan.status==HFX_FS_ENDED&&scan.frames==x->n&&(scan.integrity==0)==clean);for(unsigned k=0;k<x->n;k++)assert(x->seen[k]);
    assert(read_source(path,after)==n&&!memcmp(before,after,n));hfx_f_destroy(&p);assert(!unlinkat(dir,"frames",0)&&!unlinkat(dir,"loss",0));
}
static void invalid(const char *path){FILE *f=create(path);uint8_t b[4]={0};wr(f,b,4);assert(!fclose(f));Fixture x={0};HfxOfflineReplay r={.source=9,.mode_epoch=7,.abi=hfx_ingress_abi(base,&x)};assert(!hfx_off_replay(&r,path)&&!x.calls&&!r.report.parser_ok);}
int main(void){char dir[]="/tmp/ndr-off-XXXXXX";assert(mkdtemp(dir));int fd=open(dir,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(fd>=0);char path[256];assert(snprintf(path,sizeof path,"%s/source",dir)>0);
    for(unsigned le=0;le<2;le++)for(unsigned ns=0;ns<2;ns++){Fixture x={0};classic(path,&x,le,ns,false,false);run(fd,path,&x,true,true,false);}
    puts("PASS four classic PCAP byte-order/time-unit variants, exact frames/offsets/metadata and unchanged input in FAST and forensic");
    Fixture x={0};ng(path,&x,false);run(fd,path,&x,true,true,true);puts("PASS native mixed-endian PCAPNG, two sections, multiple DLT/interfaces, exact bytes and metadata");
    x=(Fixture){0};classic(path,&x,true,false,false,true);run(fd,path,&x,true,false,false);x=(Fixture){0};classic(path,&x,false,true,true,false);run(fd,path,&x,false,false,false);x=(Fixture){0};ng(path,&x,true);run(fd,path,&x,true,false,true);puts("PASS truncated wire, zero captured bytes, torn classic payload; available bytes retained, completeness denied");
    x=(Fixture){0};ng(path,&x,false);FILE *bad=fopen(path,"r+b");assert(bad&&!fseeko(bad,-1,SEEK_END)&&fputc(1,bad)!=EOF&&!fclose(bad));x.n=2;run(fd,path,&x,false,true,true);puts("PASS corrupt PCAPNG trailer: valid prefix retained, worker clean but combined source gate HOLD");
    invalid(path);assert(!symlinkat("source",fd,"link"));char link[256];assert(snprintf(link,sizeof link,"%s/link",dir)>0);Fixture y={0};HfxOfflineReplay r={.source=9,.mode_epoch=7,.abi=hfx_ingress_abi(base,&y)};assert(!hfx_off_replay(&r,link)&&!y.calls);assert(!unlinkat(fd,"link",0)&&!unlinkat(fd,"source",0)&&!close(fd)&&!rmdir(dir));puts("PASS invalid capture and symlink denied; source remains read-only");return 0;}
