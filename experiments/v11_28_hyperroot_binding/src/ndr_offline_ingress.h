/* V11.30B.3c.1: standalone full-frame offline acquisition adapter.
 * Common ABI dispatch before any packet decoding. No network or crypto.
 * One caller per replay context; selected ABI and borrowed view synchronous.
 * Source container metadata/options remain in original file, not in frame ABI.
 */
#ifndef NDR_OFFLINE_INGRESS_H
#define NDR_OFFLINE_INGRESS_H
#include "ndr_ingress_abi.h"
#include "ndr_pcapng_stream.h"
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <time.h>

typedef enum { HFX_OFF_INVALID=0,HFX_OFF_CLASSIC=1,HFX_OFF_NG=2 } HfxOfflineFormat;
typedef struct {
    HfxOfflineFormat format;
    uint64_t frames,base_false,available_bytes,source_truncated,partial,clock_missing;
    uint64_t sections,opaque,frame_offset;
    bool parser_ok,source_stable;
} HfxOfflineReport;
typedef struct {
    HfxIngressAbi abi;
    uint32_t source;
    uint64_t mode_epoch,sequence_base;
    HfxOfflineReport report;
    NdrNgState ng;
} HfxOfflineReplay;
static inline uint64_t hfx_off_clock(clockid_t id){
    struct timespec t;if(clock_gettime(id,&t)||t.tv_sec<0||t.tv_nsec<0||t.tv_nsec>=1000000000L||
       (uint64_t)t.tv_sec>(UINT64_MAX-(uint64_t)t.tv_nsec)/UINT64_C(1000000000))return 0;
    return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;
}
static inline bool hfx_off_emit(HfxOfflineReplay *c,const uint8_t *b,uint32_t cap,uint32_t wire,
        uint32_t n,uint32_t dlt,uint32_t iface,uint32_t section,uint64_t ns,uint64_t off){
    HfxOfflineReport *r=&c->report;
    if(r->frames==UINT64_MAX-c->sequence_base||r->available_bytes>UINT64_MAX-n)return false;
    HfxIngressFrame f={.bytes=b,.sequence=c->sequence_base+r->frames+1,.mode_epoch=c->mode_epoch,
        .original_ns=ns,.receive_utc_ns=hfx_off_clock(CLOCK_REALTIME),.receive_mono_ns=hfx_off_clock(CLOCK_MONOTONIC),
        .source=c->source,.interface_id=iface,.section=section,.dlt=dlt,.captured_len=cap,.wire_len=wire,
        .available_len=n,.original_present=true,.original_required=true};
    r->frame_offset=off;r->frames++;r->available_bytes+=n;
    if(cap<wire)r->source_truncated++;
    if(n<cap)r->partial++;
    if(!f.receive_utc_ns||!f.receive_mono_ns)r->clock_missing++;
    /* Base false is operational information, never a request to discard evidence. */
    if(!c->abi.ingest(c->abi.context,&f))r->base_false++;
    return true;
}
static inline bool hfx_off_classic(HfxOfflineReplay *c,FILE *f){
    uint8_t h[24];if(fread(h,1,sizeof h,f)!=sizeof h)return false;
    bool le,ns=false;
    if(!memcmp(h,"\xd4\xc3\xb2\xa1",4))le=true;
    else if(!memcmp(h,"\xa1\xb2\xc3\xd4",4))le=false;
    else if(!memcmp(h,"\x4d\x3c\xb2\xa1",4)){le=true;ns=true;}
    else if(!memcmp(h,"\xa1\xb2\x3c\x4d",4)){le=false;ns=true;}
    else return false;
    uint32_t snap=ndr_ng32(h+16,le),dlt=ndr_ng32(h+20,le);
    if(ndr_ng16(h+4,le)!=2||ndr_ng16(h+6,le)!=4||!snap||snap>NDR_NG_MAX_FRAME||
       (dlt!=1&&dlt!=101&&dlt!=113&&dlt!=276))return false;
    uint8_t *b=malloc(snap);if(!b)return false;
    bool ok=false;
    for(;;){
        uint8_t ph[16];size_t k=fread(ph,1,sizeof ph,f);
        if(!k){ok=!ferror(f)&&c->report.frames!=0;break;}
        if(k!=sizeof ph)break;
        uint32_t sec=ndr_ng32(ph,le),frac=ndr_ng32(ph+4,le),cap=ndr_ng32(ph+8,le),wire=ndr_ng32(ph+12,le);
        if(!wire||cap>wire||cap>snap||frac>=(ns?1000000000u:1000000u))break;
        off_t off=ftello(f);if(off<0)break;
        size_t n=fread(b,1,cap,f);
        if(!hfx_off_emit(c,b,cap,wire,(uint32_t)n,dlt,0,0,(uint64_t)sec*UINT64_C(1000000000)+(uint64_t)frac*(ns?1u:1000u),(uint64_t)off))break;
        /* Preserve the available prefix of a torn record, never certify it. */
        if(n!=cap||ferror(f))break;
    }
    free(b);return ok;
}
static inline bool hfx_off_ng_cb(void *v,const uint8_t *b,uint32_t cap,uint32_t wire,unsigned dlt,
        unsigned iface,uint64_t ns,uint64_t off){
    HfxOfflineReplay *c=v;if(c->ng.sections>UINT32_MAX)return false;
    return hfx_off_emit(c,b,cap,wire,cap,dlt,iface,(uint32_t)c->ng.sections,ns,off);
}
static inline bool hfx_off_same(const struct stat *a,const struct stat *b){
    return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_size==b->st_size&&a->st_mode==b->st_mode&&
        a->st_uid==b->st_uid&&a->st_gid==b->st_gid&&a->st_nlink==b->st_nlink&&
        a->st_mtim.tv_sec==b->st_mtim.tv_sec&&a->st_mtim.tv_nsec==b->st_mtim.tv_nsec&&
        a->st_ctim.tv_sec==b->st_ctim.tv_sec&&a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}
/* Caller assigns globally disjoint capture sequences if using multiple
 * sources. Frame offset is available synchronously in report.frame_offset;
 * not yet serialized in evidence ABI. Boolean means readable stable source,
 * NOT forensic completeness (check worker, source flags and manifest too). */
static inline bool hfx_off_replay(HfxOfflineReplay *c,const char *path){
    if(!c)return false;
    memset(&c->report,0,sizeof c->report);memset(&c->ng,0,sizeof c->ng);
    if(!path||!c->mode_epoch||!hfx_ingress_valid(&c->abi))return false;
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);if(fd<0)return false;
    struct stat a,b;if(fstat(fd,&a)||!S_ISREG(a.st_mode)||a.st_size<0){close(fd);return false;}
    FILE *f=fdopen(fd,"rb");if(!f){close(fd);return false;}
    uint8_t magic[4];bool ok=false;
    if(fread(magic,1,4,f)==4&&!fseeko(f,0,SEEK_SET)){
        if(!memcmp(magic,"\x0a\x0d\x0d\x0a",4)){
            c->report.format=HFX_OFF_NG;ok=ndr_ng_iterate(f,&c->ng,hfx_off_ng_cb,c);
            c->report.sections=c->ng.sections;c->report.opaque=c->ng.opaque;
        }else{
            c->report.format=HFX_OFF_CLASSIC;ok=hfx_off_classic(c,f);
        }
    }
    c->report.parser_ok=ok;c->report.source_stable=!fstat(fd,&b)&&hfx_off_same(&a,&b);
    if(fclose(f))c->report.parser_ok=false;
    return c->report.parser_ok&&c->report.source_stable;
}
/* Never infer source completeness from worker closure alone. Opaque blocks
 * are conservatively HOLD until their capture semantics are qualified.
 * This is a component gate, not a seal or a signed evidence statement. */
static inline bool hfx_off_complete(const HfxOfflineReport *r,bool worker_complete,uint64_t confirmed){
    return r&&worker_complete&&r->parser_ok&&r->source_stable&&r->frames>0&&
        confirmed==r->frames&&!r->source_truncated&&!r->partial&&!r->clock_missing&&!r->opaque;
}
#endif
