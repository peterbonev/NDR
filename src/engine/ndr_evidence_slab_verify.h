#ifndef NDR_EVIDENCE_SLAB_VERIFY_H
#define NDR_EVIDENCE_SLAB_VERIFY_H
/* Cold verifier only. Caller owns immutable directory contents, trusted
 * permit, descriptor seals and expected transaction identity. No absorption,
 * storage activation or proof of final-sync durability. Slab ABI v1 does not
 * store source, ordinal, slot, generation or connection: trusted descriptors
 * and bindings supply those fields, not independent decoder certification. */
#include "ndr_persistent_slab.h"
#include "ndr_evidence_manifest.h"
#include "ndr_evidence_tx.h"
#define EVS_MAX_SLABS 8u
typedef struct {const char*name;uint32_t owner;size_t first,count;} EvsSlab;
typedef struct {const NdrEvDescriptor*d;const EtRef*r;size_t pos,end;const NdrEvPermit*permit;NdrEvidenceMode mode;} EvsScan;
static inline bool evs_metadata(const HfxPsRecord*p,const NdrEvRef*r){
    return p->mono==r->receive_ns&&p->original==r->capture_ns&&p->source_offset==r->offset&&p->section==r->section&&p->iface==r->iface&&p->dlt==r->dlt&&p->cap==r->cap&&p->wire==r->wire;
}
static inline bool evs_visit(void*v,HfxPersistentRef ref,const HfxPsRecord*p,const uint8_t*raw){
    EvsScan*s=v;if(s->pos==s->end)return true;
    const EtRef*r=&s->r[s->pos];if(ref.offset<r->offset)return true;
    const NdrEvDescriptor*d=&s->d[s->pos];
    if(ref.offset!=r->offset||memcmp(ref.slab_id,r->slab,16)||!evs_metadata(p,&d->ref)||!ndr_ev_allowed(s->permit,&d->ref)||!ndr_ev_verify(d,s->mode,raw,p->cap))return false;
    s->pos++;return true;
}
/* Compare exact canonical transaction bytes, even in FAST mode where the
 * terminal seal is zero. No reliance on a receipt from a different file. */
static inline bool evs_tx_match(int dir,const char*name,const EtPrepare*p,const EtRef*r,size_t n,EtReceipt*out){
    if(!out)return false;
    *out=(EtReceipt){0};if(!et_name(name)||!et_valid(p,n)||!r)return false;
    int fd=openat(dir,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);if(fd<0)return false;
    uint8_t h[ET_HEAD],b[ET_HEAD],chain[32],t[ET_TAIL];struct stat st;uint64_t off=ET_HEAD+(uint64_t)n*ET_REF;
    et_head(h,p,n);bool ok=!fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_size>=0&&(uint64_t)st.st_size==off+ET_TAIL&&et_read(fd,b,ET_HEAD,0)&&!memcmp(b,h,ET_HEAD)&&et_hash(p->mode,h,ET_HEAD,chain);
    for(size_t i=0;ok&&i<n;i++){et_ref(h,&r[i]);ok=et_ref_valid(&r[i],p->mode)&&et_read(fd,b,ET_REF,ET_HEAD+(uint64_t)i*ET_REF)&&!memcmp(h,b,ET_REF)&&et_step(p->mode,chain,b);}
    ok=ok&&et_tail(t,p,off,true,chain)&&et_read(fd,b,ET_TAIL,off)&&!memcmp(t,b,ET_TAIL);
    if(close(fd))ok=false;
    if(ok){*out=(EtReceipt){.prepare=*p,.count=n,.terminal_offset=off};memcpy(out->seal,t+48,32);}return ok;
}
typedef struct {const NdrEvDescriptor*d;const EtRef*r;const EvsSlab*spec;HfxPsSlab*slabs;size_t ns;} EvsReader;
static inline bool evs_read(void*v,const NdrEvRef*r,uint8_t*b,size_t n){
    EvsReader*c=v;for(size_t j=0;j<c->ns;j++)for(size_t i=c->spec[j].first;i<c->spec[j].first+c->spec[j].count;i++)if(r==&c->d[i].ref){
        HfxPersistentRef ref={.offset=c->r[i].offset};memcpy(ref.slab_id,c->r[i].slab,16);HfxPsRecord p;
        return hfx_ps_read(&c->slabs[j],ref,&p,b,n)==HFX_PS_OK&&evs_metadata(&p,r);
    }
    return false;
}
/* References grouped by slab, strictly ascending offsets inside each group.
 * All descriptors (including unselected witnesses) are verified; selected
 * spans must independently reproduce the trusted manifest digest. Caller
 * supplies frame scratch. Cold scan is linear in slab size; manifest callback
 * searches the descriptor list, not intended as a hot-path lookup. */
static inline bool evs_verify(int dir,const char*tx,const EtPrepare*p,const EtRef*r,const NdrEvDescriptor*d,size_t n,const EvsSlab*spec,size_t ns,const NdrEvPermit*permit,const NdrEvSpan*spans,size_t nspans,uint64_t total,uint8_t*scratch,size_t cap,EtReceipt*out){
    if(!out)return false;
    *out=(EtReceipt){0};if(!et_valid(p,n)||!r||!d||!spec||!ns||ns>EVS_MAX_SLABS||!permit||!scratch||p->authority!=permit->authority||memcmp(p->run,permit->run,16))return false;
    size_t at=0;for(size_t j=0;j<ns;j++){
        if(!et_name(spec[j].name)||spec[j].first!=at||!spec[j].count||spec[j].count>n-at)return false;
        for(size_t k=0;k<j;k++)if(!strcmp(spec[j].name,spec[k].name)||!memcmp(r[at].slab,r[spec[k].first].slab,16))return false;
        for(size_t i=at;i<at+spec[j].count;i++)if(!et_ref_valid(&r[i],p->mode)||!d[i].valid||r[i].ordinal!=d[i].ref.ordinal||memcmp(r[i].binding,d[i].binding,32)||memcmp(r[i].slab,r[at].slab,16)||(i>at&&r[i].offset<=r[i-1].offset))return false;
        at+=spec[j].count;
    }if(at!=n)return false;
    EtReceipt receipt;if(!evs_tx_match(dir,tx,p,r,n,&receipt))return false;
    HfxPsSlab slabs[EVS_MAX_SLABS];for(size_t j=0;j<EVS_MAX_SLABS;j++)slabs[j].fd=-1;
    bool ok=true;for(size_t j=0;j<ns&&ok;j++){
        EvsScan scan={d,r,spec[j].first,spec[j].first+spec[j].count,permit,p->mode};
        HfxPsStatus z=hfx_ps_recover(&slabs[j],dir,spec[j].name,(HfxPsMode)p->mode,scratch,cap,evs_visit,&scan);
        ok=z==HFX_PS_OK&&scan.pos==scan.end&&slabs[j].owner==spec[j].owner&&!memcmp(slabs[j].boot+32,p->run,16)&&!memcmp(slabs[j].boot+16,r[spec[j].first].slab,16);
    }
    if(ok){EvsReader c={d,r,spec,slabs,ns};uint8_t digest[32];ok=ndr_ev_manifest(d,n,spans,nspans,permit,p->mode,total,evs_read,&c,scratch,cap,digest)&&!memcmp(digest,p->manifest,32);}
    for(size_t j=0;j<ns;j++)if(slabs[j].fd>=0&&!hfx_ps_close(&slabs[j]))ok=false;
    if(ok)*out=receipt;
    return ok;
}
#endif
