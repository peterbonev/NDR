#ifndef NDR_PROVENANCE_H
#define NDR_PROVENANCE_H
/* Cold append-only metadata catalog. Trusted files, single owner, no packet
 * payloads. Complete records only; torn tails refuse recovery, never truncate. */
#include "ndr_native_bridge.h"
#define NP_MAX_ITEMS 4096u
#define NP_MAX_BYTES (4u*1024u*1024u)
#define NP_NAME 256u
#define NP_HEAD 32u
#define NP_TAIL 64u
typedef struct {uint8_t *b;size_t n,at;bool read;} NpCursor;
static inline bool np_bytes(NpCursor*c,void*p,size_t n){if(n>c->n-c->at)return false;if(c->read)memcpy(p,c->b+c->at,n);else memcpy(c->b+c->at,p,n);c->at+=n;return true;}
static inline bool np_val(NpCursor*c,uint64_t*v,uint64_t max){uint8_t b[8];if(!c->read){if(*v>max)return false;aa_put(b,*v);}if(!np_bytes(c,b,8))return false;if(c->read)*v=na_get(b);return *v<=max;}
#define NP_V(f,max) do{uint64_t q=(f);if(!np_val(c,&q,max))return false;if(c->read)(f)=q;}while(0)
#define NP_B(f) do{if(!np_bytes(c,(f),sizeof(f)))return false;}while(0)
static inline bool np_name(NpCursor*c,char s[NP_NAME]){if(!np_bytes(c,s,NP_NAME))return false;char*z=memchr(s,0,NP_NAME);return z&&et_name(s)&&!na_any((uint8_t*)z,(size_t)(s+NP_NAME-z));}
static inline bool np_copy_name(char out[NP_NAME],const char*s){if(!et_name(s)||strlen(s)>=NP_NAME)return false;memset(out,0,NP_NAME);memcpy(out,s,strlen(s));return true;}
static inline bool np_flow(NpCursor*c,NdrEvFlow*f){NP_V(f->realm,UINT64_MAX);NP_V(f->connection,UINT64_MAX);NP_V(f->version,UINT8_MAX);NP_V(f->protocol,UINT8_MAX);NP_V(f->tags,UINT8_MAX);NP_B(f->src);NP_B(f->dst);NP_V(f->sport,UINT16_MAX);NP_V(f->dport,UINT16_MAX);for(size_t i=0;i<4;i++){NP_V(f->tpid[i],UINT16_MAX);NP_V(f->vid[i],UINT16_MAX);}return ndr_ev_flow_valid(f);}
static inline bool np_descriptor(NpCursor*c,NdrEvDescriptor*d){NdrEvRef*r=&d->ref;NP_B(r->run);NP_V(r->ordinal,UINT64_MAX);NP_V(r->receive_ns,UINT64_MAX);NP_V(r->capture_ns,UINT64_MAX);NP_V(r->offset,UINT64_MAX);NP_V(r->generation,UINT64_MAX);NP_V(r->slot,UINT32_MAX);NP_V(r->source,UINT32_MAX);NP_V(r->section,UINT32_MAX);NP_V(r->iface,UINT32_MAX);NP_V(r->dlt,UINT32_MAX);NP_V(r->cap,UINT32_MAX);NP_V(r->wire,UINT32_MAX);if(!np_flow(c,&r->flow))return false;NP_B(d->bytes.digest);NP_V(d->bytes.length,SIZE_MAX);NP_V(d->bytes.mode,1);NP_V(d->bytes.hashed,1);NP_B(d->binding);NP_V(d->valid,1);return d->valid&&ndr_ev_ref_valid(r)&&d->bytes.length==r->cap;}
static inline bool np_ref(NpCursor*c,EtRef*r){NP_B(r->slab);NP_B(r->binding);NP_V(r->offset,UINT64_MAX);NP_V(r->ordinal,UINT64_MAX);return true;}
static inline bool np_permit(NpCursor*c,NdrEvPermit*p){NP_B(p->run);if(!np_flow(c,&p->flow))return false;NP_V(p->authority,UINT64_MAX);NP_V(p->first_ns,UINT64_MAX);NP_V(p->last_ns,UINT64_MAX);NP_V(p->reason,2);NP_V(p->reverse,1);return p->authority&&p->first_ns<=p->last_ns&&p->reason>=1;}
static inline bool np_span(NpCursor*c,NdrEvSpan*s){NP_V(s->packet,UINT32_MAX);NP_V(s->offset,UINT32_MAX);NP_V(s->length,UINT32_MAX);NP_V(s->stream_offset,UINT64_MAX);return s->length!=0;}
typedef struct {char tx[NP_NAME],names[EVS_MAX_SLABS][NP_NAME];EtPrepare p;NdrEvPermit permit;EtRef*r;NdrEvDescriptor*d;NdrEvSpan*spans;EvsSlab spec[EVS_MAX_SLABS];size_t n,ns,nspans;uint64_t total;} NpOwned;
static inline void np_free(NpOwned*o){if(o){free(o->r);free(o->d);free(o->spans);free(o);}}
static inline NbEvidence np_view(NpOwned*o){return (NbEvidence){o->tx,&o->p,o->r,o->d,o->n,o->spec,o->ns,&o->permit,o->spans,o->nspans,o->total};}
static inline bool np_prefix(NpCursor*c,NpOwned*o){if(!np_name(c,o->tx))return false;NP_B(o->p.run);NP_B(o->p.manifest);NP_V(o->p.tx,UINT64_MAX);NP_V(o->p.authority,UINT64_MAX);NP_V(o->p.mode,1);NP_V(o->n,NP_MAX_ITEMS);NP_V(o->ns,EVS_MAX_SLABS);NP_V(o->nspans,NP_MAX_ITEMS);NP_V(o->total,UINT64_MAX);return o->n&&o->ns&&o->nspans&&o->total&&et_valid(&o->p,o->n)&&np_permit(c,&o->permit);}
static inline bool np_slab(NpCursor*c,EvsSlab*s,char name[NP_NAME]){if(!np_name(c,name))return false;NP_V(s->owner,UINT32_MAX);NP_V(s->first,NP_MAX_ITEMS);NP_V(s->count,NP_MAX_ITEMS);return s->count!=0;}
#undef NP_V
#undef NP_B
static inline bool np_encode(const NbEvidence*e,uint8_t*b,size_t cap,size_t*out){
    *out=0;if(!e||!e->p||!e->permit||!e->r||!e->d||!e->spec||!e->spans)return false;
    NpOwned o={.p=*e->p,.permit=*e->permit,.n=e->n,.ns=e->ns,.nspans=e->nspans,.total=e->total};NpCursor cur={b,cap,0,false};NpCursor*c=&cur;
    if(!np_copy_name(o.tx,e->tx)||!np_prefix(c,&o))return false;
    for(size_t i=0;i<o.ns;i++){EvsSlab s=e->spec[i];if(!np_copy_name(o.names[i],s.name)||!np_slab(c,&s,o.names[i]))return false;}
    for(size_t i=0;i<o.n;i++){EtRef r=e->r[i];NdrEvDescriptor d=e->d[i];if(!np_ref(c,&r)||!np_descriptor(c,&d))return false;}
    for(size_t i=0;i<o.nspans;i++){NdrEvSpan s=e->spans[i];if(!np_span(c,&s))return false;}
    *out=c->at;return true;
}
static inline NpOwned*np_decode(uint8_t*b,size_t n){
    NpOwned*o=calloc(1,sizeof *o);if(!o)return NULL;NpCursor cur={b,n,0,true};NpCursor*c=&cur;
    if(!np_prefix(c,o))goto bad;
    o->r=calloc(o->n,sizeof *o->r);o->d=calloc(o->n,sizeof *o->d);o->spans=calloc(o->nspans,sizeof *o->spans);if(!o->r||!o->d||!o->spans)goto bad;
    for(size_t i=0;i<o->ns;i++){if(!np_slab(c,&o->spec[i],o->names[i]))goto bad;o->spec[i].name=o->names[i];}
    for(size_t i=0;i<o->n;i++)if(!np_ref(c,&o->r[i])||!np_descriptor(c,&o->d[i]))goto bad;
    for(size_t i=0;i<o->nspans;i++)if(!np_span(c,&o->spans[i]))goto bad;
    if(c->at!=n)goto bad;
    return o;
bad:np_free(o);return NULL;
}
static inline bool np_verify(int dir,const NbEvidence*e,uint8_t*scratch,size_t cap){EtReceipt r;return evs_verify(dir,e->tx,e->p,e->r,e->d,e->n,e->spec,e->ns,e->permit,e->spans,e->nspans,e->total,scratch,cap,&r);}
typedef struct {int fd;uint8_t ns[16];dev_t device;ino_t directory;uint64_t end,budget;size_t count,limit;NpOwned**owned;NbEvidence*catalog;bool hold;} Np;
static inline void np_close(Np*a){if(!a)return;for(size_t i=0;i<a->count;i++)np_free(a->owned[i]);free(a->owned);free(a->catalog);if(a->fd>=0)close(a->fd);*a=(Np){.fd=-1,.hold=true};}
static inline bool np_unique(const Np*a,const EtPrepare*p){for(size_t i=0;i<a->count;i++)if(a->catalog[i].p->tx==p->tx&&!memcmp(a->catalog[i].p->run,p->run,16))return false;return true;}
static inline void np_add(Np*a,NpOwned*o){a->owned[a->count]=o;a->catalog[a->count++]=np_view(o);}
static inline void np_header(uint8_t*h,uint64_t ordinal,size_t n,NdrEvidenceMode mode){memset(h,0,NP_HEAD);memcpy(h,"NDRPROV1",8);aa_put(h+8,ordinal);aa_put(h+16,n);h[24]=(uint8_t)mode;}
static inline bool np_tail(uint8_t*t,uint64_t ordinal,const uint8_t*b,size_t n,NdrEvidenceMode mode){memset(t,0,NP_TAIL);memcpy(t,"NDRPVEND",8);aa_put(t+8,ordinal);aa_put(t+16,n);return et_hash(mode,b,n,t+32);}
/* budget bounds total serialized metadata on disk (including framing). */
static inline bool np_open(Np*a,int dir,const char*name,const uint8_t ns[16],size_t limit,uint64_t budget,bool create,uint8_t*scratch,size_t cap){
    if(!a)return false;
    *a=(Np){.fd=-1,.hold=true};if(!ns||!na_any(ns,16)||!va_name(name)||!limit||limit>SIZE_MAX/sizeof(NbEvidence)||budget<64||budget>INT64_MAX||!scratch||!cap)return false;
    struct stat ds;if(fstat(dir,&ds)||!S_ISDIR(ds.st_mode))return false;
    a->device=ds.st_dev;a->directory=ds.st_ino;memcpy(a->ns,ns,16);a->limit=limit;a->budget=budget;a->owned=calloc(limit,sizeof *a->owned);a->catalog=calloc(limit,sizeof *a->catalog);if(!a->owned||!a->catalog)goto bad;
    struct stat st;if(!va_open_file(dir,name,create,&a->fd,&st))goto bad;
    uint8_t boot[64]={0},disk[64];memcpy(boot,"NDRPVC01",8);memcpy(boot+8,ns,16);aa_put(boot+24,limit);aa_put(boot+32,budget);
    if(create){if(st.st_size||!aa_write(a->fd,boot,sizeof boot)||!aa_sync(a->fd)||!aa_sync(dir))goto bad;a->end=64;}
    else{if(st.st_size<64||(uint64_t)st.st_size>budget||!aa_read(a->fd,0,disk,sizeof disk)||memcmp(boot,disk,sizeof boot))goto bad;a->end=64;uint64_t size=(uint64_t)st.st_size;
        while(a->end<size){uint8_t h[NP_HEAD],t[NP_TAIL],want[NP_TAIL];if(a->count==limit||size-a->end<NP_HEAD+NP_TAIL||!aa_read(a->fd,a->end,h,sizeof h)||memcmp(h,"NDRPROV1",8)||na_get(h+8)!=a->count+1||h[24]>1||na_any(h+25,7))goto bad;
            uint64_t n=na_get(h+16);if(!n||n>NP_MAX_BYTES||n>size-a->end-NP_HEAD-NP_TAIL)goto bad;
            uint8_t*b=malloc((size_t)n);if(!b)goto bad;bool ok=aa_read(a->fd,a->end+NP_HEAD,b,(size_t)n)&&aa_read(a->fd,a->end+NP_HEAD+n,t,sizeof t)&&np_tail(want,a->count+1,b,(size_t)n,(NdrEvidenceMode)h[24])&&!memcmp(t,want,sizeof t);NpOwned*o=ok?np_decode(b,(size_t)n):NULL;free(b);
            if(!o)goto bad;
            NbEvidence e=np_view(o);if(o->p.mode!=(NdrEvidenceMode)h[24]||!np_unique(a,&o->p)||!np_verify(dir,&e,scratch,cap)){np_free(o);goto bad;}np_add(a,o);a->end+=NP_HEAD+n+NP_TAIL;
        }
        if(!aa_sync(a->fd)||!aa_sync(dir))goto bad;
    }a->hold=false;return true;
bad:np_close(a);return false;
}
/* Verify the owned decoded copy, then append. Caller must keep directory and
 * evidence immutable; catalog must not change while an Nb bridge borrows it. */
static inline bool np_append(Np*a,int dir,const NbEvidence*e,uint8_t*scratch,size_t cap){
    if(!a||a->hold||a->count==a->limit||!scratch||!cap)return false;
    struct stat ds;if(fstat(dir,&ds)||ds.st_dev!=a->device||ds.st_ino!=a->directory)return false;
    uint8_t*b=malloc(NP_MAX_BYTES);if(!b)return false;size_t n;
    if(!np_encode(e,b,NP_MAX_BYTES,&n)||n+NP_HEAD+NP_TAIL>a->budget-a->end){free(b);return false;}
    NpOwned*o=np_decode(b,n);if(!o){free(b);return false;}NbEvidence copy=np_view(o);uint8_t h[NP_HEAD],t[NP_TAIL];np_header(h,a->count+1,n,o->p.mode);
    if(!np_unique(a,&o->p)||!np_verify(dir,&copy,scratch,cap)||!np_tail(t,a->count+1,b,n,o->p.mode)){np_free(o);free(b);return false;}
    bool ok=aa_write(a->fd,h,sizeof h)&&aa_write(a->fd,b,n)&&aa_sync(a->fd)&&aa_write(a->fd,t,sizeof t)&&aa_sync(a->fd);free(b);
    if(!ok){a->hold=true;np_free(o);return false;}np_add(a,o);a->end+=NP_HEAD+n+NP_TAIL;return true;
}
/* Install only recovered, owned provenance in U.29. Catalog stays frozen
 * for the complete bridge lifetime. This is not a process security boundary. */
static inline bool np_bridge_open(Nb*b,Np*a,Ra*source,int dir,uint8_t*scratch,size_t cap,int native_dir,int create,const HRNodeBackingSpec*sp,HRDescriptorID desc,const HRIdentityAllocator*seed,size_t capacity,uint64_t expected){
    if(!b)return false;
    *b=(Nb){0};if(!a||a->hold||!ra_ready(source)||memcmp(a->ns,source->registry->ns,16)||a->device!=source->registry->device||a->directory!=source->registry->directory)return false;
    struct stat ds;if(fstat(dir,&ds)||ds.st_dev!=a->device||ds.st_ino!=a->directory)return false;
    NbContext c={source,dir,a->catalog,a->count,scratch,cap};return nb_open(b,c,native_dir,create,sp,desc,seed,capacity,expected);
}
#endif
