#ifndef NDR_EVIDENCE_TX_H
#define NDR_EVIDENCE_TX_H
/* Cold append-only envelope for caller-certified evidence references.
 * One exclusive file per transaction; no persisted mutable state, no payload
 * duplication, no reopen-to-append. COMMIT is a publication receipt, not
 * alarm authority or a HyperROOT node insertion. Require durable referenced
 * slabs, independent permit validation and quiescent recovery. */
#include "ndr_evidence_integrity.h"
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#define ET_HEAD 96u
#define ET_REF 64u
#define ET_TAIL 80u
#define ET_MAX 1048576u
#ifndef ET_WRITE
#define ET_WRITE write
#endif
#ifndef ET_SYNC
#define ET_SYNC fdatasync
#endif
#ifndef ET_DIRSYNC
#define ET_DIRSYNC fsync
#endif
typedef enum { ET_OK, ET_ABORT, ET_TORN, ET_CORRUPT, ET_IO, ET_INVALID } EtResult;
typedef struct { uint8_t run[16],manifest[32]; uint64_t tx,authority; NdrEvidenceMode mode; } EtPrepare;
typedef struct { uint8_t slab[16],binding[32]; uint64_t offset,ordinal; } EtRef;
typedef struct { EtPrepare prepare; uint64_t count,terminal_offset; uint8_t seal[32]; } EtReceipt;
static inline bool et_nonzero(const uint8_t*p,size_t n){while(n--)if(*p++)return true;return false;}
static inline void et_put(uint8_t*p,uint64_t v){for(unsigned i=0;i<8;i++)p[i]=(uint8_t)(v>>(56-8*i));}
static inline uint64_t et_get(const uint8_t*p){uint64_t v=0;for(unsigned i=0;i<8;i++)v=(v<<8)|p[i];return v;}
static inline bool et_mode(NdrEvidenceMode m){return m==NDR_FORENSIC||m==NDR_FAST;}
static inline bool et_valid(const EtPrepare*p,uint64_t n){return p&&et_mode(p->mode)&&p->tx&&p->authority&&et_nonzero(p->run,16)&&n&&n<=ET_MAX&&(et_nonzero(p->manifest,32)==(p->mode==NDR_FORENSIC));}
static inline bool et_ref_valid(const EtRef*r,NdrEvidenceMode m){return r&&et_nonzero(r->slab,16)&&r->offset&&r->ordinal&&(et_nonzero(r->binding,32)==(m==NDR_FORENSIC));}
static inline void et_head(uint8_t*h,const EtPrepare*p,uint64_t n){memset(h,0,ET_HEAD);memcpy(h,"NDRPRE01",8);memcpy(h+8,p->run,16);et_put(h+24,p->tx);h[32]=(uint8_t)p->mode;et_put(h+40,p->authority);et_put(h+48,n);memcpy(h+56,p->manifest,32);}
static inline void et_ref(uint8_t*b,const EtRef*r){memcpy(b,r->slab,16);et_put(b+16,r->offset);et_put(b+24,r->ordinal);memcpy(b+32,r->binding,32);}
static inline bool et_hash(NdrEvidenceMode m,const uint8_t*b,size_t n,uint8_t out[32]){if(m==NDR_FAST){memset(out,0,32);return true;}return NDR_EVIDENCE_HASH(b,n,out)!=NULL;}
static inline bool et_step(NdrEvidenceMode m,uint8_t chain[32],const uint8_t*b){uint8_t v[96];memcpy(v,chain,32);memcpy(v+32,b,ET_REF);return et_hash(m,v,sizeof v,chain);}
static inline bool et_tail(uint8_t*t,const EtPrepare*p,uint64_t off,bool commit,const uint8_t chain[32]){uint8_t b[80];memset(t,0,ET_TAIL);memcpy(t,commit?"NDRCOM01":"NDRABT01",8);memcpy(t+8,p->run,16);et_put(t+24,p->tx);et_put(t+32,off);memcpy(b,chain,32);memcpy(b+32,t,48);return et_hash(p->mode,b,sizeof b,t+48);}
static inline bool et_write(int fd,const void*v,size_t n){const uint8_t*p=v;while(n){ssize_t k=ET_WRITE(fd,p,n);if(k<0&&errno==EINTR)continue;if(k<=0)return false;p+=k;n-=(size_t)k;}return true;}
static inline bool et_read(int fd,void*v,size_t n,uint64_t off){uint8_t*p=v;while(n){ssize_t k=pread(fd,p,n,(off_t)off);if(k<0&&errno==EINTR)continue;if(k<=0)return false;p+=k;n-=(size_t)k;off+=(uint64_t)k;}return true;}
static inline bool et_sync(int fd,bool dir){int r;do{r=dir?ET_DIRSYNC(fd):ET_SYNC(fd);}while(r<0&&errno==EINTR);return r==0;}
static inline bool et_name(const char*n){return n&&*n&&!strchr(n,'/')&&strcmp(n,".")&&strcmp(n,"..");}
/* Caller certifies references and the permit, owns trusted dirfd and excludes
 * other writers. On ET_IO the terminal durability may be uncertain: recover
 * later; never retry the same file. Output receipt issued only after syncs. */
static inline EtResult et_publish(int dir,const char*name,const EtPrepare*p,const EtRef*r,uint64_t n,bool commit,EtReceipt*out){
    if(!out)return ET_INVALID;
    *out=(EtReceipt){0};if(!et_name(name)||!et_valid(p,n)||!r)return ET_INVALID;
    for(uint64_t i=0;i<n;i++)if(!et_ref_valid(r+i,p->mode))return ET_INVALID;
    uint8_t h[ET_HEAD],b[ET_REF],t[ET_TAIL],chain[32];et_head(h,p,n);if(!et_hash(p->mode,h,sizeof h,chain))return ET_IO;
    int fd=openat(dir,name,O_WRONLY|O_CREAT|O_EXCL|O_APPEND|O_CLOEXEC|O_NOFOLLOW,0600);if(fd<0)return ET_IO;
    bool ok=et_write(fd,h,sizeof h);
    for(uint64_t i=0;ok&&i<n;i++){et_ref(b,r+i);ok=et_step(p->mode,chain,b)&&et_write(fd,b,sizeof b);}
    uint64_t off=ET_HEAD+n*ET_REF;
    ok=ok&&et_sync(fd,false)&&et_sync(dir,true)&&et_tail(t,p,off,commit,chain)&&et_write(fd,t,sizeof t)&&et_sync(fd,false);
    if(close(fd))ok=false;
    if(!ok)return ET_IO;
    if(!commit)return ET_ABORT;
    *out=(EtReceipt){.prepare=*p,.count=n,.terminal_offset=off};memcpy(out->seal,t+48,32);return ET_OK;
}
/* Read-only recovery after writer quiescence. No reference or receipt exposed
 * until every record and the exact terminal marker pass validation. */
static inline EtResult et_recover(int dir,const char*name,NdrEvidenceMode mode,EtReceipt*out){
    if(!out)return ET_INVALID;
    *out=(EtReceipt){0};if(!et_name(name)||!et_mode(mode))return ET_INVALID;
    int fd=openat(dir,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);if(fd<0)return ET_IO;
    EtResult result=ET_IO;struct stat st;uint8_t h[ET_HEAD],b[ET_REF],t[ET_TAIL],want[ET_TAIL],chain[32];EtPrepare p={0};
    if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size<0)goto done;
    uint64_t size=(uint64_t)st.st_size;if(size<ET_HEAD){result=ET_TORN;goto done;}
    if(!et_read(fd,h,sizeof h,0))goto done;
    memcpy(p.run,h+8,16);p.tx=et_get(h+24);p.mode=(NdrEvidenceMode)h[32];p.authority=et_get(h+40);uint64_t n=et_get(h+48);memcpy(p.manifest,h+56,32);
    if(memcmp(h,"NDRPRE01",8)||p.mode!=mode||et_nonzero(h+33,7)||et_nonzero(h+88,8)||!et_valid(&p,n)){result=ET_CORRUPT;goto done;}
    uint64_t off=ET_HEAD+n*ET_REF;if(size<off+ET_TAIL){result=ET_TORN;goto done;}if(size!=off+ET_TAIL){result=ET_CORRUPT;goto done;}
    if(!et_hash(mode,h,sizeof h,chain))goto done;
    for(uint64_t i=0;i<n;i++){EtRef r;if(!et_read(fd,b,sizeof b,ET_HEAD+i*ET_REF))goto done;memcpy(r.slab,b,16);r.offset=et_get(b+16);r.ordinal=et_get(b+24);memcpy(r.binding,b+32,32);if(!et_ref_valid(&r,mode)){result=ET_CORRUPT;goto done;}if(!et_step(mode,chain,b))goto done;}
    if(!et_read(fd,t,sizeof t,off))goto done;
    bool commit=!memcmp(t,"NDRCOM01",8);if(!commit&&memcmp(t,"NDRABT01",8)){result=ET_CORRUPT;goto done;}
    if(!et_tail(want,&p,off,commit,chain))goto done;
    if(memcmp(want,t,sizeof t)){result=ET_CORRUPT;goto done;}
    if(commit){*out=(EtReceipt){.prepare=p,.count=n,.terminal_offset=off};memcpy(out->seal,t+48,32);result=ET_OK;}else result=ET_ABORT;
done:if(close(fd)){*out=(EtReceipt){0};return ET_IO;}return result;
}
#endif
