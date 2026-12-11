#ifndef NDR_ABSORB_ARENA_H
#define NDR_ABSORB_ARENA_H
/* Linux cold-path prototype. Fixed-capacity slots, one owner, trusted disk.
 * Requires externally reserved root and NodeID interval. Not a native forest. */
#include "ndr_absorb_contract.h"
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#define AA_BOOT 64u
#define AA_HDR 32u
#define AA_END 16u
#define AA_MIN (NA_HEAD+NA_REF+NA_TAIL)
#define AA_MAX (NA_HEAD+(uint64_t)NA_MAX*NA_REF+NA_TAIL)
#ifndef AA_SYNC
#define AA_SYNC fsync
#endif
typedef struct {int fd;uint32_t root;uint64_t base,cap,limit,slots;bool hold;} Aa;
typedef struct {int fd;uint64_t off,size;} AaSource;
static const uint8_t aa_commit[AA_END]="NDRCOMMIT_SLOT!!";
static inline void aa_put(uint8_t*p,uint64_t v){for(unsigned i=0;i<8;i++)p[i]=(uint8_t)(v>>(56-8*i));}
static inline bool aa_sync(int fd){int r;do{r=AA_SYNC(fd);}while(r<0&&errno==EINTR);return r==0;}
static inline bool aa_read(int fd,uint64_t off,uint8_t*p,size_t n){while(n){ssize_t z=pread(fd,p,n,(off_t)off);if(z<0&&errno==EINTR)continue;if(z<=0)return false;p+=z;n-=(size_t)z;off+=(uint64_t)z;}return true;}
static inline bool aa_write(int fd,const uint8_t*p,size_t n){while(n){ssize_t z=write(fd,p,n);if(z<0&&errno==EINTR)continue;if(z<=0)return false;p+=z;n-=(size_t)z;}return true;}
static inline bool aa_zero(int fd,uint64_t n){uint8_t b[4096]={0};while(n){size_t k=n>sizeof b?sizeof b:(size_t)n;if(!aa_write(fd,b,k))return false;n-=k;}return true;}
static inline bool aa_source(void*v,uint64_t off,uint8_t*p,size_t n){AaSource*s=v;return off<=s->size&&n<=s->size-off&&aa_read(s->fd,s->off+off,p,n);}
static inline uint64_t aa_stride(const Aa*a){return AA_HDR+a->cap+AA_END;}
static inline uint64_t aa_offset(const Aa*a,uint64_t i){return AA_BOOT+i*aa_stride(a);}
static inline bool aa_config(uint32_t root,uint64_t base,uint64_t cap,uint64_t limit){return root&&root!=UINT32_MAX&&base&&limit&&limit<=UINT64_MAX-base&&cap>=AA_MIN&&cap<=AA_MAX&&limit<=((uint64_t)INT64_MAX-AA_BOOT)/(AA_HDR+cap+AA_END);}
static inline void aa_boot(uint8_t*b,const Aa*a){memset(b,0,AA_BOOT);memcpy(b,"NDRARN01",8);aa_put(b+8,a->root);aa_put(b+16,a->base);aa_put(b+24,a->cap);aa_put(b+32,a->limit);}
static inline NaResult aa_check(void*v,const NaKey*k,uint64_t n,NaRead read,void*src,NaIdentity*out){(void)k;(void)n;(void)read;(void)src;*out=*(NaIdentity*)v;return NA_CREATED;}
/* 1 committed, 0 abandoned (zero/prefix marker), -1 invalid. A zeroed
 * committed marker cannot be distinguished from abandonment: trusted media. */
static inline int aa_slot(const Aa*a,uint64_t i,AaSource*s){
    uint8_t h[AA_HDR],t[AA_END];uint64_t off=aa_offset(a,i);
    if(!aa_read(a->fd,off+AA_HDR+a->cap,t,sizeof t))return -1;
    if(memcmp(t,aa_commit,sizeof t)){size_t k=0;while(k<sizeof t&&t[k]==aa_commit[k])k++;return na_any(t+k,sizeof t-k)?-1:0;}
    if(!aa_read(a->fd,off,h,sizeof h)||memcmp(h,"NDRSLOT1",8)||na_get(h+8)!=a->base+i||na_get(h+24)!=a->root)return -1;
    uint64_t n=na_get(h+16);if(n<AA_MIN||n>a->cap)return -1;
    *s=(AaSource){a->fd,off+AA_HDR,n};NaIdentity id={a->root,a->base+i},out;
    if(na_submit_verified(aa_source,s,n,aa_check,&id,&out)!=NA_CREATED)return -1;
    return 1;
}
/* Explicit exclusive cold owner, nonblocking OFD lock; not packet hot path.
 * A torn final slot consumes its ID: extend only, never truncate or overwrite. */
static inline bool aa_open(Aa*a,int dir,const char*name,uint32_t root,uint64_t base,uint64_t cap,uint64_t limit,bool create){
    if(!a)return false;
    *a=(Aa){.fd=-1,.hold=true};if(!name||!*name||strchr(name,'/')||!strcmp(name,".")||!strcmp(name,"..")||!aa_config(root,base,cap,limit))return false;
    int fd=openat(dir,name,O_RDWR|O_APPEND|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK|(create?(O_CREAT|O_EXCL):0),0600);if(fd<0)return false;
    struct flock lk={.l_type=F_WRLCK,.l_whence=SEEK_SET};struct stat st;
    if(fcntl(fd,F_OFD_SETLK,&lk)||fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size<0)goto bad;
    Aa x={fd,root,base,cap,limit,0,false};uint8_t h[AA_BOOT],b[AA_BOOT];aa_boot(h,&x);
    if(create){if(st.st_size||!aa_write(fd,h,sizeof h)||!aa_sync(fd)||!aa_sync(dir))goto bad;}
    else if(st.st_size<AA_BOOT||!aa_read(fd,0,b,sizeof b)||memcmp(h,b,sizeof h))goto bad;
    uint64_t used=create?0:(uint64_t)st.st_size-AA_BOOT,stride=aa_stride(&x);
    if(used>limit*stride)goto bad;
    x.slots=used/stride;for(uint64_t i=0;i<x.slots;i++){AaSource s;if(aa_slot(&x,i,&s)<0)goto bad;}
    if(used%stride){if(!aa_zero(fd,stride-used%stride))goto bad;AaSource s;if(aa_slot(&x,x.slots,&s)!=0)goto bad;x.slots++;}
    if(!aa_sync(fd)||!aa_sync(dir))goto bad;
    *a=x;return true;
bad:close(fd);return false;
}
static inline bool aa_close(Aa*a){if(!a||a->fd<0)return false;int fd=a->fd;a->fd=-1;a->hold=true;return close(fd)==0;}
/* Direct slot addressing; validation cost depends on reference count. */
static inline bool aa_lookup(const Aa*a,uint64_t id,AaSource*out){return a&&out&&!a->hold&&id>=a->base&&id-a->base<a->slots&&aa_slot(a,id-a->base,out)==1;}
static inline NaResult aa_publish(void*v,const NaKey*k,uint64_t n,NaRead read,void*src,NaIdentity*out){
    Aa*a=v;if(!out)return NA_HOLD;*out=(NaIdentity){0};if(!a||a->hold||!k||!read||n<AA_MIN||n>a->cap)return NA_HOLD;
    uint8_t h[NA_HEAD],b[4096],c[4096];
    for(uint64_t i=0;i<a->slots;i++){AaSource s;int z=aa_slot(a,i,&s);if(z<0){a->hold=true;return NA_HOLD;}if(!z)continue;
        if(!aa_source(&s,0,h,sizeof h)){a->hold=true;return NA_HOLD;}if(memcmp(h+8,k->run,16)||na_get(h+24)!=k->tx)continue;
        if(s.size!=n)return NA_CONFLICT;
        for(uint64_t off=0;off<n;){size_t q=n-off>sizeof b?sizeof b:(size_t)(n-off);if(!read(src,off,b,q)||!aa_source(&s,off,c,q))return NA_HOLD;if(memcmp(b,c,q))return NA_CONFLICT;off+=q;}
        *out=(NaIdentity){a->root,a->base+i};return NA_DUPLICATE;
    }
    if(a->slots==a->limit)return NA_HOLD;
    uint64_t id=a->base+a->slots;memset(h,0,AA_HDR);memcpy(h,"NDRSLOT1",8);aa_put(h+8,id);aa_put(h+16,n);aa_put(h+24,a->root);
    bool ok=aa_write(a->fd,h,AA_HDR);for(uint64_t off=0;ok&&off<n;){size_t q=n-off>sizeof b?sizeof b:(size_t)(n-off);ok=read(src,off,b,q)&&aa_write(a->fd,b,q);off+=q;}
    if(!ok||!aa_zero(a->fd,a->cap-n)||!aa_sync(a->fd)||!aa_write(a->fd,aa_commit,AA_END)||!aa_sync(a->fd)){a->hold=true;return NA_UNCERTAIN;}
    a->slots++;*out=(NaIdentity){a->root,id};return NA_CREATED;
}
#endif
