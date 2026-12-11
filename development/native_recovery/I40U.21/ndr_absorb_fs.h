#ifndef NDR_ABSORB_FS_H
#define NDR_ABSORB_FS_H
/* Linux cold-path prototype. Trusted directory and immutable U.19 source.
 * IDs must be uniquely reserved by the external native allocator. No forest
 * attachment, arena index, packet copies, or live authority. */
#include "ndr_absorb_contract.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/stat.h>
#ifndef NF_SYNC
#define NF_SYNC fsync
#endif
#ifndef NF_LINK
#define NF_LINK linkat
#endif
#define NF_HEADER 32u
typedef struct {int dir;NaIdentity proposed;} NfBackend;
static inline void nf_put(uint8_t*p,uint64_t v){for(unsigned i=0;i<8;i++)p[i]=(uint8_t)(v>>(56-8*i));}
static inline bool nf_id(NaIdentity i){return i.root&&i.root!=UINT32_MAX&&i.node&&i.node!=UINT64_MAX;}
static inline void nf_name(const NaKey*k,char n[50]){
    static const char hex[]="0123456789abcdef";
    for(unsigned i=0;i<16;i++){n[2*i]=hex[k->run[i]>>4];n[2*i+1]=hex[k->run[i]&15];}
    n[32]='-';for(unsigned i=0;i<16;i++)n[33+i]=hex[(k->tx>>(60-4*i))&15];n[49]=0;
}
static inline bool nf_sync(int fd){int r;do{r=NF_SYNC(fd);}while(r<0&&errno==EINTR);return r==0;}
static inline bool nf_write(int fd,const uint8_t*p,size_t n){while(n){ssize_t z=write(fd,p,n);if(z<0&&errno==EINTR)continue;if(z<=0)return false;p+=z;n-=(size_t)z;}return true;}
static inline bool nf_read(int fd,uint64_t off,uint8_t*p,size_t n){while(n){ssize_t z=pread(fd,p,n,(off_t)off);if(z<0&&errno==EINTR)continue;if(z<=0)return false;p+=z;n-=(size_t)z;off+=(uint64_t)z;}return true;}
/* An existing record is accepted only after exact comparison and directory
 * synchronization, including recovery after an uncertain earlier link. */
static inline NaResult nf_existing(int dir,const char*name,int fd,uint64_t n,NaRead read,void*src,NaIdentity*out){
    struct stat st;uint8_t h[NF_HEADER],a[4096],b[4096];NaIdentity id={0};NaResult r=NA_HOLD;
    if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size<0||!nf_read(fd,0,h,sizeof h)||memcmp(h,"NDRNODE1",8))goto done;
    uint64_t root=na_get(h+8),sz=na_get(h+24);id=(NaIdentity){(uint32_t)root,na_get(h+16)};
    if(root>UINT32_MAX||!nf_id(id)||sz<NA_HEAD+NA_REF+NA_TAIL||sz>NA_HEAD+(uint64_t)NA_MAX*NA_REF+NA_TAIL||(uint64_t)st.st_size!=NF_HEADER+sz)goto done;
    if(sz!=n){r=NA_CONFLICT;goto done;}
    for(uint64_t off=0;off<n;){size_t k=n-off>sizeof a?sizeof a:(size_t)(n-off);if(!read(src,off,a,k)||!nf_read(fd,NF_HEADER+off,b,k))goto done;if(memcmp(a,b,k)){r=NA_CONFLICT;goto done;}off+=k;}
    struct stat named;if(fstatat(dir,name,&named,AT_SYMLINK_NOFOLLOW)||named.st_dev!=st.st_dev||named.st_ino!=st.st_ino)goto done;
    r=nf_sync(dir)?NA_DUPLICATE:NA_UNCERTAIN;
done:
    if(close(fd))r=NA_UNCERTAIN;
    if(r==NA_DUPLICATE)*out=id;
    return r;
}
static inline NaResult nf_publish(void*v,const NaKey*k,uint64_t n,NaRead read,void*src,NaIdentity*out){
    if(!out)return NA_HOLD;
    *out=(NaIdentity){0};NfBackend*c=v;
    if(!c||!k||!read||!na_any(k->run,16)||!k->tx||n<NA_HEAD+NA_REF+NA_TAIL||n>NA_HEAD+(uint64_t)NA_MAX*NA_REF+NA_TAIL)return NA_HOLD;
    char name[50];nf_name(k,name);int fd=openat(c->dir,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if(fd>=0)return nf_existing(c->dir,name,fd,n,read,src,out);
    if(errno!=ENOENT||!nf_id(c->proposed))return NA_HOLD;
    fd=openat(c->dir,".",O_TMPFILE|O_RDWR|O_CLOEXEC,0600);if(fd<0)return NA_HOLD;
    uint8_t h[NF_HEADER]={0},b[4096];memcpy(h,"NDRNODE1",8);nf_put(h+8,c->proposed.root);nf_put(h+16,c->proposed.node);nf_put(h+24,n);
    bool ok=nf_write(fd,h,sizeof h);
    for(uint64_t off=0;ok&&off<n;){size_t z=n-off>sizeof b?sizeof b:(size_t)(n-off);ok=read(src,off,b,z)&&nf_write(fd,b,z);off+=z;}
    if(!ok||!nf_sync(fd)){close(fd);return NA_HOLD;}
    /* /proc fallback allows unprivileged Linux O_TMPFILE publication. */
    char proc[64];int z=snprintf(proc,sizeof proc,"/proc/self/fd/%d",fd);
    if(z<0||(size_t)z>=sizeof proc){close(fd);return NA_HOLD;}
    if(NF_LINK(AT_FDCWD,proc,c->dir,name,AT_SYMLINK_FOLLOW)){
        int e=errno;close(fd);if(e!=EEXIST)return NA_UNCERTAIN;
        fd=openat(c->dir,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
        return fd<0?NA_UNCERTAIN:nf_existing(c->dir,name,fd,n,read,src,out);
    }
    ok=nf_sync(c->dir);if(close(fd))ok=false;
    if(!ok)return NA_UNCERTAIN;
    *out=c->proposed;return NA_CREATED;
}
#endif
