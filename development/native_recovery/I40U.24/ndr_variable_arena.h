#ifndef NDR_VARIABLE_ARENA_H
#define NDR_VARIABLE_ARENA_H
/* Experimental two-file cold store. Caller owns immutable source and pair UUID;
 * native forest allocation, actual slab authentication and U.19 remain external. */
#include "ndr_absorb_arena.h"
#include "ndr_absorb_radix.h"
#define VA_BOOT 64u
#define VA_BODY 64u
#define VA_SLOT 80u
static const uint8_t va_commit[16]="NDRCOMMIT_DESC!!";
typedef struct {int d,r;uint32_t root;uint64_t base,limit,slots,end;uint8_t pair[16];bool hold;Ar index;} Va;
static inline void va_boot(uint8_t*b,const Va*a,bool refs){memset(b,0,VA_BOOT);memcpy(b,refs?"NDRREF01":"NDRDES01",8);memcpy(b+8,a->pair,16);aa_put(b+24,a->root);aa_put(b+32,a->base);aa_put(b+40,a->limit);}
static inline bool va_name(const char*n){return n&&*n&&!strchr(n,'/')&&strcmp(n,".")&&strcmp(n,"..");}
static inline bool va_open_file(int dir,const char*n,bool create,int*fd,struct stat*st){
    *fd=openat(dir,n,O_RDWR|O_APPEND|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK|(create?(O_CREAT|O_EXCL):0),0600);
    if(*fd<0)return false;
    struct flock lk={.l_type=F_WRLCK,.l_whence=SEEK_SET};return !fcntl(*fd,F_OFD_SETLK,&lk)&&!fstat(*fd,st)&&S_ISREG(st->st_mode)&&st->st_size>=0;
}
static inline bool va_file_boot(Va*a,int fd,bool refs,bool create,const struct stat*st){uint8_t h[VA_BOOT],b[VA_BOOT];va_boot(h,a,refs);return create?(!st->st_size&&aa_write(fd,h,sizeof h)&&aa_sync(fd)):(st->st_size>=VA_BOOT&&aa_read(fd,0,b,sizeof b)&&!memcmp(h,b,sizeof h));}
static inline NaResult va_validate_key(void*v,const NaKey*k,uint64_t n,NaRead read,void*src,NaIdentity*out){(void)n;(void)read;(void)src;const NaKey*want=v;if(k->tx!=want->tx||memcmp(k->run,want->run,16))return NA_HOLD;*out=(NaIdentity){1,1};return NA_CREATED;}
/* 1 committed, 0 abandoned prefix, -1 inconsistent. No hostile-disk claims. */
static inline int va_slot(const Va*a,uint64_t i,AaSource*s,NaKey*k){
    uint8_t h[VA_BODY],t[16];uint64_t pos=VA_BOOT+i*VA_SLOT;
    if(!aa_read(a->d,pos+VA_BODY,t,sizeof t))return -1;
    if(memcmp(t,va_commit,sizeof t)){size_t j=0;while(j<sizeof t&&t[j]==va_commit[j])j++;return na_any(t+j,sizeof t-j)?-1:0;}
    if(!aa_read(a->d,pos,h,sizeof h)||memcmp(h,"NDRNODE2",8)||na_get(h+8)!=a->base+i||na_get(h+32)!=a->root)return -1;
    uint64_t off=na_get(h+16),n=na_get(h+24);if(off<VA_BOOT||off>a->end||n<AA_MIN||n>AA_MAX||n>a->end-off)return -1;
    memcpy(k->run,h+40,16);k->tx=na_get(h+56);*s=(AaSource){a->r,off,n};NaIdentity out;
    return na_submit_verified(aa_source,s,n,va_validate_key,k,&out)==NA_CREATED?1:-1;
}
static inline bool va_open(Va*a,int dir,const char*dn,const char*rn,const uint8_t pair[16],uint32_t root,uint64_t base,uint64_t limit,bool create){
    if(!a)return false;
    *a=(Va){.d=-1,.r=-1,.hold=true};if(!va_name(dn)||!va_name(rn)||!strcmp(dn,rn)||!pair||!na_any(pair,16)||!root||root==UINT32_MAX||!base||!limit||limit>UINT32_MAX/2u||limit>UINT64_MAX-base)return false;
    a->root=root;a->base=base;a->limit=limit;memcpy(a->pair,pair,16);struct stat ds,rs;
    if(!va_open_file(dir,dn,create,&a->d,&ds)||!va_open_file(dir,rn,create,&a->r,&rs)||(ds.st_dev==rs.st_dev&&ds.st_ino==rs.st_ino))goto bad;
    if(!va_file_boot(a,a->r,true,create,&rs)||!va_file_boot(a,a->d,false,create,&ds))goto bad;
    a->end=create?VA_BOOT:(uint64_t)rs.st_size;uint64_t used=create?0:(uint64_t)ds.st_size-VA_BOOT;
    if(used>limit*VA_SLOT||!ar_init(&a->index,(uint32_t)(2*limit-1)))goto bad;
    a->slots=used/VA_SLOT;uint64_t last=VA_BOOT;
    for(uint64_t j=0;j<a->slots;j++){AaSource s;NaKey k;int z=va_slot(a,j,&s,&k);if(z<0)goto bad;if(!z)continue;if(s.off<last||ar_insert(&a->index,&k,base+j)!=1)goto bad;last=s.off+s.size;}
    /* Seal the abandoned descriptor tail by appending zeros; never reuse IDs. */
    if(used%VA_SLOT){if(!aa_zero(a->d,VA_SLOT-used%VA_SLOT))goto bad;AaSource s;NaKey k;if(va_slot(a,a->slots,&s,&k)!=0)goto bad;a->slots++;}
    if(!aa_sync(a->r)||!aa_sync(a->d)||!aa_sync(dir))goto bad;
    a->hold=false;return true;
bad:if(a->index.pool)ar_close(&a->index);if(a->r>=0)close(a->r);if(a->d>=0)close(a->d);a->d=a->r=-1;return false;
}
static inline bool va_close(Va*a){if(!a||a->d<0||a->r<0)return false;ar_close(&a->index);int x=close(a->d),y=close(a->r);a->d=a->r=-1;a->hold=true;return !x&&!y;}
/* Owner-only I/O; index-only concurrent readers require external quiescence. */
static inline bool va_lookup(const Va*a,uint64_t id,AaSource*s){NaKey k;return a&&s&&!a->hold&&id>=a->base&&id-a->base<a->slots&&va_slot(a,id-a->base,s,&k)==1;}
static inline NaResult va_publish(void*v,const NaKey*k,uint64_t n,NaRead read,void*src,NaIdentity*out){
    if(!out)return NA_HOLD;
    *out=(NaIdentity){0};Va*a=v;if(!a||a->hold||!k||!read||n<AA_MIN||n>AA_MAX)return NA_HOLD;
    uint8_t b[4096],c[4096];uint64_t id=ar_find(&a->index,k);
    if(id){AaSource s;if(!va_lookup(a,id,&s)){a->hold=true;return NA_HOLD;}if(s.size!=n)return NA_CONFLICT;
        for(uint64_t off=0;off<n;){size_t q=n-off>sizeof b?sizeof b:(size_t)(n-off);if(!read(src,off,b,q)||!aa_source(&s,off,c,q))return NA_HOLD;if(memcmp(b,c,q))return NA_CONFLICT;off+=q;}
        *out=(NaIdentity){a->root,id};return NA_DUPLICATE;}
    if(a->slots==a->limit||a->end>(uint64_t)INT64_MAX-n)return NA_HOLD;
    id=a->base+a->slots;uint8_t h[VA_BODY]={0};memcpy(h,"NDRNODE2",8);aa_put(h+8,id);aa_put(h+16,a->end);aa_put(h+24,n);aa_put(h+32,a->root);memcpy(h+40,k->run,16);aa_put(h+56,k->tx);
    /* Persist ID reservation first, then references, then descriptor marker. */
    bool ok=aa_write(a->d,h,sizeof h)&&aa_sync(a->d);
    for(uint64_t off=0;ok&&off<n;){size_t q=n-off>sizeof b?sizeof b:(size_t)(n-off);ok=read(src,off,b,q)&&aa_write(a->r,b,q);off+=q;}
    if(!ok||!aa_sync(a->r)||!aa_write(a->d,va_commit,sizeof va_commit)||!aa_sync(a->d)){a->hold=true;return NA_UNCERTAIN;}
    a->end+=n;a->slots++;if(ar_insert(&a->index,k,id)!=1){a->hold=true;return NA_UNCERTAIN;}
    *out=(NaIdentity){a->root,id};return NA_CREATED;
}
#endif
