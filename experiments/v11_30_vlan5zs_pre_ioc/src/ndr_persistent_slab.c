#define _POSIX_C_SOURCE 200809L
#include "ndr_persistent_slab.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/evp.h>
_Static_assert(sizeof(off_t)>=8,"64-bit file offsets required");
static void put32(uint8_t*p,uint32_t v){for(unsigned i=0;i<4;i++)p[i]=(uint8_t)(v>>(i*8u));}
static void put64(uint8_t*p,uint64_t v){for(unsigned i=0;i<8;i++)p[i]=(uint8_t)(v>>(i*8u));}
static uint32_t get32(const uint8_t*p){uint32_t v=0;for(unsigned i=0;i<4;i++)v|=(uint32_t)p[i]<<(8u*i);return v;}
static uint64_t get64(const uint8_t*p){uint64_t v=0;for(unsigned i=0;i<8;i++)v|=(uint64_t)p[i]<<(8u*i);return v;}
static bool zero(const uint8_t*p,size_t n){for(size_t i=0;i<n;i++)if(p[i])return false;return true;}
static bool name_ok(const char*n){return n&&*n&&!strchr(n,'/')&&strcmp(n,".")&&strcmp(n,"..");}
static bool write_all(int fd,const void*buf,size_t n){const uint8_t*p=buf;while(n){ssize_t w=write(fd,p,n);if(w<0&&errno==EINTR)continue;if(w<=0)return false;p+=w;n-=(size_t)w;}return true;}
static bool read_all(int fd,void*buf,size_t n,uint64_t off){uint8_t*p=buf;while(n){ssize_t z=pread(fd,p,n,(off_t)off);if(z<0&&errno==EINTR)continue;if(z<=0)return false;p+=z;off+=(uint64_t)z;n-=(size_t)z;}return true;}
static bool sync_data(int fd){int n;do{n=fdatasync(fd);}while(n<0&&errno==EINTR);return n==0;}
static bool sync_dir(int fd){int n;do{n=fsync(fd);}while(n<0&&errno==EINTR);return n==0;}
static bool random_id(uint8_t*p){size_t n=0;while(n<16){ssize_t z=getrandom(p+n,16-n,0);if(z<0&&errno==EINTR)continue;if(z<=0)return false;n+=(size_t)z;}return !zero(p,16);}
static bool limits(uint32_t cap,uint64_t lim){return cap&&cap<=HFX_PS_MAX_CAP&&lim>=HFX_PS_BOOT+HFX_PS_HEAD+HFX_PS_TAIL+(uint64_t)cap&&lim<=INT64_MAX;}
static bool boot_parse(HfxPsSlab*s){const uint8_t*b=s->boot;
    if(memcmp(b,"HFXNDRB1",8)||get32(b+8)!=1||get32(b+12)>1||zero(b+16,16)||zero(b+32,16)||!zero(b+64,32))return false;
    s->mode=(HfxPsMode)get32(b+12);s->owner=get32(b+48);s->max_cap=get32(b+52);s->limit=get64(b+56);
    return limits(s->max_cap,s->limit);
}
bool hfx_ps_close(HfxPsSlab*s){if(!s||s->fd<0)return false;int fd=s->fd;s->fd=-1;s->writable=false;return close(fd)==0;}
HfxPsStatus hfx_ps_create(HfxPsSlab*s,int dir,const char*name,const uint8_t run[16],uint32_t owner,HfxPsMode mode,uint32_t cap,uint64_t lim){
    if(!s)return HFX_PS_INVALID;
    *s=(HfxPsSlab){.fd=-1};
    if(!name_ok(name)||!run||zero(run,16)||(mode!=HFX_PS_FORENSIC&&mode!=HFX_PS_FAST)||!limits(cap,lim))return HFX_PS_INVALID;
    memcpy(s->boot,"HFXNDRB1",8);put32(s->boot+8,1);put32(s->boot+12,(uint32_t)mode);
    if(!random_id(s->boot+16))return HFX_PS_IO;
    memcpy(s->boot+32,run,16);put32(s->boot+48,owner);put32(s->boot+52,cap);put64(s->boot+56,lim);
    if(!boot_parse(s))return HFX_PS_INVALID;
    s->fd=openat(dir,name,O_WRONLY|O_CREAT|O_EXCL|O_APPEND|O_CLOEXEC|O_NOFOLLOW,0600);
    if(s->fd<0)return HFX_PS_IO;
    if(!write_all(s->fd,s->boot,HFX_PS_BOOT)||!sync_data(s->fd)||!sync_dir(dir)){(void)hfx_ps_close(s);return HFX_PS_IO;}
    s->end=HFX_PS_BOOT;s->writable=true;return HFX_PS_OK;
}
static bool record_ok(const HfxPsSlab*s,const HfxPsRecord*r){return r&&r->mono&&r->utc&&r->wire&&r->cap<=r->wire&&r->cap<=s->max_cap;}
static void encode(uint8_t*h,uint64_t seq,uint64_t off,const HfxPsRecord*r){
    memcpy(h,"NDRREC01",8);put64(h+8,seq);put64(h+16,off);put64(h+24,r->mono);put64(h+32,r->utc);put64(h+40,r->original);put64(h+48,r->source_offset);
    put32(h+56,r->section);put32(h+60,r->wire);put32(h+64,r->cap);put32(h+68,r->dlt);put32(h+72,r->iface);put32(h+76,HFX_PS_HEAD+HFX_PS_TAIL+r->cap);
}
static bool decode(const HfxPsSlab*s,const uint8_t*h,uint64_t off,HfxPsRecord*r){
    if(memcmp(h,"NDRREC01",8)||!get64(h+8)||get64(h+16)!=off)return false;
    *r=(HfxPsRecord){get64(h+24),get64(h+32),get64(h+40),get64(h+48),get32(h+56),get32(h+60),get32(h+64),get32(h+68),get32(h+72)};
    return record_ok(s,r)&&get32(h+76)==HFX_PS_HEAD+HFX_PS_TAIL+r->cap;
}
/* No digest call at all in FAST. Bind full boot, envelope and captured bytes. */
static bool digest(const HfxPsSlab*s,const uint8_t*h,const uint8_t*p,size_t n,uint8_t out[32]){
    memset(out,0,32);if(s->mode==HFX_PS_FAST)return true;
    EVP_MD_CTX*c=EVP_MD_CTX_new();if(!c)return false;unsigned len=0;
    bool ok=EVP_DigestInit_ex(c,EVP_sha256(),NULL)==1&&EVP_DigestUpdate(c,s->boot,HFX_PS_BOOT)==1&&EVP_DigestUpdate(c,h,HFX_PS_HEAD)==1&&(!n||EVP_DigestUpdate(c,p,n)==1)&&EVP_DigestFinal_ex(c,out,&len)==1&&len==32;
    EVP_MD_CTX_free(c);return ok;
}
static void trailer(uint8_t*t,const uint8_t*h){memcpy(t,"NDRDONE1",8);memcpy(t+8,h+8,16);put64(t+24,get32(h+76));}
static HfxPersistentRef ref_at(const HfxPsSlab*s,uint64_t off){HfxPersistentRef r={.offset=off};memcpy(r.slab_id,s->boot+16,16);return r;}
HfxPsStatus hfx_ps_append(HfxPsSlab*s,const HfxPsRecord*r,const uint8_t*p,HfxPersistentRef*out){
    if(out)*out=(HfxPersistentRef){0};
    if(!s||s->fd<0||!s->writable||s->poisoned||!out||!record_ok(s,r)||(r->cap&&!p))return HFX_PS_INVALID;
    uint64_t len=HFX_PS_HEAD+HFX_PS_TAIL+(uint64_t)r->cap;
    if(s->count==UINT64_MAX||s->end>s->limit||len>s->limit-s->end)return HFX_PS_FULL;
    uint8_t h[HFX_PS_HEAD],t[HFX_PS_TAIL];encode(h,s->count+1,s->end,r);trailer(t,h);
    if(!digest(s,h,p,r->cap,t+32))return HFX_PS_IO;
    if(!write_all(s->fd,h,sizeof h)||!write_all(s->fd,p,r->cap)||!sync_data(s->fd)||!write_all(s->fd,t,sizeof t)||!sync_data(s->fd)){s->poisoned=true;return HFX_PS_IO;}
    *out=ref_at(s,s->end);s->end+=len;s->count++;return HFX_PS_OK;
}
static HfxPsStatus read_record(const HfxPsSlab*s,uint64_t off,uint64_t limit,uint64_t seq,HfxPsRecord*r,uint8_t*p,size_t cap,uint64_t*next){
    if(off>limit||limit-off<HFX_PS_HEAD)return HFX_PS_TORN;
    uint8_t h[HFX_PS_HEAD],t[HFX_PS_TAIL],want[HFX_PS_TAIL];
    if(!read_all(s->fd,h,sizeof h,off))return HFX_PS_IO;
    if(!decode(s,h,off,r)||(seq&&get64(h+8)!=seq))return HFX_PS_CORRUPT;
    uint64_t len=get32(h+76);if(off>s->limit||len>s->limit-off)return HFX_PS_CORRUPT;
    if(len>limit-off)return HFX_PS_TORN;
    if(r->cap>cap||(r->cap&&!p))return HFX_PS_INVALID;
    if(!read_all(s->fd,p,r->cap,off+HFX_PS_HEAD)||!read_all(s->fd,t,sizeof t,off+HFX_PS_HEAD+r->cap))return HFX_PS_IO;
    trailer(want,h);if(!digest(s,h,p,r->cap,want+32))return HFX_PS_IO;
    if(memcmp(t,want,sizeof t))return HFX_PS_CORRUPT;
    *next=off+len;return HFX_PS_OK;
}
HfxPsStatus hfx_ps_recover(HfxPsSlab*s,int dir,const char*name,HfxPsMode expected,uint8_t*p,size_t cap,HfxPsVisit visit,void*ctx){
    if(!s)return HFX_PS_INVALID;
    *s=(HfxPsSlab){.fd=-1};if(!name_ok(name))return HFX_PS_INVALID;
    s->fd=openat(dir,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);if(s->fd<0)return HFX_PS_IO;
    struct stat st;if(fstat(s->fd,&st)||!S_ISREG(st.st_mode)||st.st_size<0){(void)hfx_ps_close(s);return HFX_PS_IO;}
    uint64_t size=(uint64_t)st.st_size;
    if(size<HFX_PS_BOOT){(void)hfx_ps_close(s);return HFX_PS_TORN;}
    if(!read_all(s->fd,s->boot,HFX_PS_BOOT,0)){(void)hfx_ps_close(s);return HFX_PS_IO;}
    if(!boot_parse(s)||s->mode!=expected||size>s->limit){(void)hfx_ps_close(s);return HFX_PS_CORRUPT;}
    if(cap<s->max_cap||!p){(void)hfx_ps_close(s);return HFX_PS_INVALID;}
    s->end=HFX_PS_BOOT;
    while(s->end<size){uint64_t off=s->end,next=0;HfxPsRecord r;
        HfxPsStatus z=read_record(s,off,size,s->count+1,&r,p,cap,&next);if(z!=HFX_PS_OK)return z;
        s->end=next;s->count++;
        if(visit&&!visit(ctx,ref_at(s,off),&r,p))return HFX_PS_STOP;
    }return HFX_PS_OK;
}
HfxPsStatus hfx_ps_read(const HfxPsSlab*s,HfxPersistentRef ref,HfxPsRecord*r,uint8_t*p,size_t cap){
    if(!s||s->fd<0||s->writable||!r||memcmp(ref.slab_id,s->boot+16,16)||ref.offset<HFX_PS_BOOT||ref.offset>=s->end)return HFX_PS_INVALID;
    uint64_t next;return read_record(s,ref.offset,s->end,0,r,p,cap,&next);
}
