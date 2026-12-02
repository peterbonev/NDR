/* V11.29R.2: cold-path exact classic-PCAP provenance. Linux/POSIX.
 * No network, mmap, or per-packet hashing. The parser reads the pinned fd.
 * Requires a stable regular source with cooperating writers; before/after
 * checks cannot prove immunity to transient malicious concurrent mutation.
 */
#ifndef NDR_WITNESS_SOURCE_H
#define NDR_WITNESS_SOURCE_H
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <errno.h>
#include <openssl/evp.h>

typedef struct {
    int fd;
    struct stat identity;
    uint8_t sha[32];
} HfxWitnessSource;
static inline bool hfx_ws_same(const struct stat *a,const struct stat *b){
    return S_ISREG(a->st_mode)&&S_ISREG(b->st_mode)&&a->st_dev==b->st_dev&&
        a->st_ino==b->st_ino&&a->st_size==b->st_size&&a->st_mode==b->st_mode&&
        a->st_uid==b->st_uid&&a->st_gid==b->st_gid&&a->st_nlink==b->st_nlink&&
        a->st_mtim.tv_sec==b->st_mtim.tv_sec&&a->st_mtim.tv_nsec==b->st_mtim.tv_nsec&&
        a->st_ctim.tv_sec==b->st_ctim.tv_sec&&a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}
static inline bool hfx_ws_pin(const HfxWitnessSource *s,const char *path){
    struct stat a,b;
    return s&&s->fd>=0&&path&&fstat(s->fd,&a)==0&&lstat(path,&b)==0&&
        hfx_ws_same(&s->identity,&a)&&hfx_ws_same(&s->identity,&b);
}
static inline bool hfx_ws_hash(int fd,off_t size,uint8_t out[32]){
    if(fd<0||size<24)return false;
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();
    bool ok=ctx&&EVP_DigestInit_ex(ctx,EVP_sha256(),NULL)==1;
    uint8_t buf[65536];off_t at=0;
    while(ok&&at<size){
        size_t want=(size-at>(off_t)sizeof buf)?sizeof buf:(size_t)(size-at);
        ssize_t n=pread(fd,buf,want,at);
        if(n<0&&errno==EINTR)continue;
        if(n<=0||(size_t)n>want){ok=false;break;}
        ok=EVP_DigestUpdate(ctx,buf,(size_t)n)==1;at+=(off_t)n;
    }
    unsigned n=0;
    if(ok)ok=EVP_DigestFinal_ex(ctx,out,&n)==1&&n==32;
    EVP_MD_CTX_free(ctx);return ok;
}
static inline void hfx_ws_close(HfxWitnessSource *s){
    if(s&&s->fd>=0){close(s->fd);s->fd=-1;}
}
static inline bool hfx_ws_open(HfxWitnessSource *s,const char *path){
    if(!s||!path)return false;
    memset(s,0,sizeof *s);s->fd=-1;
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0)return false;
    s->fd=fd;
    uint8_t magic[4];
    if(fstat(fd,&s->identity)!=0||!S_ISREG(s->identity.st_mode)||s->identity.st_size<24||
       pread(fd,magic,sizeof magic,0)!=(ssize_t)sizeof magic||
       (memcmp(magic,"\xd4\xc3\xb2\xa1",4)&&memcmp(magic,"\xa1\xb2\xc3\xd4",4)&&
        memcmp(magic,"\x4d\x3c\xb2\xa1",4)&&memcmp(magic,"\xa1\xb2\x3c\x4d",4))||
       !hfx_ws_pin(s,path)||!hfx_ws_hash(fd,s->identity.st_size,s->sha)||!hfx_ws_pin(s,path)){
        hfx_ws_close(s);return false;
    }
    return true;
}
/* Single parser, once, before any reads. Hashing uses pread, not the shared offset. */
static inline FILE *hfx_ws_stream(const HfxWitnessSource *s,const char *path){
    if(!hfx_ws_pin(s,path))return NULL;
    int fd=fcntl(s->fd,F_DUPFD_CLOEXEC,0);
    if(fd<0)return NULL;
    if(lseek(fd,0,SEEK_SET)!=0){close(fd);return NULL;}
    FILE *f=fdopen(fd,"rb");if(!f)close(fd);return f;
}
static inline bool hfx_ws_verify(const HfxWitnessSource *s,const char *path){
    uint8_t after[32];
    return hfx_ws_pin(s,path)&&hfx_ws_hash(s->fd,s->identity.st_size,after)&&
        hfx_ws_pin(s,path)&&memcmp(after,s->sha,32)==0;
}
#endif
