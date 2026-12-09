#define _POSIX_C_SOURCE 200809L
#include "ndr_ioc_commit.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/evp.h>
static int files(int b,int a,struct stat *bs,struct stat *as){return b>=0&&a>=0&&!fstat(b,bs)&&!fstat(a,as)&&S_ISREG(bs->st_mode)&&S_ISREG(as->st_mode)&&bs->st_size>=0&&as->st_size>=0&&(bs->st_dev!=as->st_dev||bs->st_ino!=as->st_ino);}
static int append_fd(int fd){int f=fcntl(fd,F_GETFL);return f>=0&&(f&O_APPEND)&&(f&O_ACCMODE)==O_RDWR;}
static int write_all(int fd,const uint8_t*p,size_t n){while(n){ssize_t z=write(fd,p,n);if(z<0&&errno==EINTR)continue;if(z<=0)return 0;p+=z;n-=(size_t)z;}return 1;}
static int read_all(int fd,uint64_t off,uint8_t*p,size_t n){while(n){ssize_t z=pread(fd,p,n,(off_t)off);if(z<0&&errno==EINTR)continue;if(z<=0)return 0;p+=z;off+=(uint64_t)z;n-=(size_t)z;}return 1;}
static int syncfd(int fd){int z;do{z=fsync(fd);}while(z<0&&errno==EINTR);return z==0;}
static uint64_t le(const uint8_t*p,unsigned n){uint64_t v=0;for(unsigned i=0;i<n;i++)v|=(uint64_t)p[i]<<(8*i);return v;}
static int nonzero(const uint8_t*p,size_t n){while(n--)if(*p++)return 1;return 0;}
static int wire_valid(const uint8_t*w,nj_binding*b){uint8_t d[32];unsigned n=0;if(memcmp(w,"NDRIOC03",8)||!nonzero(w+8,16)||!le(w+24,8)||!le(w+32,8)||!nonzero(w+40,32)||le(w+72,4)<NK_HTTP_CLEAR||le(w+72,4)>NK_TLS_CLIENT_HELLO||nonzero(w+76,4)||!nonzero(w+96,32)||EVP_Digest(w,128,d,&n,EVP_sha256(),NULL)!=1||n!=32||memcmp(d,w+128,32))return 0;b->offset=le(w+80,8);b->bytes=le(w+88,8);memcpy(b->digest,w+96,32);return b->bytes>=304&&b->offset<=INT64_MAX&&b->bytes<=(uint64_t)INT64_MAX-b->offset;}
/* Recovery walks each binding once, in record order, with no mutable index.
 * Attestations must reference strictly increasing, issued binding offsets.
 * Orphan bindings between committed records remain historical but unpublished. */
typedef struct{int fd;uint64_t size,pos,records;no_verify verify;void*ctx;nk_scan_status error;int loaded;uint8_t wire[NM_ATTEST_BYTES];nj_binding want;} scan;
static int load(scan*s){if(s->pos==s->size)return 0;if(s->size-s->pos<NM_ATTEST_BYTES){s->error=NK_SCAN_TORN;return 0;}if(!read_all(s->fd,s->pos,s->wire,sizeof s->wire)){s->error=NK_SCAN_IO;return 0;}if(!wire_valid(s->wire,&s->want)){s->error=NK_SCAN_CORRUPT;return 0;}s->loaded=1;return 1;}
static int visit(void*v,const nj_binding*b){scan*s=v;if(!s->loaded&&!load(s))return 0;if(b->offset<s->want.offset)return 1;if(b->offset!=s->want.offset||b->bytes!=s->want.bytes||memcmp(b->digest,s->want.digest,32)||!s->verify(s->ctx,s->wire,b)){s->error=NK_SCAN_CORRUPT;return 0;}s->pos+=NM_ATTEST_BYTES;s->records++;s->loaded=0;return s->pos<s->size;}
nk_scan_status no_recover(int b,int a,no_verify verify,void*ctx,uint64_t*bytes,uint64_t*records){if(!bytes||!records)return NK_SCAN_IO;*bytes=*records=0;struct stat bs,as;if(!verify||!files(b,a,&bs,&as))return NK_SCAN_IO;scan s={.fd=a,.size=(uint64_t)as.st_size,.verify=verify,.ctx=ctx};if(!s.size)return NK_SCAN_OK;uint64_t bb,br;nk_scan_status z=nk_scan(b,visit,&s,&bb,&br);*bytes=s.pos;*records=s.records;if(s.error)return s.error;if(s.pos==s.size)return NK_SCAN_OK;/* A full attestation with missing binding is corrupt, not a torn attestation. */if(!s.loaded&&!load(&s))return s.error?s.error:NK_SCAN_CORRUPT;return z==NK_SCAN_IO?NK_SCAN_IO:NK_SCAN_CORRUPT;}
int no_publish(int b,int a,const nj_object*o,const nk_ledger*l,nk_profile p,nk_read_frame read,void*ctx,hr_store*h,const nm_identity*id,nj_binding*out){if(!out)return 0;*out=(nj_binding){0};struct stat bs,as;if(!files(b,a,&bs,&as)||!append_fd(b)||!append_fd(a)||as.st_size%NM_ATTEST_BYTES||!nm_identity_match(h,id)||!o||!nl_history_match(h,o->candidate)||!nk_verify_bytes(o,l,p,read,ctx))return 0;nj_binding loc;uint8_t wire[NM_ATTEST_BYTES];if(!nl_append_verified(b,o,l,p,read,ctx,h,&loc)||!nm_attest(h,id,p,&loc,wire)||!write_all(a,wire,sizeof wire)||!syncfd(a))return 0;*out=loc;return 1;}
