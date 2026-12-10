#define _POSIX_C_SOURCE 200809L
#include "ndr_ioc_catalog_index.h"
#include <openssl/evp.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <errno.h>
static void p32(uint8_t*p,uint32_t v){for(unsigned i=0;i<4;i++)p[i]=(uint8_t)(v>>(i*8u));}
static void p64(uint8_t*p,uint64_t v){for(unsigned i=0;i<8;i++)p[i]=(uint8_t)(v>>(i*8u));}
static uint32_t g32(const uint8_t*p){uint32_t v=0;for(unsigned i=0;i<4;i++)v|=(uint32_t)p[i]<<(8u*i);return v;}
static uint64_t g64(const uint8_t*p){uint64_t v=0;for(unsigned i=0;i<8;i++)v|=(uint64_t)p[i]<<(8u*i);return v;}
static bool digest(const uint8_t*p,uint8_t out[32]){unsigned n=0;return EVP_Digest(p,128,out,&n,EVP_sha256(),NULL)==1&&n==32;}
static bool stat_size(int fd,uint64_t*out){struct stat s;if(fstat(fd,&s)||!S_ISREG(s.st_mode)||s.st_size<0)return false;*out=(uint64_t)s.st_size;return true;}
static bool append(int fd,const uint8_t*p,size_t n){while(n){ssize_t r=write(fd,p,n);if(r<0&&errno==EINTR)continue;if(r<=0)return false;p+=r;n-=(size_t)r;}int r;do{r=fdatasync(fd);}while(r<0&&errno==EINTR);return r==0;}
static bool read_at(int fd,uint8_t*p,size_t n,uint64_t off){while(n){ssize_t r=pread(fd,p,n,(off_t)off);if(r<0&&errno==EINTR)continue;if(r<=0)return false;p+=r;n-=(size_t)r;off+=(uint64_t)r;}return true;}
static bool meta_eq(const HfxPsRecord*a,const HfxPsRecord*b){return a->mono==b->mono&&a->utc==b->utc&&a->original==b->original&&a->source_offset==b->source_offset&&a->section==b->section&&a->wire==b->wire&&a->cap==b->cap&&a->dlt==b->dlt&&a->iface==b->iface;}
static bool same_id(const ni_ref*a,const ni_ref*b){return a->capture==b->capture&&a->sequence==b->sequence&&a->section==b->section&&a->interface==b->interface;}
bool pp_index_init(pp_index_writer*i,int fd,const HfxPsSlab*w){uint64_t z;int flags=fcntl(fd,F_GETFL);if(!i||!w||!w->writable||w->poisoned||w->mode!=HFX_PS_FORENSIC||flags<0||!(flags&O_APPEND)||(flags&O_ACCMODE)==O_RDONLY||!stat_size(fd,&z)||z)return false;*i=(pp_index_writer){.fd=fd,.owner=w->owner};memcpy(i->slab,w->boot+16,16);memcpy(i->run,w->boot+32,16);return true;}
static bool encode(uint8_t b[PP_INDEX_BYTES],const pp_index_writer*i,const pp_entry*e){memset(b,0,PP_INDEX_BYTES);memcpy(b,"NDRCAT01",8);memcpy(b+8,i->run,16);p32(b+24,i->owner);memcpy(b+32,e->durable.slab_id,16);p64(b+48,e->durable.offset);p64(b+56,e->packet.capture);p64(b+64,e->packet.sequence);p64(b+72,e->packet.frame_offset);p32(b+80,e->packet.section);p32(b+84,e->packet.interface);p64(b+88,e->meta.mono);p64(b+96,e->meta.utc);p64(b+104,e->meta.original);p32(b+112,e->meta.wire);p32(b+116,e->meta.cap);p32(b+120,e->meta.dlt);return digest(b,b+128);}
HfxPsStatus pp_export_indexed(pp_catalog*c,unsigned k,HfxPsSlab*w,pp_index_writer*i,uint8_t*b,size_t n,pp_authorize auth,void*ctx){uint64_t z;if(!c||!w||!i||i->poisoned||!w->writable||memcmp(i->slab,w->boot+16,16)||memcmp(i->run,w->boot+32,16)||i->owner!=w->owner||i->end>INT64_MAX-PP_INDEX_BYTES||!stat_size(i->fd,&z)||z!=i->end)return HFX_PS_INVALID;
 HfxPsStatus s=pp_export(c,k,w,b,n,auth,ctx);if(s!=HFX_PS_OK)return s;uint8_t wire[PP_INDEX_BYTES];if(!encode(wire,i,&c->entries[k])||!append(i->fd,wire,sizeof wire)){i->poisoned=true;c->failed=true;return HFX_PS_IO;}i->end+=sizeof wire;c->entries[k].indexed=true;return HFX_PS_OK;}
static bool issued_has(const uint64_t*p,size_t n,uint64_t v){size_t lo=0,hi=n;while(lo<hi){size_t m=lo+(hi-lo)/2;if(p[m]<v)lo=m+1;else hi=m;}return lo<n&&p[lo]==v;}
static bool decode(const uint8_t*b,const HfxPsSlab*s,pp_index_record*out){uint8_t d[32];if(memcmp(b,"NDRCAT01",8)||memcmp(b+8,s->boot+32,16)||g32(b+24)!=s->owner||g32(b+28)||memcmp(b+32,s->boot+16,16)||g32(b+124)||!digest(b,d)||memcmp(d,b+128,32))return false;
 *out=(pp_index_record){.ref={.offset=g64(b+48)},.packet={g64(b+56),g64(b+64),g64(b+72),g32(b+80),g32(b+84)},.meta={g64(b+88),g64(b+96),g64(b+104),g64(b+72),g32(b+80),g32(b+112),g32(b+116),g32(b+120),g32(b+84)}};memcpy(out->ref.slab_id,b+32,16);return out->packet.capture&&out->packet.sequence;}
nk_scan_status pp_index_recover(int fd,const HfxPsSlab*s,const uint64_t*issued,size_t ni,uint8_t*scratch,size_t cap,pp_index_record*out,unsigned max,unsigned*count){if(count)*count=0;uint64_t z;if(!s||s->writable||s->poisoned||s->mode!=HFX_PS_FORENSIC||!issued||ni!=s->count||!scratch||cap<s->max_cap||!out||!count||!max||!stat_size(fd,&z))return NK_SCAN_IO;
 for(size_t j=0;j<ni;j++)if(issued[j]<HFX_PS_BOOT||issued[j]>=s->end||(j&&issued[j]<=issued[j-1]))return NK_SCAN_CORRUPT;
 unsigned n=0;uint64_t pos=0;while(z-pos>=PP_INDEX_BYTES){if(n==max)return NK_SCAN_STOP;uint8_t b[PP_INDEX_BYTES];pp_index_record e;HfxPsRecord m;if(!read_at(fd,b,sizeof b,pos))return NK_SCAN_IO;if(!decode(b,s,&e)||!issued_has(issued,ni,e.ref.offset)||hfx_ps_read(s,e.ref,&m,scratch,cap)!=HFX_PS_OK||!meta_eq(&m,&e.meta))return NK_SCAN_CORRUPT;
  for(unsigned j=0;j<n;j++)if(out[j].ref.offset==e.ref.offset||same_id(&out[j].packet,&e.packet))return NK_SCAN_CORRUPT;
  out[n++]=e;pos+=sizeof b;
 }*count=n;return pos==z?NK_SCAN_OK:NK_SCAN_TORN;}
