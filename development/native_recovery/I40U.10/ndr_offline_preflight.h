#ifndef HFX_NDR_OFFLINE_PREFLIGHT_H
#define HFX_NDR_OFFLINE_PREFLIGHT_H
/* Classic-PCAP metadata preflight, cold and offline only. Caller keeps each
 * source FD and immutable file identity for subsequent replay. No payload
 * duplication; the index holds original byte offsets. Not PCAPNG support.
 * On any failure discard all output counts and do not publish any rank. */
#include "ndr_offline_watermark.h"
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <limits.h>
typedef struct {HfxWmEntry entry;unsigned late_mask;} HfxWmHold;
typedef struct {size_t normal,held;uint64_t bytes,records;unsigned dlt;} HfxWmScan;
static inline uint32_t hfx_pf32(const uint8_t*p,bool le){
    uint32_t v=0;for(unsigned i=0;i<4;i++)v=(v<<8)|p[le?3-i:i];return v;
}
static inline unsigned hfx_pf16(const uint8_t*p,bool le){return le?(unsigned)p[0]+256u*p[1]:(unsigned)p[1]+256u*p[0];}
static inline bool hfx_pf_read(int fd,uint8_t*p,size_t n,uint64_t at){
    if(at>INT64_MAX||n>(uint64_t)INT64_MAX-at)return false;
    while(n){ssize_t k=pread(fd,p,n,(off_t)at);if(k<0&&errno==EINTR)continue;if(k<=0)return false;p+=k;n-=(size_t)k;at+=(uint64_t)k;}return true;
}
static inline bool hfx_pf_same(const struct stat*a,const struct stat*b){
    return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_size==b->st_size&&
        a->st_mtim.tv_sec==b->st_mtim.tv_sec&&a->st_mtim.tv_nsec==b->st_mtim.tv_nsec&&
        a->st_ctim.tv_sec==b->st_ctim.tv_sec&&a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}
/* Caller-provided, bounded arrays. Metadata scan does not assert payload
 * authenticity or forbid concurrent mutation; external source immutability
 * must be guaranteed throughout replay (fstat detects ordinary changes). */
static inline bool hfx_pf_pcap(int fd,unsigned source,const uint64_t windows[2],
                               HfxWmEntry*normal,size_t capacity,HfxWmHold*held,size_t holdcap,HfxWmScan*out){
    if(!out)return false;
    *out=(HfxWmScan){0};
    if(fd<0||source>=HFX_WM_SOURCES||!windows||windows[0]>windows[1]||(!normal&&capacity)||(!held&&holdcap))return false;
    struct stat before,after;if(fstat(fd,&before)||!S_ISREG(before.st_mode)||before.st_size<24)return false;
    uint64_t size=(uint64_t)before.st_size;uint8_t h[24];if(!hfx_pf_read(fd,h,24,0))return false;
    bool le=false,nano=false;
    if(!memcmp(h,"\xd4\xc3\xb2\xa1",4))le=true;
    else if(!memcmp(h,"\xa1\xb2\xc3\xd4",4))le=false;
    else if(!memcmp(h,"\x4d\x3c\xb2\xa1",4))le=nano=true;
    else if(!memcmp(h,"\xa1\xb2\x3c\x4d",4))nano=true;
    else return false;
    uint32_t snap=hfx_pf32(h+16,le),dlt=hfx_pf32(h+20,le);
    if(hfx_pf16(h+4,le)!=2||hfx_pf16(h+6,le)!=4||!snap||snap>16777216u||(dlt!=1&&dlt!=101&&dlt!=113&&dlt!=276))return false;
    HfxWmLate late={0};HfxWmScan scan={.dlt=dlt};uint64_t at=24;
    while(at<size){
        if(size-at<16||!hfx_pf_read(fd,h,16,at))return false;
        uint32_t sec=hfx_pf32(h,le),sub=hfx_pf32(h+4,le),cap=hfx_pf32(h+8,le),wire=hfx_pf32(h+12,le);at+=16;
        if(sub>=(nano?1000000000u:1000000u)||!wire||cap>wire||cap>snap||cap>size-at||scan.records==UINT64_MAX||scan.bytes>UINT64_MAX-wire)return false;
        HfxWmEntry e={(uint64_t)sec*HFX_WM_SECOND+(uint64_t)sub*(nano?1u:1000u),++scan.records,at,source,cap,wire};
        unsigned mask=hfx_wm_late(&late,e.event_ns,windows);
        if(mask){if(scan.held>=holdcap)return false;held[scan.held++]=(HfxWmHold){e,mask};}
        else{if(scan.normal>=capacity)return false;normal[scan.normal++]=e;}
        scan.bytes+=wire;at+=cap;
    }
    if(fstat(fd,&after)||!hfx_pf_same(&before,&after))return false;
    *out=scan;return true;
}
#endif
