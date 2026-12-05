/* V11.20: strict native PCAPNG block reader. The callback owns no memory;
 * frame bytes and offsets remain valid only while the callback executes.
 * No intermediate PCAP, no network stack, mmap, scheduler, or database.
 * Limited to timestamped Enhanced Packet Blocks. Supported link types may differ
 * by interface and section: each packet carries its own DLT to analysis.
 */
#ifndef NDR_PCAPNG_STREAM_H
#define NDR_PCAPNG_STREAM_H
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <sys/types.h>
#define NDR_NG_MAX_BLOCK (16777216u+8192u)
#define NDR_NG_MAX_FRAME 16777216u
#define NDR_NG_MAX_IFACE 64u
#define NDR_NG_SHB UINT32_C(0x0a0d0d0a)
#define NDR_NG_IDB 1u
#define NDR_NG_EPB 6u
#define NDR_NG_SPB 3u
typedef struct {uint16_t link;uint32_t snaplen;uint64_t units;int64_t sec_offset;} NdrNgIface;
typedef struct {
    bool have_section,le;
    uint32_t iface_count;
    uint64_t sections,packets,opaque;
    NdrNgIface iface[NDR_NG_MAX_IFACE];
} NdrNgState;
typedef bool (*NdrNgPacket)(void *ctx,const uint8_t *bytes,uint32_t caplen,uint32_t wire,
                            unsigned dlt,unsigned interface_id,uint64_t timestamp_ns,uint64_t file_offset);
static uint16_t ndr_ng16(const uint8_t *p,bool le){return le?(uint16_t)((uint16_t)p[0]|((uint16_t)p[1]<<8)):(uint16_t)((uint16_t)p[1]|((uint16_t)p[0]<<8));}
static uint32_t ndr_ng32(const uint8_t *p,bool le){
    if(le)return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);
    return (uint32_t)p[3]|((uint32_t)p[2]<<8)|((uint32_t)p[1]<<16)|((uint32_t)p[0]<<24);
}
static uint64_t ndr_ng64(const uint8_t *p,bool le){
    uint64_t a=ndr_ng32(p,le),b=ndr_ng32(p+4,le);
    return le?(a|(b<<32)):(a<<32)|b;
}
static bool ndr_ng_opts(const uint8_t *b,uint32_t from,uint32_t end,bool le,NdrNgIface *iface){
    for(uint32_t off=from;off<end;){
        if(end-off<4u)return false;
        uint16_t kind=ndr_ng16(b+off,le),n=ndr_ng16(b+off+2,le);
        off+=4;
        if(kind==0u)return n==0u && off==end;
        uint32_t pad=((uint32_t)n+3u)&~3u;
        if(pad>end-off)return false;
        if(iface){
            if(kind==9u){
                if(n!=1u)return false;
                uint8_t pow=b[off];
                if(pow&0x80u){
                    if((pow&0x7fu)>29u)return false;
                    iface->units=UINT64_C(1)<<(pow&0x7fu);
                }else{
                    if(pow>9u)return false;
                    uint64_t u=1;
                    for(uint8_t j=0;j<pow;j++)u*=10u;
                    iface->units=u;
                }
            }else if(kind==14u){
                if(n!=8u)return false;
                uint64_t raw=ndr_ng64(b+off,le);
                if(raw<=INT64_MAX)iface->sec_offset=(int64_t)raw;
                else{
                    uint64_t magnitude=(~raw)+UINT64_C(1);
                    if(magnitude>(uint64_t)INT64_MAX)return false;
                    iface->sec_offset=-(int64_t)magnitude;
                }
            }
        }
        off+=pad;
    }
    return true;
}
static bool ndr_ng_block(NdrNgState *s,const uint8_t *b,uint32_t n,uint32_t type,bool le,
                         uint64_t block_off,NdrNgPacket callback,void *ctx){
    if(n<12u||ndr_ng32(b+n-4,le)!=n)return false;
    if(type==NDR_NG_SHB){
        if(n<28u||ndr_ng32(b+8,le)!=UINT32_C(0x1a2b3c4d)||ndr_ng16(b+12,le)!=1u||
           !ndr_ng_opts(b,24,n-4,le,NULL))return false;
        s->have_section=true;s->le=le;s->iface_count=0;s->sections++;return true;
    }
    if(!s->have_section)return false;
    if(type==NDR_NG_IDB){
        if(n<20u||s->iface_count>=NDR_NG_MAX_IFACE)return false;
        NdrNgIface *i=&s->iface[s->iface_count];memset(i,0,sizeof *i);
        i->link=ndr_ng16(b+8,le);i->units=UINT64_C(1000000);
        if(i->link!=1u&&i->link!=101u&&i->link!=113u&&i->link!=276u)return false;
        i->snaplen=ndr_ng32(b+12,le);
        if(i->snaplen>NDR_NG_MAX_FRAME)return false;
        if(!ndr_ng_opts(b,16,n-4,le,i))return false;
        s->iface_count++;return true;
    }
    if(type==NDR_NG_EPB){
        if(n<32u)return false;
        uint32_t id=ndr_ng32(b+8,le),caplen=ndr_ng32(b+20,le),wire=ndr_ng32(b+24,le);
        if(id>=s->iface_count||wire==0||caplen>wire||caplen>NDR_NG_MAX_FRAME)return false;
        uint32_t pad=(caplen+3u)&~3u;
        if(pad>n-32u||!ndr_ng_opts(b,28u+pad,n-4,le,NULL))return false;
        const NdrNgIface *iface=&s->iface[id];
        /* Zero denotes unlimited snaplen in PCAPNG. */
        if(iface->snaplen&&caplen>iface->snaplen)return false;
        uint64_t ticks=((uint64_t)ndr_ng32(b+12,le)<<32)|ndr_ng32(b+16,le);
        uint64_t sec=ticks/iface->units,frac=ticks%iface->units;
        if(sec>UINT32_MAX)return false; /* preserve converter's timestamp range */
        if(iface->sec_offset<0){
            uint64_t sub=(uint64_t)(-iface->sec_offset);
            if(sec<sub)return false;
            sec-=sub;
        }else{
            if((uint64_t)iface->sec_offset>UINT32_MAX-sec)return false;
            sec+=(uint64_t)iface->sec_offset;
        }
        uint64_t nano=(frac*UINT64_C(1000000000))/iface->units;
        if(!callback(ctx,b+28,caplen,wire,iface->link,id,sec*UINT64_C(1000000000)+nano,block_off+28u))return false;
        s->packets++;return true;
    }
    if(type==NDR_NG_SPB)return false; /* no source timestamp */
    s->opaque++;return true;
}
/* The read loop works directly on one immutable source file. Each EPB file_offset
 * points to its actual frame bytes, so existing pread-based L7 uses original
 * data (no conversion or copied intermediate file). Invalid trailer => HOLD.
 */
static bool ndr_ng_iterate(FILE *in,NdrNgState *s,NdrNgPacket callback,void *ctx){
    uint8_t *b=malloc(NDR_NG_MAX_BLOCK);
    if(!b)return false;
    bool ok=false;
    for(;;){
        off_t pos=ftello(in);
        if(pos<0)break;
        size_t got=fread(b,1,8,in);
        if(got==0){ok=!ferror(in)&&s->packets>0;break;}
        if(got!=8u)break;
        bool shb=b[0]==0x0a&&b[1]==0x0d&&b[2]==0x0d&&b[3]==0x0a;
        bool le=s->le;
        size_t used=8;
        if(shb){
            if(fread(b+8,1,4,in)!=4u)break;
            if(!memcmp(b+8,"\x4d\x3c\x2b\x1a",4))le=true;
            else if(!memcmp(b+8,"\x1a\x2b\x3c\x4d",4))le=false;
            else break;
            used=12;
        }else if(!s->have_section)break;
        uint32_t n=ndr_ng32(b+4,le);
        if(n<12u||n>NDR_NG_MAX_BLOCK||(n&3u))break;
        if(fread(b+used,1,n-used,in)!=n-used)break;
        if(!ndr_ng_block(s,b,n,shb?NDR_NG_SHB:ndr_ng32(b,le),le,
                         (uint64_t)pos,callback,ctx))break;
    }
    free(b);
    return ok;
}
#endif
