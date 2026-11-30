/* HF-X NDR V11.19 — strict, offline PCAPNG -> classic nanosecond PCAP.
 * Purpose: reproducible capture-format intake BEFORE packet processing.
 * No mmap, no sockets, no scheduler, no replay, no third-party parser.
 * Mixed link types, timestamp-less packet blocks, malformed options: DENY.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <inttypes.h>
#include <fcntl.h>
#include <unistd.h>
#define MAX_BLOCK (16u*1024u*1024u+8192u)
#define MAX_INTERFACES 64u
#define MAX_FRAME (16u*1024u*1024u)
#define SHB 0x0a0d0d0au
#define IDB 1u
#define SPB 3u
#define EPB 6u

typedef struct {uint16_t linktype;uint64_t units;int64_t second_offset;bool enabled;} Interface;
typedef struct {bool have_section,le,header_emitted,linktype_known;uint32_t linktype,iface_count;
                uint64_t packets,sections,unknown_blocks;Interface iface[MAX_INTERFACES];} State;
static uint16_t u16(const uint8_t *p,bool le){return le? (uint16_t)(p[0]|((uint16_t)p[1]<<8)):(uint16_t)(((uint16_t)p[0]<<8)|p[1]);}
static uint32_t u32(const uint8_t *p,bool le){return le? ((uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24)):
    (((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]);}
static uint64_t u64(const uint8_t *p,bool le){
    uint64_t a=u32(p,le),b=u32(p+4,le);return le?(a|(b<<32)):(a<<32)|b;
}
static void w16(FILE *f,uint16_t v){uint8_t a[2]={(uint8_t)v,(uint8_t)(v>>8)};(void)fwrite(a,1,2,f);}
static void w32(FILE *f,uint32_t v){uint8_t a[4]={(uint8_t)v,(uint8_t)(v>>8),(uint8_t)(v>>16),(uint8_t)(v>>24)};(void)fwrite(a,1,4,f);}
static bool parse_options(const uint8_t *b,uint32_t from,uint32_t end,bool le,Interface *iface){
    uint32_t off=from;
    while(off<end){
        if(end-off<4u)return false;
        uint16_t kind=u16(b+off,le),n=u16(b+off+2,le);off+=4;
        if(kind==0)return n==0u && off==end;
        uint32_t padded=((uint32_t)n+3u)&~3u;
        if(padded>end-off)return false;
        if(iface){
            if(kind==9){
                if(n!=1)return false;
                uint8_t power=b[off];
                if(power&0x80){
                    unsigned exp=power&0x7f;if(exp>29)return false;
                    iface->units=UINT64_C(1)<<exp;
                }else{
                    if(power>9)return false;
                    uint64_t scale=1;for(unsigned i=0;i<power;i++)scale*=10;
                    iface->units=scale;
                }
            }else if(kind==14){
                if(n!=8)return false;
                uint64_t raw=u64(b+off,le);
                if(raw<=INT64_MAX)iface->second_offset=(int64_t)raw;
                else{
                    uint64_t magnitude=(~raw)+1u;
                    if(magnitude>(uint64_t)INT64_MAX)return false;
                    iface->second_offset=-(int64_t)magnitude;
                }
            }
        }
        off+=padded;
    }
    return true; /* End-of-options marker is optional if block ends here. */
}
static bool emit_header(FILE *out,uint16_t link){
    w32(out,UINT32_C(0xa1b23c4d));w16(out,2);w16(out,4);
    w32(out,0);w32(out,0);w32(out,MAX_FRAME);w32(out,link);
    return !ferror(out);
}
static bool emit_packet(FILE *out,const uint8_t *bytes,uint32_t caplen,uint32_t wire,
                        uint32_t sec,uint32_t nano){
    w32(out,sec);w32(out,nano);w32(out,caplen);w32(out,wire);
    if(caplen && fwrite(bytes,1,caplen,out)!=caplen)return false;
    return !ferror(out);
}
static bool process_block(State *s,FILE *out,uint8_t *b,uint32_t n,uint32_t typ,bool le){
    if(n<12 || u32(b+n-4,le)!=n)return false;
    if(typ==SHB){
        if(n<28u || u32(b+8,le)!=UINT32_C(0x1a2b3c4d) || u16(b+12,le)!=1u)return false;
        if(!parse_options(b,24,n-4,le,NULL))return false;
        s->have_section=true;s->le=le;s->iface_count=0;s->sections++;return true;
    }
    if(!s->have_section)return false;
    if(typ==IDB){
        if(n<20u || s->iface_count==MAX_INTERFACES)return false;
        Interface *p=&s->iface[s->iface_count];memset(p,0,sizeof *p);
        p->linktype=u16(b+8,le);p->units=UINT64_C(1000000);p->enabled=true;
        if(p->linktype!=1u && p->linktype!=101u && p->linktype!=113u && p->linktype!=276u)return false;
        uint32_t snaplen=u32(b+12,le);
        if(snaplen>MAX_FRAME)return false;
        if(s->linktype_known && p->linktype!=s->linktype)return false;
        s->linktype=p->linktype;s->linktype_known=true;
        if(!parse_options(b,16,n-4,le,p))return false;
        s->iface_count++;return true;
    }
    if(typ==EPB){
        if(n<32u)return false;
        uint32_t id=u32(b+8,le),caplen=u32(b+20,le),wire=u32(b+24,le);
        if(id>=s->iface_count || !wire || caplen>wire || caplen>MAX_FRAME)return false;
        uint32_t padded=(caplen+3u)&~3u;
        if(padded>n-32u)return false;
        Interface *iface=&s->iface[id];
        if(!parse_options(b,28u+padded,n-4,le,NULL))return false;
        if(s->header_emitted && iface->linktype!=s->linktype)return false;
        uint64_t ticks=((uint64_t)u32(b+12,le)<<32)|u32(b+16,le);
        uint64_t sec=ticks/iface->units,frac=ticks%iface->units;
        if(sec>UINT32_MAX)return false;
        if(iface->second_offset<0){
            uint64_t abs=(uint64_t)(-iface->second_offset);
            if(sec<abs)return false;
            sec-=abs;
        }else{
            if((uint64_t)iface->second_offset>UINT32_MAX-sec)return false;
            sec+=(uint64_t)iface->second_offset;
        }
        uint32_t nano=(uint32_t)((frac*UINT64_C(1000000000))/iface->units);
        if(!s->header_emitted){
            if(!emit_header(out,iface->linktype))return false;
            s->header_emitted=true;s->linktype=iface->linktype;
        }
        if(!emit_packet(out,b+28,caplen,wire,(uint32_t)sec,nano))return false;
        s->packets++;return true;
    }
    if(typ==SPB)return false; /* No timestamp — cannot assign faithful capture time. */
    s->unknown_blocks++;return true;
}
static bool convert(FILE *in,FILE *out,State *s){
    while(1){
        uint8_t first[12];size_t got=fread(first,1,8,in);
        if(!got)return !ferror(in) && s->header_emitted && s->packets>0;
        if(got!=8)return false;
        bool shb=first[0]==0x0a && first[1]==0x0d && first[2]==0x0d && first[3]==0x0a;
        bool le=s->le;
        if(shb){
            if(fread(first+8,1,4,in)!=4)return false;
            if(memcmp(first+8,"\x4d\x3c\x2b\x1a",4)==0)le=true;
            else if(memcmp(first+8,"\x1a\x2b\x3c\x4d",4)==0)le=false;
            else return false;
        }else if(!s->have_section)return false;
        uint32_t n=u32(first+4,le);
        if(n<12u||n>MAX_BLOCK || (n&3u))return false;
        uint8_t *b=malloc(n);
        if(!b)return false;
        memcpy(b,first,8);
        size_t used=8;
        if(shb){memcpy(b+8,first+8,4);used=12;}
        bool ok=fread(b+used,1,n-used,in)==n-used;
        if(ok)ok=process_block(s,out,b,n,shb?SHB:u32(b,le),le);
        free(b);
        if(!ok)return false;
    }
}
int main(int argc,char **argv){
    if(argc!=3){fprintf(stderr,"usage: %s source.pcapng output.pcap\n",argv[0]);return 2;}
    if(!strcmp(argv[1],argv[2])){fputs("input and output must differ\n",stderr);return 2;}
    FILE *in=fopen(argv[1],"rb");if(!in){perror("input");return 2;}
    /* Exclusive creation ensures converter cannot overwrite existing evidence. */
    int fd=open(argv[2],O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
    if(fd<0){perror("output");fclose(in);return 2;}
    FILE *out=fdopen(fd,"wb");if(!out){close(fd);fclose(in);unlink(argv[2]);return 2;}
    State s={0};bool ok=convert(in,out,&s);
    if(fflush(out)||fsync(fd))ok=false;
    if(fclose(out))ok=false;
    if(fclose(in))ok=false;
    if(!ok){unlink(argv[2]);fputs("PCAPNG_REJECT: unsupported, ambiguous, or corrupt capture\n",stderr);return 1;}
    fprintf(stderr,"PCAPNG_OK sections=%" PRIu64 " packets=%" PRIu64 " opaque_blocks=%" PRIu64 " linktype=%u\n",
            s.sections,s.packets,s.unknown_blocks,s.linktype);
    return 0;
}
