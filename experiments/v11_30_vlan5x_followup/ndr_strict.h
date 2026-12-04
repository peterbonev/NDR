#ifndef NDR_STRICT_H
#define NDR_STRICT_H
#include "ndr_vlan.h"
#include "ndr_wire.h"
#include <string.h>
#include "packet_record.h"
#include "direct_l2.h"
/* All lengths in the same captured link-layer coordinate system. No aux
 * length correction is guessed. Prefix flag permits n<cap; cap<=wire.
 * Structural validation only: no checksum/authentication verification. */
typedef enum { NX_OK, NX_PREFIX, NX_SNAPLEN, NX_MALFORMED, NX_LIMIT,
               NX_FRAGMENT, NX_OPAQUE, NX_NON_IP, NX_L2, NX_INPUT } NxStatus;
typedef enum { NX_NONE, NX_HEADERS, NX_SESSION, NX_REASSEMBLY } NxRoute;
typedef struct { NxStatus status, extent; NxRoute route; size_t l3,l4,end; } NxResult;
static inline void nx_clear(PacketRecord *p){
    p->ip_version=p->protocol=p->have_ports=p->tcp_flags=p->fragment=0;
    p->sport=p->dport=0;memset(p->src,0,sizeof p->src);memset(p->dst,0,sizeof p->dst);
}
static inline NxStatus nx_need(size_t off,size_t need,size_t end,size_t n,size_t cap){
    if(off>end||need>end-off)return NX_MALFORMED;
    if(off>cap||need>cap-off)return NX_SNAPLEN;
    if(off>n||need>n-off)return NX_PREFIX;
    return NX_OK;
}
static inline bool nx_ext(uint8_t p){return p==0||p==43||p==44||p==51||p==60;}
/* Endpoint identity is committed only on complete TCP/UDP header validation.
 * Fragment and opaque routes never carry normal session keys. */
static inline NxResult nx_decode(const uint8_t *f,size_t n,size_t cap,size_t wire,
                                 unsigned dlt,bool prefix,const HfxVlanAux *aux,
                                 bool aux_valid,PacketRecord *p){
    NxResult r={NX_INPUT,NX_OK,NX_NONE,0,0,0};
    if(!p)return r;
    nx_clear(p);p->vlan=(HfxVlanStack){0};p->vlan_domain=(HfxVlanDomain){0};p->vlan_status=HFX_VLAN_SHORT;
    if((!f&&n)||n>cap||cap>wire||!wire||(!prefix&&n!=cap))return r;
    if(!aux_valid){p->vlan_status=HFX_VLAN_AUX_UNKNOWN;r.status=NX_L2;return r;}
    uint16_t type=0;size_t off=0;
    p->vlan_status=direct_l2(f,n,dlt,aux,p,&off,&type);r.l3=off;
    if(p->vlan_status!=HFX_VLAN_OK){
        if(p->vlan_status==HFX_VLAN_SHORT){
            size_t need=off?(hfx_vlan_tpid(type)?sizeof(NdrVlan):type==0x0800u?sizeof(NdrIp4):sizeof(NdrIp6)):
                dlt==1?sizeof(NdrEth):dlt==113?sizeof(NdrSll):dlt==276?sizeof(NdrSll2):1u;
            r.status=nx_need(off,need,wire,n,cap);
            if(r.status==NX_OK)r.status=NX_MALFORMED;
        }else r.status=p->vlan_status==HFX_VLAN_NON_IP?NX_NON_IP:NX_L2;
        return r;
    }
    const uint8_t *ip=f+off;size_t pos=0,end=wire;uint8_t proto=0,ver=0;
    bool first=false,fragment=false;const uint8_t *src=NULL,*dst=NULL;
#define NX_NEED(O,S,E) do {r.status=nx_need((O),(S),(E),n,cap);if(r.status!=NX_OK)return r;}while(0)
    if(type==0x0800u){
        NX_NEED(off,sizeof(NdrIp4),wire);
        uint8_t vi=NDR_WIRE_U8(ip,NdrIp4,version_ihl);size_t ihl=(vi&15u)*4u;
        size_t total=NDR_WIRE_U16(ip,NdrIp4,total);
        if((vi>>4)!=4||ihl<sizeof(NdrIp4)||total<ihl||total>wire-off){r.status=NX_MALFORMED;return r;}
        end=off+total;NX_NEED(off,ihl,end);pos=off+ihl;ver=4;
        proto=NDR_WIRE_U8(ip,NdrIp4,protocol);src=NDR_WIRE_FIELD(ip,NdrIp4,src);dst=NDR_WIRE_FIELD(ip,NdrIp4,dst);
        uint16_t frag=NDR_WIRE_U16(ip,NdrIp4,fragment);size_t payload=total-ihl;
        first=(frag&0x2000u)!=0;fragment=first||(frag&0x1fffu)!=0;
        if((frag&0x8000u)||((frag&0x4000u)&&fragment)||
           (first&&(!payload||payload%8u))||(fragment&&!payload)||
           (size_t)(frag&0x1fffu)*8u+payload>65535u-ihl){r.status=NX_MALFORMED;return r;}
        if(frag&0x1fffu)goto frag_hold;
        for(unsigned i=0;proto==51;i++){
            if(i==8){r.status=NX_LIMIT;return r;}
            if(first&&end-pos<sizeof(NdrIp6Ext))goto frag_hold;
            NX_NEED(pos,sizeof(NdrIp6Ext),end);
            const uint8_t *ah=f+pos;size_t len=((size_t)NDR_WIRE_U8(ah,NdrAh,length)+2u)*4u;
            if(len<sizeof(NdrAh)){r.status=NX_MALFORMED;return r;}
            if(first&&len>end-pos)goto frag_hold;
            NX_NEED(pos,len,end);
            if(ah[2]||ah[3]){r.status=NX_LIMIT;return r;}
            proto=NDR_WIRE_U8(ah,NdrAh,next);pos+=len;
        }
    }else if(type==0x86ddu){
        NX_NEED(off,sizeof(NdrIp6),wire);
        if(NDR_WIRE_U8(ip,NdrIp6,version_flow)>>4!=6){r.status=NX_MALFORMED;return r;}
        size_t payload=NDR_WIRE_U16(ip,NdrIp6,payload);pos=off+sizeof(NdrIp6);ver=6;
        proto=NDR_WIRE_U8(ip,NdrIp6,next);src=NDR_WIRE_FIELD(ip,NdrIp6,src);dst=NDR_WIRE_FIELD(ip,NdrIp6,dst);
        if(!payload&&proto==0){r.status=NX_LIMIT;return r;} /* jumbo option unsupported */
        if(payload>wire-pos){r.status=NX_MALFORMED;return r;}
        end=pos+payload;
        for(unsigned i=0;nx_ext(proto);i++){
            if(i==8){r.status=NX_LIMIT;return r;}
            if(proto==0&&i!=0){r.status=NX_MALFORMED;return r;}
            NX_NEED(pos,sizeof(NdrIp6Ext),end);
            const uint8_t *ext=f+pos;uint8_t next=NDR_WIRE_U8(ext,NdrIp6Ext,next);
            size_t len;
            if(proto==44){
                len=sizeof(NdrIp6Frag);NX_NEED(pos,len,end);
                uint16_t bits=NDR_WIRE_U16(ext,NdrIp6Frag,fragment);size_t rest=end-pos-len;
                if(NDR_WIRE_U8(ext,NdrIp6Frag,reserved)||(bits&6u)){r.status=NX_LIMIT;return r;}
                if(fragment||((bits&1u)&&(!rest||rest%8u))||((bits&0xfff9u)&&!rest)||
                   (size_t)(bits&0xfff8u)+rest+(pos-off-sizeof(NdrIp6))>65535u){r.status=NX_MALFORMED;return r;}
                fragment=true;first=(bits&1u)!=0;
                if(bits&0xfff8u){pos+=len;goto frag_hold;}
            }else if(proto==51){
                len=((size_t)NDR_WIRE_U8(ext,NdrIp6Ext,length)+2u)*4u;
                if(len<sizeof(NdrAh)||len%8u){r.status=NX_MALFORMED;return r;}
            }else len=((size_t)NDR_WIRE_U8(ext,NdrIp6Ext,length)+1u)*8u;
            NX_NEED(pos,len,end);
            if(proto==51&&(ext[2]||ext[3])){r.status=NX_LIMIT;return r;}
            pos+=len;proto=next;
        }
    }else{r.status=NX_L2;return r;}
    r.l4=pos;r.end=end;
    /* IPv4 first fragments can split a transport header. IPv6 first
     * fragments must contain it; this component conservatively holds all
     * fragments for an independently qualified reassembly path. */
    if(fragment&&ver==4&&proto==6&&end-pos<sizeof(NdrTcp))goto frag_hold;
    if(proto==6){
        NX_NEED(pos,sizeof(NdrTcp),end);const uint8_t *tcp=f+pos;
        size_t h=(size_t)(NDR_WIRE_U8(tcp,NdrTcp,offset)>>4)*4u;
        if(h<sizeof(NdrTcp)){r.status=NX_MALFORMED;return r;}
        if(fragment&&ver==4&&h>end-pos)goto frag_hold;
        NX_NEED(pos,h,end);
        if(fragment)goto frag_hold;
        p->tcp_flags=NDR_WIRE_U8(tcp,NdrTcp,flags);
        p->sport=NDR_WIRE_U16(tcp,NdrTcp,src);p->dport=NDR_WIRE_U16(tcp,NdrTcp,dst);
    }else if(proto==17){
        if(fragment&&ver==4&&end-pos<sizeof(NdrUdp))goto frag_hold;
        NX_NEED(pos,sizeof(NdrUdp),end);const uint8_t *udp=f+pos;
        size_t len=NDR_WIRE_U16(udp,NdrUdp,length);
        if(len<sizeof(NdrUdp)||(!first&&len>end-pos)){r.status=NX_MALFORMED;return r;}
        if(fragment)goto frag_hold;
        /* Extra bytes inside IP beyond UDP length are not admitted by this
         * conservative profile; do not call them universally malformed. */
        if(len!=end-pos){r.status=NX_LIMIT;return r;}
        p->sport=NDR_WIRE_U16(udp,NdrUdp,src);p->dport=NDR_WIRE_U16(udp,NdrUdp,dst);
    }else{
        /* IPv6 offset-zero fragments require the recognized ICMP prefix.
         * IPv4 fragments may split the upper-layer header. */
        if(fragment&&ver==4)goto frag_hold;
        if(proto==1||proto==58){NX_NEED(pos,sizeof(NdrIcmp),end);}
        if(fragment)goto frag_hold;
        r.status=NX_OPAQUE;return r; /* no transport session identity */
    }
    p->ip_version=ver;p->protocol=proto;p->have_ports=1;
    memcpy(p->src,src,ver==4?4u:16u);memcpy(p->dst,dst,ver==4?4u:16u);
    r.status=NX_OK;r.extent=nx_need(off,end-off,end,n,cap);
    r.route=r.extent==NX_OK?NX_SESSION:NX_HEADERS;return r;
frag_hold:
    r.status=NX_FRAGMENT;r.route=NX_REASSEMBLY;r.l4=0;r.end=end;
    r.extent=nx_need(off,end-off,end,n,cap);return r;
#undef NX_NEED
}
#endif
