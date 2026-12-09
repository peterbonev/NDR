#ifndef HFX_NDR_IP_FRAG_H
#define HFX_NDR_IP_FRAG_H
#include "ndr_udp_checksum.h"
/* Included ONLY after hfx_l7_accept_tcp definition in ndr_tcp_http.h.
 * Bounded, read-only IPv4/IPv6 TCP and UDP IP-fragment reassembly using file offsets.
 * No packet replay, no kernel stack, no raw payload retention in sessions.
 */
typedef struct {
    uint8_t ipver,proto,src[16],dst[16];
    uint32_t datagram_id,offset,len;uint64_t source_id;
    uint64_t payload_fileoff;
    HfxVlanDomain domain;
    bool more,valid,fragmented,truncated;
} HfxIpFragmentPiece;
static HfxIpFragmentPiece hfx_ip_piece(int fd,uint64_t fileoff,uint32_t caplen,uint32_t dlt,uint64_t source,const HfxVlanDomain *domain){
    HfxIpFragmentPiece v={0};v.source_id=source;
    uint8_t b[512];size_t n=caplen<sizeof b?caplen:sizeof b;
    if(hfx_ref_pread(fd,b,n,(off_t)fileoff)!=(ssize_t)n){v.truncated=true;return v;}
    HfxVlanView l2=hfx_vlan_parse(b,n,dlt,NULL);
    if(l2.status!=HFX_VLAN_OK){v.truncated=l2.status==HFX_VLAN_SHORT;return v;}
    size_t off=l2.l3;v.domain=*domain;
    if((b[off]>>4)==4){
        if(off+20>n){v.truncated=true;return v;}
        size_t ihl=(size_t)(b[off]&15u)*4u;uint32_t iplen=hfx_u16(b+off+2);
        if(ihl<20||ihl>60||off+ihl>n||iplen<ihl){v.truncated=true;return v;}
        uint16_t frag=hfx_u16(b+off+6);
        v.fragmented=(frag&0x3fffu)!=0;v.more=(frag&0x2000u)!=0;
        v.offset=(uint32_t)(frag&0x1fffu)*8u;
        v.datagram_id=hfx_u16(b+off+4);v.proto=b[off+9];v.ipver=4;
        memcpy(v.src,b+off+12,4);memcpy(v.dst,b+off+16,4);
        if(off+iplen>caplen){v.truncated=true;return v;}
        v.len=iplen-(uint32_t)ihl;v.payload_fileoff=fileoff+off+ihl;
    }else if((b[off]>>4)==6){
        if(off+40>n){v.truncated=true;return v;}
        uint32_t iplen=hfx_u16(b+off+4);if(!iplen)return v;
        if(off+40u+iplen>caplen){v.truncated=true;return v;}
        size_t end=off+40u+iplen;uint8_t proto=b[off+6];size_t trans=off+40u;
        v.ipver=6;memcpy(v.src,b+off+8,16);memcpy(v.dst,b+off+24,16);
        for(int i=0;i<8;i++){
            if(proto==44){
                if(trans+8>end||trans+8>n){v.truncated=true;return v;}
                v.proto=b[trans];uint16_t x=hfx_u16(b+trans+2);
                v.fragmented=true;v.offset=(uint32_t)(x&0xfff8u);v.more=(x&1u)!=0;
                v.datagram_id=hfx_u32(b+trans+4);
                v.payload_fileoff=fileoff+trans+8;v.len=(uint32_t)(end-trans-8);
                break;
            }
            if(proto==17){v.proto=17;v.payload_fileoff=fileoff+trans;v.len=(uint32_t)(end-trans);break;}
            if(proto!=0&&proto!=43&&proto!=60&&proto!=51)return v;
            if(trans+2>end||trans+2>n){v.truncated=true;return v;}
            uint8_t next=b[trans];size_t hlen=proto==51?((size_t)b[trans+1]+2u)*4u:((size_t)b[trans+1]+1u)*8u;
            if(hlen<8||trans+hlen>end||trans+hlen>n){v.truncated=true;return v;}
            trans+=hlen;proto=next;
        }
    }else return v;
    if((!v.fragmented&&v.proto!=17)||(v.proto!=6&&v.proto!=17))return v;
    if(v.more && (v.len%8u))return v;
    if(v.len==0||v.offset>UINT32_C(65535)||v.len>UINT32_C(65535)-v.offset)return v;
    v.valid=true;return v;
}
static bool hfx_frag_equal(const HfxIpFragAsm *a,const HfxIpFragmentPiece *p){
    return a->used&&a->ipver==p->ipver&&a->proto==p->proto&&a->id==p->datagram_id&&
        a->capture_source==p->source_id&&hfx_vlan_equal(&a->domain,&p->domain)&&!memcmp(a->src,p->src,16)&&!memcmp(a->dst,p->dst,16);
}
static void hfx_frag_release(HfxIpFragAsm *a){
    for(unsigned j=0;j<a->ref_count;j++)hfx_ref_drop(a->refs[j].fd,a->refs[j].file_offset);
    a->ref_count=0;
}
static HfxIpFragAsm *hfx_frag_get(HfxL7Engine *e,const HfxIpFragmentPiece *p,uint64_t stamp){
    HfxIpFragAsm *unused=NULL,*old=NULL,*matched=NULL;
    for(unsigned i=0;i<HFX_IP_FRAG_ASMS;i++){
        HfxIpFragAsm *a=&hfx_l7_fragments(e)[i];
        if(hfx_frag_equal(a,p)){matched=a;break;}
        if(!a->used&&!unused)unused=a;
        if(a->used&&(!old||a->last_ns<old->last_ns))old=a;
    }
    if(matched){
        /* An identical key after the idle boundary starts a new assembly.
         * Never join expired bytes (or an expired poisoned key) to it. */
        if(stamp>=matched->last_ns && stamp-matched->last_ns>UINT64_C(30000000000)){
            if(!matched->poisoned)e->stats.frag_incomplete++;
            unused=matched;
        }else{if(stamp>matched->last_ns)matched->last_ns=stamp;return matched;}
    }
    if(!unused && old && stamp>=old->last_ns && stamp-old->last_ns>UINT64_C(30000000000)){
        if(!old->poisoned)e->stats.frag_incomplete++;
        unused=old;
    }
    if(!unused){e->stats.frag_overflows++;return NULL;}
    if(unused->used)hfx_frag_release(unused);
    memset(unused,0,sizeof *unused);unused->used=true;unused->ipver=p->ipver;unused->proto=p->proto;
    unused->capture_source=p->source_id;unused->domain=p->domain;unused->id=p->datagram_id;unused->last_ns=stamp;
    memcpy(unused->src,p->src,16);memcpy(unused->dst,p->dst,16);
    return unused;
}
static bool hfx_frag_read(const HfxIpFragAsm *a,uint32_t pos,uint32_t length,uint8_t *dst){
    uint32_t done=0;
    while(done<length){bool found=false;
        for(unsigned i=0;i<a->ref_count;i++){
            HfxIpFragmentRef r=a->refs[i];uint32_t at=pos+done;
            if(at<r.fragment_offset||at>=r.fragment_offset+r.length)continue;
            uint32_t skip=at-r.fragment_offset;
            uint32_t chunk=r.length-skip;if(chunk>length-done)chunk=length-done;
            if(hfx_ref_pread(r.fd,dst+done,chunk,(off_t)(r.file_offset+skip))!=(ssize_t)chunk)return false;
            done+=chunk;found=true;break;
        }
        if(!found)return false;
    }return true;
}
static void hfx_frag_emit_tcp(HfxL7Engine *e,HfxIpFragAsm *a,uint64_t stamp){
    uint8_t hdr[60];if(a->total<20u||!hfx_frag_read(a,0,20u,hdr)){e->stats.frag_unsupported++;return;}
    unsigned thl=(unsigned)(hdr[12]>>4)*4u;
    if(thl<20||thl>60||thl>a->total||!hfx_frag_read(a,0,thl,hdr)){
        e->stats.frag_unsupported++;return;
    }
    HfxTcpFrame base={0};base.ipver=a->ipver;base.domain=a->domain;memcpy(base.src,a->src,16);memcpy(base.dst,a->dst,16);
    base.sport=hfx_u16(hdr);base.dport=hfx_u16(hdr+2);base.seq=hfx_u32(hdr+4);base.ack=hfx_u32(hdr+8);
    base.flags=hdr[13];base.valid=true;
    e->stats.tcp_packets++;
    /* Preserve SYN ISN even if the TCP header and first data are in different
     * IP fragments. Delayed data pieces retain original file-offset refs. */
    if(base.flags&6u){HfxTcpFrame ctrl=base;ctrl.payload_len=0;
        hfx_l7_accept_tcp(e,ctrl,-1,stamp);
        if(base.flags&4u)return;
    }
    uint32_t total_payload=a->total-thl;
    if(!total_payload){hfx_l7_accept_tcp(e,base,-1,stamp);return;}
    uint32_t base_seq=base.seq+((base.flags&2u)?1u:0u);
    for(unsigned i=0;i<a->ref_count;i++){
        HfxIpFragmentRef r=a->refs[i];uint32_t begin=r.fragment_offset;
        uint32_t end=r.fragment_offset+r.length;
        if(end<=thl)continue;
        if(begin<thl)begin=thl;
        HfxTcpFrame piece=base;piece.fragmented=true; /* provenance requires fragment-aware catalog */
        piece.flags=(uint8_t)(base.flags&~(2u|1u|4u));
        piece.seq=base_seq+(begin-thl);piece.payload_offset=r.file_offset+(begin-r.fragment_offset);
        piece.payload_len=end-begin;
        hfx_l7_accept_tcp(e,piece,r.fd,stamp);
    }
    if(base.flags&1u){HfxTcpFrame fin=base;fin.payload_len=0;fin.flags=1;fin.seq=base_seq+total_payload;
        hfx_l7_accept_tcp(e,fin,-1,stamp);
    }
}
static bool hfx_frag_udp_read(const void *ctx,uint32_t off,uint32_t n,uint8_t *dst){
    return hfx_frag_read(ctx,off,n,dst);
}
static void hfx_dns_udp_emit(HfxL7Engine *e,const void *ctx,HfxUdpRead read,const HfxUdpDatagram *u,
        HfxUdpChecksum checksum,uint64_t source,uint8_t ver,const uint8_t src[16],const uint8_t dst[16],uint64_t stamp,const HfxVlanDomain *domain){
    if(u->sport!=53u&&u->dport!=53u)return;
    HfxDnsStats *s=&e->stats.dns;
    if(checksum!=HFX_UDP_CSUM_VALID){s->checksum_hold++;return;}
    if(u->payload_bytes>HFX_DNS_LIMIT){s->profile_hold++;return;}
    uint8_t b[HFX_DNS_LIMIT];HfxDnsMessage m;
    if(!read(ctx,8,u->payload_bytes,b)){s->reference_hold++;return;}
    HfxDnsParse r=hfx_dns_parse(b,u->payload_bytes,&m);
    if(r==HFX_DNS_MALFORMED){s->malformed++;return;}
    if(r!=HFX_DNS_OK){s->profile_hold++;return;}
    if(!hfx_l7_dns(e)){s->capacity_hold++;return;}
    hfx_dns_observe(hfx_l7_dns(e),s,&m,source,ver,src,dst,u->sport,u->dport,stamp,domain);
}
typedef struct {int fd;uint64_t off;uint32_t len;} HfxUdpDirectRef;
static bool hfx_udp_direct_read(const void *ctx,uint32_t off,uint32_t n,uint8_t *dst){
    const HfxUdpDirectRef *r=ctx;
    if(off>r->len||n>r->len-off)return false;
    return !n||hfx_ref_pread(r->fd,dst,n,(off_t)(r->off+off))==(ssize_t)n;
}
static void hfx_l7_udp_dns(HfxL7Engine *e,int fd,uint64_t off,uint32_t caplen,uint32_t dlt,
                           uint64_t stamp,uint64_t source,const HfxVlanDomain *domain){
    HfxIpFragmentPiece p=hfx_ip_piece(fd,off,caplen,dlt,source,domain);
    if(!p.valid||p.fragmented||p.proto!=17){e->stats.dns.profile_hold++;return;}
    HfxUdpDirectRef ref={.fd=fd,.off=p.payload_fileoff,.len=p.len};
    HfxUdpDatagram u;
    HfxUdpChecksum v=hfx_udp_checksum(&ref,hfx_udp_direct_read,p.ipver,p.src,p.dst,p.len,&u);
    if(v==HFX_UDP_CSUM_READ_HOLD){e->stats.dns.reference_hold++;return;}
    if(v==HFX_UDP_CSUM_STRUCTURE_HOLD){e->stats.dns.malformed++;return;}
    hfx_dns_udp_emit(e,&ref,hfx_udp_direct_read,&u,v,source,p.ipver,p.src,p.dst,stamp,&p.domain);
}
static void hfx_frag_emit_udp(HfxL7Engine *e,const HfxIpFragAsm *a){
    HfxUdpDatagram u;
    HfxUdpChecksum v=hfx_udp_checksum(a,hfx_frag_udp_read,a->ipver,a->src,a->dst,a->total,&u);
    if(v==HFX_UDP_CSUM_STRUCTURE_HOLD){e->stats.udp_frag_invalid++;return;}
    if(v==HFX_UDP_CSUM_READ_HOLD){e->stats.udp_frag_read_hold++;return;}
    e->stats.udp_frag_completed++;e->stats.udp_frag_payload_bytes+=u.payload_bytes;
    if(v==HFX_UDP_CSUM_VALID)e->stats.udp_frag_checksum_valid++;
    else if(v==HFX_UDP_CSUM_ABSENT)e->stats.udp_frag_checksum_absent++;
    else e->stats.udp_frag_checksum_bad++;
    hfx_dns_udp_emit(e,a,hfx_frag_udp_read,&u,v,a->capture_source,a->ipver,a->src,a->dst,a->last_ns,&a->domain);
}
static void hfx_frag_poison(HfxL7Engine *e,HfxIpFragAsm *a){
    a->poisoned=true;e->stats.frag_conflicts++;hfx_frag_release(a);
}
static void hfx_ip_frag_observe(HfxL7Engine *e,int fd,uint64_t fileoff,uint32_t caplen,uint32_t dlt,
                                 uint64_t stamp,uint64_t source,const HfxVlanDomain *domain){
    HfxIpFragmentPiece p=hfx_ip_piece(fd,fileoff,caplen,dlt,source,domain);
    if(!p.valid||!p.fragmented){if(p.truncated)e->stats.truncated++;else e->stats.frag_unsupported++;return;}
    HfxIpFragAsm *a=hfx_frag_get(e,&p,stamp);if(!a||a->poisoned)return;
    const uint32_t end=p.offset+p.len;
    if(!hfx_fragment_boundary(a->have_last,a->total,end,p.more)){
        hfx_frag_poison(e,a);return;
    }
    if(!p.more&&!a->have_last){
        /* All previous pieces claimed a continuation; none can reach this final boundary. */
        for(unsigned i=0;i<a->ref_count;i++)
            if(a->refs[i].fragment_offset+a->refs[i].length>=end){
                hfx_frag_poison(e,a);return;
            }
    }
    for(unsigned i=0;i<a->ref_count;i++){
        HfxIpFragmentRef r=a->refs[i];
        uint32_t lo=p.offset>r.fragment_offset?p.offset:r.fragment_offset;
        uint32_t hi=p.offset+p.len<r.fragment_offset+r.length?p.offset+p.len:r.fragment_offset+r.length;
        if(lo>=hi)continue;
        HfxSegmentRef old={.fd=r.fd,.offset=r.file_offset},now={.fd=fd,.offset=p.payload_fileoff};
        if(!hfx_compare_refs(old,now,lo-r.fragment_offset,lo-p.offset,hi-lo)){
            a->poisoned=true;e->stats.frag_conflicts++;hfx_frag_release(a);return;
        }
        if(r.fragment_offset==p.offset && r.length==p.len)return; /* identical retransmission */
        a->poisoned=true;e->stats.frag_conflicts++;hfx_frag_release(a);return; /* partial overlap HOLD */
    }
    if(a->ref_count==HFX_IP_FRAG_REFS){a->poisoned=true;e->stats.frag_overflows++;hfx_frag_release(a);return;}
    if(!hfx_ref_hold(fd,p.payload_fileoff)){a->poisoned=true;e->stats.frag_overflows++;hfx_frag_release(a);return;}
    HfxIpFragmentRef v={.file_offset=p.payload_fileoff,.fragment_offset=p.offset,.length=p.len,.fd=fd};
    unsigned n=a->ref_count++;
    while(n && a->refs[n-1].fragment_offset>v.fragment_offset){a->refs[n]=a->refs[n-1];n--;}
    a->refs[n]=v;
    if(!p.more){
        if(a->have_last && a->total!=p.offset+p.len){a->poisoned=true;e->stats.frag_conflicts++;hfx_frag_release(a);return;}
        a->total=p.offset+p.len;a->have_last=true;
    }
    if(!a->have_last||a->refs[0].fragment_offset!=0)return;
    uint32_t cursor=0;
    for(unsigned i=0;i<a->ref_count;i++){
        if(a->refs[i].fragment_offset!=cursor)return;
        cursor+=a->refs[i].length;
    }
    if(cursor!=a->total)return;
    if(a->proto==17)hfx_frag_emit_udp(e,a);
    else{hfx_frag_emit_tcp(e,a,stamp);e->stats.frag_completed++;}
    hfx_frag_release(a);a->used=false;
}
static void hfx_ip_frag_finish(HfxL7Engine *e){
    for(unsigned i=0;i<HFX_IP_FRAG_ASMS;i++)if(hfx_l7_fragments(e)[i].used){
        if(!hfx_l7_fragments(e)[i].poisoned)e->stats.frag_incomplete++;
    }
}
#endif
