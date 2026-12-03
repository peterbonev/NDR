/* Include after PacketRecord and HfxVlanRx; the existing failure wrapper remains. */
static bool decode_vlan_core(const uint8_t *f,size_t n,unsigned dlt,PacketRecord *p,const HfxVlanRx *rx){
    if(rx&&!rx->valid){p->vlan_status=HFX_VLAN_AUX_UNKNOWN;return false;}
    HfxVlanView l2=hfx_vlan_parse(f,n,dlt,rx?&rx->tag:NULL);
    p->vlan=l2.stack;p->vlan_domain=l2.domain;p->vlan_status=l2.status;
    if(l2.status!=HFX_VLAN_OK)return false;
    const uint8_t *ip=f+l2.l3;size_t len=n-l2.l3,pos;uint8_t proto;
    if(l2.type==0x0800u){
        if(len<sizeof(NdrIp4))return false;
        uint8_t vi=NDR_WIRE_U8(ip,NdrIp4,version_ihl);
        if((vi>>4)!=4)return false;
        size_t ihl=(vi&15u)*4u;if(ihl<sizeof(NdrIp4)||ihl>len)return false;
        uint16_t total=NDR_WIRE_U16(ip,NdrIp4,total);
        if(total<ihl)return false;
        if(len>total)len=total;
        p->ip_version=4;proto=NDR_WIRE_U8(ip,NdrIp4,protocol);
        memcpy(p->src,NDR_WIRE_FIELD(ip,NdrIp4,src),sizeof(((NdrIp4 *)0)->src));
        memcpy(p->dst,NDR_WIRE_FIELD(ip,NdrIp4,dst),sizeof(((NdrIp4 *)0)->dst));
        uint16_t frag=NDR_WIRE_U16(ip,NdrIp4,fragment);p->fragment=(frag&0x3fffu)!=0;
        if(frag&0x1fffu){p->protocol=proto;return true;}pos=ihl;
    }else if(l2.type==0x86ddu){
        if(len<sizeof(NdrIp6)||NDR_WIRE_U8(ip,NdrIp6,version_flow)>>4!=6)return false;
        size_t total=sizeof(NdrIp6)+NDR_WIRE_U16(ip,NdrIp6,payload);
        if(len>total)len=total;
        p->ip_version=6;proto=NDR_WIRE_U8(ip,NdrIp6,next);pos=sizeof(NdrIp6);
        memcpy(p->src,NDR_WIRE_FIELD(ip,NdrIp6,src),sizeof(((NdrIp6 *)0)->src));
        memcpy(p->dst,NDR_WIRE_FIELD(ip,NdrIp6,dst),sizeof(((NdrIp6 *)0)->dst));
        for(unsigned i=0;i<8;i++){
            if(proto!=0&&proto!=43&&proto!=60&&proto!=44&&proto!=51)break;
            const uint8_t *ext=NDR_WIRE_AT(ip,len,pos,NdrIp6Ext);if(!ext)return false;
            uint8_t nxt=NDR_WIRE_U8(ext,NdrIp6Ext,next);size_t elen;
            if(proto==44){
                elen=sizeof(NdrIp6Frag);if(elen>len-pos)return false;
                uint16_t frag=NDR_WIRE_U16(ext,NdrIp6Frag,fragment);p->fragment=true;
                if(frag&0xfff8u){p->protocol=nxt;return true;}
            }else if(proto==51)elen=((size_t)NDR_WIRE_U8(ext,NdrIp6Ext,length)+2u)*4u;
            else elen=((size_t)NDR_WIRE_U8(ext,NdrIp6Ext,length)+1u)*8u;
            if(elen<sizeof(NdrIp6Frag)||elen>len-pos)return false;
            pos+=elen;proto=nxt;
        }
    }else return false;
    p->protocol=proto;
    if(proto==6){
        const uint8_t *tcp=NDR_WIRE_AT(ip,len,pos,NdrTcp);
        if(tcp){
            size_t hdr=(size_t)(NDR_WIRE_U8(tcp,NdrTcp,offset)>>4)*4u;
            if(hdr>=sizeof(NdrTcp)&&hdr<=len-pos){
                p->tcp_flags=NDR_WIRE_U8(tcp,NdrTcp,flags);p->have_ports=1;
                p->sport=NDR_WIRE_U16(tcp,NdrTcp,src);p->dport=NDR_WIRE_U16(tcp,NdrTcp,dst);
            }
        }
    }else if(proto==17){
        const uint8_t *udp=NDR_WIRE_AT(ip,len,pos,NdrUdp);
        if(udp){p->have_ports=1;p->sport=NDR_WIRE_U16(udp,NdrUdp,src);p->dport=NDR_WIRE_U16(udp,NdrUdp,dst);}
    }
    return true;
}
