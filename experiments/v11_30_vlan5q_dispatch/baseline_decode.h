static bool decode_vlan_core(const uint8_t *f,size_t n,unsigned dlt,PacketRecord *p,const HfxVlanRx *rx){
    if(rx&&!rx->valid){p->vlan_status=HFX_VLAN_AUX_UNKNOWN;return false;}
    HfxVlanView l2=hfx_vlan_parse(f,n,dlt,rx?&rx->tag:NULL);
    p->vlan=l2.stack;p->vlan_domain=l2.domain;p->vlan_status=l2.status;
    if(l2.status!=HFX_VLAN_OK)return false;
    size_t off=l2.l3;
    if((l2.type==0x0800u&&(f[off]>>4)!=4)||(l2.type==0x86ddu&&(f[off]>>4)!=6))return false;
    const uint8_t *ip=f+off;size_t len=n-off,pos=0;uint8_t proto;
    if((ip[0]>>4)==4){
        if(len<20)return false;
        size_t ihl=(ip[0]&15u)*4u;if(ihl<20||ihl>len)return false;
        uint16_t total=be16(ip+2);
        if(total<ihl)return false;
        if(len>total)len=total;
        p->ip_version=4;proto=ip[9];memcpy(p->src,ip+12,4);memcpy(p->dst,ip+16,4);
        uint16_t frag=be16(ip+6);p->fragment=(frag&0x3fffu)!=0; if(frag&0x1fffu){p->protocol=proto;return true;}pos=ihl;
    }else if((ip[0]>>4)==6){
        if(len<40)return false;
        uint32_t total=40u+be16(ip+4);
        if(len>total)len=total;
        p->ip_version=6;proto=ip[6];pos=40;
        memcpy(p->src,ip+8,16);memcpy(p->dst,ip+24,16);
        for(int i=0;i<8;i++){
            if(proto!=0&&proto!=43&&proto!=60&&proto!=44&&proto!=51)break;
            if(pos+2>len)return false;
            uint8_t nxt=ip[pos];size_t elen;
            if(proto==44){elen=8;if(pos+8>len)return false;uint16_t frag=be16(ip+pos+2);p->fragment=true;if(frag&0xfff8u){p->protocol=nxt;return true;}}
            else if(proto==51)elen=((size_t)ip[pos+1]+2u)*4u;
            else elen=((size_t)ip[pos+1]+1u)*8u;
            if(elen<8||elen>len-pos)return false;
            pos+=elen;proto=nxt;
        }
    }else return false;
    p->protocol=proto;
    if(proto==6&&pos+20<=len){
        uint8_t hdr=(uint8_t)((ip[pos+12]>>4)*4u);if(hdr>=20&&pos+hdr<=len){p->tcp_flags=ip[pos+13];p->have_ports=1;}
    }else if(proto==17&&pos+8<=len)p->have_ports=1;
    if(p->have_ports){p->sport=be16(ip+pos);p->dport=be16(ip+pos+2);}
    return true;
}
/* Failed network decode must not publish a partial endpoint identity. Keep
 * the L2 observation and raw evidence intact, even on failure. */
static bool decode_vlan(const uint8_t *f,size_t n,unsigned dlt,PacketRecord *p,const HfxVlanRx *rx){
    bool ok=decode_vlan_core(f,n,dlt,p,rx);
    if(!ok){
        p->ip_version=p->protocol=p->have_ports=p->tcp_flags=p->fragment=0;
        p->sport=p->dport=0;
        memset(p->src,0,sizeof p->src);memset(p->dst,0,sizeof p->dst);
    }
    return ok;
}
static bool decode(const uint8_t *f,size_t n,unsigned dlt,PacketRecord *p){
    return decode_vlan(f,n,dlt,p,NULL);
}
