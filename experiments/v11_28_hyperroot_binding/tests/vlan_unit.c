#include "../src/ndr_vlan.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static void be(uint8_t *b,uint16_t v){b[0]=(uint8_t)(v>>8);b[1]=(uint8_t)v;}
static size_t frame(uint8_t *b,unsigned dlt,unsigned count,const uint16_t *tp,const uint16_t *tci,uint16_t inner){
    size_t off=dlt==1?14:dlt==113?16:20,at=dlt==1?12:dlt==113?14:0;
    memset(b,0,128);be(b+at,count?tp[0]:inner);
    for(unsigned i=0;i<count;i++){be(b+off,tci[i]);be(b+off+2,i+1<count?tp[i+1]:inner);off+=4;}
    b[off]=inner==0x86dd?0x60:0x45;return off+40;
}
int main(void){
    uint8_t b[128],copy[128];const unsigned dlts[]={1,113,276};uint16_t tp[5]={0x88a8,0x8100,0x9100,0x8100,0x8100},tci[5]={100,200,300,400,500};
    unsigned cases=0;
    for(unsigned d=0;d<3;d++)for(unsigned depth=0;depth<=4;depth++)for(unsigned ver=0;ver<2;ver++){
        size_t n=frame(b,dlts[d],depth,tp,tci,ver?0x86dd:0x0800);memcpy(copy,b,sizeof b);
        HfxVlanView v=hfx_vlan_parse(b,n,dlts[d],NULL);assert(v.status==HFX_VLAN_OK&&v.stack.count==depth&&v.domain.count==depth&&v.l3==n-40);
        for(unsigned i=0;i<depth;i++)assert(v.stack.tag[i].tpid==tp[i]&&v.stack.tag[i].tci==tci[i]&&!v.stack.tag[i].auxiliary&&v.domain.vid[i]==tci[i]);
        for(size_t cut=0;cut<=v.l3;cut++)assert(hfx_vlan_parse(b,cut,dlts[d],NULL).status!=HFX_VLAN_OK);
        assert(!memcmp(b,copy,128));cases++;
    }
    printf("PASS %u Ethernet/SLL/SLL2 depth/IP variants and all L2 truncation boundaries\n",cases);
    for(unsigned id=0;id<4096;id++){
        uint16_t tc=(uint16_t)id;size_t n=frame(b,1,1,tp,&tc,0x0800);HfxVlanView a=hfx_vlan_parse(b,n,1,NULL);
        if(id==4095){assert(a.status==HFX_VLAN_RESERVED&&a.stack.tag[0].tci==4095);continue;}
        assert(a.status==HFX_VLAN_OK&&a.domain.vid[0]==id);
        for(unsigned p=0;p<8;p++)for(unsigned de=0;de<2;de++){
            tc=(uint16_t)(id|(p<<13)|(de<<12));n=frame(b,1,1,tp,&tc,0x0800);HfxVlanView x=hfx_vlan_parse(b,n,1,NULL);
            assert(x.status==HFX_VLAN_OK&&hfx_vlan_equal(&x.domain,&a.domain)&&hfx_vlan_pcp(x.stack.tag[0].tci)==p&&hfx_vlan_dei(x.stack.tag[0].tci)==de);
            assert(hfx_vlan_mix(123,&x.domain)==hfx_vlan_mix(123,&a.domain));
        }
    }
    puts("PASS all 4096 VID values; 65520 valid VID/PCP/DEI combinations; reserved VID rejected");
    size_t n=frame(b,1,2,tp,tci,0x0800);HfxVlanView a=hfx_vlan_parse(b,n,1,NULL);uint16_t swapped[2]={200,100};n=frame(b,1,2,tp,swapped,0x0800);HfxVlanView x=hfx_vlan_parse(b,n,1,NULL);assert(!hfx_vlan_equal(&a.domain,&x.domain));
    n=frame(b,1,5,tp,tci,0x0800);assert(hfx_vlan_parse(b,n,1,NULL).status==HFX_VLAN_DEPTH);
    n=frame(b,1,1,tp+1,tci+1,0x0800);memcpy(copy,b,128);HfxVlanAux aux={true,true,tp[0],tci[0]};x=hfx_vlan_parse(b,n,1,&aux);
    assert(x.status==HFX_VLAN_OK&&hfx_vlan_equal(&a.domain,&x.domain)&&x.stack.tag[0].auxiliary&&!x.stack.tag[1].auxiliary&&x.l3==18&&!memcmp(b,copy,128));
    aux.tpid_known=false;assert(hfx_vlan_parse(b,n,1,&aux).status==HFX_VLAN_AUX_UNKNOWN);
    aux.tpid_known=true;n=frame(b,1,4,tp,tci,0x0800);assert(hfx_vlan_parse(b,n,1,&aux).status==HFX_VLAN_DEPTH);
    n=frame(b,1,1,tp,tci,0x0806);assert(hfx_vlan_parse(b,n,1,NULL).status==HFX_VLAN_NON_IP);
    uint16_t zero=0;n=frame(b,1,1,tp,&zero,0x0800);a=hfx_vlan_parse(b,n,1,NULL);n=frame(b,1,0,tp,tci,0x0800);x=hfx_vlan_parse(b,n,1,NULL);assert(!hfx_vlan_equal(&a.domain,&x.domain)&&hfx_vlan_mix(123,&x.domain)==123);
    b[0]=0x60;assert(hfx_vlan_parse(b,40,101,NULL).status==HFX_VLAN_OK&&hfx_vlan_parse(b,40,101,&aux).status==HFX_VLAN_AUX_UNKNOWN);assert(hfx_vlan_parse(b,40,999,NULL).status==HFX_VLAN_DLT);
    puts("PASS QinQ order, >4 depth rejection, offload outer-tag equivalence, unknown TPID HOLD, VID0 distinct, non-IP and raw-IP handling; no byte changes");
    HfxVlanDomain d1={0},d2={0};d1.namespace_id=hfx_vlan_namespace(false,false,0,0,1);d2.namespace_id=hfx_vlan_namespace(false,false,1,0,1);
    assert(d1.namespace_id&&d2.namespace_id&&!hfx_vlan_equal(&d1,&d2));
    d2.namespace_id=hfx_vlan_namespace(false,false,0,1,1);assert(!hfx_vlan_equal(&d1,&d2));
    d2.namespace_id=hfx_vlan_namespace(false,false,0,0,UINT32_MAX);assert(!hfx_vlan_equal(&d1,&d2));
    d1.namespace_id=hfx_vlan_namespace(false,true,0,0,0);d2.namespace_id=hfx_vlan_namespace(false,true,1,0,0);assert(hfx_vlan_equal(&d1,&d2)&&!d1.namespace_id);
    assert(!hfx_vlan_namespace(true,false,7,63,UINT32_MAX));puts("PASS independent capture/section/interface namespace isolation; shared realm and live workers intentionally share namespace");return 0;
}
