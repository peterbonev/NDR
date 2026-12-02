#include "../src/ndr_vlan_evidence.h"
#include <assert.h>
#include <stdio.h>
int main(void){
    uint8_t f[64]={0},saved[64],b[80],bad[80];
    f[12]=0x81;f[14]=0xb0;f[15]=100;f[16]=8;f[18]=0x45;
    memcpy(saved,f,sizeof f);
    HfxVeInput in={.namespace_id=0x100020003ULL,.source=2,.interface_id=3,.section=1,.dlt=1,.captured=64,.wire=68,.aux=HFX_VE_TAG_KNOWN,.tpid=0x88a8,.tci=200};
    assert(hfx_ve_encode(b,&in,f,sizeof f));
    assert(b[5]==HFX_VLAN_OK&&b[6]==2&&b[54]==2&&b[60]==1&&b[65]==0);
    assert(hfx_ve_get(b+56,2)==0x88a8&&hfx_ve_get(b+63,2)==0xb064);
    assert(hfx_ve_verify(b,sizeof b,&in,f,sizeof f));
    for(size_t i=0;i<sizeof b;i++)for(unsigned bit=0;bit<8;bit++){
        memcpy(bad,b,sizeof b);bad[i]^=(uint8_t)(1u<<bit);
        assert(!hfx_ve_verify(bad,sizeof bad,&in,f,sizeof f));
    }
    for(size_t n=0;n<sizeof b;n++)assert(!hfx_ve_verify(b,n,&in,f,sizeof f));
    HfxVeInput changed=in;changed.source++;assert(!hfx_ve_verify(b,sizeof b,&changed,f,sizeof f));
    changed=in;changed.namespace_id++;assert(!hfx_ve_verify(b,sizeof b,&changed,f,sizeof f));
    changed=in;changed.tci++;assert(!hfx_ve_verify(b,sizeof b,&changed,f,sizeof f));
    f[15]++;assert(!hfx_ve_verify(b,sizeof b,&in,f,sizeof f));f[15]--;
    for(size_t n=0;n<sizeof f;n++){
        assert(hfx_ve_encode(b,&in,f,n));assert(hfx_ve_verify(b,sizeof b,&in,f,n));
        assert(hfx_ve_get(b+40,4)==n);
    }
    in.aux=HFX_VE_TAG_UNKNOWN;in.tpid=0;in.tci=0;
    assert(hfx_ve_encode(b,&in,f,sizeof f)&&b[5]==HFX_VLAN_AUX_UNKNOWN&&b[6]==1);
    in.aux=HFX_VE_AUX_INVALID;assert(hfx_ve_encode(b,&in,f,sizeof f)&&b[5]==HFX_VLAN_AUX_UNKNOWN&&b[6]==0);
    in.aux=HFX_VE_OFFLINE;assert(hfx_ve_encode(b,&in,f,sizeof f)&&b[5]==HFX_VLAN_OK&&b[6]==1);
    in.aux=HFX_VE_UNTAGGED;assert(hfx_ve_encode(b,&in,f,sizeof f)&&b[7]==HFX_VE_UNTAGGED);
    in.aux=HFX_VE_TAG_KNOWN;in.tpid=0x8100;in.tci=4095;
    assert(hfx_ve_encode(b,&in,f,sizeof f)&&b[5]==HFX_VLAN_RESERVED&&b[54]==0);
    in.tci=0;assert(hfx_ve_encode(b,&in,f,sizeof f)&&b[5]==HFX_VLAN_OK&&b[6]==2);
    in.tpid=0x1234;assert(hfx_ve_encode(b,&in,f,sizeof f)&&b[5]==HFX_VLAN_AUX_UNKNOWN);
    in.aux=HFX_VE_OFFLINE;assert(!hfx_ve_encode(b,&in,f,sizeof f));
    assert(memcmp(f,saved,sizeof f)==0);
    puts("PASS VLAN evidence extension: 640 bit mutations, 80 length rejects, 64 frame prefixes, auxiliary states, provenance and immutable bytes");
    return 0;
}
