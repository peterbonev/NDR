#include "../src/ndr_vlan_run_gate.h"
#include <assert.h>
#include <stdio.h>
int main(void){
    const HfxVlanRunGate good={.accepted=12,.immediate_packets=12,.immediate_bytes=1024,
        .packets={12,12},.bytes={1024,1024},.track_check={0x1234,0x1234}};
    for(unsigned m=0;m<1024;m++){
        HfxVlanRunGate g=good;
        if(m&HFX_VG_CAPTURE)g.capture_errors=1;
        if(m&HFX_VG_CLOCK)g.clock_failures=1;
        if(m&HFX_VG_POOL)g.pool_drops=1;
        if(m&HFX_VG_KERNEL)g.kernel_drops=1;
        if(m&HFX_VG_RETIRE)g.unrecycled=1;
        if(m&HFX_VG_L2)g.rejected_l2=1;
        if(m&HFX_VG_IP)g.rejected_ip=1;
        if(m&HFX_VG_COUNT)g.packets[1]--;
        if(m&HFX_VG_BYTES)g.bytes[1]--;
        if(m&HFX_VG_TRACK_CHECK)g.track_check[1]^=1;
        assert(hfx_vlan_run_failures(&g)==m);
    }
    HfxVlanRunGate g=good;g.retire_errors=UINT64_MAX;assert(hfx_vlan_run_failures(&g)==HFX_VG_RETIRE);
    g=good;g.immediate_packets--;assert(hfx_vlan_run_failures(&g)==HFX_VG_COUNT);
    g=good;g.packets[0]--;assert(hfx_vlan_run_failures(&g)==HFX_VG_COUNT);
    g=good;g.packets[0]--;g.packets[1]--;assert(hfx_vlan_run_failures(&g)==HFX_VG_COUNT);
    g=good;g.bytes[0]--;assert(hfx_vlan_run_failures(&g)==HFX_VG_BYTES);
    g=good;g.bytes[0]--;g.bytes[1]--;assert(hfx_vlan_run_failures(&g)==HFX_VG_BYTES);
    g=good;g.immediate_bytes--;assert(hfx_vlan_run_failures(&g)==HFX_VG_BYTES);
    g=(HfxVlanRunGate){0};assert(hfx_vlan_run_failures(&g)==0);
    g=good;g.accepted=g.immediate_packets=g.packets[0]=g.packets[1]=UINT64_MAX;
    g.immediate_bytes=g.bytes[0]=g.bytes[1]=UINT64_MAX;assert(hfx_vlan_run_failures(&g)==0);
    puts("PASS 1024 fault masks, 9 boundary/accounting cases");
    return 0;
}
