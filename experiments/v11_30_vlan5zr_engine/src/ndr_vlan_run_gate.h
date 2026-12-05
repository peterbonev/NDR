/* Post-join packet accounting gate. No packet hashing, allocation or I/O.
 * COMPLETE means the observed packet pipeline drained without known loss;
 * it does not establish capture completeness or forensic qualification. */
#ifndef HFX_NDR_VLAN_RUN_GATE_H
#define HFX_NDR_VLAN_RUN_GATE_H
#include <stdint.h>
enum {
    HFX_VG_CAPTURE=1u<<0, HFX_VG_CLOCK=1u<<1, HFX_VG_POOL=1u<<2,
    HFX_VG_KERNEL=1u<<3, HFX_VG_RETIRE=1u<<4, HFX_VG_L2=1u<<5,
    HFX_VG_IP=1u<<6, HFX_VG_COUNT=1u<<7, HFX_VG_BYTES=1u<<8,
    HFX_VG_TRACK_CHECK=1u<<9
};
typedef struct {
    uint64_t capture_errors,clock_failures,pool_drops,kernel_drops;
    uint64_t unrecycled,retire_errors,rejected_l2,rejected_ip;
    uint64_t accepted,immediate_packets,immediate_bytes;
    uint64_t packets[2],bytes[2],track_check[2];
} HfxVlanRunGate;
static inline unsigned hfx_vlan_run_failures(const HfxVlanRunGate *g){
    unsigned m=0;
    if(g->capture_errors)m|=HFX_VG_CAPTURE;
    if(g->clock_failures)m|=HFX_VG_CLOCK;
    if(g->pool_drops)m|=HFX_VG_POOL;
    if(g->kernel_drops)m|=HFX_VG_KERNEL;
    if(g->unrecycled||g->retire_errors)m|=HFX_VG_RETIRE;
    if(g->rejected_l2)m|=HFX_VG_L2;
    if(g->rejected_ip)m|=HFX_VG_IP;
    if(g->immediate_packets!=g->accepted||g->packets[0]!=g->accepted||g->packets[1]!=g->accepted)m|=HFX_VG_COUNT;
    if(g->bytes[0]!=g->immediate_bytes||g->bytes[1]!=g->immediate_bytes)m|=HFX_VG_BYTES;
    if(g->track_check[0]!=g->track_check[1])m|=HFX_VG_TRACK_CHECK;
    return m;
}
#endif
