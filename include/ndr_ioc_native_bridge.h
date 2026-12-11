#ifndef NDR_IOC_NATIVE_BRIDGE_H
#define NDR_IOC_NATIVE_BRIDGE_H
/* Include AFTER native PacketRecord and HfxDnsMessage declarations.
 * Interface inspected from NDR v11.30-vlan.5zc-offline-candidate,
 * experiments/v11_30_vlan5zs_engine/src. No private engine state is mutated.
 * Call only after strict decoder and (where required) checksum admission.
 * Caller owns native record lease and stable capture namespace. */
#include "ndr_ioc.h"
#include <string.h>
typedef enum {NI_NATIVE_READY,NI_NATIVE_SKIP,NI_NATIVE_HOLD} ni_native_status;
static inline ni_native_status ni_from_native_packet(const PacketRecord *p,uint64_t capture_id,int offline,ni_packet *out){
 if(!out)return NI_NATIVE_HOLD;
 *out=(ni_packet){0};
 if(!p||!capture_id||!p->sequence)return NI_NATIVE_HOLD;
 out->ref=(ni_ref){capture_id,p->sequence,0,p->source_section,p->source_interface};
 /* Offset is retained only for an immutable offline file reference. A live
  * recyclable pool offset is not a permanent evidence locator. */
 if(offline){if(!p->frame_ref_valid||p->frame_mem_ref)return NI_NATIVE_HOLD;out->ref.frame_offset=p->frame_offset;}
 if(p->vlan_status==HFX_VLAN_NON_IP)return NI_NATIVE_SKIP;
 if(p->vlan_status!=HFX_VLAN_OK)return NI_NATIVE_HOLD;
 if(p->ip_version!=4&&p->ip_version!=6)return NI_NATIVE_HOLD;
 uint64_t stamp=offline?p->original_capture_ns:p->receive_realtime_ns;
 out->utc_sec=stamp/UINT64_C(1000000000);if(!out->utc_sec)return NI_NATIVE_HOLD;
 out->ip_version=p->ip_version;out->protocol=p->protocol;out->have_ports=p->have_ports;out->fragment=p->fragment;out->sport=p->sport;out->dport=p->dport;
 size_t len=p->ip_version==4?4u:16u;memcpy(out->src,p->src,len);memcpy(out->dst,p->dst,len);
 return NI_NATIVE_READY;
}
static inline int ni_from_native_dns(const HfxDnsMessage *m,uint8_t out[253],unsigned *n){
 if(!m||m->truncated||m->qclass!=1){if(n)*n=0;return 0;}
 return ni_dns_key(m->name,m->name_len,out,n);
}
#endif
