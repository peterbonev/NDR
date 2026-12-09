#include <stdint.h>
#include <stdbool.h>
#include <assert.h>
#include <stdio.h>
/* Minimal interface fixture based on inspected native declarations. Not a
 * replacement for building against the actual native engine. */
typedef enum {HFX_VLAN_OK=0,HFX_VLAN_SHORT,HFX_VLAN_DEPTH,HFX_VLAN_RESERVED,HFX_VLAN_DLT,HFX_VLAN_AUX_UNKNOWN,HFX_VLAN_NON_IP} HfxVlanStatus;
typedef struct {uint64_t receive_realtime_ns,original_capture_ns,sequence,frame_offset;uint16_t source_interface;uint32_t source_section;uint8_t ip_version,protocol,have_ports,fragment,src[16],dst[16],frame_ref_valid,frame_mem_ref;uint16_t sport,dport;HfxVlanStatus vlan_status;} PacketRecord;
typedef struct {uint16_t id,type,qclass,name_len,answers;uint8_t name[255],rcode;bool response,truncated;} HfxDnsMessage;
#include "ndr_ioc_native_bridge.h"
int main(void){PacketRecord p={.receive_realtime_ns=1700000000000000000ull,.original_capture_ns=1600000000000000000ull,.sequence=1,.frame_offset=99,.source_section=3,.source_interface=2,.ip_version=4,.protocol=6,.have_ports=1,.src={192,0,2,1},.sport=443,.frame_ref_valid=1};ni_packet o;assert(ni_from_native_packet(&p,9,1,&o)==NI_NATIVE_READY&&o.utc_sec==1600000000&&o.ref.capture==9&&o.ref.section==3&&o.ref.interface==2&&o.ref.frame_offset==99&&o.sport==443);assert(ni_from_native_packet(&p,9,0,&o)==NI_NATIVE_READY&&o.utc_sec==1700000000&&!o.ref.frame_offset);p.frame_mem_ref=1;assert(ni_from_native_packet(&p,9,1,&o)==NI_NATIVE_HOLD&&!o.ip_version);p.vlan_status=HFX_VLAN_SHORT;assert(ni_from_native_packet(&p,9,0,&o)==NI_NATIVE_HOLD);p.vlan_status=HFX_VLAN_NON_IP;assert(ni_from_native_packet(&p,9,0,&o)==NI_NATIVE_SKIP);HfxDnsMessage m={.qclass=1,.name_len=3,.name={1,'A',0}};uint8_t key[253];unsigned n;assert(ni_from_native_dns(&m,key,&n)&&n==1&&key[0]=='a');m.truncated=1;assert(!ni_from_native_dns(&m,key,&n)&&!n);puts("PASS native metadata contract fixture: clocks, capture scope, offline stable offsets, live ephemeral offsets withheld, VLAN HOLD/SKIP, DNS profile");}
