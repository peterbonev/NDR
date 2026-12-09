#include <stdint.h>
#include <stdbool.h>
#include <assert.h>
#include <stdio.h>
/* Minimal interface fixture based on inspected native declarations. Not a
 * replacement for building against the actual native engine. */
typedef enum {HFX_VLAN_OK=0,HFX_VLAN_SHORT,HFX_VLAN_DEPTH,HFX_VLAN_RESERVED,HFX_VLAN_DLT,HFX_VLAN_AUX_UNKNOWN,HFX_VLAN_NON_IP} HfxVlanStatus;
typedef struct {uint64_t receive_realtime_ns,original_capture_ns,sequence,frame_offset;uint16_t source_interface;uint32_t source_section;uint8_t ip_version,protocol,have_ports,fragment,src[16],dst[16],frame_ref_valid,frame_mem_ref;uint16_t sport,dport;HfxVlanStatus vlan_status;} PacketRecord;
typedef struct {uint16_t id,type,qclass,name_len,answers;uint8_t name[255],rcode;bool response,truncated;} HfxDnsMessage;
#include "ndr_ioc_worker_bridge.h"
#include <unistd.h>
int main(void){
 uint32_t caps[7]={128,128,128,128,128,128,128};uint8_t digest[32]={1},ip[]={4,192,0,2,1};unlink("worker.bin");hr_store *s=hr_open("worker.bin",1,1<<22,caps);assert(s&&hr_begin(s)&&hr_add(s,1,ip,sizeof ip,1,1,10,20,1,digest)&&hr_end(s,1));ni_worker w={0};assert(ni_open(&w,s));
 PacketRecord a={.sequence=1,.original_capture_ns=15000000000ull,.ip_version=4,.protocol=6,.src={192,0,2,1},.dst={198,51,100,2},.frame_ref_valid=1,.frame_offset=24};PacketRecord p[5]={a,a,a,a,a};for(unsigned i=0;i<5;i++)p[i].sequence=i+1;p[1].vlan_status=HFX_VLAN_NON_IP;p[2].vlan_status=HFX_VLAN_SHORT;p[3].src[3]=3;p[4].frame_mem_ref=1;uint64_t ids[5]={7,7,7,8,7};ni_result r[5];assert(nj_native_packets(&w,p,ids,1,r,5));assert(r[0].status==NI_CANDIDATE&&r[1].status==NI_SKIP&&r[2].status==NI_HOLD&&r[3].status==NI_MISS&&r[4].status==NI_HOLD&&r[3].generation==r[0].generation&&r[3].ref.capture==8&&r[3].ref.sequence==4);
 HfxDnsMessage m={.qclass=1,.name_len=14,.name={7,'E','X','A','M','P','L','E',4,'T','E','S','T',0}};uint8_t key[HR_MAX_KEY];unsigned n;assert(nj_native_dns(&m,key,&n)&&n==12&&!memcmp(key,"example.test",12));m.truncated=1;assert(!nj_native_dns(&m,key,&n));
 hr_reader_release(s,(unsigned)w.reader);assert(!nj_native_packets(&w,p,ids,1,r,5)&&r[0].status==NI_HOLD&&r[1].status==NI_SKIP&&r[3].status==NI_HOLD);hr_close(s);unlink("worker.bin");puts("PASS native metadata fixture: compact READY/SKIP/HOLD mapping, common generation, DNS key and failed pin HOLD");return 0;
}
