#ifndef NDR_IOC_WORKER_BRIDGE_H
#define NDR_IOC_WORKER_BRIDGE_H
/* Include after native PacketRecord and HfxDnsMessage. Caller already owns
 * decoded metadata and its lease. This is a call-site bridge, not a worker. */
#include "ndr_ioc_native_bridge.h"
#include "ndr_ioc_l7.h"
static inline int nj_native_packets(ni_worker *w,const PacketRecord *p,const uint64_t *capture,int offline,ni_result *out,unsigned count){
 if(!w||!p||!capture||!out||!count||count>NI_MAX_PACKETS)return 0;
 ni_packet ready[NI_MAX_PACKETS];ni_result results[NI_MAX_PACKETS];unsigned map[NI_MAX_PACKETS],n=0;
 for(unsigned i=0;i<count;i++){
  ni_packet v;ni_native_status st=ni_from_native_packet(&p[i],capture[i],offline,&v);
  out[i]=(ni_result){.status=st==NI_NATIVE_SKIP?NI_SKIP:NI_HOLD,.ref=v.ref};
  if(st==NI_NATIVE_READY){map[n]=i;ready[n++]=v;}
 }
 if(!n)return 1;
 if(!ni_packets(w,ready,results,n))return 0;
 for(unsigned i=0;i<n;i++)out[map[i]]=results[i];
 return 1;
}
/* DNS parser already proved wire-name completeness; canonical domain profile
 * must agree with I40C (including rejection of IP literals). */
static inline int nj_native_dns(const HfxDnsMessage *m,uint8_t key[HR_MAX_KEY],unsigned *len){
 uint8_t tmp[253];unsigned n=0;if(!len)return 0;*len=0;
 return ni_from_native_dns(m,tmp,&n)&&nj_domain(tmp,n,key,len);
}
#endif
