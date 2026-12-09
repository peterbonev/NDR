#include "ndr_ioc_tcp_ledger.h"
#include <string.h>
static unsigned u16(const uint8_t*p){return ((unsigned)p[0]<<8)|p[1];}
static uint32_t u32(const uint8_t*p){return ((uint32_t)u16(p)<<16)|u16(p+2);}
static uint32_t sum(const uint8_t*p,size_t n,uint32_t s){while(n>=2){s+=u16(p);p+=2;n-=2;}if(n)s+=(unsigned)p[0]<<8;while(s>>16)s=(s&65535u)+(s>>16);return s;}
int nl_tcp_ledger(const nl_issued*a,unsigned n,const nl_tcp_scope*t,uint64_t capture,uint64_t session,unsigned direction,uint8_t*b,size_t cap,nk_native_entry*entries,nj_span*spans,uint64_t*bytes){
 if(!bytes)return 0;
 *bytes=0;if(!a||!n||n>NJ_MAX_SPANS||!t||!t->sport||!t->dport||!capture||!session||direction>1||!b||!entries||!spans)return 0;
 uint64_t cursor=0;for(unsigned i=0;i<n;i++){
  const nl_issued*v=a+i;HfxPsRecord r;if(!v->slab||v->slab->mode!=HFX_PS_FORENSIC||v->slab->writable||v->slab->poisoned||v->packet.capture!=capture||!v->packet.sequence||hfx_ps_read(v->slab,v->ref,&r,b,cap)!=HFX_PS_OK||r.dlt!=1||r.cap!=r.wire||r.cap<55||r.source_offset!=v->packet.frame_offset||r.section!=v->packet.section||r.iface!=v->packet.interface)return 0;
  if(i&&(v->packet.section!=a[0].packet.section||v->packet.interface!=a[0].packet.interface))return 0;
  if(u16(b+12)!=0x0800)return 0;
  const uint8_t*ip=b+14,*tcp=ip+20;unsigned total=u16(ip+2);if(ip[0]!=0x45||ip[9]!=6||(u16(ip+6)&0xbfffu)||total<41||total>r.cap-14||sum(ip,20,0)!=65535u||memcmp(ip+12,t->src,4)||memcmp(ip+16,t->dst,4))return 0;
  unsigned tn=total-20,pl=tn-20;if(tcp[12]!=0x50||(tcp[13]&~0x18u)||!(tcp[13]&0x10u)||u16(tcp)!=t->sport||u16(tcp+2)!=t->dport||sum(tcp,tn,sum(ip+12,8,6u+tn))!=65535u)return 0;
  if(cursor>UINT32_MAX-t->first_seq||pl>UINT32_MAX-t->first_seq-cursor||u32(tcp+4)!=t->first_seq+cursor)return 0;
  for(unsigned j=0;j<i;j++)if(v->packet.sequence==a[j].packet.sequence||(!memcmp(v->ref.slab_id,a[j].ref.slab_id,16)&&v->ref.offset==a[j].ref.offset))return 0;
  entries[i]=(nk_native_entry){.slab=v->slab,.packet=v->packet,.ref=v->ref,.session=session,.direction=direction,.payload_offset=54,.payload_len=pl};
  spans[i]=(nj_span){.offset=v->ref.offset,.packet=v->packet,.stream_offset=cursor,.packet_offset=54,.length=pl};memcpy(spans[i].slab,v->ref.slab_id,16);cursor+=pl;
 }
 *bytes=cursor;return 1;
}
