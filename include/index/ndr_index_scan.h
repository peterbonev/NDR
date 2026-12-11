#ifndef NDR_INDEX_SCAN_H
#define NDR_INDEX_SCAN_H
/* Strict offline index profile. Reject unknown PCAPNG block types, SPB/PB,
 * unsupported timestamp resolutions, malformed lengths and unknown DLT.
 * Reads only metadata and option fields; never reads or copies frame bytes. */
#include "ndr_external_index.h"
#include "ndr_offline_preflight.h"
typedef struct {XiEntry e;unsigned mask;} XiHold;
typedef struct {uint64_t normal,held,wire;struct stat identity;} XiScan;
typedef struct {uint32_t dlt,snap;uint64_t units;int64_t shift;} XiIface;
static inline bool xi_dlt(unsigned d){return d==1||d==101||d==113||d==276;}
static inline uint64_t xi_u64(const uint8_t*p,bool le){return le?(uint64_t)hfx_pf32(p,true)|((uint64_t)hfx_pf32(p+4,true)<<32):((uint64_t)hfx_pf32(p,false)<<32)|hfx_pf32(p+4,false);}
static inline bool xi_opts(int fd,uint64_t at,uint64_t end,bool le,XiIface*i){uint8_t b[8];unsigned seen=0;while(at<end){if(end-at<4||!hfx_pf_read(fd,b,4,at))return false;unsigned kind=hfx_pf16(b,le),n=hfx_pf16(b+2,le);at+=4;if(!kind)return !n&&at==end;unsigned pad=(n+3u)&~3u;if(pad>end-at)return false;if(i&&kind==9){if(n!=1||(seen&1)||!hfx_pf_read(fd,b,1,at))return false;seen|=1;unsigned p=b[0];if(p&128){p&=127;if(p>29)return false;i->units=UINT64_C(1)<<p;}else{if(p>9)return false;i->units=1;while(p--)i->units*=10;}}else if(i&&kind==14){if(n!=8||(seen&2)||!hfx_pf_read(fd,b,8,at))return false;seen|=2;uint64_t v=xi_u64(b,le);if(v<=INT64_MAX)i->shift=(int64_t)v;else{uint64_t m=~v+1;if(m>INT64_MAX)return false;i->shift=-(int64_t)m;}}at+=pad;}return true;}
static inline bool xi_emit(XiIndex*x,FILE*holds,XiScan*s,HfxWmLate*late,const uint64_t win[2],XiEntry e){if(s->wire>UINT64_MAX-e.wire||xi_cancelled(x))return false;unsigned mask=hfx_wm_late(late,e.ns,win);if(mask){XiHold h={e,mask};if(fwrite(&h,sizeof h,1,holds)!=1)return false;s->held++;}else{if(!xi_push(x,e))return false;s->normal++;}s->wire+=e.wire;return true;}
static inline bool xi_scan(int fd,unsigned source,const uint64_t win[2],XiIndex*x,FILE*holds,XiScan*out){if(!out)return false;*out=(XiScan){0};if(!x)return false;if(x->sealed)return false;if(x->failed||!holds||!win||win[0]>win[1]||source>=8||(x->source_mask&(1u<<source))){x->failed=true;return false;}XiScan s={0};HfxWmLate late={0};struct stat after;uint8_t b[32];if(fstat(fd,&s.identity)||!S_ISREG(s.identity.st_mode)||s.identity.st_size<24||!hfx_pf_read(fd,b,24,0))goto fail;uint64_t size=(uint64_t)s.identity.st_size,at=0,ordinal=0;bool le=false,nano=false;
 if(!memcmp(b,"\x0a\x0d\x0d\x0a",4)){XiIface iface[64];unsigned ni=0;uint32_t section=0;while(at<size){if(xi_cancelled(x)||size-at<12||!hfx_pf_read(fd,b,12,at))goto fail;bool shb=!memcmp(b,"\x0a\x0d\x0d\x0a",4);if(shb){if(!memcmp(b+8,"\x4d\x3c\x2b\x1a",4))le=true;else if(!memcmp(b+8,"\x1a\x2b\x3c\x4d",4))le=false;else goto fail;}else if(!section)goto fail;uint32_t type=hfx_pf32(b,le),n=hfx_pf32(b+4,le);if(n<12||(n&3)||n>16777216u+8192u||n>size-at)goto fail;uint64_t end=at+n-4;uint8_t tail[4];if(!hfx_pf_read(fd,tail,4,end)||hfx_pf32(tail,le)!=n)goto fail;
  if(shb){if(n<28||section==UINT32_MAX||!hfx_pf_read(fd,b,24,at)||hfx_pf16(b+12,le)!=1||hfx_pf16(b+14,le)!=0||xi_u64(b+16,le)!=UINT64_MAX||!xi_opts(fd,at+24,end,le,NULL))goto fail;section++;ni=0;}
  else if(type==1){if(n<20||ni==64||!hfx_pf_read(fd,b,16,at))goto fail;XiIface i={.dlt=hfx_pf16(b+8,le),.snap=hfx_pf32(b+12,le),.units=1000000};if(!xi_dlt(i.dlt)||hfx_pf16(b+10,le)||i.snap>16777216u||!xi_opts(fd,at+16,end,le,&i))goto fail;iface[ni++]=i;}
  else if(type==6){if(n<32||!hfx_pf_read(fd,b,28,at))goto fail;uint32_t id=hfx_pf32(b+8,le),cap=hfx_pf32(b+20,le),wire=hfx_pf32(b+24,le);if(id>=ni||!wire||cap>wire||cap>16777216u)goto fail;XiIface i=iface[id];uint64_t pad=((uint64_t)cap+3)&~UINT64_C(3);if((i.snap&&cap>i.snap)||pad>n-32u||!xi_opts(fd,at+28+pad,end,le,NULL))goto fail;uint64_t ticks=((uint64_t)hfx_pf32(b+12,le)<<32)|hfx_pf32(b+16,le),sec=ticks/i.units,frac=ticks%i.units;if(sec>UINT32_MAX)goto fail;if(i.shift<0){if(sec<(uint64_t)-i.shift)goto fail;sec-=(uint64_t)-i.shift;}else{if((uint64_t)i.shift>UINT32_MAX-sec)goto fail;sec+=(uint64_t)i.shift;}XiEntry e={sec*HFX_WM_SECOND+frac*HFX_WM_SECOND/i.units,++ordinal,at+28,source,section,id,i.dlt,cap,wire};if(!xi_emit(x,holds,&s,&late,win,e))goto fail;}
  else goto fail;
  at+=n;
 } }else{if(!memcmp(b,"\xd4\xc3\xb2\xa1",4))le=true;else if(!memcmp(b,"\xa1\xb2\xc3\xd4",4)){}else if(!memcmp(b,"\x4d\x3c\xb2\xa1",4))le=nano=true;else if(!memcmp(b,"\xa1\xb2\x3c\x4d",4))nano=true;else goto fail;uint32_t snap=hfx_pf32(b+16,le),dlt=hfx_pf32(b+20,le);if(hfx_pf16(b+4,le)!=2||hfx_pf16(b+6,le)!=4||!snap||snap>16777216u||!xi_dlt(dlt))goto fail;at=24;while(at<size){if(size-at<16||!hfx_pf_read(fd,b,16,at))goto fail;uint32_t sec=hfx_pf32(b,le),sub=hfx_pf32(b+4,le),cap=hfx_pf32(b+8,le),wire=hfx_pf32(b+12,le);at+=16;if(sub>=(nano?1000000000u:1000000u)||!wire||cap>wire||cap>snap||cap>size-at)goto fail;XiEntry e={(uint64_t)sec*HFX_WM_SECOND+(uint64_t)sub*(nano?1u:1000u),++ordinal,at,source,0,0,dlt,cap,wire};if(!xi_emit(x,holds,&s,&late,win,e))goto fail;at+=cap;}}
 if(fstat(fd,&after)||!hfx_pf_same(&s.identity,&after)||xi_cancelled(x))goto fail;
 x->source_mask|=1u<<source;*out=s;return true;
fail:x->failed=true;return false;}
static inline bool xi_source_same(int fd,const XiScan*s){struct stat now;return s&&!fstat(fd,&now)&&hfx_pf_same(&s->identity,&now);}
#endif
