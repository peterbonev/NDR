#include "ndr_ioc_span_select.h"
#include <string.h>
static unsigned u16(const uint8_t*p){return ((unsigned)p[0]<<8)|p[1];}
static uint32_t u32(const uint8_t*p){return ((uint32_t)u16(p)<<16)|u16(p+2);}
static uint32_t sum(const uint8_t*p,size_t n,uint32_t s){while(n>=2){s+=u16(p);p+=2;n-=2;}if(n)s+=(unsigned)p[0]<<8;while(s>>16)s=(s&65535u)+(s>>16);return s;}
static int tag(unsigned t){return t==0x8100||t==0x88a8||t==0x9100;}
static int nonzero(const uint8_t*p,size_t n){while(n--)if(*p++)return 1;return 0;}
static int frame(const nl_issued*v,const np_scope*t,uint64_t capture,uint8_t*b,size_t cap,np_piece*p){
 HfxPsRecord r;if(!v->slab||v->slab->mode!=HFX_PS_FORENSIC||v->slab->writable||v->slab->poisoned||memcmp(v->slab->boot+32,t->run,16)||v->packet.capture!=capture||!v->packet.sequence||hfx_ps_read(v->slab,v->ref,&r,b,cap)!=HFX_PS_OK||r.dlt!=1||r.cap!=r.wire||r.cap<14||r.source_offset!=v->packet.frame_offset||r.section!=v->packet.section||r.iface!=v->packet.interface)return 0;
 unsigned typ=u16(b+12),off=14;for(unsigned i=0;i<t->tags;i++){if(!tag(typ)||typ!=t->tpid[i]||r.cap-off<4||(u16(b+off)&4095u)!=t->vid[i])return 0;typ=u16(b+off+2);off+=4;}if(tag(typ))return 0;
 const uint8_t*ip=b+off,*tcp;unsigned tn;uint32_t pseudo;
 if(t->ipver==4){if(typ!=0x0800||r.cap-off<40||ip[0]!=0x45||ip[9]!=6||(u16(ip+6)&0xbfffu)||sum(ip,20,0)!=65535u||memcmp(ip+12,t->src,4)||memcmp(ip+16,t->dst,4))return 0;unsigned total=u16(ip+2);if(total<40||total>r.cap-off)return 0;tn=total-20;tcp=ip+20;pseudo=sum(ip+12,8,6u+tn);}
 else {if(typ!=0x86dd||r.cap-off<60||(ip[0]>>4)!=6||ip[6]!=6||memcmp(ip+8,t->src,16)||memcmp(ip+24,t->dst,16))return 0;tn=u16(ip+4);if(tn<20||tn>r.cap-off-40)return 0;tcp=ip+40;pseudo=sum(ip+8,32,6u+tn);}
 unsigned h=(tcp[12]>>4)*4u;if(h<20||h>=tn||(tcp[12]&15u)||(tcp[13]&~0x18u)||!(tcp[13]&0x10u)||u16(tcp)!=t->sport||u16(tcp+2)!=t->dport||sum(tcp,tn,pseudo)!=65535u)return 0;
 uint32_t len=tn-h,delta=u32(tcp+4)-t->first_seq;/* explicit half-range serial arithmetic; no signed casts */
 if(delta==UINT32_C(0x80000000))return 0;
 uint32_t start=0,skip=0;if(delta<UINT32_C(0x80000000))start=delta;else skip=0u-delta;
 if(skip>=len||start>=t->bytes)return 0;
 uint32_t used=len-skip;if(used>t->bytes-start)used=t->bytes-start;
 p->start=start;p->end=start+used;p->payload=(uint32_t)(tcp-b)+h;p->full_len=len;p->skip=skip;return 1;
}
int np_select(const nl_issued*a,unsigned n,const np_scope*t,uint64_t capture,uint64_t session,unsigned dir,uint8_t*b,uint8_t*other,size_t cap,np_piece*pieces,nk_native_entry*entries,nj_span*spans,unsigned*count){
 if(!count)return 0;
 *count=0;
 if(!a||!n||n>NJ_MAX_SPANS||!t||(t->ipver!=4&&t->ipver!=6)||t->tags>4||!t->sport||!t->dport||!t->bytes||t->bytes>=UINT32_C(0x80000000)||!nonzero(t->run,16)||!capture||!session||dir>1||!b||!other||b==other||!cap||!pieces||!entries||!spans)return 0;
 for(unsigned i=0;i<t->tags;i++)if(!tag(t->tpid[i])||t->vid[i]>=4095)return 0;
 for(unsigned i=0;i<n;i++){if(a[i].packet.section!=a[0].packet.section||a[i].packet.interface!=a[0].packet.interface)return 0;for(unsigned j=0;j<i;j++)if(a[i].packet.sequence==a[j].packet.sequence||(!memcmp(a[i].ref.slab_id,a[j].ref.slab_id,16)&&a[i].ref.offset==a[j].ref.offset))return 0;np_piece p={.input=i};if(!frame(a+i,t,capture,b,cap,&p))return 0;unsigned j=i;while(j&&(pieces[j-1].start>p.start||(pieces[j-1].start==p.start&&a[pieces[j-1].input].packet.sequence>a[i].packet.sequence))){pieces[j]=pieces[j-1];j--;}pieces[j]=p;}
 uint32_t cursor=0;unsigned used=0;
 for(unsigned i=0;i<n;i++){np_piece p=pieces[i],actual={0};const nl_issued*v=a+p.input;if(p.start>cursor||!frame(v,t,capture,b,cap,&actual)||actual.start!=p.start||actual.end!=p.end||actual.payload!=p.payload||actual.full_len!=p.full_len||actual.skip!=p.skip)return 0;
  uint32_t upto=p.end<cursor?p.end:cursor;for(unsigned j=0;j<used&&spans[j].stream_offset<upto;j++){const nj_span*s=spans+j;uint32_t lo=(uint32_t)s->stream_offset,hi=lo+s->length;if(hi<=p.start)continue;if(lo<p.start)lo=p.start;if(hi>upto)hi=upto;HfxPsRecord r;if(hfx_ps_read(entries[j].slab,entries[j].ref,&r,other,cap)!=HFX_PS_OK||s->packet_offset>r.cap||s->length>r.cap-s->packet_offset||memcmp(b+p.payload+p.skip+lo-p.start,other+s->packet_offset+lo-s->stream_offset,hi-lo))return 0;}
  if(p.end<=cursor)continue;
  entries[used]=(nk_native_entry){.slab=v->slab,.packet=v->packet,.ref=v->ref,.session=session,.direction=dir,.payload_offset=p.payload,.payload_len=p.full_len};
  spans[used]=(nj_span){.offset=v->ref.offset,.packet=v->packet,.stream_offset=cursor,.packet_offset=p.payload+p.skip+cursor-p.start,.length=p.end-cursor};memcpy(spans[used].slab,v->ref.slab_id,16);used++;cursor=p.end;
 }
 if(cursor!=t->bytes)return 0;
 *count=used;return 1;
}
