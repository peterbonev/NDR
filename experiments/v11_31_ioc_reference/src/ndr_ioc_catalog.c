#include "ndr_ioc_catalog.h"
#include <string.h>
static bool nonzero(const uint8_t *p,size_t n){while(n--)if(*p++)return true;return false;}
static bool eq(const ni_ref*a,const ni_ref*b){return a->capture==b->capture&&a->sequence==b->sequence&&a->frame_offset==b->frame_offset&&a->section==b->section&&a->interface==b->interface;}
static bool same_id(const ni_ref*a,const ni_ref*b){return a->capture==b->capture&&a->sequence==b->sequence&&a->section==b->section&&a->interface==b->interface;}
static bool meta_eq(const HfxPsRecord*a,const HfxPsRecord*b){return a->mono==b->mono&&a->utc==b->utc&&a->original==b->original&&a->source_offset==b->source_offset&&a->section==b->section&&a->wire==b->wire&&a->cap==b->cap&&a->dlt==b->dlt&&a->iface==b->iface;}
static bool token_parse(const pp_catalog*c,uint64_t token,unsigned *ix,uint32_t *off){*ix=(unsigned)((token>>16)&4095u);*off=(uint32_t)(token&65535u);return c&&*ix<c->slots_n&&(token>>28)>0&&(token>>28)<=UINT64_C(0x7ffffffff);}
static bool fail(pp_catalog*c){if(c)c->failed=true;return false;}
bool pp_init(pp_catalog*c,pp_slot*s,unsigned ns,pp_entry*e,unsigned ne,pp_pool p,const uint8_t run[16],uint32_t owner){
 if(!c||!s||!e||!ns||ns>PP_MAX_SLOTS||!ne||ne>PP_MAX_SLOTS||!p.pin||!p.drop||!p.read||!run||!nonzero(run,16))return false;
 memset(s,0,(size_t)ns*sizeof *s);memset(e,0,(size_t)ne*sizeof *e);*c=(pp_catalog){.slots=s,.entries=e,.slots_n=ns,.cap=ne,.pool=p,.owner=owner};memcpy(c->run,run,16);return true;
}
bool pp_register(pp_catalog*c,uint64_t token,const ni_ref*p,const HfxPsRecord*m){
 unsigned ix;uint32_t off;if(!c||c->failed||c->closed||!token_parse(c,token,&ix,&off)||off||!p||!m||!p->capture||!p->sequence||!m->mono||!m->utc||!m->cap||m->cap>65536u||m->cap>m->wire||m->source_offset!=p->frame_offset||m->section!=p->section||m->iface!=p->interface)return fail(c);
 pp_slot*s=&c->slots[ix];if(s->token==token)return (eq(&s->packet,p)&&meta_eq(&s->meta,m))||fail(c);
 if(s->token&&((s->token>>28)>=(token>>28)))return fail(c);
 if(s->selected&&c->entries[s->selected-1].pinned)return fail(c);
 *s=(pp_slot){.token=token,.packet=*p,.meta=*m};return true;
}
bool pp_map(void*v,int fd,uint64_t token,uint32_t len,HfxIocOwnerRef*out){
 pp_catalog*c=v;unsigned ix;uint32_t off;if(out)*out=(HfxIocOwnerRef){0};if(!c||c->failed||c->closed||!out||fd!=PP_VFD||!len||!token_parse(c,token,&ix,&off))return fail(c);
 pp_slot*s=&c->slots[ix];uint64_t base=token&~UINT64_C(65535);if(s->token!=base||off>=s->meta.cap||len>s->meta.cap-off)return fail(c);
 if(!s->selected){if(c->used==c->cap)return fail(c);uint32_t actual=0;
  if(!c->pool.pin(c->pool.ctx,base,&actual))return fail(c);
  if(actual!=s->meta.cap){if(!c->pool.drop(c->pool.ctx,base)){c->entries[c->used++]=(pp_entry){.token=base,.pinned=true};}return fail(c);}
  c->entries[c->used]=(pp_entry){.token=base,.packet=s->packet,.meta=s->meta,.pinned=true};s->selected=++c->used;
 }else if(!c->entries[s->selected-1].pinned)return fail(c);
 *out=(HfxIocOwnerRef){s->packet.capture,s->packet.sequence,s->packet.frame_offset,s->packet.section,s->packet.interface,off};return true;
}
HfxPsStatus pp_export(pp_catalog*c,unsigned i,HfxPsSlab*w,uint8_t*scratch,size_t cap,pp_authorize auth,void*ctx){
 if(!c||c->failed||c->closed||i>=c->used||!w||!w->writable||w->mode!=HFX_PS_FORENSIC||w->owner!=c->owner||memcmp(w->boot+32,c->run,16)||!scratch||!auth)return HFX_PS_INVALID;
 pp_entry*e=&c->entries[i];if(!e->pinned||e->durable.offset||cap<e->meta.cap)return HFX_PS_INVALID;
 for(unsigned j=0;j<c->used;j++)if(j!=i&&same_id(&e->packet,&c->entries[j].packet)){c->failed=true;return HFX_PS_INVALID;}
 if(!c->pool.read(c->pool.ctx,e->token,scratch,e->meta.cap)){c->failed=true;return HFX_PS_IO;}
 if(!auth(ctx,&e->packet,&e->meta,scratch))return HFX_PS_STOP;
 HfxPsStatus z=hfx_ps_append(w,&e->meta,scratch,&e->durable);if(z!=HFX_PS_OK){c->failed=true;return z;}return HFX_PS_OK;
}
bool pp_release(pp_catalog*c){if(!c)return false;c->closed=true;bool ok=true;for(unsigned i=0;i<c->used;i++){pp_entry*e=&c->entries[i];if(e->pinned){if(!c->pool.drop(c->pool.ctx,e->token))ok=false;else e->pinned=false;}}if(!ok)c->failed=true;return ok;}
static const pp_entry* find(const pp_catalog*c,const HfxIocOwnerRef*r){ni_ref p={r->capture,r->sequence,r->frame_offset,r->section,r->interface};const pp_entry*e=NULL;for(unsigned i=0;i<c->used;i++)if(eq(&c->entries[i].packet,&p)){if(e)return NULL;e=&c->entries[i];}return e;}
bool pp_spans(const pp_catalog*c,const HfxIocOwnerLog*l,bool epoch_failed,uint64_t session,unsigned dir,uint64_t begin,uint64_t bytes,nj_span*out,unsigned cap,unsigned*count){
 if(count)*count=0;
 if(!c||c->failed||!l||l->map!=pp_map||l->ctx!=c||l->used>l->capacity||!l->records||epoch_failed||!session||dir>1||!bytes||begin>UINT64_MAX-bytes||!out||!count||!cap)return false;
 uint64_t next=0,end=begin+bytes,covered=0;unsigned n=0;bool sealed=false;
 for(size_t i=0;i<l->used;i++){const HfxIocOwnerRecord*r=&l->records[i];if(r->session!=session||r->direction!=dir)continue;
  if(sealed||r->kind==HFX_IOC_HOLD||r->stream_offset!=next)return false;
  if(r->kind==HFX_IOC_SEAL){if(r->length)return false;sealed=true;continue;}
  if(r->kind!=HFX_IOC_SELECT||!r->length||next>UINT64_MAX-r->length)return false;
  uint64_t a=next,b=next+r->length;next=b;if(b<=begin||a>=end)continue;
  const pp_entry*e=find(c,&r->ref);if(!e||!e->indexed||!e->durable.offset||!nonzero(e->durable.slab_id,16)||r->ref.packet_offset>=e->meta.cap||r->length>e->meta.cap-r->ref.packet_offset||n>=cap)return false;
  uint64_t lo=a<begin?begin:a,hi=b>end?end:b;if(lo-begin!=covered)return false;
  nj_span*s=&out[n++];*s=(nj_span){.offset=e->durable.offset,.packet=e->packet,.stream_offset=covered,.packet_offset=r->ref.packet_offset+(uint32_t)(lo-a),.length=(uint32_t)(hi-lo)};memcpy(s->slab,e->durable.slab_id,16);covered+=hi-lo;
 }
 if(!sealed||covered!=bytes)return false;
 *count=n;return true;
}

bool pp_same_selection(const nj_span*a,unsigned na,const nj_span*b,unsigned nb,uint64_t bytes){
 if(!a||!b||!na||!nb||na>NJ_MAX_SPANS||nb>NJ_MAX_SPANS||!bytes)return false;
 unsigned i=0,j=0;uint32_t x=0,y=0;uint64_t cursor=0;
 while(i<na&&j<nb){const nj_span*p=&a[i],*q=&b[j];
  if(!p->length||!q->length||!p->offset||!q->offset||!nonzero(p->slab,16)||!nonzero(q->slab,16)||p->length>UINT32_MAX-p->packet_offset||q->length>UINT32_MAX-q->packet_offset||p->stream_offset>UINT64_MAX-x||q->stream_offset>UINT64_MAX-y||p->stream_offset+x!=cursor||q->stream_offset+y!=cursor||p->offset!=q->offset||memcmp(p->slab,q->slab,16)||!eq(&p->packet,&q->packet)||p->packet_offset+x!=q->packet_offset+y)return false;
  uint32_t n=p->length-x;if(q->length-y<n)n=q->length-y;if(!n||cursor>bytes||n>bytes-cursor)return false;
  cursor+=n;x+=n;y+=n;if(x==p->length){i++;x=0;}if(y==q->length){j++;y=0;}
 }return i==na&&j==nb&&cursor==bytes;
}
