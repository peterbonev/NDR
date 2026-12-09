#include "ndr_ioc_native_resolver.h"
#include <string.h>
int nk_native_read(void *v,const nj_span*s,uint64_t session,unsigned direction,nk_frame*out){
 if(!out)return 0;
 *out=(nk_frame){0};nk_native_context*c=v;nk_native_entry e={0};HfxPsRecord r;
 if(!c||!c->get||!c->scratch||!s||!c->get(c->catalog,s,&e)||!e.slab||e.slab->mode!=HFX_PS_FORENSIC||e.slab->writable||e.slab->poisoned||e.session!=session||e.direction!=direction||e.packet.capture!=s->packet.capture||e.packet.sequence!=s->packet.sequence||e.packet.frame_offset!=s->packet.frame_offset||e.packet.section!=s->packet.section||e.packet.interface!=s->packet.interface||e.ref.offset!=s->offset||memcmp(e.ref.slab_id,s->slab,16))return 0;
 if(hfx_ps_read(e.slab,e.ref,&r,c->scratch,c->capacity)!=HFX_PS_OK||r.source_offset!=e.packet.frame_offset||r.section!=e.packet.section||r.iface!=e.packet.interface||e.payload_offset>r.cap||e.payload_len>r.cap-e.payload_offset)return 0;
 *out=(nk_frame){c->scratch,r.cap,e.payload_offset,e.payload_len};return 1;
}
