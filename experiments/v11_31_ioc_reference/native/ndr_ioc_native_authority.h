#ifndef NDR_IOC_NATIVE_AUTHORITY_H
#define NDR_IOC_NATIVE_AUTHORITY_H
/* Include after native ndr_vlan5h_authority.h and PacketRecord. Contract
 * inspected at NDR 099ac4a7e670bbc88a73037d4fc3546bc05308bc. The exact-flow
 * issuer must be independent of IOC matching and target-only proof. Each
 * context owns an exclusively registered native worker, never shares it.
 * No H_OPEN/H_PROVE/H_REVOKE calls here: this is a read-only authority check
 * (apart from native generation pin/unpin). */
#include "ndr_ioc_admission.h"
typedef struct {nq_proof flow;uint64_t permit_words[4];unsigned slot,vector;} nq_native_claim;
typedef bool (*nq_exact_claim)(void *,uint64_t,nq_native_claim *);
typedef struct {Ndr5h *authority;unsigned worker;uint64_t mono;nq_exact_claim exact;void *ctx;} nq_native_context;
static inline bool nq_native_resolve(void *v,uint64_t id,nq_proof*out){
 if(out)*out=(nq_proof){0};
 nq_native_context*c=v;nq_native_claim p={0};
 if(!out||!id||!c||!c->authority||!c->mono||!c->exact||!c->exact(c->ctx,id,&p)||p.flow.id!=id||!p.flow.target_generation||!p.flow.episode||!nj_scope_valid(&p.flow.permit.scope)||!(p.permit_words[0]|p.permit_words[1]|p.permit_words[2]|p.permit_words[3]))return false;
 const nj_flow_scope*s=&p.flow.permit.scope;PacketRecord packet={0};packet.ip_version=s->family;packet.protocol=s->protocol;packet.have_ports=1;packet.sport=s->sport;packet.dport=s->dport;memcpy(packet.src,s->src,s->family==4?4:16);memcpy(packet.dst,s->dst,s->family==4?4:16);packet.vlan_domain.namespace_id=s->realm;packet.vlan_domain.count=s->tags;memcpy(packet.vlan_domain.tpid,s->tpid,s->tags*sizeof(uint16_t));memcpy(packet.vlan_domain.vid,s->vid,s->tags*sizeof(uint16_t));
 ndr5_Key k;unsigned vector;ndr5_Token token;HState state;
 if(!ndr5_packet_key(&packet,&k,&vector)||vector!=p.vector||h_pin(c->authority,c->worker,k,c->mono,false,&token)!=ndr5_OK)return false;
 bool ok=token.r.slot==p.slot&&token.r.generation==p.flow.target_generation&&h_read(c->authority,c->worker,token,vector,&state)==ndr5_OK&&state.v[H_GEN]==p.flow.target_generation&&state.v[H_EPOCH]==p.flow.episode&&state.v[H_ACTIVE]&&state.v[H_PROVEN]==p.flow.episode&&!state.v[H_REVOKED]&&!memcmp(state.v+H_PERMIT0,p.permit_words,sizeof p.permit_words);
 if(h_unpin(c->authority,c->worker,token)!=ndr5_OK||!ok)return false;
 *out=p.flow;return true;
}
#endif
