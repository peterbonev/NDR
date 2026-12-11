#ifndef NDR_IOC_RETENTION_GATE_H
#define NDR_IOC_RETENTION_GATE_H
#include <stdint.h>
#include <string.h>
/* Exact directed flow scope. No IOC candidate, hash or score authorizes this
 * gate. Only the trusted native independent validator may resolve a permit. */
typedef struct {uint64_t capture,realm;uint8_t family,protocol,tags;uint8_t src[16],dst[16];uint16_t sport,dport,tpid[4],vid[4];} nj_flow_scope;
typedef struct {nj_flow_scope scope;uint64_t from,until;unsigned reason;} nj_verified_permit;
#define NJ_ATTACK 1u
#define NJ_QUARANTINE 2u
typedef int (*nj_permit_resolver)(void *ctx,uint64_t permit_id,nj_verified_permit *out);
static inline int nj_scope_valid(const nj_flow_scope *s){
 if(!s||!s->capture||(s->family!=4&&s->family!=6)||(s->protocol!=6&&s->protocol!=17)||!s->sport||!s->dport||s->tags>4)return 0;
 for(unsigned i=0;i<s->tags;i++)if((s->tpid[i]!=0x8100&&s->tpid[i]!=0x88a8&&s->tpid[i]!=0x9100)||s->vid[i]>=4095)return 0;
 return 1;
}
static inline int nj_scope_equal(const nj_flow_scope *a,const nj_flow_scope *b){
 if(!nj_scope_valid(a)||!nj_scope_valid(b)||a->capture!=b->capture||a->realm!=b->realm||a->family!=b->family||a->protocol!=b->protocol||a->tags!=b->tags||a->sport!=b->sport||a->dport!=b->dport)return 0;
 unsigned n=a->family==4?4:16;
 return !memcmp(a->src,b->src,n)&&!memcmp(a->dst,b->dst,n)&&!memcmp(a->tpid,b->tpid,a->tags*sizeof(uint16_t))&&!memcmp(a->vid,b->vid,a->tags*sizeof(uint16_t));
}
/* Caller uses trusted UTC on live path. No reverse-direction expansion, no
 * wildcard, no cache of authority; verifier must check revocation on each call. */
static inline int nj_retention_allowed(const nj_flow_scope *packet,uint64_t now,uint64_t permit_id,nj_permit_resolver resolve,void *ctx){
 nj_verified_permit p={0};
 return now&&permit_id&&resolve&&nj_scope_valid(packet)&&resolve(ctx,permit_id,&p)==1&&(p.reason==NJ_ATTACK||p.reason==NJ_QUARANTINE)&&p.from<=now&&now<p.until&&nj_scope_equal(packet,&p.scope);
}
#endif
