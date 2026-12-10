/* Native ABI fixture; not a compiled native engine. The target key and state
 * behavior below are intentionally controlled for error injection. */
#include <assert.h>
#include <stdio.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
typedef struct {uint64_t namespace_id;uint8_t count;uint16_t tpid[4],vid[4];} HfxVlanDomain;
typedef struct {uint8_t ip_version,protocol,have_ports,src[16],dst[16];uint16_t sport,dport;HfxVlanDomain vlan_domain;} PacketRecord;
typedef struct {PacketRecord p;} ndr5_Key;
typedef struct {unsigned slot;uint64_t generation;} ndr5_Ref;
typedef struct {ndr5_Ref r;} ndr5_Token;
typedef enum {ndr5_OK,ndr5_STALE} ndr5_Status;
enum {H_GEN,H_EPOCH,H_ACTIVE,H_PROVEN,H_REVOKED,H_PERMIT0,H_PERMIT1,H_PERMIT2,H_PERMIT3,H_WORDS};
typedef struct {uint64_t v[H_WORDS];} HState;
typedef struct {HState s;ndr5_Ref ref;bool held,deny,unpin_fail;unsigned reads,pins;} Ndr5h;
static bool ndr5_packet_key(const PacketRecord*p,ndr5_Key*k,unsigned*vec){*k=(ndr5_Key){*p};*vec=p->protocol==6?1:0;return p->vlan_domain.count<=4;}
static ndr5_Status h_pin(Ndr5h*g,unsigned w,ndr5_Key k,uint64_t ns,bool create,ndr5_Token*out){assert(w==1&&ns==9&&!create&&!g->held);assert(k.p.have_ports&&k.p.ip_version==4&&k.p.sport==1234&&k.p.dport==80&&k.p.vlan_domain.namespace_id==3&&k.p.vlan_domain.count==1&&k.p.vlan_domain.vid[0]==10);g->pins++;if(g->deny)return ndr5_STALE;g->held=true;*out=(ndr5_Token){g->ref};return ndr5_OK;}
static ndr5_Status h_read(Ndr5h*g,unsigned w,ndr5_Token t,unsigned vec,HState*out){assert(g->held&&w==1&&vec==1&&t.r.slot==g->ref.slot);g->reads++;*out=g->s;return ndr5_OK;}
static ndr5_Status h_unpin(Ndr5h*g,unsigned w,ndr5_Token t){assert(w==1&&g->held&&t.r.generation==g->ref.generation);g->held=false;return g->unpin_fail?ndr5_STALE:ndr5_OK;}
#include "ndr_ioc_native_authority.h"
static bool exact(void*v,uint64_t id,nq_native_claim*out){if(!v||id!=7)return false;*out=*(nq_native_claim*)v;return true;}
int main(void){nq_native_claim p={.flow={.permit={.scope={.capture=1,.realm=3,.family=4,.protocol=6,.src={192,0,2,1},.dst={192,0,2,2},.sport=1234,.dport=80,.tags=1,.tpid={0x8100},.vid={10}},.from=1,.until=20,.reason=NJ_ATTACK},.id=7,.serial=1,.target_generation=4,.episode=5,.run={1}},.permit_words={1,2,3,4},.slot=3,.vector=1};Ndr5h g={.ref={3,4}};g.s.v[H_GEN]=4;g.s.v[H_EPOCH]=5;g.s.v[H_ACTIVE]=1;g.s.v[H_PROVEN]=5;memcpy(g.s.v+H_PERMIT0,p.permit_words,sizeof p.permit_words);nq_native_context c={&g,1,9,exact,&p};nq_proof out;
 assert(nq_native_resolve(&c,7,&out)&&out.id==7&&!g.held);unsigned reads=g.reads;assert(!nq_native_resolve(&c,8,&out)&&!out.id&&g.reads==reads);p.vector=0;assert(!nq_native_resolve(&c,7,&out)&&g.reads==reads);p.vector=1;p.slot++;assert(!nq_native_resolve(&c,7,&out)&&!g.held);p.slot--;g.ref.generation++;assert(!nq_native_resolve(&c,7,&out)&&!g.held);g.ref.generation--;g.s.v[H_EPOCH]++;assert(!nq_native_resolve(&c,7,&out)&&!g.held);g.s.v[H_EPOCH]--;g.s.v[H_PROVEN]=0;assert(!nq_native_resolve(&c,7,&out)&&!g.held);g.s.v[H_PROVEN]=5;g.s.v[H_REVOKED]=1;assert(!nq_native_resolve(&c,7,&out)&&!g.held);g.s.v[H_REVOKED]=0;g.s.v[H_ACTIVE]=0;assert(!nq_native_resolve(&c,7,&out)&&!g.held);g.s.v[H_ACTIVE]=1;g.s.v[H_PERMIT2]++;assert(!nq_native_resolve(&c,7,&out)&&!g.held);g.s.v[H_PERMIT2]--;g.deny=true;assert(!nq_native_resolve(&c,7,&out)&&!g.held);g.deny=false;g.unpin_fail=true;assert(!nq_native_resolve(&c,7,&out)&&!g.held);g.unpin_fail=false;c.ctx=NULL;assert(!nq_native_resolve(&c,7,&out)&&!g.held);c.ctx=&p;assert(nq_native_resolve(&c,7,&out)&&!g.held);puts("PASS native authority ABI fixture: exact source claim, target slot/generation/episode/vector/permit, revoked/closed/missing/unpin faults");return 0;}
