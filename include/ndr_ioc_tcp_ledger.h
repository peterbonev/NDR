#ifndef NDR_IOC_TCP_LEDGER_H
#define NDR_IOC_TCP_LEDGER_H
#include "ndr_ioc_native_resolver.h"
/* Cold restricted reconstruction reference, not the native TCP owner.
 * Issued packet identities must come from the trusted retention owner.
 * Input order is TCP stream order, not capture order. No retransmissions,
 * gaps, IPv4 fragments, VLAN, TCP options, sequence wrap or partial capture.
 * The caller supplies the trusted object start sequence and exact tuple. */
typedef struct {uint8_t src[4],dst[4];uint16_t sport,dport;uint32_t first_seq;} nl_tcp_scope;
typedef struct {const HfxPsSlab *slab;HfxPersistentRef ref;ni_ref packet;} nl_issued;
int nl_tcp_ledger(const nl_issued *,unsigned,const nl_tcp_scope *,uint64_t capture,uint64_t session,unsigned direction,uint8_t *scratch,size_t capacity,nk_native_entry *,nj_span *,uint64_t *bytes);
#endif
