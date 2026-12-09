#ifndef NDR_IOC_SPAN_SELECT_H
#define NDR_IOC_SPAN_SELECT_H
#include "ndr_ioc_tcp_ledger.h"
/* Cold independent reconstruction reference. Trusted owner supplies object
 * start, length, run ID and all issued packet refs. No inference of session
 * identity from TCP tuple alone. Strict Ethernet IPv4/IPv6 (no fragments or
 * IPv6 extensions), <=4 VLAN tags, TCP ACK/PSH payload. Compare every selected
 * overlap byte; conflicts HOLD, identical retransmissions omitted. */
typedef struct {uint8_t run[16],ipver,src[16],dst[16],tags;uint16_t tpid[4],vid[4],sport,dport;uint32_t first_seq,bytes;} np_scope;
typedef struct {unsigned input;uint32_t start,end,payload,full_len,skip;} np_piece;
/* Caller supplies independent non-overlapping scratch buffers, piece and output
 * arrays of n slots. No payload accumulation or heap allocation. On failure
 * count remains zero; partial arrays must not be used. */
int np_select(const nl_issued*,unsigned,const np_scope*,uint64_t capture,uint64_t session,unsigned direction,uint8_t*,uint8_t*,size_t,np_piece*,nk_native_entry*,nj_span*,unsigned*count);
#endif
