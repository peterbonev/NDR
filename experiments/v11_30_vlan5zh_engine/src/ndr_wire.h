#ifndef NDR_WIRE_H
#define NDR_WIRE_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <limits.h>

/* Layout descriptors only: never cast a capture buffer to these types. */
typedef struct { uint8_t dst[6],src[6],type[2]; } NdrEth;
typedef struct { uint8_t tci[2],type[2]; } NdrVlan;
typedef struct { uint8_t packet_type[2],hatype[2],halen[2],addr[8],type[2]; } NdrSll;
typedef struct { uint8_t type[2],reserved[2],ifindex[4],hatype[2],packet_type,halen,addr[8]; } NdrSll2;
typedef struct { uint8_t version_ihl,dscp,total[2],id[2],fragment[2],ttl,protocol,checksum[2],src[4],dst[4]; } NdrIp4;
typedef struct { uint8_t version_flow[4],payload[2],next,hop,src[16],dst[16]; } NdrIp6;
typedef struct { uint8_t next,length; } NdrIp6Ext;
typedef struct { uint8_t next,reserved,fragment[2],id[4]; } NdrIp6Frag;
typedef struct { uint8_t next,length,reserved[2],spi[4],sequence[4]; } NdrAh;
typedef struct { uint8_t src[2],dst[2],seq[4],ack[4],offset,flags,window[2],checksum[2],urgent[2]; } NdrTcp;
typedef struct { uint8_t src[2],dst[2],length[2],checksum[2]; } NdrUdp;
typedef struct { uint8_t type,code,checksum[2]; } NdrIcmp;
typedef struct { uint8_t htype[2],ptype[2],hlen,plen,operation[2]; } NdrArp;
typedef struct { uint8_t id[2],flags[2],qd[2],an[2],ns[2],ar[2]; } NdrDns;
typedef struct { uint8_t type,version[2],length[2]; } NdrTlsRecord;
#define NDR_WIRE_SIZE(T,N) _Static_assert(sizeof(T)==(N) && _Alignof(T)==1,#T " layout")
#define NDR_WIRE_OFF(T,F,N) _Static_assert(offsetof(T,F)==(N),#T "." #F " offset")
_Static_assert(CHAR_BIT==8,"octets required");
NDR_WIRE_SIZE(NdrEth,14); NDR_WIRE_OFF(NdrEth,type,12);
NDR_WIRE_SIZE(NdrVlan,4); NDR_WIRE_OFF(NdrVlan,type,2);
NDR_WIRE_SIZE(NdrSll,16); NDR_WIRE_OFF(NdrSll,type,14);
NDR_WIRE_SIZE(NdrSll2,20); NDR_WIRE_OFF(NdrSll2,type,0);
NDR_WIRE_SIZE(NdrIp4,20); NDR_WIRE_OFF(NdrIp4,total,2); NDR_WIRE_OFF(NdrIp4,fragment,6); NDR_WIRE_OFF(NdrIp4,protocol,9); NDR_WIRE_OFF(NdrIp4,src,12); NDR_WIRE_OFF(NdrIp4,dst,16);
NDR_WIRE_SIZE(NdrIp6,40); NDR_WIRE_OFF(NdrIp6,payload,4); NDR_WIRE_OFF(NdrIp6,next,6); NDR_WIRE_OFF(NdrIp6,src,8); NDR_WIRE_OFF(NdrIp6,dst,24);
NDR_WIRE_SIZE(NdrIp6Ext,2); NDR_WIRE_SIZE(NdrIp6Frag,8); NDR_WIRE_OFF(NdrIp6Frag,fragment,2); NDR_WIRE_SIZE(NdrAh,12);
NDR_WIRE_SIZE(NdrTcp,20); NDR_WIRE_OFF(NdrTcp,offset,12); NDR_WIRE_OFF(NdrTcp,flags,13);
NDR_WIRE_SIZE(NdrUdp,8); NDR_WIRE_SIZE(NdrIcmp,4); NDR_WIRE_SIZE(NdrArp,8); NDR_WIRE_SIZE(NdrDns,12); NDR_WIRE_SIZE(NdrTlsRecord,5);
#undef NDR_WIRE_SIZE
#undef NDR_WIRE_OFF

/* Callers must retain an immutable capture-pool lease while a view is used. */
static inline const uint8_t *ndr_wire_at(const uint8_t *b,size_t n,size_t off,size_t need){
    return b && off<=n && need<=n-off ? b+off : NULL;
}
#define NDR_WIRE_AT(B,N,O,T) ndr_wire_at((B),(N),(O),sizeof(T))
/* Accessors require a previously validated prefix. No packed casts or bitfields. */
#define NDR_WIRE_FIELD(P,T,F) ((const uint8_t *)(P)+offsetof(T,F))
#define NDR_WIRE_U8(P,T,F) (*NDR_WIRE_FIELD(P,T,F))
static inline uint16_t ndr_wire_be16(const uint8_t *p){return (uint16_t)(((uint16_t)p[0]<<8)|p[1]);}
static inline uint32_t ndr_wire_be32(const uint8_t *p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
#define NDR_WIRE_U16(P,T,F) ndr_wire_be16(NDR_WIRE_FIELD(P,T,F))
#define NDR_WIRE_U32(P,T,F) ndr_wire_be32(NDR_WIRE_FIELD(P,T,F))
#endif
