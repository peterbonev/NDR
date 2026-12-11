#ifndef NDR_VERIFIED_ABSORPTION_H
#define NDR_VERIFIED_ABSORPTION_H
/* Cold U.19 -> U.24 bridge. Trusted, quiescent evidence directory and
 * immutable caller inputs required for the entire synchronous call. The
 * original transaction path is never reopened after verification. No live
 * authority, native forest attachment or independent source durability proof. */
#include "ndr_evidence_slab_verify.h"
#include "ndr_variable_arena.h"
_Static_assert(ET_HEAD==NA_HEAD && ET_REF==NA_REF && ET_TAIL==NA_TAIL && ET_MAX==NA_MAX,"incompatible transaction ABI");
typedef struct {uint8_t head[ET_HEAD],tail[ET_TAIL];const EtRef *refs;uint64_t terminal;} NvWire;
/* Encode the exact verified canonical envelope, not arbitrary disk bytes.
 * Bounded stack, including reads crossing record boundaries. */
static inline bool nv_read(void*v,uint64_t off,uint8_t*out,size_t n){
    const NvWire*w=v;if(!w||(!out&&n)||off>w->terminal+ET_TAIL||n>w->terminal+ET_TAIL-off)return false;
    while(n){const uint8_t*p;size_t at,len;uint8_t ref[ET_REF];
        if(off<ET_HEAD){p=w->head;at=(size_t)off;len=ET_HEAD;}
        else if(off<w->terminal){uint64_t x=off-ET_HEAD;et_ref(ref,w->refs+x/ET_REF);p=ref;at=(size_t)(x%ET_REF);len=ET_REF;}
        else {p=w->tail;at=(size_t)(off-w->terminal);len=ET_TAIL;}
        size_t k=n<len-at?n:len-at;memcpy(out,p+at,k);out+=k;off+=k;n-=k;
    }return true;
}
/* No caller-provided receipt or verified flag. Always verify even on replay.
 * Low-level U.24 functions remain experimental internal APIs; this wrapper
 * is not a security sandbox against arbitrary in-process C callers. */
static inline NaResult nv_absorb(Va*a,int dir,const char*tx,const EtPrepare*p,const EtRef*r,const NdrEvDescriptor*d,size_t n,const EvsSlab*spec,size_t ns,const NdrEvPermit*permit,const NdrEvSpan*spans,size_t nspans,uint64_t total,uint8_t*scratch,size_t cap,NaIdentity*out){
    if(!out)return NA_HOLD;
    *out=(NaIdentity){0};if(!a||a->hold)return NA_HOLD;
    EtReceipt receipt;if(!evs_verify(dir,tx,p,r,d,n,spec,ns,permit,spans,nspans,total,scratch,cap,&receipt))return NA_HOLD;
    if(receipt.count!=n||receipt.terminal_offset!=ET_HEAD+(uint64_t)n*ET_REF)return NA_HOLD;
    NvWire w={.refs=r,.terminal=receipt.terminal_offset};
    et_head(w.head,&receipt.prepare,receipt.count);memcpy(w.tail,"NDRCOM01",8);memcpy(w.tail+8,receipt.prepare.run,16);
    et_put(w.tail+24,receipt.prepare.tx);et_put(w.tail+32,w.terminal);memcpy(w.tail+48,receipt.seal,32);
    return na_submit_verified(nv_read,&w,w.terminal+ET_TAIL,va_publish,a,out);
}
#endif
