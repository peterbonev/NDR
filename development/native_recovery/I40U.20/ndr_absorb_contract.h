#ifndef NDR_ABSORB_CONTRACT_H
#define NDR_ABSORB_CONTRACT_H
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
/* Experimental cold-path contract, not a forest backend. All byte arrays
 * are canonical U.18 wire bytes produced by U.19 verified inputs. */
#define NA_HEAD 96u
#define NA_REF 64u
#define NA_TAIL 80u
#define NA_MAX 1048576u
typedef enum { NA_HOLD=0, NA_CREATED, NA_DUPLICATE, NA_CONFLICT, NA_UNCERTAIN } NaResult;
typedef struct { uint32_t root; uint64_t node; } NaIdentity;
typedef struct { uint8_t run[16]; uint64_t tx; } NaKey;
typedef bool (*NaRead)(void *ctx, uint64_t offset, uint8_t *out, size_t n);
/* Backend must compare the complete canonical bytes, not just the key or
 * seal (FAST seal is zero). The key, native identity and all references
 * become visible in one durable atomic commit. Uncertain returns no ID.
 * Reader is synchronous, valid only during the call. No live authority. */
typedef NaResult (*NaPublish)(void *ctx, const NaKey *key, uint64_t size,
                              NaRead read, void *source, NaIdentity *out);
static inline uint64_t na_get(const uint8_t *p){
    uint64_t v=0; for(unsigned i=0;i<8;i++) v=(v<<8)|p[i]; return v;
}
static inline bool na_any(const uint8_t *p,size_t n){while(n--)if(*p++)return true;return false;}
/* Caller must run U.19 verifier on these exact immutable bytes and retain
 * exclusive ownership until publish returns. This checks framing only;
 * it does not authenticate evidence or establish prior fsync durability. */
static inline NaResult na_submit_verified(NaRead read,void *source,uint64_t size,
    NaPublish publish,void *backend,NaIdentity *out){
    if(!out)return NA_HOLD;
    *out=(NaIdentity){0};
    if(!read||!publish||size<NA_HEAD+NA_REF+NA_TAIL)return NA_HOLD;
    uint8_t h[NA_HEAD],t[NA_TAIL],b[NA_REF];
    if(!read(source,0,h,sizeof h)||memcmp(h,"NDRPRE01",8)||!na_any(h+8,16)||
       !na_get(h+24)||h[32]>1||na_any(h+33,7)||!na_get(h+40)||na_any(h+88,8))return NA_HOLD;
    uint64_t n=na_get(h+48);
    if(!n||n>NA_MAX||size!=NA_HEAD+n*NA_REF+NA_TAIL)return NA_HOLD;
    bool forensic=h[32]==0;
    if(na_any(h+56,32)!=forensic)return NA_HOLD;
    for(uint64_t i=0;i<n;i++){
        if(!read(source,NA_HEAD+i*NA_REF,b,sizeof b)||!na_any(b,16)||
           !na_get(b+16)||!na_get(b+24)||na_any(b+32,32)!=forensic)return NA_HOLD;
    }
    uint64_t off=size-NA_TAIL;
    if(!read(source,off,t,sizeof t)||memcmp(t,"NDRCOM01",8)||memcmp(t+8,h+8,24)||
       na_get(t+32)!=off||na_any(t+40,8)||na_any(t+48,32)!=forensic)return NA_HOLD;
    NaKey key={.tx=na_get(h+24)};memcpy(key.run,h+8,16);
    NaIdentity id={0};NaResult r=publish(backend,&key,size,read,source,&id);
    if(r==NA_CREATED||r==NA_DUPLICATE){if(!id.root||!id.node||id.root==UINT32_MAX||id.node==UINT64_MAX)return NA_UNCERTAIN;*out=id;return r;}
    if(r==NA_CONFLICT||r==NA_UNCERTAIN||r==NA_HOLD)return r;
    return NA_UNCERTAIN;
}
#endif
