#ifndef NDR_EVIDENCE_INTEGRITY_H
#define NDR_EVIDENCE_INTEGRITY_H
/* Capture-byte integrity only; caller binds this record to an immutable
 * generation/identity. Default zero mode is forensic. Fast mode provides
 * no cryptographic integrity claim and never invokes the hash provider. */
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <openssl/sha.h>
#include <openssl/crypto.h>
typedef enum { NDR_FORENSIC=0, NDR_FAST=1 } NdrEvidenceMode;
typedef struct { uint8_t digest[SHA256_DIGEST_LENGTH]; size_t length; NdrEvidenceMode mode; bool hashed; } NdrEvidenceSeal;
#ifndef NDR_EVIDENCE_HASH
#define NDR_EVIDENCE_HASH SHA256
#endif
/* Cold startup before any workers use the provider. No fast-mode call. */
static inline bool ndr_evidence_prepare(NdrEvidenceMode mode){
    if(mode==NDR_FAST)return true;
    if(mode!=NDR_FORENSIC)return false;
    uint8_t digest[SHA256_DIGEST_LENGTH];
    return NDR_EVIDENCE_HASH((const unsigned char*)"",0,digest)!=NULL;
}
static inline bool ndr_evidence_seal(NdrEvidenceSeal*s,NdrEvidenceMode mode,const void*p,size_t n){
    if(!s)return false;
    *s=(NdrEvidenceSeal){0};
    if(!p||(mode!=NDR_FORENSIC&&mode!=NDR_FAST))return false;
    s->mode=mode;s->length=n;
    if(mode==NDR_FAST)return true;
    s->hashed=NDR_EVIDENCE_HASH(p,n,s->digest)!=NULL;return s->hashed;
}
static inline bool ndr_evidence_verify(const NdrEvidenceSeal*s,NdrEvidenceMode mode,const void*p,size_t n){
    if(!s||!p||n!=s->length||mode!=s->mode)return false;
    if(mode==NDR_FAST)return !s->hashed;
    if(mode!=NDR_FORENSIC||!s->hashed)return false;
    uint8_t digest[SHA256_DIGEST_LENGTH];
    return NDR_EVIDENCE_HASH(p,n,digest)!=NULL&&CRYPTO_memcmp(digest,s->digest,sizeof digest)==0;
}
#endif
