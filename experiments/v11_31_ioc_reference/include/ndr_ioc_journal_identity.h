#ifndef NDR_IOC_JOURNAL_IDENTITY_H
#define NDR_IOC_JOURNAL_IDENTITY_H
#include "ndr_ioc_history.h"
#define NM_ATTEST_BYTES 160u
typedef struct {uint8_t journal_id[16],sha256[32];uint64_t generation,bytes;} nm_identity;
/* Trusted expected identity comes from an independent catalog. No trust is
 * conferred by hashing untrusted input. Cold path only; no live authority. */
int nm_identity_measure(const hr_store *,const uint8_t journal_id[16],nm_identity *);
int nm_identity_match(const hr_store *,const nm_identity *);
/* Canonical envelope for an already durable, independently verified binding.
 * Does not append or authenticate the trusted catalog. Caller must publish
 * this envelope durably and separately verify referenced binding bytes. */
int nm_attest(const hr_store *,const nm_identity *,nk_profile,const nj_binding *,uint8_t out[NM_ATTEST_BYTES]);
int nm_attest_check(const hr_store *,const nm_identity *,nk_profile,const nj_binding *,const uint8_t *,size_t);
#endif
