#ifndef NDR_IOC_COMMIT_H
#define NDR_IOC_COMMIT_H
#include "ndr_ioc_journal_identity.h"
/* Cold path, single writer, separately durable files in trusted directory.
 * Caller supplies already durable directory entries and known-clean append
 * files, and never reopens an uncertain suffix for append.
 * Only a verified attestation is a published historical binding. An orphan
 * binding is not published. After any failed append retire both writers.
 * A recovery caller must independently verify each attestation via callback. */
typedef int (*no_verify)(void *,const uint8_t[NM_ATTEST_BYTES],const nj_binding *);
int no_publish(int binding_fd,int attest_fd,const nj_object *,const nk_ledger *,nk_profile,nk_read_frame,void *,hr_store *,const nm_identity *,nj_binding *);
nk_scan_status no_recover(int binding_fd,int attest_fd,no_verify,void *,uint64_t *verified_bytes,uint64_t *records);
#endif
