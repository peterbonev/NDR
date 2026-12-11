#ifndef NDR_IOC_HISTORY_H
#define NDR_IOC_HISTORY_H
#include "ndr_ioc_provenance.h"
/* Caller binds this trusted journal to the original capture and verifies its
 * external identity/integrity. A generation number alone is not globally unique. */
int nl_history_match(hr_store *history,const nj_candidate *candidate);
int nl_append_verified(int fd,const nj_object *,const nk_ledger *,nk_profile,nk_read_frame,void *,hr_store *history,nj_binding *);
#endif
