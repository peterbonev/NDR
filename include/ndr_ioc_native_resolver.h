#ifndef NDR_IOC_NATIVE_RESOLVER_H
#define NDR_IOC_NATIVE_RESOLVER_H
#include "ndr_ioc_provenance.h"
#include "ndr_persistent_slab.h"
/* Cold resolver. Catalog is owned by trusted reconstruction/export owner;
 * native slab does not persist capture sequence, session or payload bounds.
 * It must map exact issued identities to immutable, recovered slab handles. */
typedef struct {const HfxPsSlab *slab;ni_ref packet;HfxPersistentRef ref;uint64_t session;unsigned direction;uint32_t payload_offset,payload_len;} nk_native_entry;
typedef int (*nk_catalog_get)(void *,const nj_span *,nk_native_entry *);
typedef struct {nk_catalog_get get;void *catalog;uint8_t *scratch;size_t capacity;} nk_native_context;
/* Only forensic slabs, no silent fallback to FAST. */
int nk_native_read(void *,const nj_span *,uint64_t,unsigned,nk_frame *);
#endif
