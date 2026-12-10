#ifndef NDR_IOC_CATALOG_INDEX_H
#define NDR_IOC_CATALOG_INDEX_H
#include "ndr_ioc_catalog.h"
#define PP_INDEX_BYTES 160u
/* One new externally identified O_APPEND regular file per slab; exclusive
 * cold writer. Caller creates and syncs parent directory before use. Native
 * slab append precedes index commit. Orphan slab records are NOT published.
 * Digest is integrity, not authentication. Never reopen to append. */
typedef struct {int fd;uint64_t end;uint8_t slab[16],run[16];uint32_t owner;bool poisoned;} pp_index_writer;
typedef struct {ni_ref packet;HfxPsRecord meta;HfxPersistentRef ref;} pp_index_record;
bool pp_index_init(pp_index_writer *,int,const HfxPsSlab *);
HfxPsStatus pp_export_indexed(pp_catalog *,unsigned,HfxPsSlab *,pp_index_writer *,uint8_t *,size_t,pp_authorize,void *);
/* Native slab must have completed recovery successfully; issued[] is the
 * trusted list of record offsets emitted by that recovery, strictly sorted.
 * Caller holds exclusive read-only immutable files and supplies all buffers.
 * Returns committed prefix count on TORN; other non-OK => do not use output. */
nk_scan_status pp_index_recover(int,const HfxPsSlab *,const uint64_t *,size_t,uint8_t *,size_t,pp_index_record *,unsigned,unsigned *);
#endif
