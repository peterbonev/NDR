#ifndef NDR_IOC_CATALOG_H
#define NDR_IOC_CATALOG_H
#include "ndr_ioc_owner_span.h"
#include "ndr_ioc_native_resolver.h"
/* One shard owner; no concurrent access to this catalog. Explicit quiescence
 * before cold export/cleanup. Pool identity is bound once by the caller.
 * Register with the capture owner's original live lease still held. Native
 * tokens are not persisted; the capture owner supplies stable source identity.
 * Selection pins at most one lease per selected frame. No allocation or I/O
 * in registration/selection. Bounded capacity; failure invalidates epoch. */
#define PP_MAX_SLOTS 4096u
#define PP_VFD (-2)
typedef bool (*pp_pin_fn)(void *,uint64_t,uint32_t *);
typedef bool (*pp_drop_fn)(void *,uint64_t);
typedef bool (*pp_read_fn)(void *,uint64_t,uint8_t *,uint32_t);
typedef struct {pp_pin_fn pin;pp_drop_fn drop;pp_read_fn read;void *ctx;} pp_pool;
typedef struct {uint64_t token;ni_ref packet;HfxPsRecord meta;uint32_t selected;} pp_slot;
typedef struct {uint64_t token;ni_ref packet;HfxPsRecord meta;HfxPersistentRef durable;bool pinned,indexed;} pp_entry;
typedef struct {pp_slot *slots;pp_entry *entries;unsigned slots_n,cap,used;pp_pool pool;uint8_t run[16];uint32_t owner;bool failed,closed;} pp_catalog;
bool pp_init(pp_catalog *,pp_slot *,unsigned,pp_entry *,unsigned,pp_pool,const uint8_t[16],uint32_t);
bool pp_register(pp_catalog *,uint64_t,const ni_ref *,const HfxPsRecord *);
bool pp_map(void *,int,uint64_t,uint32_t,HfxIocOwnerRef *);
/* Cold authorization must derive from independently validated attack/quarantine
 * scope, not IOC lookup. Full immutable frame is supplied to validator. No
 * persistent write on denial; caller must release the epoch after decision. */
typedef bool (*pp_authorize)(void *,const ni_ref *,const HfxPsRecord *,const uint8_t *);
HfxPsStatus pp_export(pp_catalog *,unsigned,HfxPsSlab *,uint8_t *,size_t,pp_authorize,void *);
/* Release all independently owned leases; seal the catalog against further
 * registration/export. Reinitialize only after successful release. */
bool pp_release(pp_catalog *);
/* Cold conversion of a sealed, contiguous native owner log to durable packet
 * spans. No inference of object boundary, session validity or payload bounds.
 * Clip only at caller-supplied trusted object boundary. Reject failed/held
 * epochs. Catalog entries must be recovered and verified independently next. */
bool pp_spans(const pp_catalog *,const HfxIocOwnerLog *,bool,uint64_t,unsigned,uint64_t,uint64_t,nj_span *,unsigned,unsigned *);
/* Compare independently selected ledgers allowing splitting/coalescing,
 * but never substitute a different packet or different byte offsets. */
bool pp_same_selection(const nj_span *,unsigned,const nj_span *,unsigned,uint64_t);
#endif
