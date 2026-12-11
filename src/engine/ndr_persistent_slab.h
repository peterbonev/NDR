#ifndef HFX_NDR_PERSISTENT_SLAB_H
#define HFX_NDR_PERSISTENT_SLAB_H
/* NDR disk ABI v1. Cold evidence export only; one writer per file.
 * No mmap, native struct serialization, DB, truncation or reopening to append.
 * Recovery after writer quiescence; references originate from writer/scan.
 * Fast mode checks framing only, not payload integrity. Forensic SHA-256 is
 * integrity evidence, not a signature, external timestamp or chain of custody. */
#include "ndr_arena_ref.h"
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#define HFX_PS_BOOT 96u
#define HFX_PS_HEAD 80u
#define HFX_PS_TAIL 64u
#define HFX_PS_MAX_CAP (16u*1024u*1024u)
typedef enum { HFX_PS_FORENSIC=0,HFX_PS_FAST=1 } HfxPsMode;
typedef enum { HFX_PS_OK,HFX_PS_INVALID,HFX_PS_FULL,HFX_PS_IO,HFX_PS_TORN,HFX_PS_CORRUPT,HFX_PS_STOP } HfxPsStatus;
typedef struct {
    uint64_t mono,utc,original,source_offset;
    uint32_t section,wire,cap,dlt,iface;
} HfxPsRecord;
typedef struct {
    int fd;bool writable,poisoned;
    uint8_t boot[HFX_PS_BOOT];
    uint64_t end,count,limit;
    uint32_t max_cap,owner;
    HfxPsMode mode;
} HfxPsSlab;
typedef bool (*HfxPsVisit)(void*,HfxPersistentRef,const HfxPsRecord*,const uint8_t*);
/* Fresh output descriptor. File name is a single component in trusted dirfd.
 * Boot and directory entry synced before returning OK. Random nonzero slab ID.
 * Explicit mode FAST is required to omit all packet hashing. */
HfxPsStatus hfx_ps_create(HfxPsSlab*,int,const char*,const uint8_t[16],uint32_t,HfxPsMode,uint32_t,uint64_t);
/* Returns a durable reference only after both syncs succeed. IO poisons writer;
 * outcome of failed final sync is uncertain until a later recovery. */
HfxPsStatus hfx_ps_append(HfxPsSlab*,const HfxPsRecord*,const uint8_t*,HfxPersistentRef*);
/* Recover committed prefix read-only. TORN = incomplete suffix, CORRUPT =
 * invalid complete framing/digest. Never modifies file; new slab on restart.
 * Expected mode is mandatory; no silent downgrade.
 * Caller supplies at least max_cap scratch bytes. Callback sees borrowed data.
 * All statuses after valid boot leave reader open for explicit close. */
HfxPsStatus hfx_ps_recover(HfxPsSlab*,int,const char*,HfxPsMode,uint8_t*,size_t,HfxPsVisit,void*);
/* O(1) pread of a trusted issued/recovered offset in the validated prefix.
 * Not a proof that arbitrary hostile offsets in fast-mode payloads are boundaries. */
HfxPsStatus hfx_ps_read(const HfxPsSlab*,HfxPersistentRef,HfxPsRecord*,uint8_t*,size_t);
bool hfx_ps_close(HfxPsSlab*);
#endif
