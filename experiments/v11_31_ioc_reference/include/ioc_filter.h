#ifndef HFX_IOC_FILTER_H
#define HFX_IOC_FILTER_H
#include <stddef.h>
#include <stdint.h>
#define IOC_KEY_BYTES 515u
#define IOC_ROW_BYTES 563u
#define IOC_MAX_HITS 64u
/* Borrowed immutable bytes; caller must retain verified backing arena. */
typedef struct { const uint8_t *bytes; uint32_t count; } ioc_view;
typedef enum { IOC_INVALID=-1, IOC_MISS=0, IOC_CANDIDATE=1 } ioc_result;
typedef struct { uint32_t n; uint64_t record_offsets[IOC_MAX_HITS]; } ioc_hits;
int ioc_open(ioc_view *out, const void *bytes, size_t length);
/* Key: type byte, big-endian uint16 length, canonical bytes, zero padding.
 * Returns evidence offsets into immutable index, never an alarm. */
ioc_result ioc_lookup(const ioc_view *v,const uint8_t key[IOC_KEY_BYTES],uint64_t now,ioc_hits *hits);
#endif
