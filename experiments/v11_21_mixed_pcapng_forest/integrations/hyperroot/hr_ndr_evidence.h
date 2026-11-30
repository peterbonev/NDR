/* Native HyperROOT NDR evidence-root backend (cold path, C11).
 * All operations are synchronous. No scheduler, database, mmap or replay.
 * root slots are append-only and addressed by 128 + (ordinal-1)*640.
 */
#ifndef HR_NDR_EVIDENCE_H
#define HR_NDR_EVIDENCE_H
#include <stdint.h>
#include <stddef.h>
typedef struct {
    uint64_t source_records;
    uint64_t added_g01,added_g02,added_g04;
} HRNdrImportReport;
/* Return 0 on fully verified absorption, nonzero on HOLD (never auto-repair). */
int hr_ndr_import_verified(const char *ndr_root_path,const char *ndr_journal_path,
                           const char *public_key_path,const char *hyperroot_directory,
                           HRNdrImportReport *report);
/* O(1) persistent read of one root node. Public key is exactly 32 raw bytes.
 * The result remains signed historical evidence, NEVER a live attack permit. */
int hr_ndr_read_record(const char *root_file_path,const uint8_t public_key[32],
                       uint32_t root_id,uint32_t ordinal,uint8_t out_ndr_record[512]);
#endif
