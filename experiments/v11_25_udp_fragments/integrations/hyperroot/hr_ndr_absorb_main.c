/* Standalone cold-path HyperROOT NDR evidence importer; linked separately from
 * the model inference and KV-paging runtime. */
#define _POSIX_C_SOURCE 200809L
#include "hr_ndr_evidence.h"
#include <stdio.h>
#include <stdint.h>
#include <inttypes.h>
int main(int argc,char **argv){
    if(argc!=5){
        fputs("usage: hr_ndr_absorb NDR_root.bin NDR_journal.bin ed25519_pubkey.raw HyperROOT_dir\n",stderr);
        return 2;
    }
    HRNdrImportReport r={0};
    if(hr_ndr_import_verified(argv[1],argv[2],argv[3],argv[4],&r)){
        fputs("HOLD: source signature, journal, target integrity, permissions, or append failure\n",stderr);
        return 1;
    }
    printf("{\"status\":\"ABSORBED\",\"source_records\":%" PRIu64 ",\"added\":{\"G01\":%" PRIu64 ",\"G02\":%" PRIu64 ",\"G04\":%" PRIu64 "},\"mode\":\"COLD_APPEND_ONLY_ROOT_BY_ORDINAL\",\"reapplies_live_permits\":false}\n",
        r.source_records,r.added_g01,r.added_g02,r.added_g04);
    return 0;
}
