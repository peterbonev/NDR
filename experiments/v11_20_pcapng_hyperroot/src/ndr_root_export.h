/* HF-X NDR V11.16: authenticated, append-only attack-pattern root export.
 * This is a persistent NDR root-format adapter, NOT a claim that the upstream
 * HyperROOT runtime has imported the root. No mmap/DB/scheduler/queue.
 * Only cold/admin worker may call. Every admitted record embeds the complete
 * signed permit, binds to a durable V11.15 final journal record, and chains
 * record digests. Reader never replays old proof into live runtime.
 */
#ifndef NDR_ROOT_EXPORT_H
#define NDR_ROOT_EXPORT_H
#include "ndr_control_mailbox.h"
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <inttypes.h>

#define HFX_NR_BOOT 128u
#define HFX_NR_REC 512u
#define HFX_NR_ROOT_G01 UINT32_C(0x4e440101)
#define HFX_NR_ROOT_G02 UINT32_C(0x4e440102)
#define HFX_NR_ROOT_G04 UINT32_C(0x4e440104)
static const uint8_t HFX_NR_BMAG[8]={'H','F','X','N','R','1','6',1};
static const uint8_t HFX_NR_RMAG[8]={'H','F','X','N','R','R','1',6};
typedef struct {
    int fd;
    uint64_t next_seq;
    uint64_t last_final_seq;
    uint64_t root_ordinal[3];
    uint8_t prev_digest[32];
    uint8_t run_nonce[16],journal_slab_id[16];
    bool poisoned;
#ifdef HFX_TEST_FAULTS
    uint64_t fail_seq;
#endif
} HfxRootExport;
static uint32_t hfx_nr_root(uint8_t v){
    return v==HFX_EVID_G01?HFX_NR_ROOT_G01:
        v==HFX_EVID_G02?HFX_NR_ROOT_G02:
        v==HFX_EVID_G04?HFX_NR_ROOT_G04:0u;
}
static int hfx_nr_vector_index(uint8_t v){
    return v==HFX_EVID_G01?0:v==HFX_EVID_G02?1:v==HFX_EVID_G04?2:-1;
}
static bool hfx_nr_sig_ok(const uint8_t permit[HFX_PERMIT_TOTAL],const uint8_t pub[32]){
    if(memcmp(permit,HFX_PERMIT_MAGIC,8)!=0)return false;
    EVP_PKEY *p=EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,NULL,pub,32);
    if(!p)return false;
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();
    int ok=ctx&&EVP_DigestVerifyInit(ctx,NULL,NULL,NULL,p)==1&&
        EVP_DigestVerify(ctx,permit+HFX_PERMIT_WIRE,64,permit,HFX_PERMIT_WIRE)==1;
    EVP_MD_CTX_free(ctx);EVP_PKEY_free(p);
    return ok==1;
}
static bool hfx_nr_arena_open(HfxRootExport *r,const char *path,
                              const HfxEvidenceArena *j,const HfxAttackIndex *a){
    if(!r||!path||!j||j->fd<0||j->poisoned||!a)return false;
    memset(r,0,sizeof *r);r->fd=-1;r->next_seq=1;
    uint8_t oldboot[HFX_J_BOOT];
    if(!hfx_j_read_exact(j->fd,oldboot,sizeof oldboot,0)||
       memcmp(oldboot,HFX_J_BOOT_MAGIC,8)!=0||
       hfx_j_crc32(oldboot,60)!=hfx_proof_be32(oldboot+60))return false;
    int fd=open(path,O_RDWR|O_CREAT|O_EXCL|O_APPEND|O_CLOEXEC|O_NOFOLLOW,0600);
    if(fd<0)return false;
    struct stat s;
    if(fstat(fd,&s)!=0||!S_ISREG(s.st_mode)||(s.st_mode&077u)||s.st_size){
        close(fd);return false;
    }
    uint8_t boot[HFX_NR_BOOT]={0};
    memcpy(boot,HFX_NR_BMAG,8);hfx_j_be32(boot+8,HFX_NR_BOOT);
    hfx_j_be32(boot+12,HFX_NR_REC);
    if(getrandom(boot+16,16,0)!=16){close(fd);return false;}
    memcpy(boot+32,oldboot+16,16); /* immutable journal slab ID */
    memcpy(boot+48,a->run_nonce,16);
    hfx_j_be32(boot+64,HFX_NR_ROOT_G01);
    hfx_j_be32(boot+68,HFX_NR_ROOT_G02);
    hfx_j_be32(boot+72,HFX_NR_ROOT_G04);
    hfx_j_be32(boot+124,hfx_j_crc32(boot,124));
    if(!hfx_j_write_exact(fd,boot,sizeof boot)||fdatasync(fd)!=0||
       !hfx_j_fsync_parent(path)){close(fd);return false;}
    r->fd=fd;memcpy(r->run_nonce,a->run_nonce,16);
    memcpy(r->journal_slab_id,oldboot+16,16);
    return true;
}
static void hfx_nr_arena_close(HfxRootExport *r){
    if(r&&r->fd>=0){close(r->fd);r->fd=-1;}
}
/* The source is not allowed to be a bare status code or an unverified claim.
 * It MUST be the exact signed permit already durably admitted into HFXJ15.
 * This export operation is intentionally idempotence-checked against the
 * immediately preceding FINAL record. All permits are private bytes.
 */
static bool hfx_nr_publish(HfxRootExport *r,const HfxEvidenceArena *j,
    HfxAttackIndex *a,const uint8_t permit[HFX_PERMIT_TOTAL],const uint8_t pub[32]){
    if(!r||r->fd<0||r->poisoned||!j||j->fd<0||j->poisoned||
       !a||!permit||!pub||r->next_seq==UINT64_MAX||j->next_seq<3)return false;
    if(memcmp(r->run_nonce,a->run_nonce,16)!=0||
       memcmp(permit+8,a->run_nonce,16)!=0||!hfx_nr_sig_ok(permit,pub))return false;
    int v=hfx_nr_vector_index(permit[44]);
    if(v<0||r->root_ordinal[v]>=UINT32_MAX)return false;
    uint64_t final_seq=j->next_seq-1u,prepared_seq=final_seq-1u;
    if(final_seq<=r->last_final_seq)return false;
    uint8_t pre[HFX_J_RECORD],fin[HFX_J_RECORD],sha[32];
    if(!SHA256(permit,HFX_PERMIT_TOTAL,sha))return false;
    if(!hfx_j_read_exact(j->fd,pre,sizeof pre,(off_t)HFX_J_BOOT+
            (off_t)(prepared_seq-1u)*(off_t)HFX_J_RECORD) ||
       !hfx_j_read_exact(j->fd,fin,sizeof fin,(off_t)HFX_J_BOOT+
            (off_t)(final_seq-1u)*(off_t)HFX_J_RECORD))return false;
    if(memcmp(pre,HFX_J_REC_MAGIC,8)||memcmp(fin,HFX_J_REC_MAGIC,8)||
       pre[8]!=HFX_J_PREPARED||fin[8]!=HFX_J_FINAL||
       hfx_j_crc32(pre,252)!=hfx_proof_be32(pre+252)||
       hfx_j_crc32(fin,252)!=hfx_proof_be32(fin+252)||
       hfx_proof_be64(pre+212)!=prepared_seq||hfx_proof_be64(fin+212)!=final_seq||
       hfx_proof_be32(fin+208)!=(uint32_t)HFX_PROOF_ACCEPT||
       CRYPTO_memcmp(pre+176,sha,32)||CRYPTO_memcmp(fin+176,sha,32)||
       memcmp(pre+12,permit+24,20)||memcmp(fin+12,permit+24,20)||
       memcmp(fin+32,permit+8,16)||memcmp(fin+56,permit+82,96))return false;
    uint32_t slot=hfx_proof_be32(permit+24);
    uint64_t gen=hfx_proof_be64(permit+28),epoch=hfx_proof_be64(permit+36);
    if(slot>=HFX_TARGET_CAP||epoch==0)return false;
    HfxTarget *target=&a->targets[slot];
    if(!hfx_ai_target_pin(target))return false;
    HfxTargetKey key={0};key.ip_version=permit[45];key.protocol=permit[46];
    key.kind=permit[47];key.port=(uint16_t)(((uint16_t)permit[48]<<8)|permit[49]);
    memcpy(key.ip,permit+50,16);
    bool current=target->generation==gen&&hfx_ai_target_equal(&target->key,&key)&&
       atomic_load_explicit(&target->proven_epoch[v],memory_order_acquire)==epoch&&
       atomic_load_explicit(&target->episode_state[v],memory_order_acquire)==((epoch<<1)|1u);
    hfx_ai_target_unpin(target);
    if(!current)return false; /* closed incident is not an active proof grant */
#ifdef HFX_TEST_FAULTS
    if(r->fail_seq==r->next_seq){r->poisoned=true;return false;}
#endif
    uint8_t rec[HFX_NR_REC]={0};
    memcpy(rec,HFX_NR_RMAG,8);
    uint32_t root=hfx_nr_root(permit[44]);
    hfx_j_be32(rec+8,root);rec[12]=permit[44];rec[13]=1; /* admitted */
    hfx_j_be64(rec+16,r->next_seq);
    hfx_j_be64(rec+24,((uint64_t)root<<32)|(r->root_ordinal[v]+1));
    hfx_j_be64(rec+32,final_seq);
    hfx_j_be64(rec+40,epoch);hfx_j_be64(rec+48,gen);
    hfx_j_be32(rec+56,slot);memcpy(rec+60,permit+8,16);
    memcpy(rec+76,fin+48,8); /* original durable admission UTC */
    memcpy(rec+96,permit,HFX_PERMIT_TOTAL);
    memcpy(rec+338,r->prev_digest,32);
    if(!SHA256(rec,370,rec+370))return false;
    hfx_j_be32(rec+508,hfx_j_crc32(rec,508));
    if(!hfx_j_write_exact(r->fd,rec,sizeof rec)||fdatasync(r->fd)!=0){
        r->poisoned=true;return false;
    }
    memcpy(r->prev_digest,rec+370,32);
    r->next_seq++;r->root_ordinal[v]++;r->last_final_seq=final_seq;
    return true;
}
/* Pure read-only structural+cryptographic validation. Does not confer live
 * proof authority, does not reapply any stored permit, never edits the file. */
static bool hfx_nr_inspect(const char *path,const uint8_t pub[32],uint64_t *records){
    if(!path||!pub)return false;
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return false;
    bool ok=false;struct stat st;
    if(fstat(fd,&st)!=0||!S_ISREG(st.st_mode)||(st.st_mode&077u)||
       st.st_size<(off_t)HFX_NR_BOOT||
       (st.st_size-(off_t)HFX_NR_BOOT)%(off_t)HFX_NR_REC)goto done;
    uint8_t boot[HFX_NR_BOOT];
    if(!hfx_j_read_exact(fd,boot,sizeof boot,0)||memcmp(boot,HFX_NR_BMAG,8)||
       hfx_proof_be32(boot+8)!=HFX_NR_BOOT||hfx_proof_be32(boot+12)!=HFX_NR_REC||
       hfx_j_crc32(boot,124)!=hfx_proof_be32(boot+124)||
       hfx_proof_be32(boot+64)!=HFX_NR_ROOT_G01||
       hfx_proof_be32(boot+68)!=HFX_NR_ROOT_G02||
       hfx_proof_be32(boot+72)!=HFX_NR_ROOT_G04)goto done;
    uint8_t previous[32]={0};uint64_t seq=1,ordinal[3]={0},last_jseq=0;
    for(off_t off=HFX_NR_BOOT;off<st.st_size;off+=HFX_NR_REC){
        uint8_t rec[HFX_NR_REC],sha[32];
        if(!hfx_j_read_exact(fd,rec,sizeof rec,off)||memcmp(rec,HFX_NR_RMAG,8)||
           hfx_j_crc32(rec,508)!=hfx_proof_be32(rec+508)||
           hfx_proof_be64(rec+16)!=seq||rec[13]!=1||
           memcmp(rec+60,boot+48,16)||memcmp(rec+338,previous,32)||
           !SHA256(rec,370,sha)||CRYPTO_memcmp(sha,rec+370,32))goto done;
        uint64_t jseq=hfx_proof_be64(rec+32);
        if(jseq<=last_jseq||jseq<2)goto done;
        last_jseq=jseq;
        int v=hfx_nr_vector_index(rec[12]);
        uint32_t root=hfx_nr_root(rec[12]);
        if(v<0||hfx_proof_be32(rec+8)!=root||ordinal[v]>=UINT32_MAX||
           hfx_proof_be64(rec+24)!=(((uint64_t)root<<32)|(++ordinal[v]))||
           memcmp(rec+96,HFX_PERMIT_MAGIC,8)||rec[96+44]!=rec[12]||
           memcmp(rec+96+8,boot+48,16)||
           hfx_proof_be32(rec+56)!=hfx_proof_be32(rec+96+24)||
           hfx_proof_be64(rec+40)!=hfx_proof_be64(rec+96+36)||
           hfx_proof_be64(rec+48)!=hfx_proof_be64(rec+96+28)||
           !hfx_nr_sig_ok(rec+96,pub))goto done;
        /* All unassigned bytes are canonical zero. */
        for(size_t n=84;n<96;n++)if(rec[n])goto done;
        for(size_t n=402;n<508;n++)if(rec[n])goto done;
        memcpy(previous,rec+370,32);seq++;
    }
    if(records)*records=seq-1;
    ok=true;
done:
    close(fd);return ok;
}
#endif
