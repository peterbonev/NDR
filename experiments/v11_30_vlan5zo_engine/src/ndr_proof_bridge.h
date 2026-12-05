/* HF-X NDR V11.14: detached Ed25519 permit admission. Cold/admin path ONLY.
 * No network I/O; no key generation or signing inside the live packet engine.
 * This header links against OpenSSL libcrypto when used by a proof-admission
 * worker; the capture/sort/analyze workers do not link against it.
 * Only a specific active vector/target/generation/incident can be promoted.
 */
#ifndef HFX_NDR_PROOF_BRIDGE_H
#define HFX_NDR_PROOF_BRIDGE_H
#include "ndr_attack_index.h"
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <time.h>

#define HFX_PERMIT_WIRE 178u
#define HFX_PERMIT_TOTAL (HFX_PERMIT_WIRE+64u)
#define HFX_PERMIT_TTL_MAX_NS UINT64_C(300000000000)
static const uint8_t HFX_PERMIT_MAGIC[8]={'H','F','X','P','1','4',0,1};

typedef enum {
    HFX_PROOF_ACCEPT=0, HFX_PROOF_INVALID_SIGNATURE=1,
    HFX_PROOF_STALE=2, HFX_PROOF_EXPIRED=3,
    HFX_PROOF_REPLAY=4, HFX_PROOF_INACTIVE=5,
    HFX_PROOF_MALFORMED=6
} HfxProofResult;

static uint32_t hfx_proof_be32(const uint8_t *p){
    return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];
}
static uint64_t hfx_proof_be64(const uint8_t *p){
    uint64_t a=0;
    for(int i=0;i<8;i++)a=(a<<8)|p[i];
    return a;
}
static unsigned hfx_proof_vector_index(uint8_t v){
    return v==HFX_EVID_G01?0u:v==HFX_EVID_G02?1u:v==HFX_EVID_G04?2u:3u;
}
static bool hfx_proof_nonzero_sha(const uint8_t *p){
    uint8_t acc=0;
    for(unsigned i=0;i<32;i++)acc|=p[i];
    return acc!=0;
}
/* The signer is a separate, provisioned bridge identity, NOT a reviewer or a
 * key embedded in this program. This API never accepts unsigned JSON.
 * wire: [0..7] magic, [8..23] random run_nonce, [24..27] target slot,
 * [28..35] generation, [36..43] incident_epoch, [44] vector-bit,
 * [45] IP version, [46] IP protocol, [47] kind, [48..49] service port,
 * [50..65] target IP, [66..73] issued UNIX ns, [74..81] expiry UNIX ns,
 * [82..113] candidate SHA256, [114..145] certificate SHA256,
 * [146..177] captured evidence SHA256, [178..241] Ed25519 signature.
 * Stable explicit encoding: never serialize native C structs or padding.
 */
static HfxProofResult hfx_proof_process_at(HfxAttackIndex *a,
    const uint8_t *permit,size_t size,const uint8_t bridge_pubkey[32],uint64_t now_unix_ns,bool commit){
    HfxProofResult status=HFX_PROOF_MALFORMED;
    if(!a||!a->targets||!permit||size!=HFX_PERMIT_TOTAL||!bridge_pubkey||!now_unix_ns)goto reject;
    if(CRYPTO_memcmp(permit,HFX_PERMIT_MAGIC,8)!=0)goto reject;
    uint32_t slot=hfx_proof_be32(permit+24);
    uint64_t gen=hfx_proof_be64(permit+28),epoch=hfx_proof_be64(permit+36);
    uint8_t vector=permit[44];
    unsigned v=hfx_proof_vector_index(vector);
    uint64_t issued=hfx_proof_be64(permit+66),expiry=hfx_proof_be64(permit+74);
    if(slot>=HFX_TARGET_CAP||!gen||!epoch||epoch==UINT64_MAX||v>=3||
       (permit[45]!=4&&permit[45]!=6)||
       !hfx_proof_nonzero_sha(permit+82)||!hfx_proof_nonzero_sha(permit+114)||
       !hfx_proof_nonzero_sha(permit+146)||!issued||expiry<=issued||
       expiry-issued>HFX_PERMIT_TTL_MAX_NS)goto reject;
    EVP_PKEY *pkey=EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,NULL,bridge_pubkey,32);
    if(!pkey){status=HFX_PROOF_INVALID_SIGNATURE;goto reject;}
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();
    int valid=ctx&&EVP_DigestVerifyInit(ctx,NULL,NULL,NULL,pkey)==1&&
        EVP_DigestVerify(ctx,permit+HFX_PERMIT_WIRE,64,permit,HFX_PERMIT_WIRE)==1;
    EVP_MD_CTX_free(ctx);EVP_PKEY_free(pkey);
    if(!valid){status=HFX_PROOF_INVALID_SIGNATURE;goto reject;}
    if(now_unix_ns<issued||now_unix_ns>=expiry){status=HFX_PROOF_EXPIRED;goto reject;}
    if(CRYPTO_memcmp(permit+8,a->run_nonce,16)!=0){status=HFX_PROOF_STALE;goto reject;}
    HfxTarget *t=&a->targets[slot];
    if(!hfx_ai_target_pin(t)){status=HFX_PROOF_STALE;goto reject;}
    HfxTargetKey k={0};
    k.ip_version=permit[45];k.protocol=permit[46];k.kind=permit[47];
    k.port=(uint16_t)(((uint16_t)permit[48]<<8)|permit[49]);
    memcpy(k.ip,permit+50,16);
    if(t->generation!=gen||!hfx_ai_target_equal(&t->key,&k)){
        status=HFX_PROOF_STALE;goto unpin;
    }
    uint64_t state=atomic_load_explicit(&t->episode_state[v],memory_order_acquire);
    if(!(state&1u) || !(atomic_load_explicit(&t->active_vectors,memory_order_acquire)&vector)){
        status=HFX_PROOF_INACTIVE;goto unpin;
    }
    if((state>>1)!=epoch){status=HFX_PROOF_STALE;goto unpin;}
    /* Exactly one proof per episode and vector; cannot re-promote after restart.
     * A racing recovery makes this stamp stale, NOT authoritative. */
    uint64_t prior=atomic_load_explicit(&t->proven_epoch[v],memory_order_relaxed);
    if(!commit){
        status=(prior==epoch)?HFX_PROOF_REPLAY:HFX_PROOF_ACCEPT;
        hfx_ai_target_unpin(t);
        return status; /* preflight must not alter runtime proof counters */
    }
    for(;;){
        if(prior==epoch){status=HFX_PROOF_REPLAY;goto unpin;}
        if(atomic_compare_exchange_weak_explicit(&t->proven_epoch[v],&prior,epoch,
            memory_order_acq_rel,memory_order_relaxed))break;
    }
    if(atomic_load_explicit(&t->episode_state[v],memory_order_acquire)!=((epoch<<1)|1u) ||
       !(atomic_load_explicit(&t->active_vectors,memory_order_acquire)&vector)){
        status=HFX_PROOF_STALE;goto unpin;
    }
    status=HFX_PROOF_ACCEPT;
    atomic_fetch_add_explicit(&a->proof_accepted,1,memory_order_relaxed);
    hfx_ai_target_unpin(t);
    return status;
unpin:
    hfx_ai_target_unpin(t);
reject:
    if(a)atomic_fetch_add_explicit(&a->proof_rejected,1,memory_order_relaxed);
    return status;
}
/* Preflight verifies exact proof without mutating an incident. A racing
 * episode change can still fail when the later apply is revalidated. */
static inline HfxProofResult hfx_proof_check_at(HfxAttackIndex *a,
    const uint8_t *permit,size_t size,const uint8_t bridge_pubkey[32],uint64_t now_unix_ns){
    return hfx_proof_process_at(a,permit,size,bridge_pubkey,now_unix_ns,false);
}
static HfxProofResult hfx_proof_apply_at(HfxAttackIndex *a,
    const uint8_t *permit,size_t size,const uint8_t bridge_pubkey[32],uint64_t now_unix_ns){
    return hfx_proof_process_at(a,permit,size,bridge_pubkey,now_unix_ns,true);
}
/* Cold-path conditional revoke after a failed persistence commit.
 * This does not undo evidence already observed by concurrent readers, so
 * automated mitigation must remain disabled until a stronger transaction
 * boundary is available. */
static inline void hfx_proof_revoke_exact(HfxAttackIndex *a,const uint8_t permit[HFX_PERMIT_TOTAL]){
    if(!a||!a->targets||!permit||
       CRYPTO_memcmp(permit+8,a->run_nonce,16)!=0)return;
    uint32_t slot=hfx_proof_be32(permit+24);
    unsigned v=hfx_proof_vector_index(permit[44]);
    if(slot>=HFX_TARGET_CAP||v>=3)return;
    HfxTarget *t=&a->targets[slot];
    if(!hfx_ai_target_pin(t))return;
    HfxTargetKey k={0};k.ip_version=permit[45];k.protocol=permit[46];
    k.kind=permit[47];k.port=(uint16_t)(((uint16_t)permit[48]<<8)|permit[49]);
    memcpy(k.ip,permit+50,16);
    uint64_t epoch=hfx_proof_be64(permit+36);
    if(t->generation==hfx_proof_be64(permit+28)&&hfx_ai_target_equal(&t->key,&k)&&
       (atomic_load_explicit(&t->episode_state[v],memory_order_acquire)>>1)==epoch){
        uint64_t was=epoch;
        (void)atomic_compare_exchange_strong_explicit(&t->proven_epoch[v],&was,0,
            memory_order_acq_rel,memory_order_acquire);
    }
    hfx_ai_target_unpin(t);
}
/* Read-only fast-path status check. A proven stamp is valid only for its
 * EXACT currently active episode, and does not mean 'source IP is attacker'. */
static bool hfx_proof_episode_active(const HfxTarget *t,uint8_t vector){
    unsigned v=hfx_proof_vector_index(vector);
    if(!t||v>=3)return false;
    uint64_t state=atomic_load_explicit(&t->episode_state[v],memory_order_acquire);
    uint64_t epoch=state>>1;
    return epoch!=0 && (state&1u)!=0 &&
        (atomic_load_explicit(&t->active_vectors,memory_order_acquire)&vector)!=0 &&
        atomic_load_explicit(&t->proven_epoch[v],memory_order_acquire)==epoch;
}
static inline HfxProofResult hfx_proof_apply(HfxAttackIndex *a,
    const uint8_t *permit,size_t size,const uint8_t bridge_pubkey[32]){
    struct timespec tm;
    if(clock_gettime(CLOCK_REALTIME,&tm)!=0||tm.tv_sec<0)return HFX_PROOF_EXPIRED;
    uint64_t ns=(uint64_t)tm.tv_sec*UINT64_C(1000000000)+(uint64_t)tm.tv_nsec;
    return hfx_proof_apply_at(a,permit,size,bridge_pubkey,ns);
}
#endif
