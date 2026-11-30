/* V11.15 offline synthetic permit tests. No production trust or attack labels. */
#define _POSIX_C_SOURCE 200809L
#define main ndr_program_main
#include "../src/ndr_live_pools.c"
#undef main
#include "../src/ndr_control_mailbox.h"
#include <assert.h>
#include <pthread.h>
#include <limits.h>
#define T_NOW UINT64_C(1800000000000000000)

static PacketRecord pkt(void){
    PacketRecord p={0};p.ip_version=4;p.protocol=6;p.have_ports=true;
    p.src[0]=10;p.src[3]=9;p.dst[0]=10;p.dst[1]=1;p.dst[2]=1;p.dst[3]=2;
    p.sport=43100;p.dport=25565;p.wire_bytes=88;return p;
}
static EVP_PKEY *keygen(uint8_t pub[32]){
    EVP_PKEY_CTX *ctx=EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519,NULL);
    assert(ctx&&EVP_PKEY_keygen_init(ctx)==1);
    EVP_PKEY *priv=NULL;assert(EVP_PKEY_keygen(ctx,&priv)==1);
    EVP_PKEY_CTX_free(ctx);size_t n=32;
    assert(EVP_PKEY_get_raw_public_key(priv,pub,&n)==1&&n==32);
    return priv;
}
static void sign_permit(uint8_t wire[HFX_PERMIT_TOTAL],EVP_PKEY *priv){
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();size_t len=64;
    assert(ctx&&EVP_DigestSignInit(ctx,NULL,NULL,NULL,priv)==1);
    assert(EVP_DigestSign(ctx,wire+HFX_PERMIT_WIRE,&len,wire,HFX_PERMIT_WIRE)==1&&len==64);
    EVP_MD_CTX_free(ctx);
}
static void make_permit(HfxAttackIndex *a,HfxTarget *target,EVP_PKEY *priv,uint8_t out[HFX_PERMIT_TOTAL]){
    memset(out,0,HFX_PERMIT_TOTAL);memcpy(out,HFX_PERMIT_MAGIC,8);
    memcpy(out+8,a->run_nonce,16);
    hfx_j_be32(out+24,(uint32_t)(target-a->targets));
    hfx_j_be64(out+28,target->generation);
    hfx_j_be64(out+36,atomic_load(&target->incident_epoch[1]));
    out[44]=HFX_EVID_G02;out[45]=target->key.ip_version;
    out[46]=target->key.protocol;out[47]=target->key.kind;
    out[48]=(uint8_t)(target->key.port>>8);out[49]=(uint8_t)target->key.port;
    memcpy(out+50,target->key.ip,16);
    hfx_j_be64(out+66,T_NOW-UINT64_C(1000000000));
    hfx_j_be64(out+74,T_NOW+UINT64_C(60000000000));
    memset(out+82,0x33,32);memset(out+114,0x55,32);memset(out+146,0x77,32);
    sign_permit(out,priv);
}
static void fresh_dir(char *dir,char *path){
    strcpy(dir,"/tmp/hfx_v115_XXXXXX");assert(mkdtemp(dir));
    assert(snprintf(path,PATH_MAX,"%s/arena.bin",dir)<PATH_MAX);
}
static void drop_dir(const char *dir,const char *path){
    assert(unlink(path)==0);assert(rmdir(dir)==0);
}
typedef struct {HfxControlMailbox *mail;uint8_t *wire;unsigned count;} Producer;
static void *send_many(void *param){
    Producer *p=param;
    for(unsigned i=0;i<p->count;i++)assert(hfx_mb_submit(p->mail,p->wire,HFX_PERMIT_TOTAL));
    return NULL;
}
static void test_lifecycle_and_durability(void){
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    PacketRecord p=pkt();HfxTargetKey key;assert(hfx_ai_target_key(&p,&key));
    hfx_ai_after_monitor(&a,&p,HFX_EVID_G02,true,T_NOW);
    HfxTarget *t=hfx_ai_target_find(&a,&key,false);assert(t);
    uint8_t pub[32];EVP_PKEY *priv=keygen(pub);
    uint8_t wire[HFX_PERMIT_TOTAL];make_permit(&a,t,priv,wire);
    hfx_ai_target_unpin(t);
    HfxControlMailbox mb;hfx_mb_init(&mb);assert(hfx_mb_lockfree_supported(&mb));
    char dir[PATH_MAX],path[PATH_MAX];fresh_dir(dir,path);
    HfxEvidenceArena j;assert(hfx_j_open(&j,path));assert(j.next_seq==1);
    HfxProofResult detail=HFX_PROOF_MALFORMED;
    assert(hfx_mb_poll_one_at(&mb,&a,&j,pub,T_NOW,&detail)==HFX_MAIL_IDLE);
    assert(hfx_mb_submit(&mb,wire,HFX_PERMIT_TOTAL));
    assert(hfx_mb_poll_one_at(&mb,&a,&j,pub,T_NOW,&detail)==HFX_MAIL_ADMITTED);
    assert(detail==HFX_PROOF_ACCEPT);assert(j.next_seq==3);
    t=hfx_ai_target_find(&a,&key,false);assert(t&&hfx_proof_episode_active(t,HFX_EVID_G02));
    hfx_ai_target_unpin(t);
    /* Replay and malformed signature cannot append or re-promote. */
    assert(hfx_mb_submit(&mb,wire,HFX_PERMIT_TOTAL));
    assert(hfx_mb_poll_one_at(&mb,&a,&j,pub,T_NOW,&detail)==HFX_MAIL_REJECTED);
    assert(detail==HFX_PROOF_REPLAY);assert(j.next_seq==3);
    uint8_t tampered[HFX_PERMIT_TOTAL];memcpy(tampered,wire,sizeof wire);tampered[82]^=1;
    assert(hfx_mb_submit(&mb,tampered,HFX_PERMIT_TOTAL));
    assert(hfx_mb_poll_one_at(&mb,&a,&j,pub,T_NOW,&detail)==HFX_MAIL_REJECTED);
    assert(detail==HFX_PROOF_INVALID_SIGNATURE);assert(j.next_seq==3);
    /* Reopen and verify boot record + both durable journal entries. */
    hfx_j_close(&j);uint64_t next=0;
    bool pending=true;
    assert(hfx_j_inspect_ex(path,&next,&pending)&&next==3&&!pending);
    assert(!hfx_j_open(&j,path)); /* O_EXCL: no second writer */
    j.fd=open(path,O_WRONLY|O_APPEND|O_CLOEXEC);assert(j.fd>=0);
    /* A torn tail is never truncated, repaired, or reused silently. */
    assert(write(j.fd,"X",1)==1);assert(fdatasync(j.fd)==0);hfx_j_close(&j);
    assert(!hfx_j_inspect(path,NULL));drop_dir(dir,path);
    EVP_PKEY_free(priv);hfx_ai_destroy(&a);
}
static void test_no_durable_prepare_no_promotion(void){
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    PacketRecord p=pkt();HfxTargetKey key;assert(hfx_ai_target_key(&p,&key));
    hfx_ai_after_monitor(&a,&p,HFX_EVID_G02,true,T_NOW);
    HfxTarget *t=hfx_ai_target_find(&a,&key,false);assert(t);
    uint8_t pub[32];EVP_PKEY *priv=keygen(pub);
    uint8_t wire[HFX_PERMIT_TOTAL];make_permit(&a,t,priv,wire);hfx_ai_target_unpin(t);
    HfxControlMailbox mb;hfx_mb_init(&mb);assert(hfx_mb_lockfree_supported(&mb));
    HfxEvidenceArena j={.fd=-1,.next_seq=1};
    assert(hfx_mb_submit(&mb,wire,HFX_PERMIT_TOTAL));
    HfxProofResult detail=HFX_PROOF_MALFORMED;
    assert(hfx_mb_poll_one_at(&mb,&a,&j,pub,T_NOW,&detail)==HFX_MAIL_PUBLISH_FAILED);
    t=hfx_ai_target_find(&a,&key,false);assert(t&&!hfx_proof_episode_active(t,HFX_EVID_G02));
    hfx_ai_target_unpin(t);
    assert(atomic_load(&mb.publication_errors)==1);
    EVP_PKEY_free(priv);hfx_ai_destroy(&a);
}
#ifdef HFX_TEST_FAULTS
static void test_commit_failure_revokes(void){
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    PacketRecord p=pkt();HfxTargetKey key;assert(hfx_ai_target_key(&p,&key));
    hfx_ai_after_monitor(&a,&p,HFX_EVID_G02,true,T_NOW);
    HfxTarget *t=hfx_ai_target_find(&a,&key,false);assert(t);
    uint8_t pub[32];EVP_PKEY *priv=keygen(pub);
    uint8_t wire[HFX_PERMIT_TOTAL];make_permit(&a,t,priv,wire);hfx_ai_target_unpin(t);
    HfxControlMailbox mb;hfx_mb_init(&mb);assert(hfx_mb_lockfree_supported(&mb));
    char dir[PATH_MAX],path[PATH_MAX];fresh_dir(dir,path);
    HfxEvidenceArena j;assert(hfx_j_open(&j,path));
    j.test_fail_seq=2; /* crash/disk failure at final outcome append */
    assert(hfx_mb_submit(&mb,wire,HFX_PERMIT_TOTAL));
    assert(hfx_mb_poll_one_at(&mb,&a,&j,pub,T_NOW,NULL)==HFX_MAIL_PUBLISH_FAILED);
    t=hfx_ai_target_find(&a,&key,false);
    assert(t&&!hfx_proof_episode_active(t,HFX_EVID_G02));
    hfx_ai_target_unpin(t);
    assert(j.poisoned&&j.next_seq==2);
    hfx_j_close(&j);
    uint64_t seq=0;bool pending=false;
    assert(hfx_j_inspect_ex(path,&seq,&pending)&&seq==2&&pending);
    drop_dir(dir,path);EVP_PKEY_free(priv);hfx_ai_destroy(&a);
}
#endif
static void test_concurrent_producers_bounded(void){
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    PacketRecord p=pkt();HfxTargetKey key;assert(hfx_ai_target_key(&p,&key));
    hfx_ai_after_monitor(&a,&p,HFX_EVID_G02,true,T_NOW);
    HfxTarget *t=hfx_ai_target_find(&a,&key,false);assert(t);
    uint8_t pub[32];EVP_PKEY *priv=keygen(pub);
    uint8_t wire[HFX_PERMIT_TOTAL];make_permit(&a,t,priv,wire);hfx_ai_target_unpin(t);
    HfxControlMailbox *mb=calloc(1,sizeof *mb);assert(mb);hfx_mb_init(mb);assert(hfx_mb_lockfree_supported(mb));
    pthread_t workers[8];Producer prod={mb,wire,HFX_MAILBOX_CAP/8u};
    for(int i=0;i<8;i++)assert(pthread_create(&workers[i],NULL,send_many,&prod)==0);
    for(int i=0;i<8;i++)pthread_join(workers[i],NULL);
    assert(atomic_load(&mb->submitted)==HFX_MAILBOX_CAP);
    assert(!hfx_mb_submit(mb,wire,sizeof wire));assert(atomic_load(&mb->full)==1);
    char dir[PATH_MAX],path[PATH_MAX];fresh_dir(dir,path);HfxEvidenceArena j;assert(hfx_j_open(&j,path));
    unsigned admitted=0,rejected=0;
    for(unsigned i=0;i<HFX_MAILBOX_CAP;i++){
        HfxMailPollStatus status=hfx_mb_poll_one_at(mb,&a,&j,pub,T_NOW,NULL);
        if(status==HFX_MAIL_ADMITTED)admitted++;
        else if(status==HFX_MAIL_REJECTED)rejected++;
        else assert(false);
    }
    assert(admitted==1&&rejected==HFX_MAILBOX_CAP-1);
    assert(hfx_mb_poll_one_at(mb,&a,&j,pub,T_NOW,NULL)==HFX_MAIL_IDLE);
    assert(j.next_seq==3);assert(atomic_load(&mb->processed)==HFX_MAILBOX_CAP);
    hfx_j_close(&j);drop_dir(dir,path);EVP_PKEY_free(priv);free(mb);hfx_ai_destroy(&a);
}
static void test_recovery_revokes_permit(void){
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    PacketRecord p=pkt();HfxTargetKey key;assert(hfx_ai_target_key(&p,&key));
    hfx_ai_after_monitor(&a,&p,HFX_EVID_G02,true,T_NOW);
    HfxTarget *t=hfx_ai_target_find(&a,&key,false);assert(t);
    uint8_t pub[32];EVP_PKEY *priv=keygen(pub);
    uint8_t wire[HFX_PERMIT_TOTAL];make_permit(&a,t,priv,wire);hfx_ai_target_unpin(t);
    hfx_ai_target_recovered(&a,&p,HFX_EVID_G02);
    HfxControlMailbox mb;hfx_mb_init(&mb);assert(hfx_mb_lockfree_supported(&mb));
    char dir[PATH_MAX],path[PATH_MAX];fresh_dir(dir,path);HfxEvidenceArena j;assert(hfx_j_open(&j,path));
    assert(hfx_mb_submit(&mb,wire,HFX_PERMIT_TOTAL));
    HfxProofResult detail=HFX_PROOF_MALFORMED;
    assert(hfx_mb_poll_one_at(&mb,&a,&j,pub,T_NOW,&detail)==HFX_MAIL_REJECTED);
    assert(detail==HFX_PROOF_INACTIVE);assert(j.next_seq==1);
    hfx_j_close(&j);drop_dir(dir,path);EVP_PKEY_free(priv);hfx_ai_destroy(&a);
}
int main(void){
    test_lifecycle_and_durability();
    test_no_durable_prepare_no_promotion();
#ifdef HFX_TEST_FAULTS
    test_commit_failure_revokes();
#endif
    test_concurrent_producers_bounded();
    test_recovery_revokes_permit();
    puts("control_mailbox_unit PASS: bounded CAS, one replay, durable preparation, torn-tail HOLD, recovery, concurrent producers");
    return 0;
}
