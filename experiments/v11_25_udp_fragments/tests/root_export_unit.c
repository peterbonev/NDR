#define _GNU_SOURCE
#define main ndr_program_main
#include "../src/ndr_live_pools.c"
#undef main
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "../src/ndr_root_export.h"
#pragma GCC diagnostic pop
#include <assert.h>
#include <limits.h>
#define T_NS UINT64_C(1800000000000000000)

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
static void make_permit(HfxAttackIndex *a,HfxTarget *t,EVP_PKEY *priv,uint8_t out[HFX_PERMIT_TOTAL]){
    memset(out,0,HFX_PERMIT_TOTAL);memcpy(out,HFX_PERMIT_MAGIC,8);
    memcpy(out+8,a->run_nonce,16);hfx_j_be32(out+24,(uint32_t)(t-a->targets));
    hfx_j_be64(out+28,t->generation);
    hfx_j_be64(out+36,atomic_load(&t->incident_epoch[1]));
    out[44]=HFX_EVID_G02;out[45]=t->key.ip_version;
    out[46]=t->key.protocol;out[47]=t->key.kind;
    out[48]=(uint8_t)(t->key.port>>8);out[49]=(uint8_t)t->key.port;
    memcpy(out+50,t->key.ip,16);
    hfx_j_be64(out+66,T_NS-UINT64_C(1000000000));
    hfx_j_be64(out+74,T_NS+UINT64_C(60000000000));
    memset(out+82,0x33,32);memset(out+114,0x55,32);memset(out+146,0x77,32);
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();size_t size=64;
    assert(ctx&&EVP_DigestSignInit(ctx,NULL,NULL,NULL,priv)==1);
    assert(EVP_DigestSign(ctx,out+HFX_PERMIT_WIRE,&size,out,HFX_PERMIT_WIRE)==1&&size==64);
    EVP_MD_CTX_free(ctx);
}
static void test_root_publication(void){
    char dir[]="/tmp/hfx_root16_XXXXXX";assert(mkdtemp(dir));
    char jp[PATH_MAX],rp[PATH_MAX];
    assert(snprintf(jp,sizeof jp,"%s/j.bin",dir)<PATH_MAX);
    assert(snprintf(rp,sizeof rp,"%s/root.bin",dir)<PATH_MAX);
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    PacketRecord p=pkt();HfxTargetKey key;assert(hfx_ai_target_key(&p,&key));
    hfx_ai_after_monitor(&a,&p,HFX_EVID_G02,true,T_NS);
    HfxTarget *t=hfx_ai_target_find(&a,&key,false);assert(t);
    uint8_t pub[32];EVP_PKEY *priv=keygen(pub);
    uint8_t wire[HFX_PERMIT_TOTAL];make_permit(&a,t,priv,wire);
    hfx_ai_target_unpin(t);
    HfxControlMailbox mb;hfx_mb_init(&mb);
    HfxEvidenceArena j;assert(hfx_j_open(&j,jp));
    HfxRootExport root;assert(hfx_nr_arena_open(&root,rp,&j,&a));
    assert(!hfx_nr_arena_open(&(HfxRootExport){0},rp,&j,&a));
    assert(hfx_mb_submit(&mb,wire,sizeof wire));
    uint8_t admitted[HFX_PERMIT_TOTAL]={0};
    HfxProofResult status=HFX_PROOF_MALFORMED;
    assert(hfx_mb_poll_one_at_ex(&mb,&a,&j,pub,T_NS,&status,admitted)==HFX_MAIL_ADMITTED);
    assert(status==HFX_PROOF_ACCEPT&&memcmp(wire,admitted,sizeof wire)==0);
    assert(hfx_nr_publish(&root,&j,&a,admitted,pub));
    assert(root.next_seq==2&&root.root_ordinal[1]==1);
    assert(!hfx_nr_publish(&root,&j,&a,admitted,pub)); /* reject duplicate */
    uint64_t count=0;
    assert(hfx_nr_inspect(rp,pub,&count)&&count==1);
    uint8_t badpub[32]={0};
    assert(!hfx_nr_inspect(rp,badpub,NULL));
    hfx_nr_arena_close(&root);hfx_j_close(&j);
    /* Crash torn tail fails closed, no silent repair. */
    int fd=open(rp,O_WRONLY|O_APPEND|O_CLOEXEC);assert(fd>=0);
    assert(write(fd,"X",1)==1);close(fd);
    assert(!hfx_nr_inspect(rp,pub,NULL));
    assert(unlink(rp)==0&&unlink(jp)==0&&rmdir(dir)==0);
    EVP_PKEY_free(priv);hfx_ai_destroy(&a);
}
static void test_root_failure_and_recovery(void){
    char dir[]="/tmp/hfx_root16_XXXXXX";assert(mkdtemp(dir));
    char jp[PATH_MAX],rp[PATH_MAX];
    snprintf(jp,sizeof jp,"%s/j.bin",dir);snprintf(rp,sizeof rp,"%s/r.bin",dir);
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    PacketRecord p=pkt();HfxTargetKey key;assert(hfx_ai_target_key(&p,&key));
    hfx_ai_after_monitor(&a,&p,HFX_EVID_G02,true,T_NS);
    HfxTarget *t=hfx_ai_target_find(&a,&key,false);assert(t);
    uint8_t pub[32];EVP_PKEY *priv=keygen(pub);
    uint8_t permit[HFX_PERMIT_TOTAL];make_permit(&a,t,priv,permit);
    hfx_ai_target_unpin(t);
    HfxControlMailbox mb;hfx_mb_init(&mb);
    HfxEvidenceArena j;assert(hfx_j_open(&j,jp));
    HfxRootExport root;assert(hfx_nr_arena_open(&root,rp,&j,&a));
    assert(hfx_mb_submit(&mb,permit,sizeof permit));
    uint8_t admitted[HFX_PERMIT_TOTAL]={0};
    assert(hfx_mb_poll_one_at_ex(&mb,&a,&j,pub,T_NS,NULL,admitted)==HFX_MAIL_ADMITTED);
    root.fail_seq=1;
    assert(!hfx_nr_publish(&root,&j,&a,admitted,pub));
    assert(root.poisoned&&root.next_seq==1);
    /* A failed exporter does not silently claim a completed root object. */
    uint64_t n=9;assert(hfx_nr_inspect(rp,pub,&n)&&n==0);
    hfx_ai_target_recovered(&a,&p,HFX_EVID_G02);
    assert(!hfx_nr_publish(&root,&j,&a,admitted,pub));
    hfx_nr_arena_close(&root);hfx_j_close(&j);
    assert(unlink(rp)==0&&unlink(jp)==0&&rmdir(dir)==0);
    EVP_PKEY_free(priv);hfx_ai_destroy(&a);
}
int main(void){test_root_publication();test_root_failure_and_recovery();
    puts("root_export_unit PASS");return 0;}
