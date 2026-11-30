/* V11.14 synthetic authenticated proof tests; no fake malicious-traffic truth. */
#define main ndr_program_main
#include "../src/ndr_live_pools.c"
#undef main
#include "../src/ndr_proof_bridge.h"
#include <assert.h>
#include <pthread.h>

#define NOW UINT64_C(1800000000000000000)

static void w32(uint8_t *p,uint32_t v){for(int i=3;i>=0;i--){p[i]=(uint8_t)v;v>>=8;}}
static void w64(uint8_t *p,uint64_t v){for(int i=7;i>=0;i--){p[i]=(uint8_t)v;v>>=8;}}
static PacketRecord packet(void){
    PacketRecord p={0};p.ip_version=4;p.protocol=6;p.have_ports=true;
    p.src[0]=10;p.src[3]=9;p.dst[0]=10;p.dst[1]=1;p.dst[2]=1;p.dst[3]=2;
    p.sport=43100;p.dport=25565;p.wire_bytes=88;return p;
}
static void sign(uint8_t p[HFX_PERMIT_TOTAL],EVP_PKEY *private_key){
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();size_t len=64;
    assert(ctx && EVP_DigestSignInit(ctx,NULL,NULL,NULL,private_key)==1);
    assert(EVP_DigestSign(ctx,p+HFX_PERMIT_WIRE,&len,p,HFX_PERMIT_WIRE)==1);
    assert(len==64);EVP_MD_CTX_free(ctx);
}
static EVP_PKEY *make_key(uint8_t outpub[32]){
    EVP_PKEY_CTX *ctx=EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519,NULL);
    assert(ctx&&EVP_PKEY_keygen_init(ctx)==1);
    EVP_PKEY *k=NULL;assert(EVP_PKEY_keygen(ctx,&k)==1);
    EVP_PKEY_CTX_free(ctx);size_t n=32;assert(EVP_PKEY_get_raw_public_key(k,outpub,&n)==1&&n==32);
    return k;
}
static void permit_fill(uint8_t p[HFX_PERMIT_TOTAL],HfxAttackIndex *a,HfxTarget *t,uint64_t ep){
    memset(p,0,HFX_PERMIT_TOTAL);memcpy(p,HFX_PERMIT_MAGIC,8);
    memcpy(p+8,a->run_nonce,16);
    w32(p+24,(uint32_t)(t-a->targets));w64(p+28,t->generation);w64(p+36,ep);
    p[44]=HFX_EVID_G02;p[45]=t->key.ip_version;p[46]=t->key.protocol;
    p[47]=t->key.kind;p[48]=(uint8_t)(t->key.port>>8);p[49]=(uint8_t)t->key.port;
    memcpy(p+50,t->key.ip,16);w64(p+66,NOW-1000000000);w64(p+74,NOW+60000000000);
    memset(p+82,0x33,32);memset(p+114,0x55,32);memset(p+146,0x77,32);
}
typedef struct {HfxAttackIndex *a;const uint8_t *permit;uint8_t pub[32];atomic_uint *success,*replay;} Racing;
static void *concurrent_proof(void *param){
    Racing *r=param;
    HfxProofResult status=hfx_proof_apply_at(r->a,r->permit,HFX_PERMIT_TOTAL,r->pub,NOW);
    if(status==HFX_PROOF_ACCEPT)atomic_fetch_add(r->success,1);
    if(status==HFX_PROOF_REPLAY)atomic_fetch_add(r->replay,1);
    return NULL;
}
static void test_auth_and_lifetime(void){
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    PacketRecord p=packet();HfxTargetKey key;assert(hfx_ai_target_key(&p,&key));
    hfx_ai_after_monitor(&a,&p,HFX_EVID_G02,true,UINT64_C(1800000000000000000));
    HfxTarget *t=hfx_ai_target_find(&a,&key,false);assert(t);
    uint64_t ep=atomic_load(&t->incident_epoch[1]);assert(ep==1);
    uint8_t signedp[HFX_PERMIT_TOTAL];permit_fill(signedp,&a,t,ep);
    uint8_t pub[32],wrongpub[32];EVP_PKEY *priv=make_key(pub),*other=make_key(wrongpub);
    sign(signedp,priv);
    HfxProofResult r=hfx_proof_apply_at(&a,signedp,sizeof signedp,wrongpub,NOW);
    assert(r==HFX_PROOF_INVALID_SIGNATURE);
    uint8_t bad[HFX_PERMIT_TOTAL];memcpy(bad,signedp,sizeof bad);bad[44]=HFX_EVID_G01;
    assert(hfx_proof_apply_at(&a,bad,sizeof bad,pub,NOW)==HFX_PROOF_INVALID_SIGNATURE);
    assert(hfx_proof_apply_at(&a,signedp,sizeof signedp-1,pub,NOW)==HFX_PROOF_MALFORMED);
    assert(hfx_proof_apply_at(&a,signedp,sizeof signedp,pub,NOW+UINT64_C(61000000000))==HFX_PROOF_EXPIRED);
    /* The real-clock wrapper is also compiled and callable in the cold path. */
    (void)hfx_proof_apply(&a,signedp,sizeof signedp,pub);
    /* Valid permit is accepted exactly once and only on this active incident. */
    assert(hfx_proof_apply_at(&a,signedp,sizeof signedp,pub,NOW)==HFX_PROOF_ACCEPT);
    assert(hfx_proof_episode_active(t,HFX_EVID_G02));
    assert(!hfx_proof_episode_active(t,HFX_EVID_G04));
    assert(hfx_proof_apply_at(&a,signedp,sizeof signedp,pub,NOW)==HFX_PROOF_REPLAY);
    /* Key checked before any target lookup; a signed receipt from another run is stale. */
    memcpy(bad,signedp,sizeof bad);bad[8]^=0x5f;sign(bad,priv);
    assert(hfx_proof_apply_at(&a,bad,sizeof bad,pub,NOW)==HFX_PROOF_STALE);
    /* Recover closes the episode and immediately revokes the proven state. */
    hfx_ai_target_unpin(t);
    hfx_ai_target_recovered(&a,&p,HFX_EVID_G02);
    t=hfx_ai_target_find(&a,&key,false);assert(t);
    assert(!hfx_proof_episode_active(t,HFX_EVID_G02));
    assert(hfx_proof_apply_at(&a,signedp,sizeof signedp,pub,NOW)==HFX_PROOF_INACTIVE);
    hfx_ai_target_unpin(t);
    hfx_ai_after_monitor(&a,&p,HFX_EVID_G02,true,NOW+UINT64_C(2000000000));
    t=hfx_ai_target_find(&a,&key,false);assert(t);
    assert(atomic_load(&t->incident_epoch[1])==2);
    assert(!hfx_proof_episode_active(t,HFX_EVID_G02));
    assert(hfx_proof_apply_at(&a,signedp,sizeof signedp,pub,NOW)==HFX_PROOF_STALE);
    hfx_ai_target_unpin(t);
    EVP_PKEY_free(priv);EVP_PKEY_free(other);hfx_ai_destroy(&a);
}
typedef struct {HfxAttackIndex *a;PacketRecord p;} CaptureTraffic;
static void *concurrent_capture(void *arg){
    CaptureTraffic *x=arg;
    for(int i=0;i<2000;i++)hfx_ai_after_monitor(x->a,&x->p,HFX_EVID_G02,true,NOW);
    return NULL;
}
static void test_concurrent_single_accept(void){
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    PacketRecord p=packet();HfxTargetKey key;assert(hfx_ai_target_key(&p,&key));
    hfx_ai_after_monitor(&a,&p,HFX_EVID_G02,true,NOW);
    HfxTarget *t=hfx_ai_target_find(&a,&key,false);assert(t);
    uint8_t signedp[HFX_PERMIT_TOTAL];permit_fill(signedp,&a,t,1);
    uint8_t pub[32];EVP_PKEY *priv=make_key(pub);sign(signedp,priv);
    hfx_ai_target_unpin(t);
    atomic_uint success=0,replay=0;
    Racing arg={.a=&a,.permit=signedp,.success=&success,.replay=&replay};
    CaptureTraffic traffic={.a=&a,.p=p};pthread_t packet_threads[4];
    for(int i=0;i<4;i++)assert(pthread_create(&packet_threads[i],NULL,concurrent_capture,&traffic)==0);
    memcpy(arg.pub,pub,32);pthread_t th[12];
    for(int i=0;i<12;i++)assert(pthread_create(&th[i],NULL,concurrent_proof,&arg)==0);
    for(int i=0;i<12;i++)pthread_join(th[i],NULL);
    for(int i=0;i<4;i++)pthread_join(packet_threads[i],NULL);
    assert(atomic_load(&success)==1);assert(atomic_load(&replay)==11);
    assert(atomic_load(&a.proof_accepted)==1);
    t=hfx_ai_target_find(&a,&key,false);assert(t);
    assert(hfx_proof_episode_active(t,HFX_EVID_G02));
    assert(atomic_load(&t->observed_packets)==8001);
    assert(atomic_load(&t->incident_epoch[1])==1);
    hfx_ai_target_unpin(t);
    EVP_PKEY_free(priv);hfx_ai_destroy(&a);
}
static uint8_t hexbyte(const char *p){
    unsigned n=0;
    for(int i=0;i<2;i++){
        char c=p[i];n=(n<<4)|(unsigned)(c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:255);
    }
    assert(n<256);return (uint8_t)n;
}
static void test_python_wire(const char *path,const char *pubhex){
    FILE *f=fopen(path,"rb");assert(f);
    uint8_t wire[HFX_PERMIT_TOTAL];assert(fread(wire,1,sizeof wire,f)==sizeof wire);
    assert(fgetc(f)==EOF);fclose(f);
    uint8_t pub[32];assert(strlen(pubhex)==64);
    for(int i=0;i<32;i++)pub[i]=hexbyte(pubhex+i*2);
    uint32_t slot=hfx_proof_be32(wire+24);
    assert(slot<HFX_TARGET_CAP);
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    memcpy(a.run_nonce,wire+8,16); /* synthetic test fixture ONLY */
    HfxTarget *t=&a.targets[slot];t->generation=hfx_proof_be64(wire+28);
    t->key.ip_version=wire[45];t->key.protocol=wire[46];t->key.kind=wire[47];
    t->key.port=(uint16_t)(((uint16_t)wire[48]<<8)|wire[49]);
    memcpy(t->key.ip,wire+50,16);
    unsigned v=hfx_proof_vector_index(wire[44]);assert(v<3);
    uint64_t ep=hfx_proof_be64(wire+36);
    atomic_store(&t->episode_state[v],(ep<<1)|1u);
    atomic_store(&t->active_vectors,wire[44]);
    atomic_store(&t->control,HFX_AT_READY);
    uint64_t issued=hfx_proof_be64(wire+66),expiry=hfx_proof_be64(wire+74);
    uint64_t now=issued+(expiry-issued)/2;
    assert(hfx_proof_apply_at(&a,wire,sizeof wire,pub,now)==HFX_PROOF_ACCEPT);
    assert(hfx_proof_episode_active(t,wire[44]));
    assert(hfx_proof_apply_at(&a,wire,sizeof wire,pub,now)==HFX_PROOF_REPLAY);
    hfx_ai_destroy(&a);
    puts("python_to_c_wire PASS: signed runtime claim, separate bridge key, exact binary decoder");
}
int main(int argc,char **argv){
    test_auth_and_lifetime();test_concurrent_single_accept();
    if(argc==3)test_python_wire(argv[1],argv[2]);
    else assert(argc==1);
    puts("proof_bridge_unit PASS: Ed25519, TTL, replay, run_nonce, target_epoch, recovery, concurrent_exactly_once");
    return 0;
}
