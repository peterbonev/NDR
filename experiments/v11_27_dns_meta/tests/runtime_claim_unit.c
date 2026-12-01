#define _GNU_SOURCE
#define main ndr_program_main
#include "../src/ndr_live_pools.c"
#undef main
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "../src/ndr_runtime_claim.h"
#pragma GCC diagnostic pop
#include <assert.h>
#include <limits.h>

static PacketRecord pkt(void){
    PacketRecord p={0};p.ip_version=4;p.protocol=6;p.have_ports=true;
    p.src[0]=10;p.src[3]=9;p.dst[0]=10;p.dst[1]=1;p.dst[2]=1;p.dst[3]=2;
    p.sport=43100;p.dport=25565;p.wire_bytes=88;return p;
}
static void req_make(HfxAttackIndex *a,HfxTarget *target,uint8_t wire[HFX_CLAIM_REQ]){
    (void)a;memset(wire,0,HFX_CLAIM_REQ);memcpy(wire,HFX_CLAIM_MAGIC,8);
    hfx_j_be32(wire+8,(uint32_t)(target-a->targets));
    hfx_j_be64(wire+12,target->generation);
    hfx_j_be64(wire+20,atomic_load(&target->incident_epoch[1]));
    wire[28]=HFX_EVID_G02;
    memset(wire+32,0x33,32);memset(wire+64,0x77,32);
    memcpy(wire+96,"synthetic-candidate-A",22);
}
static EVP_PKEY *test_key(uint8_t pub[32]){
    uint8_t seed[32];memset(seed,0x03,32);
    EVP_PKEY *p=EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,NULL,seed,32);
    assert(p);size_t n=32;assert(EVP_PKEY_get_raw_public_key(p,pub,&n)==1&&n==32);
    return p;
}
static void test_claim(void){
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    PacketRecord p=pkt();HfxTargetKey key;assert(hfx_ai_target_key(&p,&key));
    hfx_ai_after_monitor(&a,&p,HFX_EVID_G02,true,UINT64_C(1800000000000000000));
    HfxTarget *target=hfx_ai_target_find(&a,&key,false);assert(target);
    uint8_t pub[32];EVP_PKEY *priv=test_key(pub);
    uint8_t req[HFX_CLAIM_REQ];req_make(&a,target,req);
    hfx_ai_target_unpin(target);
    char json[HFX_CLAIM_MAX];size_t n=0;
    assert(hfx_claim_make(&a,req,sizeof req,priv,json,sizeof json,&n));
    assert(strstr(json,"\"signature_hex\""));
    assert(strstr(json,"\"incident_epoch\":1"));
    assert(strstr(json,"\"target_slot\":"));
    uint8_t tampered[HFX_CLAIM_REQ];memcpy(tampered,req,sizeof req);
    tampered[28]=HFX_EVID_G04;
    assert(!hfx_claim_make(&a,tampered,sizeof tampered,priv,json,sizeof json,&n));
    tampered[28]=HFX_EVID_G02;tampered[100]='\"';
    assert(!hfx_claim_make(&a,tampered,sizeof tampered,priv,json,sizeof json,&n));
    /* Actual IPC plus permission-restricted runtime key. */
    char dir[]="/tmp/hfx_claim_XXXXXX";assert(mkdtemp(dir));
    char socketpath[PATH_MAX],keypath[PATH_MAX];
    snprintf(socketpath,sizeof socketpath,"%s/claim.sock",dir);
    snprintf(keypath,sizeof keypath,"%s/identity.key",dir);
    int fd=open(keypath,O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);assert(fd>=0);
    uint8_t seed[32];memset(seed,3,32);assert(write(fd,seed,32)==32);close(fd);
    HfxClaimServer serv;assert(hfx_claim_open(&serv,socketpath,keypath,geteuid(),getegid()));
    int client=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);assert(client>=0);
    struct sockaddr_un un={.sun_family=AF_UNIX};strcpy(un.sun_path,socketpath);
    assert(connect(client,(struct sockaddr*)&un,sizeof un)==0);
    assert(send(client,req,sizeof req,0)==sizeof req);
    assert(hfx_claim_step(&serv,&a)==1);
    char answer[HFX_CLAIM_MAX];ssize_t got=recv(client,answer,sizeof answer-1,0);
    assert(got>100);answer[got]=0;
    assert(strstr(answer,"\"signature_hex\""));
    close(client);
    hfx_claim_close(&serv);
    assert(unlink(keypath)==0&&rmdir(dir)==0);
    /* Print a signed fixture for a separate Python canonicality check. */
    assert(hfx_claim_make(&a,req,sizeof req,priv,json,sizeof json,&n));
    char pubhex[65];hfx_claim_hex(pub,32,pubhex);
    printf("CROSS_LANGUAGE_PUB %s\nCROSS_LANGUAGE_CLAIM %s\n",pubhex,json);
    hfx_ai_target_recovered(&a,&p,HFX_EVID_G02);
    assert(!hfx_claim_make(&a,req,sizeof req,priv,json,sizeof json,&n));
    EVP_PKEY_free(priv);hfx_ai_destroy(&a);
    puts("runtime_claim_unit PASS");
}
int main(void){test_claim();return 0;}
