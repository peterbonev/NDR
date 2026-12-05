/* V11.16 authenticated runtime-incident claims. Cold/admin path ONLY.
 * This signer binds a caller-provided candidate digest to the actual live
 * incident identity. It does NOT attest that the candidate is malicious.
 * Independent V11.13 reviewers remain mandatory before permit issuance.
 */
#ifndef NDR_RUNTIME_CLAIM_H
#define NDR_RUNTIME_CLAIM_H
#include "ndr_control_ipc.h"
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <sys/un.h>
#define HFX_CLAIM_REQ 160u
#define HFX_CLAIM_MAX 1024u
#define HFX_LOOKUP_REQ 32u
#define HFX_LOOKUP_REPLY 44u
static const uint8_t HFX_LOOKUP_MAGIC[8]={'H','F','X','L','1','6',0,1};
static const uint8_t HFX_LOOKUP_REPLY_MAGIC[8]={'H','F','X','A','1','6',0,1};
static const uint8_t HFX_CLAIM_MAGIC[8]={'H','F','X','C','1','6',0,1};
typedef struct {
    int server,client;
    uid_t allow_uid;
    gid_t allow_gid;
    ino_t socket_ino;
    char path[sizeof(((struct sockaddr_un*)0)->sun_path)];
    EVP_PKEY *signer;
    atomic_uint_fast64_t issued,rejected,lookups;
} HfxClaimServer;
static void hfx_claim_hex(const uint8_t *src,size_t n,char *dst){
    static const char h[]="0123456789abcdef";
    for(size_t i=0;i<n;i++){dst[i*2]=h[src[i]>>4];dst[i*2+1]=h[src[i]&15u];}
    dst[n*2]=0;
}
static bool hfx_claim_candidate_id(const uint8_t *p,char *out){
    size_t i=0;
    for(;i<64;i++){
        uint8_t c=p[i];
        if(!c)break;
        if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||
             (c>='0'&&c<='9')||c=='-'||c=='_'||c=='.'||c==':'))return false;
        out[i]=(char)c;
    }
    if(i==0||i==64)return false;
    out[i]=0;
    for(size_t j=i+1;j<64;j++)if(p[j])return false;
    return true;
}
/* Read-only active incident discovery. This supplies a mutable target
 * locator for subsequent signed runtime claim requests; it never grants
 * attack authority or bypasses the independent proof issuer. */
static bool hfx_claim_lookup(HfxAttackIndex *a,const uint8_t *req,size_t n,
                              uint8_t out[HFX_LOOKUP_REPLY]){
    if(!a||!req||n!=HFX_LOOKUP_REQ||memcmp(req,HFX_LOOKUP_MAGIC,8)||
       req[30]||req[31])return false;
    HfxTargetKey key={0};key.ip_version=req[8];key.protocol=req[9];
    key.kind=req[10];key.port=(uint16_t)(((uint16_t)req[12]<<8)|req[13]);
    memcpy(key.ip,req+14,16);
    uint8_t vector=req[11];unsigned vi=hfx_proof_vector_index(vector);
    if(vi>=3||(key.ip_version!=4&&key.ip_version!=6)||
       (key.kind!=HFX_KIND_SERVICE&&key.kind!=HFX_KIND_REFLECTION&&
        key.kind!=HFX_KIND_PROTOCOL))return false;
    HfxTarget *t=hfx_ai_target_find(a,&key,false);
    if(!t)return false;
    uint64_t state=atomic_load_explicit(&t->episode_state[vi],memory_order_acquire);
    uint64_t gen=t->generation;
    uint32_t slot=(uint32_t)(t-a->targets);
    bool active=(state&1u)!=0&&((state>>1)!=0)&&
        (atomic_load_explicit(&t->active_vectors,memory_order_acquire)&vector)!=0;
    hfx_ai_target_unpin(t);
    if(!active)return false;
    memset(out,0,HFX_LOOKUP_REPLY);memcpy(out,HFX_LOOKUP_REPLY_MAGIC,8);
    hfx_j_be32(out+8,slot);hfx_j_be64(out+12,gen);
    hfx_j_be64(out+20,state>>1);memcpy(out+28,a->run_nonce,16);
    return true;
}
/* Ed25519 signature follows the exact Python `canonical(...)` contract. The
 * schema is fixed; user-controlled values cannot inject JSON characters. */
static bool hfx_claim_make(HfxAttackIndex *a,const uint8_t *req,size_t n,
                           EVP_PKEY *priv,char *json,size_t cap,size_t *outn){
    if(!a||!a->targets||!req||n!=HFX_CLAIM_REQ||!priv||!json||cap<650||
       memcmp(req,HFX_CLAIM_MAGIC,8))return false;
    if(req[29]||req[30]||req[31]||
       !hfx_proof_nonzero_sha(req+32)||!hfx_proof_nonzero_sha(req+64))return false;
    char candidate[65];if(!hfx_claim_candidate_id(req+96,candidate))return false;
    uint32_t slot=hfx_proof_be32(req+8);
    uint64_t gen=hfx_proof_be64(req+12),epoch=hfx_proof_be64(req+20);
    uint8_t vector=req[28];unsigned vi=hfx_proof_vector_index(vector);
    if(slot>=HFX_TARGET_CAP||!gen||!epoch||vi>=3)return false;
    HfxTarget *t=&a->targets[slot];
    if(!hfx_ai_target_pin(t))return false;
    HfxTargetKey key=t->key;
    uint64_t state=atomic_load_explicit(&t->episode_state[vi],memory_order_acquire);
    bool active=t->generation==gen&&state==((epoch<<1)|1u)&&
                (atomic_load_explicit(&t->active_vectors,memory_order_acquire)&vector);
    hfx_ai_target_unpin(t);
    if(!active)return false;
    char ip[INET6_ADDRSTRLEN],nonce[33],cand_sha[65],cap_sha[65],sighex[129];
    if(!inet_ntop(key.ip_version==4?AF_INET:AF_INET6,key.ip,ip,sizeof ip))return false;
    const char *kind=key.kind==HFX_KIND_SERVICE?"service":
                     key.kind==HFX_KIND_REFLECTION?"reflection":
                     key.kind==HFX_KIND_PROTOCOL?"protocol":NULL;
    const char *v=vector==HFX_EVID_G01?"G01":vector==HFX_EVID_G02?"G02":"G04";
    if(!kind)return false;
    hfx_claim_hex(a->run_nonce,16,nonce);
    hfx_claim_hex(req+32,32,cand_sha);hfx_claim_hex(req+64,32,cap_sha);
    /* Field order is exactly json.dumps(sort_keys=True,separators=(',',':')). */
    int k=snprintf(json,cap,
        "{\"candidate_id\":\"%s\",\"candidate_sha256\":\"%s\","
        "\"capture_sha256\":\"%s\",\"incident_epoch\":%" PRIu64 ","
        "\"run_nonce_hex\":\"%s\",\"schema\":\"hfx.ndr.runtime.claim.v1\","
        "\"target\":{\"ip\":\"%s\",\"ip_version\":%u,\"kind\":\"%s\","
        "\"port\":%u,\"protocol\":%u},\"target_generation\":%" PRIu64 ","
        "\"target_slot\":%u,\"vector\":\"%s\"}",
        candidate,cand_sha,cap_sha,epoch,nonce,ip,key.ip_version,kind,
        (unsigned)key.port,(unsigned)key.protocol,gen,slot,v);
    if(k<=0||(size_t)k>=cap)return false;
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();size_t len=64;uint8_t sig[64];
    int ok=ctx&&EVP_DigestSignInit(ctx,NULL,NULL,NULL,priv)==1&&
        EVP_DigestSign(ctx,sig,&len,(const uint8_t*)json,(size_t)k)==1&&len==64;
    EVP_MD_CTX_free(ctx);
    if(!ok)return false;
    hfx_claim_hex(sig,64,sighex);
    /* Appending signature does not change canonical bytes signed above. */
    int written=snprintf(json+(size_t)k-1,cap-((size_t)k-1),
        ",\"signature_hex\":\"%s\"}",sighex);
    OPENSSL_cleanse(sig,sizeof sig);
    if(written<=0||(size_t)written>=cap-((size_t)k-1))return false;
    if(outn)*outn=(size_t)k-1+(size_t)written;
    return true;
}
static bool hfx_claim_open(HfxClaimServer *s,const char *path,
                           const char *secret_path,uid_t uid,gid_t gid){
    if(!s||!path||strlen(path)>=sizeof s->path||!hfx_ipc_private_parent(path))return false;
    memset(s,0,sizeof *s);s->server=-1;s->client=-1;
    uint8_t secret[32];
    int fd=open(secret_path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return false;
    struct stat key;
    bool ok=fstat(fd,&key)==0&&S_ISREG(key.st_mode)&&key.st_uid==geteuid()&&
         (key.st_mode&077u)==0&&key.st_size==32&&hfx_j_read_exact(fd,secret,32,0);
    close(fd);
    if(!ok)return false;
    s->signer=EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,NULL,secret,32);
    OPENSSL_cleanse(secret,sizeof secret);
    if(!s->signer)return false;
    s->allow_uid=uid;s->allow_gid=gid;
    struct stat prior;
    if(lstat(path,&prior)==0||errno!=ENOENT)goto fail;
    fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if(fd<0)goto fail;
    struct sockaddr_un a={.sun_family=AF_UNIX};strcpy(a.sun_path,path);
    if(bind(fd,(struct sockaddr*)&a,sizeof a)!=0){close(fd);goto fail;}
    if(chmod(path,0600)!=0||listen(fd,16)!=0||
       lstat(path,&prior)!=0||!S_ISSOCK(prior.st_mode)||prior.st_uid!=geteuid()){
        close(fd);unlink(path);goto fail;
    }
    s->server=fd;s->socket_ino=prior.st_ino;strcpy(s->path,path);
    return true;
fail:
    EVP_PKEY_free(s->signer);s->signer=NULL;
    return false;
}
static void hfx_claim_close(HfxClaimServer *s){
    if(!s)return;
    if(s->client>=0){close(s->client);s->client=-1;}
    if(s->server>=0){close(s->server);s->server=-1;}
    if(s->path[0]){
        struct stat st;
        if(lstat(s->path,&st)==0&&S_ISSOCK(st.st_mode)&&
           st.st_uid==geteuid()&&st.st_ino==s->socket_ino)unlink(s->path);
    }
    EVP_PKEY_free(s->signer);s->signer=NULL;s->path[0]=0;
}
/* One readiness-driven bounded receive/sign/reply; NEVER called by a packet
 * worker. Rejection returns a single 'R' frame, no raw candidate data. */
static int hfx_claim_step(HfxClaimServer *s,HfxAttackIndex *index){
    if(!s||s->server<0||!s->signer||!index)return -1;
    if(s->client<0){
        int fd=accept4(s->server,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC);
        if(fd<0)return (errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR)?0:-1;
        struct ucred c;socklen_t len=sizeof c;
        if(getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&c,&len)!=0||len!=sizeof c||
           c.uid!=s->allow_uid||c.gid!=s->allow_gid){
            close(fd);atomic_fetch_add(&s->rejected,1);return 2;
        }
        s->client=fd;
    }
    uint8_t req[HFX_CLAIM_REQ+1];
    ssize_t n=recv(s->client,req,sizeof req,MSG_DONTWAIT|MSG_TRUNC);
    if(n<0&&(errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR))return 0;
    char json[HFX_CLAIM_MAX];size_t used=0;
    uint8_t locator[HFX_LOOKUP_REPLY];
    bool lookup=n==(ssize_t)HFX_LOOKUP_REQ&&
        hfx_claim_lookup(index,req,(size_t)n,locator);
    bool accepted=!lookup&&n==(ssize_t)HFX_CLAIM_REQ&&
        hfx_claim_make(index,req,(size_t)n,s->signer,json,sizeof json,&used);
    if(lookup){
        (void)send(s->client,locator,sizeof locator,MSG_DONTWAIT|MSG_NOSIGNAL);
        atomic_fetch_add(&s->lookups,1);
    }else if(accepted){
        (void)send(s->client,json,used,MSG_DONTWAIT|MSG_NOSIGNAL);
        atomic_fetch_add(&s->issued,1);
    }else{
        (void)send(s->client,"R",1,MSG_DONTWAIT|MSG_NOSIGNAL);
        atomic_fetch_add(&s->rejected,1);
    }
    memset(req,0,sizeof req);OPENSSL_cleanse(json,sizeof json);
    close(s->client);s->client=-1;
    return lookup?3:accepted?1:2;
}
#endif
