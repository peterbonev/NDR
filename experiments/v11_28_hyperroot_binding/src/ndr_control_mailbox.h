/* HF-X NDR V11.15: detached administrative control mailbox and append-only
 * evidence arena adapter. Not a general-purpose FIFO queue or NIC hot path.
 * C11 CAS slot pools, no mmap, no network stack, one explicit cold-path poller.
 * HyperROOT API integration remains a separate qualification gate.
 */
#ifndef HFX_NDR_CONTROL_MAILBOX_H
#define HFX_NDR_CONTROL_MAILBOX_H
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "ndr_proof_bridge.h"
#include <stdatomic.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <limits.h>
#include <unistd.h>
#include <openssl/sha.h>

#define HFX_MAILBOX_CAP 64u
#define HFX_MAIL_FREE 0u
#define HFX_MAIL_WRITING 1u
#define HFX_MAIL_READY 2u
#define HFX_MAIL_CLAIMED 3u
#define HFX_J_BOOT 64u
#define HFX_J_RECORD 256u
#define HFX_J_PREPARED 1u
#define HFX_J_FINAL 2u
#define HFX_J_OFFLINE 3u
static const uint8_t HFX_J_BOOT_MAGIC[8]={'H','F','X','J','1','5',0,1};
static const uint8_t HFX_J_REC_MAGIC[8]={'H','F','X','R','1','5',0,1};

typedef struct {
    atomic_uint state;
    uint8_t wire[HFX_PERMIT_TOTAL];
} HfxMailSlot;
typedef struct {
    HfxMailSlot slots[HFX_MAILBOX_CAP];
    atomic_uint cursor,claim_cursor,drain_owner;
    atomic_uint_fast64_t submitted,full,processed,admitted,rejected,publication_errors;
} HfxControlMailbox;
typedef struct {
    int fd;
    uint64_t next_seq;
    bool poisoned;
#ifdef HFX_TEST_FAULTS
    uint64_t test_fail_seq; /* native fault-injection tests only */
#endif
} HfxEvidenceArena;
typedef enum {
    HFX_MAIL_IDLE=0,HFX_MAIL_ADMITTED=1,HFX_MAIL_REJECTED=2,
    HFX_MAIL_PUBLISH_FAILED=3,HFX_MAIL_BUSY=4
} HfxMailPollStatus;

static void hfx_mb_init(HfxControlMailbox *m){
    if(!m)return;
    for(size_t i=0;i<HFX_MAILBOX_CAP;i++){
        atomic_init(&m->slots[i].state,HFX_MAIL_FREE);
        memset(m->slots[i].wire,0,HFX_PERMIT_TOTAL);
    }
    atomic_init(&m->cursor,0);atomic_init(&m->claim_cursor,0);
    atomic_init(&m->drain_owner,0);atomic_init(&m->submitted,0);
    atomic_init(&m->full,0);atomic_init(&m->processed,0);
    atomic_init(&m->admitted,0);atomic_init(&m->rejected,0);
    atomic_init(&m->publication_errors,0);
}
static bool hfx_mb_lockfree_supported(const HfxControlMailbox *m){
    return m && atomic_is_lock_free(&m->slots[0].state) &&
        atomic_is_lock_free(&m->cursor) && atomic_is_lock_free(&m->submitted);
}
/* Producers are allowed to publish only complete fixed-size signed permits.
 * A privileged control worker must authenticate the producer before calling.
 * No remote/API ingestion is supplied by this release. */
static bool hfx_mb_submit(HfxControlMailbox *m,const uint8_t *wire,size_t n){
    if(!m||!wire||n!=HFX_PERMIT_TOTAL)return false;
    uint32_t first=atomic_fetch_add_explicit(&m->cursor,1u,memory_order_relaxed)%HFX_MAILBOX_CAP;
    for(uint32_t k=0;k<HFX_MAILBOX_CAP;k++){
        HfxMailSlot *s=&m->slots[(first+k)%HFX_MAILBOX_CAP];
        unsigned expect=HFX_MAIL_FREE;
        if(!atomic_compare_exchange_strong_explicit(&s->state,&expect,HFX_MAIL_WRITING,
                    memory_order_acq_rel,memory_order_acquire))continue;
        memcpy(s->wire,wire,n);
        atomic_store_explicit(&s->state,HFX_MAIL_READY,memory_order_release);
        atomic_fetch_add_explicit(&m->submitted,1,memory_order_relaxed);
        return true;
    }
    atomic_fetch_add_explicit(&m->full,1,memory_order_relaxed);
    return false;
}
static void hfx_j_be32(uint8_t *p,uint32_t v){
    p[0]=(uint8_t)(v>>24);p[1]=(uint8_t)(v>>16);
    p[2]=(uint8_t)(v>>8);p[3]=(uint8_t)v;
}
static void hfx_j_be64(uint8_t *p,uint64_t v){
    for(int i=7;i>=0;i--){p[i]=(uint8_t)v;v>>=8;}
}
static uint32_t hfx_j_crc32(const uint8_t *buf,size_t n){
    uint32_t c=UINT32_MAX;
    for(size_t i=0;i<n;i++){
        c^=buf[i];
        for(unsigned j=0;j<8;j++)c=(c>>1)^((0u-(c&1u))&UINT32_C(0xedb88320));
    }
    return ~c;
}
static bool hfx_j_write_exact(int fd,const uint8_t *p,size_t n){
    size_t off=0;
    while(off<n){
        ssize_t r=write(fd,p+off,n-off);
        if(r<0&&errno==EINTR)continue;
        if(r<=0)return false;
        off+=(size_t)r;
    }
    return true;
}
static bool hfx_j_read_exact(int fd,uint8_t *p,size_t n,off_t off){
    size_t got=0;
    while(got<n){
        ssize_t r=pread(fd,p+got,n-got,off+(off_t)got);
        if(r<0&&errno==EINTR)continue;
        if(r<=0)return false;
        got+=(size_t)r;
    }
    return true;
}
/* Arena is self-contained and private, with boot record followed by fixed-size
 * append-only records. A torn or corrupt tail fails CLOSED: never truncate or
 * overwrite old evidence. Operator starts a new slab after inspecting the old.
 */
/* Read-only recovery inspection. Existing slabs are NEVER reopened for
 * appending: after a crash, inspect the old slab and start a fresh uniquely
 * named slab. O_EXCL prevents parallel writers claiming the same file. */
static bool hfx_j_inspect_ex(const char *path,uint64_t *next_seq,bool *pending){
    if(!path)return false;
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return false;
    struct stat st;bool ok=false;
    if(fstat(fd,&st)!=0||!S_ISREG(st.st_mode)||(st.st_mode&077u)!=0||
       st.st_size<(off_t)HFX_J_BOOT ||
       (st.st_size-(off_t)HFX_J_BOOT)%(off_t)HFX_J_RECORD!=0)goto done;
    uint8_t boot[HFX_J_BOOT];
    if(!hfx_j_read_exact(fd,boot,sizeof boot,0)||memcmp(boot,HFX_J_BOOT_MAGIC,8)!=0||
       hfx_proof_be32(boot+8)!=HFX_J_BOOT ||hfx_proof_be32(boot+12)!=HFX_J_RECORD||
       hfx_j_crc32(boot,60)!=hfx_proof_be32(boot+60))goto done;
    uint64_t seq=1;
    bool open_intent=false;
    uint8_t intent_sha[32]={0};
    for(off_t offset=HFX_J_BOOT;offset<st.st_size;offset+=HFX_J_RECORD){
        uint8_t rec[HFX_J_RECORD];
        if(!hfx_j_read_exact(fd,rec,sizeof rec,offset)||memcmp(rec,HFX_J_REC_MAGIC,8)!=0||
           hfx_j_crc32(rec,252)!=hfx_proof_be32(rec+252)||
           hfx_proof_be64(rec+212)!=seq||seq==UINT64_MAX||
           (rec[8]!=HFX_J_PREPARED&&rec[8]!=HFX_J_FINAL))goto done;
        if(rec[8]==HFX_J_PREPARED){
            if(open_intent)goto done;
            memcpy(intent_sha,rec+176,32);open_intent=true;
        }else{
            if(!open_intent||memcmp(intent_sha,rec+176,32)!=0)goto done;
            open_intent=false;
        }
        seq++;
    }
    if(next_seq)*next_seq=seq;
    if(pending)*pending=open_intent; /* unfinished preparation: HOLD, not admission */
    ok=true;
done:
    close(fd);return ok;
}
static bool hfx_j_inspect(const char *path,uint64_t *next_seq){
    return hfx_j_inspect_ex(path,next_seq,NULL);
}
static bool hfx_j_fsync_parent(const char *path){
    size_t n=strlen(path);
    if(!n||n>=PATH_MAX)return false;
    char parent[PATH_MAX];
    const char *slash=strrchr(path,'/');
    if(!slash){strcpy(parent,".");}
    else if(slash==path){strcpy(parent,"/");}
    else{
        size_t len=(size_t)(slash-path);
        memcpy(parent,path,len);parent[len]='\0';
    }
    int fd=open(parent,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return false;
    int ok=fsync(fd);
    close(fd);return ok==0;
}
static bool hfx_j_open(HfxEvidenceArena *a,const char *path){
    if(!a||!path)return false;
    memset(a,0,sizeof *a);a->fd=-1;a->next_seq=1;
    int fd=open(path,O_RDWR|O_CREAT|O_EXCL|O_APPEND|O_CLOEXEC|O_NOFOLLOW,0600);
    if(fd<0)return false;
    struct stat st;
    if(fstat(fd,&st)!=0||!S_ISREG(st.st_mode)||(st.st_mode&077u)!=0||st.st_size!=0){
        close(fd);return false;
    }
    uint8_t boot[HFX_J_BOOT]={0};
    memcpy(boot,HFX_J_BOOT_MAGIC,8);hfx_j_be32(boot+8,HFX_J_BOOT);
    hfx_j_be32(boot+12,HFX_J_RECORD);
    if(getrandom(boot+16,16,0)!=16){close(fd);return false;}
    hfx_j_be32(boot+60,hfx_j_crc32(boot,60));
    if(!hfx_j_write_exact(fd,boot,sizeof boot)||fdatasync(fd)!=0||
       !hfx_j_fsync_parent(path)){
        close(fd);return false;
    }
    a->fd=fd;return true;
}
static void hfx_j_close(HfxEvidenceArena *a){
    if(a&&a->fd>=0){close(a->fd);a->fd=-1;}
}
/* Only the mailbox's single poller calls append. This component creates
 * no thread and runs no scheduler; callers control cold-path invocation. */
static bool hfx_j_append(HfxEvidenceArena *j,uint8_t type,const uint8_t *permit,
        HfxProofResult result,uint64_t time_ns){
    if(!j||j->fd<0||j->poisoned||j->next_seq==UINT64_MAX||
       (type!=HFX_J_PREPARED&&type!=HFX_J_FINAL))return false;
#ifdef HFX_TEST_FAULTS
    if(j->test_fail_seq==j->next_seq){j->poisoned=true;return false;}
#endif
    uint8_t rec[HFX_J_RECORD]={0};
    memcpy(rec,HFX_J_REC_MAGIC,8);rec[8]=type;rec[9]=permit[44];
    memcpy(rec+12,permit+24,4+8+8); /* slot, generation, epoch */
    memcpy(rec+32,permit+8,16);
    hfx_j_be64(rec+48,time_ns);
    memcpy(rec+56,permit+82,96); /* candidate, cert, capture digests */
    memcpy(rec+152,permit+50,16);rec[168]=permit[45];
    rec[169]=permit[46];rec[170]=permit[47];
    memcpy(rec+171,permit+48,2);
    if(!SHA256(permit,HFX_PERMIT_TOTAL,rec+176))return false;
    hfx_j_be32(rec+208,(uint32_t)result);
    hfx_j_be64(rec+212,j->next_seq);
    hfx_j_be32(rec+252,hfx_j_crc32(rec,252));
    if(!hfx_j_write_exact(j->fd,rec,sizeof rec)||fdatasync(j->fd)!=0){
        j->poisoned=true;return false;
    }
    j->next_seq++;return true;
}
/* Exactly one cold worker claims polling ownership at any time. The slot is
 * occupied until cryptographic validation and durable append have completed.
 * On append failure, fail closed BEFORE first promotion (unless FINAL fails
 * after promotion; then the runtime is flagged degraded, with no mitigation).
 */
static HfxMailPollStatus hfx_mb_poll_one_at_ex(HfxControlMailbox *m,HfxAttackIndex *index,
        HfxEvidenceArena *journal,const uint8_t pubkey[32],uint64_t now_ns,
        HfxProofResult *detail,uint8_t accepted_wire[HFX_PERMIT_TOTAL]){
    if(!m||!index||!journal||!pubkey||!now_ns)return HFX_MAIL_PUBLISH_FAILED;
    unsigned expect=0;
    if(!atomic_compare_exchange_strong_explicit(&m->drain_owner,&expect,1,
                memory_order_acq_rel,memory_order_relaxed))return HFX_MAIL_BUSY;
    HfxMailPollStatus out=HFX_MAIL_IDLE;
    uint32_t first=atomic_fetch_add_explicit(&m->claim_cursor,1,memory_order_relaxed)%HFX_MAILBOX_CAP;
    for(uint32_t n=0;n<HFX_MAILBOX_CAP;n++){
        HfxMailSlot *s=&m->slots[(first+n)%HFX_MAILBOX_CAP];
        unsigned ready=HFX_MAIL_READY;
        if(!atomic_compare_exchange_strong_explicit(&s->state,&ready,HFX_MAIL_CLAIMED,
                    memory_order_acq_rel,memory_order_acquire))continue;
        uint8_t permit[HFX_PERMIT_TOTAL];memcpy(permit,s->wire,sizeof permit);
        HfxProofResult res=hfx_proof_check_at(index,permit,sizeof permit,pubkey,now_ns);
        if(res==HFX_PROOF_ACCEPT){
            if(!hfx_j_append(journal,HFX_J_PREPARED,permit,res,now_ns)){
                out=HFX_MAIL_PUBLISH_FAILED;
                atomic_fetch_add_explicit(&m->publication_errors,1,memory_order_relaxed);
                goto complete;
            }
            res=hfx_proof_apply_at(index,permit,sizeof permit,pubkey,now_ns);
            if(!hfx_j_append(journal,HFX_J_FINAL,permit,res,now_ns)){
                /* A failed outcome append cannot leave a durable-looking live
                 * promotion; conditional revocation is cold-path only. */
                if(res==HFX_PROOF_ACCEPT)hfx_proof_revoke_exact(index,permit);
                out=HFX_MAIL_PUBLISH_FAILED;
                atomic_fetch_add_explicit(&m->publication_errors,1,memory_order_relaxed);
                goto complete;
            }
        }
        if(detail)*detail=res;
        if(res==HFX_PROOF_ACCEPT&&accepted_wire)memcpy(accepted_wire,permit,HFX_PERMIT_TOTAL);
        if(res==HFX_PROOF_ACCEPT){
            out=HFX_MAIL_ADMITTED;
            atomic_fetch_add_explicit(&m->admitted,1,memory_order_relaxed);
        }else{
            out=HFX_MAIL_REJECTED;
            atomic_fetch_add_explicit(&m->rejected,1,memory_order_relaxed);
        }
complete:
        atomic_fetch_add_explicit(&m->processed,1,memory_order_relaxed);
        /* Clear ephemeral sensitive data before slot becomes available. */
        OPENSSL_cleanse(permit,HFX_PERMIT_TOTAL);
        OPENSSL_cleanse(s->wire,HFX_PERMIT_TOTAL);
        atomic_store_explicit(&s->state,HFX_MAIL_FREE,memory_order_release);
        break;
    }
    atomic_store_explicit(&m->drain_owner,0,memory_order_release);
    return out;
}
static HfxMailPollStatus hfx_mb_poll_one_at(HfxControlMailbox *m,HfxAttackIndex *index,
        HfxEvidenceArena *journal,const uint8_t pubkey[32],uint64_t now_ns,
        HfxProofResult *detail){
    return hfx_mb_poll_one_at_ex(m,index,journal,pubkey,now_ns,detail,NULL);
}
#endif
