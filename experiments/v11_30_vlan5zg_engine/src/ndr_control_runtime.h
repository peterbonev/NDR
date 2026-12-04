/* Optional HF-X NDR cold/admin control worker. Linked only in the
 * HFX_CONTROL_ENABLED variant, never on capture/sort/analysis hot path.
 * It owns the proof mailbox, private append-only journal and root exporter.
 * The Unix-domain socket transports signed permits; it cannot grant proof.
 * No application-level scheduler, FIFO interstage queue or mmap.
 */
#ifndef NDR_CONTROL_RUNTIME_H
#define NDR_CONTROL_RUNTIME_H
#include "ndr_control_ipc.h"
#include "ndr_root_export.h"
#include "ndr_runtime_claim.h"
#include <pthread.h>
#include <poll.h>
#include <time.h>

typedef struct {
    HfxControlMailbox mail;
    HfxControlIPC ipc;
    HfxClaimServer claims;
    HfxEvidenceArena evidence;
    HfxRootExport roots;
    HfxAttackIndex *index;
    uint8_t pubkey[32];
    pthread_t thread;
    int stop_read_fd,stop_write_fd; /* event-driven shutdown, never timed polling */
    atomic_bool stopping,started,degraded;
    atomic_uint_fast64_t proofs_admitted,proofs_rejected,root_published,root_failed;
} HfxControlRuntime;
static bool hfx_ctrl_read_key(const char *path,uint8_t pubkey[32]){
    if(!path||!pubkey)return false;
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return false;
    struct stat s;
    bool ok=fstat(fd,&s)==0&&S_ISREG(s.st_mode)&&s.st_uid==geteuid()&&
        (s.st_mode&077u)==0&&s.st_size==32&&
        hfx_j_read_exact(fd,pubkey,32,0);
    close(fd);return ok;
}
static void *hfx_ctrl_worker(void *arg){
    HfxControlRuntime *c=arg;
    while(!atomic_load_explicit(&c->stopping,memory_order_acquire)&&
          !atomic_load_explicit(&c->degraded,memory_order_acquire)){
        struct pollfd pfd[3]={{.fd=c->ipc.client>=0?c->ipc.client:c->ipc.server,
                               .events=POLLIN},
                              {.fd=c->claims.client>=0?c->claims.client:c->claims.server,
                               .events=POLLIN},
                              {.fd=c->stop_read_fd,.events=POLLIN}};
        int ready=poll(pfd,3,-1); /* strictly event-driven; no timed monitoring loop */
        if(ready<0){
            if(errno==EINTR)continue;
            atomic_store(&c->degraded,true);break;
        }
        if(pfd[2].revents){break;}
        if(c->claims.server>=0){
            for(unsigned k=0;k<8;k++){
                int rc=hfx_claim_step(&c->claims,c->index);
                if(rc==0)break;
                if(rc<0){atomic_store(&c->degraded,true);break;}
            }
        } /* readiness wait; not a timed network probe */
        for(unsigned n=0;n<HFX_MAILBOX_CAP;n++){
            HfxIpcResult r=hfx_ipc_step(&c->ipc,&c->mail);
            if(r==HFX_IPC_IDLE||r==HFX_IPC_WAITING)break;
            if(r==HFX_IPC_ERROR){atomic_store(&c->degraded,true);break;}
        }
        for(unsigned n=0;n<HFX_MAILBOX_CAP;n++){
            uint8_t permit[HFX_PERMIT_TOTAL]={0};
            struct timespec now;
            if(clock_gettime(CLOCK_REALTIME,&now)!=0||now.tv_sec<0){
                atomic_store(&c->degraded,true);break;
            }
            uint64_t now_ns=(uint64_t)now.tv_sec*UINT64_C(1000000000)+(uint64_t)now.tv_nsec;
            HfxMailPollStatus status=hfx_mb_poll_one_at_ex(&c->mail,c->index,
                &c->evidence,c->pubkey,now_ns,NULL,permit);
            if(status==HFX_MAIL_IDLE||status==HFX_MAIL_BUSY)break;
            if(status==HFX_MAIL_REJECTED){
                atomic_fetch_add(&c->proofs_rejected,1);continue;
            }
            if(status==HFX_MAIL_PUBLISH_FAILED){
                atomic_store(&c->degraded,true);break;
            }
            if(status==HFX_MAIL_ADMITTED){
                if(!hfx_nr_publish(&c->roots,&c->evidence,c->index,permit,c->pubkey)){
                    hfx_proof_revoke_exact(c->index,permit);
                    atomic_fetch_add(&c->root_failed,1);
                    atomic_store(&c->degraded,true);
                    OPENSSL_cleanse(permit,sizeof permit);
                    break;
                }
                atomic_fetch_add(&c->proofs_admitted,1);
                atomic_fetch_add(&c->root_published,1);
            }
            OPENSSL_cleanse(permit,sizeof permit);
        }
    }
    return NULL;
}
static bool hfx_ctrl_start(HfxControlRuntime *c,HfxAttackIndex *index,
    const char *sock,const char *journal,const char *roots,const char *pubkey_path,
    const char *claim_sock,const char *runtime_key){
    if(!c||!index||!index->targets||!sock||!journal||!roots||!pubkey_path||
       !hfx_ipc_private_parent(sock)||!hfx_ipc_private_parent(journal)||
       !hfx_ipc_private_parent(roots)||(claim_sock&&!hfx_ipc_private_parent(claim_sock))||
       (!!claim_sock!=!!runtime_key))return false;
    memset(c,0,sizeof *c);c->ipc.server=-1;c->ipc.client=-1;
    c->claims.server=-1;c->claims.client=-1;
    c->evidence.fd=-1;c->roots.fd=-1;c->index=index;
    c->stop_read_fd=-1;c->stop_write_fd=-1;
    if(!hfx_ctrl_read_key(pubkey_path,c->pubkey))return false;
    hfx_mb_init(&c->mail);
    if(!hfx_mb_lockfree_supported(&c->mail))return false;
    if(!hfx_j_open(&c->evidence,journal))goto fail;
    if(!hfx_nr_arena_open(&c->roots,roots,&c->evidence,index))goto fail;
    if(!hfx_ipc_open(&c->ipc,sock,geteuid(),getegid()))goto fail;
    if(claim_sock){
        if(!hfx_claim_open(&c->claims,claim_sock,runtime_key,geteuid(),getegid()))goto fail;
        uint8_t runtime_pub[32];size_t sz=32;
        if(EVP_PKEY_get_raw_public_key(c->claims.signer,runtime_pub,&sz)!=1||sz!=32||
           CRYPTO_memcmp(runtime_pub,c->pubkey,32)==0)goto fail;
    }
    int stop_pipe[2]={-1,-1};
    if(pipe(stop_pipe)!=0)goto fail;
    c->stop_read_fd=stop_pipe[0];c->stop_write_fd=stop_pipe[1];
    for(int k=0;k<2;k++){
        int flags=fcntl(stop_pipe[k],F_GETFD,0);
        if(flags<0||fcntl(stop_pipe[k],F_SETFD,flags|FD_CLOEXEC)<0)goto fail;
    }
    if(pthread_create(&c->thread,NULL,hfx_ctrl_worker,c)!=0)goto fail;
    atomic_store(&c->started,true);
    return true;
fail:
    if(c->stop_read_fd>=0){close(c->stop_read_fd);c->stop_read_fd=-1;}
    if(c->stop_write_fd>=0){close(c->stop_write_fd);c->stop_write_fd=-1;}
    if(c->stop_read_fd>=0){close(c->stop_read_fd);c->stop_read_fd=-1;}
    if(c->stop_write_fd>=0){close(c->stop_write_fd);c->stop_write_fd=-1;}
    hfx_ipc_close(&c->ipc);
    hfx_claim_close(&c->claims);
    hfx_nr_arena_close(&c->roots);hfx_j_close(&c->evidence);
    return false;
}
static void hfx_ctrl_stop(HfxControlRuntime *c){
    if(!c)return;
    if(atomic_load(&c->started)){
        atomic_store_explicit(&c->stopping,true,memory_order_release);
        if(c->stop_write_fd>=0){
            uint8_t signal_byte=1;
            if(write(c->stop_write_fd,&signal_byte,1)<0&&errno!=EINTR)
                atomic_store(&c->degraded,true);
        }
        pthread_join(c->thread,NULL);
        atomic_store(&c->started,false);
    }
    if(c->stop_read_fd>=0){close(c->stop_read_fd);c->stop_read_fd=-1;}
    if(c->stop_write_fd>=0){close(c->stop_write_fd);c->stop_write_fd=-1;}
    hfx_ipc_close(&c->ipc);
    hfx_claim_close(&c->claims);
    hfx_nr_arena_close(&c->roots);
    hfx_j_close(&c->evidence);
    OPENSSL_cleanse(c->pubkey,sizeof c->pubkey);
}
#endif
