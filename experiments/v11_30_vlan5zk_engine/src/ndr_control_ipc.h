/* HF-X NDR V11.16 local authenticated proof transport; cold path ONLY.
 * Linux AF_UNIX SOCK_SEQPACKET, credential-checked producer. No IP/TCP stack,
 * no kernel replay, no application scheduler/queue, no mmap, no hot-path I/O.
 * A transport ACCEPTED response means mailbox-submitted, NOT proof admitted.
 */
#ifndef NDR_CONTROL_IPC_H
#define NDR_CONTROL_IPC_H
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ndr_control_mailbox.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/param.h>
#include <limits.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdatomic.h>

typedef enum { HFX_IPC_IDLE=0,HFX_IPC_WAITING=1,HFX_IPC_SUBMITTED=2,
    HFX_IPC_DENIED=3,HFX_IPC_SATURATED=4,HFX_IPC_ERROR=5 } HfxIpcResult;
typedef struct {
    int server,client;
    uid_t allow_uid;
    gid_t allow_gid;
    char path[sizeof(((struct sockaddr_un*)0)->sun_path)];
    ino_t socket_ino;
    atomic_uint_fast64_t accepted,denied,saturated,malformed,auth_failed;
} HfxControlIPC;
static bool hfx_ipc_private_parent(const char *path){
    if(!path || path[0]!='/')return false;
    char dir[PATH_MAX];size_t n=strlen(path);
    if(n==0||n>=sizeof dir)return false;
    const char *slash=strrchr(path,'/');
    if(!slash||!slash[1])return false;
    size_t off=(size_t)(slash-path);
    if(off==0)off=1;
    memcpy(dir,path,off);dir[off]=0;
    struct stat s;
    return lstat(dir,&s)==0&&S_ISDIR(s.st_mode)&&s.st_uid==geteuid()&&
        (s.st_mode&077u)==0; /* no untrusted directory link traversal */
}
static bool hfx_ipc_open(HfxControlIPC *c,const char *path,uid_t uid,gid_t gid){
    if(!c||!path||strlen(path)>=sizeof c->path||!hfx_ipc_private_parent(path))return false;
    memset(c,0,sizeof *c);c->server=-1;c->client=-1;
    c->allow_uid=uid;c->allow_gid=gid;
    struct stat prior;
    if(lstat(path,&prior)==0||errno!=ENOENT)return false;
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if(fd<0)return false;
    struct sockaddr_un sa={.sun_family=AF_UNIX};
    memcpy(sa.sun_path,path,strlen(path)+1u);
    if(bind(fd,(const struct sockaddr *)&sa,sizeof sa)!=0){close(fd);return false;}
    if(chmod(path,0600)!=0||listen(fd,16)!=0||
       lstat(path,&prior)!=0||!S_ISSOCK(prior.st_mode)||prior.st_uid!=geteuid()){
        close(fd);unlink(path);return false;
    }
    c->server=fd;c->socket_ino=prior.st_ino;
    strcpy(c->path,path);
    return true;
}
static void hfx_ipc_close(HfxControlIPC *c){
    if(!c)return;
    if(c->client>=0){close(c->client);c->client=-1;}
    if(c->server>=0){close(c->server);c->server=-1;}
    if(c->path[0]){
        struct stat st;
        if(lstat(c->path,&st)==0&&S_ISSOCK(st.st_mode)&&
           st.st_uid==geteuid()&&st.st_ino==c->socket_ino)unlink(c->path);
    }
    c->path[0]=0;
}
/* One bounded, explicit step. Caller may invoke on socket readiness and
 * mailbox notification. Exactly one cold worker owns this receiver.
 * Replies: Q=mailbox submitted, B=busy, R=rejected. No proof verdict here.
 */
static HfxIpcResult hfx_ipc_step(HfxControlIPC *c,HfxControlMailbox *mb){
    if(!c||!mb||c->server<0)return HFX_IPC_ERROR;
    if(c->client<0){
        int fd=accept4(c->server,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC);
        if(fd<0)return (errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR)?HFX_IPC_IDLE:HFX_IPC_ERROR;
        struct ucred cr;socklen_t len=sizeof cr;
        if(getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&cr,&len)!=0||len!=sizeof cr||
           cr.uid!=c->allow_uid||cr.gid!=c->allow_gid){
            /* Do not reply before draining an untrusted client: close resets it. */
            close(fd);atomic_fetch_add(&c->auth_failed,1);
            return HFX_IPC_DENIED;
        }
        c->client=fd;
    }
    uint8_t packet[HFX_PERMIT_TOTAL+1];
    ssize_t n=recv(c->client,packet,sizeof packet,MSG_DONTWAIT|MSG_TRUNC);
    if(n<0&&(errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR))return HFX_IPC_WAITING;
    HfxIpcResult result;
    char answer;
    if(n!=(ssize_t)HFX_PERMIT_TOTAL){
        answer='R';result=HFX_IPC_DENIED;
        atomic_fetch_add(&c->malformed,1);
    }else if(!hfx_mb_submit(mb,packet,HFX_PERMIT_TOTAL)){
        answer='B';result=HFX_IPC_SATURATED;
        atomic_fetch_add(&c->saturated,1);
    }else{
        answer='Q';result=HFX_IPC_SUBMITTED;
        atomic_fetch_add(&c->accepted,1);
    }
    (void)send(c->client,&answer,1,MSG_DONTWAIT|MSG_NOSIGNAL);
    memset(packet,0,sizeof packet);
    close(c->client);c->client=-1;
    return result;
}
#endif
