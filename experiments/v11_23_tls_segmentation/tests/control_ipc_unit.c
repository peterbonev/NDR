#define _GNU_SOURCE
#define main ndr_program_main
#include "../src/ndr_live_pools.c"
#undef main
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "../src/ndr_control_ipc.h"
#pragma GCC diagnostic pop
#include <assert.h>
#include <sys/un.h>
#include <poll.h>

static int connect_peer(const char *path){
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);
    assert(fd>=0);
    struct sockaddr_un a={.sun_family=AF_UNIX};
    strcpy(a.sun_path,path);
    assert(connect(fd,(struct sockaddr*)&a,sizeof a)==0);
    return fd;
}
static void try_send(HfxControlIPC *s,HfxControlMailbox *mb,
        const uint8_t *wire,size_t n,HfxIpcResult expect,char ack){
    int c=connect_peer(s->path);
    assert(send(c,wire,n,MSG_NOSIGNAL)==(ssize_t)n);
    assert(shutdown(c,SHUT_WR)==0);
    HfxIpcResult r=hfx_ipc_step(s,mb);
    if(r==HFX_IPC_WAITING)r=hfx_ipc_step(s,mb);
    assert(r==expect);
    char a=0;
    ssize_t z=recv(c,&a,1,0);if(z!=1||a!=ack)fprintf(stderr,"IPC mismatch expect=%c n=%zd got=%c result=%d errno=%d\n",ack,z,a,(int)r,errno);assert(z==1&&a==ack);
    close(c);
}
static void test_receiver(void){
    char dir[]="/tmp/hfx_ipc_XXXXXX";assert(mkdtemp(dir));
    assert(chmod(dir,0700)==0);
    char path[PATH_MAX];snprintf(path,sizeof path,"%s/control.sock",dir);
    HfxControlIPC c={0};HfxControlMailbox *mb=calloc(1,sizeof *mb);
    assert(mb);hfx_mb_init(mb);
    assert(hfx_ipc_open(&c,path,geteuid(),getegid()));
    assert(!hfx_ipc_open(&(HfxControlIPC){0},path,geteuid(),getegid()));
    uint8_t w[HFX_PERMIT_TOTAL];memset(w,0x55,sizeof w);
    try_send(&c,mb,w,sizeof w,HFX_IPC_SUBMITTED,'Q');
    assert(atomic_load(&mb->submitted)==1);
    try_send(&c,mb,w,sizeof w-1,HFX_IPC_DENIED,'R');
    try_send(&c,mb,w,sizeof w,HFX_IPC_SUBMITTED,'Q');
    assert(atomic_load(&c.malformed)==1);
    /* Exactly 64 mailbox slots; no unbounded buffering or blocking. */
    for(size_t i=2;i<HFX_MAILBOX_CAP;i++)try_send(&c,mb,w,sizeof w,HFX_IPC_SUBMITTED,'Q');
    try_send(&c,mb,w,sizeof w,HFX_IPC_SATURATED,'B');
    assert(atomic_load(&c.saturated)==1&&atomic_load(&mb->full)==1);
    hfx_ipc_close(&c);
    assert(access(path,F_OK)!=0);
    free(mb);
    assert(rmdir(dir)==0);
}
static void test_credential_fail_closed(void){
    char dir[]="/tmp/hfx_ipc_XXXXXX";assert(mkdtemp(dir));
    char path[PATH_MAX];snprintf(path,sizeof path,"%s/admin.sock",dir);
    HfxControlIPC c={0};HfxControlMailbox mb;hfx_mb_init(&mb);
    /* Local process is never this invented UID. */
    assert(hfx_ipc_open(&c,path,(uid_t)(geteuid()+1),getegid()));
    uint8_t w[HFX_PERMIT_TOTAL]={0};
    int client=connect_peer(c.path);
    assert(send(client,w,sizeof w,MSG_NOSIGNAL)==(ssize_t)sizeof w);
    assert(hfx_ipc_step(&c,&mb)==HFX_IPC_DENIED);
    close(client);
    assert(atomic_load(&mb.submitted)==0&&atomic_load(&c.auth_failed)==1);
    hfx_ipc_close(&c);assert(rmdir(dir)==0);
}
static void test_private_parent_required(void){
    HfxControlIPC c={0};
    assert(!hfx_ipc_open(&c,"/tmp/unsafe_hfx.sock",geteuid(),getegid()));
    assert(!hfx_ipc_open(&c,"relative.sock",geteuid(),getegid()));
}
int main(void){
    test_receiver();test_credential_fail_closed();test_private_parent_required();
    puts("control_ipc_unit PASS");return 0;
}
