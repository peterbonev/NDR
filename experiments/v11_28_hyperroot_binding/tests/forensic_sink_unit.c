#define _POSIX_C_SOURCE 200809L
#include "../src/ndr_forensic_sink.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
static HfxFsIdentity id={{1},{2}};
static HfxFsMeta meta(uint64_t seq){return (HfxFsMeta){.sequence=seq,.mode_epoch=7,.original_ns=0,.receive_utc_ns=seq,.receive_mono_ns=seq+1,.source=2,.interface_id=3,.section=4,.dlt=1,.captured_len=128,.wire_len=128,.available_len=128,.original_present=true,.original_required=true};}
static void fill(uint8_t *b,uint64_t seq,size_t n){for(size_t i=0;i<n;i++)b[i]=(uint8_t)(seq*13u+i*7u);}
static bool visit(void *arg,const uint8_t *h,const uint8_t *b,size_t n){
    unsigned *count=arg;if(h[8]==HFX_FS_FRAME){HfxFsMeta m=hfx_fs_decode_meta(h);uint8_t expected[128];fill(expected,m.sequence,sizeof expected);
        assert(n<=sizeof expected&&memcmp(b,expected,n)==0&&m.mode_epoch==7&&m.original_ns==0&&m.original_present&&m.original_required&&m.source==2&&m.interface_id==3&&m.section==4&&m.dlt==1);(*count)++;}return true;
}
static size_t read_file(int dir,const char *name,uint8_t *b,size_t cap){int fd=openat(dir,name,O_RDONLY|O_CLOEXEC);assert(fd>=0);struct stat st;assert(!fstat(fd,&st)&&st.st_size>=0&&(uint64_t)st.st_size<=cap);size_t n=(size_t)st.st_size;assert(hfx_fs_read(fd,b,n)==1);assert(!close(fd));return n;}
static void put(int dir,const char *name,const uint8_t *b,size_t n){int fd=openat(dir,name,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);assert(fd>=0);assert(hfx_fs_write(fd,b,n));assert(!close(fd));}
static void normal(int dir){
    HfxFsSink s;assert(hfx_fs_create(&s,dir,"good",&id));HfxFsSink other;assert(!hfx_fs_create(&other,dir,"good",&id));
    uint8_t b[128],copy[128];for(uint64_t i=1;i<=128;i++){HfxFsMeta m=meta(i);fill(b,i,sizeof b);memcpy(copy,b,sizeof b);assert(hfx_fs_frame(&s,&m,0,b));assert(!memcmp(b,copy,sizeof b));memset(b,0,sizeof b);}
    assert(hfx_fs_end(&s));assert(!hfx_fs_end(&s));HfxFsMeta m=meta(129);assert(!hfx_fs_frame(&s,&m,0,b));hfx_fs_close(&s);
    unsigned n=0;HfxFsScan r=hfx_fs_scan(dir,"good",visit,&n);assert(r.status==HFX_FS_ENDED&&r.records==129&&r.frames==128&&r.losses==0&&r.integrity==0&&n==128&&r.valid_bytes==64+128*288+160);
    assert(!memcmp(r.identity.run_nonce,id.run_nonce,16)&&!memcmp(r.identity.segment_nonce,id.segment_nonce,16));
    assert(!hfx_fs_create(&s,dir,"../escape",&id));assert(!symlinkat("good",dir,"link"));assert(!hfx_fs_create(&s,dir,"link",&id));assert(hfx_fs_scan(dir,"link",NULL,NULL).status==HFX_FS_INVALID);
    puts("PASS 128 durable frame ACKs, exact bytes and metadata, END, existing file and symlink rejection");
}
static void recovery(int dir){
    HfxFsSink s;uint8_t b[128],all[1024],tmp[1024];assert(hfx_fs_create(&s,dir,"sample",&id));
    for(uint64_t i=1;i<=2;i++){HfxFsMeta m=meta(i);fill(b,i,128);assert(hfx_fs_frame(&s,&m,0,b));}assert(hfx_fs_end(&s));hfx_fs_close(&s);
    size_t n=read_file(dir,"sample",all,sizeof all);assert(n==800);
    for(size_t cut=1;cut<n;cut++){put(dir,"cut",all,cut);HfxFsScan r=hfx_fs_scan(dir,"cut",NULL,NULL);
        if(cut==64||cut==352||cut==640)assert(r.status==HFX_FS_OPEN_PREFIX);else assert(r.status==HFX_FS_TORN);
        assert(r.frames==(cut>=640?2u:cut>=352?1u:0u));assert(r.valid_bytes==(cut>=640?640u:cut>=352?352u:cut>=64?64u:0u));
        assert(!unlinkat(dir,"cut",0));}
    for(size_t off=64;off<n;off++){memcpy(tmp,all,n);tmp[off]^=1;put(dir,"mutated",tmp,n);HfxFsScan r=hfx_fs_scan(dir,"mutated",NULL,NULL);assert(r.status==HFX_FS_CORRUPT||r.status==HFX_FS_TORN);assert(!unlinkat(dir,"mutated",0));}
    memcpy(tmp,all,n);tmp[n]=0;put(dir,"extra",tmp,n+1);assert(hfx_fs_scan(dir,"extra",NULL,NULL).status==HFX_FS_CORRUPT);
    assert(read_file(dir,"sample",tmp,sizeof tmp)==n&&!memcmp(all,tmp,n));
    puts("PASS 799 crash-tail cut points, 736 single-byte mutations, trailing-byte rejection; original segment unchanged");
}
static void loss(int dir){
    HfxFsSink s;assert(hfx_fs_create(&s,dir,"loss",&id));HfxFsMeta m=meta(1);m.available_len=64;m.wire_len=160;m.receive_mono_ns=0;uint8_t b[128];fill(b,1,128);
    assert(!hfx_fs_frame(&s,&m,0,b));assert(hfx_fs_frame(&s,&m,7,b));
    HfxFsLoss l={.first_sequence=2,.last_sequence=4,.mode_epoch=7,.count=3,.lost_bytes=384,.source=2,.interface_id=3,.section=4,.flags=16,.sequence_known=true,.bytes_known=true};
    assert(hfx_fs_loss_record(&s,&l));l.count=4;assert(!hfx_fs_loss_record(&s,&l));
    l.first_sequence=l.last_sequence=l.lost_bytes=0;l.sequence_known=l.bytes_known=false;l.flags=64;assert(hfx_fs_loss_record(&s,&l));assert(hfx_fs_end(&s));hfx_fs_close(&s);
    unsigned count=0;HfxFsScan r=hfx_fs_scan(dir,"loss",visit,&count);assert(r.status==HFX_FS_ENDED&&r.frames==1&&r.losses==2&&r.integrity==(7|16|64)&&count==1);
    puts("PASS exact partial frame preservation, explicit known/unknown loss ranges, invalid flags and range rejection");
}
static void actual_failure(int dir){
    pid_t pid=fork();assert(pid>=0);if(!pid){HfxFsSink s;assert(hfx_fs_create(&s,dir,"torn",&id));uint8_t b[128];HfxFsMeta m=meta(1);fill(b,1,128);assert(hfx_fs_frame(&s,&m,0,b));
        struct rlimit lim;assert(!getrlimit(RLIMIT_FSIZE,&lim));lim.rlim_cur=400;assert(!setrlimit(RLIMIT_FSIZE,&lim));assert(signal(SIGXFSZ,SIG_IGN)!=SIG_ERR);
        m=meta(2);fill(b,2,128);assert(!hfx_fs_frame(&s,&m,0,b)&&s.failed&&s.frames==1&&s.records==1);assert(!hfx_fs_end(&s));_exit(0);}
    int status;assert(waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
    HfxFsScan r=hfx_fs_scan(dir,"torn",NULL,NULL);assert(r.status==HFX_FS_TORN&&r.frames==1&&r.valid_bytes==352);
    uint8_t b[512];assert(read_file(dir,"torn",b,sizeof b)==400);HfxFsSink s;assert(!hfx_fs_create(&s,dir,"torn",&id));assert(hfx_fs_create(&s,dir,"next",&(HfxFsIdentity){{1},{3}}));assert(hfx_fs_end(&s));hfx_fs_close(&s);
    puts("PASS actual RLIMIT_FSIZE partial-write failure, no ACK, process exit, valid-prefix recovery, no old-segment append");
}
int main(void){char d[]="/tmp/ndr-fs-XXXXXX";assert(mkdtemp(d));int fd=open(d,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(fd>=0);normal(fd);recovery(fd);loss(fd);actual_failure(fd);const char *names[]={"good","link","sample","extra","loss","torn","next"};for(size_t i=0;i<sizeof names/sizeof names[0];i++)assert(!unlinkat(fd,names[i],0));assert(!close(fd)&&!rmdir(d));return 0;}
