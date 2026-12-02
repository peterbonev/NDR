#define _POSIX_C_SOURCE 200809L
#include "../src/ndr_forensic_batch.h"
#include <assert.h>
#include <stdio.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <pthread.h>
#include <sched.h>
/* Test-only linker wrapper: observe lease state at the actual sync boundary,
 * and inject a sync error without claiming physical power-loss testing. */
int __real_fsync(int fd);
static HfxForensicPool *watch;
static int primary_fd=-1,fail_fd=-1;
static unsigned syncs,held_expected;
static uint64_t durable_before;
static int gate_fd=-1;
static atomic_bool gate_entered,gate_release;
int __wrap_fsync(int fd){
    if(watch&&fd==primary_fd){
        unsigned held=0;for(uint32_t i=0;i<watch->capacity;i++)
            held+=((atomic_load(&watch->slots[i].control)>>2)&3u)==HFX_F_HELD;
        assert(held==held_expected&&atomic_load(&watch->durable)==durable_before);syncs++;
    }
    if(fd==gate_fd){
        atomic_store(&gate_entered,true);
        while(!atomic_load(&gate_release))sched_yield();
    }
    if(fd==fail_fd){errno=EIO;return -1;}
    return __real_fsync(fd);
}
static void fill(uint8_t *b,uint64_t seq,size_t n){for(size_t i=0;i<n;i++)b[i]=(uint8_t)(seq*13u+i*7u);}
static HfxForensicRef publish(HfxForensicPool *p,uint64_t seq,bool partial){
    uint8_t bytes[128];fill(bytes,seq,sizeof bytes);HfxForensicRef r;
    HfxForensicMeta m={.sequence=seq,.mode_epoch=7,.original_ns=0,.receive_utc_ns=seq,
        .receive_mono_ns=seq+1,.source=2,.interface_id=3,.section=4,.dlt=1,
        .captured_len=128,.wire_len=partial?160u:128u,.available_len=partial?64u:128u,
        .original_present=true,.original_required=true};
    assert(hfx_f_publish(p,&m,bytes,&r));memset(bytes,0,sizeof bytes);return r;
}
static void ndr(HfxForensicPool *p,HfxForensicRef r){
    HfxForensicLease l;uint8_t b[128];assert(hfx_f_claim(p,r,HFX_F_NDR,&l));fill(b,l.meta.sequence,sizeof b);
    assert(!memcmp(b,l.bytes,l.meta.available_len));assert(hfx_f_finish(p,r,HFX_F_NDR,true));
}
static void sinks(int dir,const char *a,const char *b,HfxFsSink *s,HfxFsSink *f){
    HfxFsIdentity i={{1},{2}},j={{1},{3}};assert(hfx_fs_create(s,dir,a,&i)&&hfx_fs_create(f,dir,b,&j));
}
typedef struct { unsigned frames,losses; uint64_t seen[2]; } Seen;
static bool visit(void *v,const uint8_t *h,const uint8_t *b,size_t n){
    Seen *s=v;
    if(h[8]==HFX_FS_FRAME){HfxFsMeta m=hfx_fs_decode_meta(h);uint8_t expected[128];fill(expected,m.sequence,128);
        assert(m.sequence>0&&m.sequence<=128&&n<=128&&!memcmp(b,expected,n));
        assert(m.mode_epoch==7&&m.original_ns==0&&m.original_present&&m.original_required&&m.source==2&&m.interface_id==3&&m.section==4&&m.dlt==1);
        unsigned i=(unsigned)(m.sequence-1);assert(!(s->seen[i/64]&(UINT64_C(1)<<(i%64))));s->seen[i/64]|=UINT64_C(1)<<(i%64);s->frames++;
    }else if(h[8]==HFX_FS_LOSS){assert(hfx_fs_r64(h+72)==7&&hfx_fs_r64(h+88)==1&&hfx_fs_r32(h+104)==2);s->losses++;}
    return true;
}
static void good(int dir){
    HfxForensicPool p;HfxFsSink a,b;HfxForensicBatch c;assert(hfx_f_init(&p,128,128,128));sinks(dir,"good","good-loss",&a,&b);
    assert(!hfx_fb_init(&c,&p,&a,&a,64)&&!hfx_fb_init(&c,&p,&a,&b,65));
    HfxFsSink alias=a;alias.fd=dup(a.fd);assert(alias.fd>=0&&!hfx_fb_init(&c,&p,&a,&alias,64));close(alias.fd);
    assert(hfx_fb_init(&c,&p,&a,&b,64));HfxForensicRef refs[128];
    for(unsigned i=0;i<128;i++){refs[i]=publish(&p,i+1,false);if(i<64)ndr(&p,refs[i]);}
    assert(!hfx_fb_end(&c));watch=&p;primary_fd=a.fd;held_expected=64;durable_before=0;syncs=0;
    HfxFbResult r=hfx_fb_drain(&c);assert(r.claimed==64&&r.confirmed==64&&!r.uncertain&&atomic_load(&p.durable)==64);
    durable_before=64;r=hfx_fb_drain(&c);assert(r.confirmed==64&&syncs==2&&c.batches==2);watch=NULL;
    for(unsigned i=64;i<128;i++)ndr(&p,refs[i]);
    assert(!hfx_fb_drain(&c).claimed);
    assert(hfx_fb_end(&c)&&!hfx_fb_end(&c)&&hfx_f_complete(&p));hfx_fs_close(&a);hfx_fs_close(&b);
    Seen s={0};HfxFsScan scan=hfx_fs_scan(dir,"good",visit,&s);assert(scan.status==HFX_FS_ENDED&&scan.frames==128&&s.frames==128&&s.seen[0]==UINT64_MAX&&s.seen[1]==UINT64_MAX);
    scan=hfx_fs_scan(dir,"good-loss",NULL,NULL);assert(scan.status==HFX_FS_ENDED&&!scan.losses&&!scan.frames);hfx_f_destroy(&p);
    puts("PASS 128 exact frames, 2 batch fsyncs, no early ACK, NDR leases independent, no duplicate records");
}
static void *drain_thread(void *arg){
    HfxFbResult r=hfx_fb_drain(arg);assert(r.confirmed==2&&!r.uncertain);return NULL;
}
static void stalled(int dir){
    HfxForensicPool p;HfxFsSink a,b;HfxForensicBatch c;assert(hfx_f_init(&p,3,128,3));sinks(dir,"stalled","stalled-loss",&a,&b);assert(hfx_fb_init(&c,&p,&a,&b,2));
    HfxForensicRef x=publish(&p,1,false),y=publish(&p,2,false);
    atomic_store(&gate_entered,false);atomic_store(&gate_release,false);gate_fd=a.fd;
    pthread_t thread;assert(!pthread_create(&thread,NULL,drain_thread,&c));
    while(!atomic_load(&gate_entered))sched_yield();
    assert(!atomic_load(&p.durable));ndr(&p,x);ndr(&p,y);
    HfxForensicRef z=publish(&p,3,false);ndr(&p,z);
    assert(atomic_load(&p.ndr_done)==3&&!atomic_load(&p.durable));
    assert((atomic_load(&p.slots[x.slot].control)&HFX_F_MASK)==8u&&
           (atomic_load(&p.slots[y.slot].control)&HFX_F_MASK)==8u);
    atomic_store(&gate_release,true);assert(!pthread_join(thread,NULL));gate_fd=-1;
    assert(atomic_load(&p.durable)==2&&hfx_fb_drain(&c).confirmed==1);
    assert(hfx_fb_end(&c));hfx_fs_close(&a);hfx_fs_close(&b);Seen s={0};
    HfxFsScan scan=hfx_fs_scan(dir,"stalled",visit,&s);assert(scan.status==HFX_FS_ENDED&&s.frames==3);
    hfx_f_destroy(&p);puts("PASS concurrent acquisition and NDR completion during stalled forensic sync, exact persisted bytes");
}
static void sync_failure(int dir,bool double_failure){
    const char *an=double_failure?"double":"sync",*bn=double_failure?"double-loss":"sync-loss";
    HfxForensicPool p;HfxFsSink a,b;HfxForensicBatch c;assert(hfx_f_init(&p,4,128,4));sinks(dir,an,bn,&a,&b);assert(hfx_fb_init(&c,&p,&a,&b,2));
    HfxForensicRef x=publish(&p,1,false),y=publish(&p,2,false);ndr(&p,x);
    watch=&p;primary_fd=a.fd;held_expected=2;durable_before=0;syncs=0;fail_fd=a.fd;
    if(double_failure){close(b.fd);b.fd=-1;}
    HfxFbResult r=hfx_fb_drain(&c);watch=NULL;fail_fd=-1;
    assert(r.uncertain==2&&!r.confirmed&&syncs==1&&a.failed&&!a.records&&!atomic_load(&p.durable)&&atomic_load(&p.failed)==2);
    ndr(&p,y);HfxForensicRef z=publish(&p,3,false);ndr(&p,z);r=hfx_fb_drain(&c);assert(r.uncertain==1&&!r.confirmed);
    assert(c.uncertain==3&&c.loss_logged==(double_failure?0u:3u)&&c.unlogged==(double_failure?3u:0u));
    assert(!hfx_fb_end(&c)&&!hfx_f_complete(&p)&&atomic_load(&p.ndr_done)==3);hfx_fs_close(&a);hfx_fs_close(&b);
    HfxFsScan scan=hfx_fs_scan(dir,an,NULL,NULL);assert(scan.status==HFX_FS_OPEN_PREFIX&&scan.frames==2); /* readable != acknowledged */
    if(!double_failure){Seen s={0};scan=hfx_fs_scan(dir,bn,visit,&s);assert(scan.status==HFX_FS_ENDED&&scan.losses==3&&s.losses==3&&scan.integrity==HFX_F_STORAGE);}
    hfx_f_destroy(&p);
    puts(double_failure?"PASS simultaneous primary/secondary failure, 3 unlogged uncertainties, NDR continues":"PASS injected fsync failure, readable unacknowledged prefix, 3 durable uncertainty markers, NDR continues");
}
static void partial_and_loss(int dir){
    HfxForensicPool p;HfxFsSink a,b;HfxForensicBatch c;assert(hfx_f_init(&p,1,128,1));sinks(dir,"partial","partial-loss",&a,&b);assert(hfx_fb_init(&c,&p,&a,&b,1));
    HfxForensicRef r=publish(&p,1,true),miss;uint8_t bytes[128]={0};HfxForensicMeta m={.sequence=2,.mode_epoch=7,.available_len=128};
    assert(!hfx_f_publish(&p,&m,bytes,&miss));
    HfxFsLoss loss={.first_sequence=2,.last_sequence=2,.mode_epoch=7,.count=1,.lost_bytes=128,.source=2,.interface_id=3,.section=4,.flags=HFX_F_FULL,.sequence_known=true,.bytes_known=true};
    assert(hfx_fb_note_loss(&c,&loss)&&atomic_load(&p.lost_bytes)==128);ndr(&p,r);assert(hfx_fb_drain(&c).confirmed==1);
    assert(!hfx_fb_end(&c)&&atomic_load(&p.durable)==1&&!hfx_f_complete(&p));hfx_fs_close(&a);hfx_fs_close(&b);
    Seen s={0};HfxFsScan scan=hfx_fs_scan(dir,"partial",visit,&s);assert(scan.status==HFX_FS_ENDED&&scan.frames==1&&scan.integrity==(HFX_F_TRUNCATED|HFX_F_PARTIAL));
    scan=hfx_fs_scan(dir,"partial-loss",NULL,NULL);assert(scan.status==HFX_FS_ENDED&&scan.losses==1&&scan.integrity==HFX_F_FULL);hfx_f_destroy(&p);
    puts("PASS partial frame persisted unchanged, pool miss explicitly logged, no double-counted bytes, completeness denied");
}
static void torn(int dir){
    pid_t pid=fork();assert(pid>=0);if(!pid){
        HfxForensicPool p;HfxFsSink a,b;HfxForensicBatch c;assert(hfx_f_init(&p,2,128,2));sinks(dir,"torn","torn-loss",&a,&b);assert(hfx_fb_init(&c,&p,&a,&b,2));
        ndr(&p,publish(&p,1,false));ndr(&p,publish(&p,2,false));
        struct rlimit lim;assert(!getrlimit(RLIMIT_FSIZE,&lim));lim.rlim_cur=400;assert(!setrlimit(RLIMIT_FSIZE,&lim));assert(signal(SIGXFSZ,SIG_IGN)!=SIG_ERR);
        HfxFbResult r=hfx_fb_drain(&c);assert(r.uncertain==2&&!r.confirmed&&!a.records&&a.failed&&c.loss_logged==2&&!atomic_load(&p.durable));
        _exit(0);
    }
    int status;assert(waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
    HfxFsScan scan=hfx_fs_scan(dir,"torn",NULL,NULL);assert(scan.status==HFX_FS_TORN&&scan.frames==1&&scan.valid_bytes==352);
    scan=hfx_fs_scan(dir,"torn-loss",NULL,NULL);assert(scan.status==HFX_FS_OPEN_PREFIX&&scan.losses==2&&scan.integrity==HFX_F_STORAGE);
    puts("PASS real partial batch write, zero ACKs for entire batch, 2 durable failure markers, read-only recovery");
}
int main(void){
    char d[]="/tmp/ndr-fb-XXXXXX";assert(mkdtemp(d));int fd=open(d,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(fd>=0);
    good(fd);stalled(fd);sync_failure(fd,false);sync_failure(fd,true);partial_and_loss(fd);torn(fd);
    const char *names[]={"good","good-loss","stalled","stalled-loss","sync","sync-loss","double","double-loss","partial","partial-loss","torn","torn-loss"};
    for(size_t i=0;i<sizeof names/sizeof names[0];i++)assert(!unlinkat(fd,names[i],0));
    assert(!close(fd)&&!rmdir(d));return 0;
}
