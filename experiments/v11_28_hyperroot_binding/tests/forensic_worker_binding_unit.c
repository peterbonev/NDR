#define _POSIX_C_SOURCE 200809L
#include "../src/ndr_forensic_worker_binding.h"
#include <assert.h>
#include <stdio.h>
#include <sched.h>
#include <time.h>
#define N 256u
#define P 4u
static atomic_int gate_fd=ATOMIC_VAR_INIT(-1),fail_fd=ATOMIC_VAR_INIT(-1);
static atomic_bool gate_entered=ATOMIC_VAR_INIT(false),gate_release=ATOMIC_VAR_INIT(false);
int __real_fsync(int fd);
int __wrap_fsync(int fd){
    if(fd==atomic_load(&gate_fd)){
        atomic_store(&gate_entered,true);
        while(!atomic_load(&gate_release))sched_yield(); /* test only */
    }
    if(fd==atomic_load(&fail_fd)){errno=EIO;return -1;}
    return __real_fsync(fd);
}
static void fill(uint8_t *p,uint64_t seq){for(unsigned i=0;i<128;i++)p[i]=(uint8_t)(seq*13u+i*7u);}
typedef struct {atomic_uint_fast64_t calls;} Base;
static bool base(void *v,const HfxIngressFrame *f){
    Base *b=v;uint8_t want[128];fill(want,f->sequence);assert(f->available_len==128&&!memcmp(f->bytes,want,128));
    atomic_fetch_add(&b->calls,1);return (f->sequence&1u)!=0;
}
static void send(HfxIngressAbi a,uint64_t seq){
    uint8_t bytes[128],want[128];fill(bytes,seq);memcpy(want,bytes,128);
    HfxIngressFrame f={.bytes=bytes,.sequence=seq,.mode_epoch=7+seq%3,.original_ns=0,
        .receive_utc_ns=seq,.receive_mono_ns=seq+1,.source=(uint32_t)(seq%4),.interface_id=2,
        .section=3,.dlt=1,.captured_len=128,.wire_len=128,.available_len=128,.original_present=true,.original_required=true};
    assert(a.ingest(a.context,&f)==((seq&1u)!=0));assert(!memcmp(bytes,want,128));memset(bytes,0,128);
}
static void create(int dir,const char *an,const char *bn,HfxFsSink *a,HfxFsSink *b){
    HfxFsIdentity i={{1},{2}},j={{1},{3}};assert(hfx_fs_create(a,dir,an,&i)&&hfx_fs_create(b,dir,bn,&j));
}
typedef struct {uint8_t frames[N],losses[N];unsigned nframes,nlosses;unsigned loss_flag;} Seen;
static bool visit(void *v,const uint8_t *h,const uint8_t *bytes,size_t n){
    Seen *s=v;
    if(h[8]==HFX_FS_FRAME){HfxFsMeta m=hfx_fs_decode_meta(h);uint64_t q=m.sequence;uint8_t want[128];fill(want,q);
        assert(q&&q<=N&&!s->frames[q-1]&&n==128&&!memcmp(bytes,want,n));
        assert(m.mode_epoch==7+q%3&&m.original_ns==0&&m.receive_utc_ns==q&&m.receive_mono_ns==q+1&&m.source==q%4&&m.interface_id==2&&m.section==3&&m.dlt==1&&m.captured_len==128&&m.wire_len==128&&m.available_len==128&&m.original_present&&m.original_required);
        s->frames[q-1]=1;s->nframes++;
    }else if(h[8]==HFX_FS_LOSS){uint64_t q=hfx_fs_r64(h+64);assert(q&&q<=N&&!s->losses[q-1]);
        assert(!n&&hfx_fs_r64(h+72)==7+q%3&&hfx_fs_r64(h+80)==q&&hfx_fs_r64(h+88)==1&&hfx_fs_r32(h+104)==q%4&&hfx_fs_r32(h+108)==2&&hfx_fs_r32(h+112)==3&&hfx_fs_r32(h+12)==s->loss_flag);
        assert(h[9]==(s->loss_flag==HFX_F_FULL?3u:1u)&&hfx_fs_r64(h+96)==(s->loss_flag==HFX_F_FULL?128u:0u));s->losses[q-1]=1;s->nlosses++;
    }return true;
}
typedef struct {HfxIngressAbi abi;unsigned i;} Arg;
static void *producer(void *v){Arg *a=v;for(unsigned i=0;i<N/P;i++)send(a->abi,(uint64_t)a->i*(N/P)+i+1);return NULL;}
static void good(int dir){
    HfxForensicPool p;HfxFsSink a,b;HfxFwBinding bind;HfxIngressAbi wrapped,selected;Base f;atomic_init(&f.calls,0);
    HfxIngressAbi raw=hfx_ingress_abi(base,&f);HfxIngressConfig mode={0};
    assert(hfx_ingress_select(&mode,&raw,NULL,false,&selected)==HFX_INGRESS_FORENSIC_HOLD);
    HfxIngressConfig fast={0};assert(hfx_ingress_parse(&fast,"fast",false));assert(hfx_ingress_select(&fast,&raw,NULL,false,&selected)==HFX_INGRESS_READY&&selected.ingest==raw.ingest&&selected.context==raw.context);
    for(uint64_t i=1;i<=N;i++)send(selected,i);
    assert(atomic_load(&f.calls)==N);atomic_store(&f.calls,0);
    assert(hfx_f_init(&p,N,128,N));create(dir,"good","good-loss",&a,&b);
    assert(hfx_fwb_start(&bind,&raw,&p,&a,&b,64,16,16,&wrapped));
    /* Explicit test readiness, not a qualified engine capture path. */
    assert(hfx_ingress_select(&mode,&raw,&wrapped,true,&selected)==HFX_INGRESS_READY);
    pthread_t t[P];Arg args[P];for(unsigned i=0;i<P;i++){args[i]=(Arg){selected,i};assert(!pthread_create(&t[i],NULL,producer,&args[i]));}for(unsigned i=0;i<P;i++)assert(!pthread_join(t[i],NULL));
    assert(hfx_fw_stop(&bind.worker)&&bind.worker.complete&&!bind.worker.worker_error&&atomic_load(&f.calls)==N&&hfx_f_complete(&p));
    assert(bind.batch.confirmed==N&&atomic_load(&p.durable)==N&&bind.worker.batches>0&&bind.worker.losses.consumed==0);
    assert(hfx_fw_destroy(&bind.worker));hfx_fs_close(&a);hfx_fs_close(&b);Seen s={0};HfxFsScan scan=hfx_fs_scan(dir,"good",visit,&s);
    assert(scan.status==HFX_FS_ENDED&&scan.frames==N&&s.nframes==N&&!scan.integrity);for(unsigned i=0;i<N;i++)assert(s.frames[i]);
    scan=hfx_fs_scan(dir,"good-loss",NULL,NULL);assert(scan.status==HFX_FS_ENDED&&!scan.losses);hfx_f_destroy(&p);
    puts("PASS real decorator + worker + journal: 256 frames, 4 producers, exact bytes and metadata, once per sequence; 256 direct FAST callbacks");
}
static void wait_gate(void){struct timespec t={.tv_sec=0,.tv_nsec=1000000};for(unsigned i=0;i<10000;i++){if(atomic_load(&gate_entered))return;nanosleep(&t,NULL);}assert(0&&"storage gate timeout");}
static void stalled(int dir){
    HfxForensicPool p;HfxFsSink a,b;HfxFwBinding bind;HfxIngressAbi wrapped;Base f;atomic_init(&f.calls,0);
    HfxIngressAbi raw=hfx_ingress_abi(base,&f);assert(hfx_f_init(&p,1,128,1));create(dir,"stall","stall-loss",&a,&b);
    atomic_store(&gate_entered,false);atomic_store(&gate_release,false);atomic_store(&gate_fd,a.fd);
    assert(hfx_fwb_start(&bind,&raw,&p,&a,&b,1,2,2,&wrapped));send(wrapped,1);wait_gate();
    send(wrapped,2);send(wrapped,3);send(wrapped,4);
    assert(atomic_load(&f.calls)==4&&!atomic_load(&p.durable)&&atomic_load(&p.rejected)==3&&atomic_load(&p.lost_bytes)==384);
    assert(atomic_load(&bind.worker.losses.submitted)==2&&atomic_load(&bind.worker.losses.overflow)==1);
    atomic_store(&gate_release,true);assert(hfx_fw_stop(&bind.worker)&&!bind.worker.complete&&!bind.worker.worker_error);atomic_store(&gate_fd,-1);
    assert(bind.worker.losses.consumed==2&&bind.worker.losses.durable==2&&bind.batch.confirmed==1&&bind.batch.loss_logged==2&&atomic_load(&p.lost_bytes)==384);
    assert(hfx_fw_destroy(&bind.worker));hfx_fs_close(&a);hfx_fs_close(&b);Seen s={.loss_flag=HFX_F_FULL};HfxFsScan scan=hfx_fs_scan(dir,"stall",visit,&s);assert(scan.status==HFX_FS_ENDED&&scan.frames==1&&s.frames[0]);
    scan=hfx_fs_scan(dir,"stall-loss",visit,&s);assert(scan.status==HFX_FS_ENDED&&scan.losses==2&&s.losses[1]&&s.losses[2]&&!s.losses[3]);hfx_f_destroy(&p);
    puts("PASS real stalled fsync: 4 NDR callbacks, one frame durable, 2 scoped losses durable, 1 unlogged overflow, no premature ACK");
}
static void fail(int dir){
    HfxForensicPool p;HfxFsSink a,b;HfxFwBinding bind;HfxIngressAbi wrapped;Base f;atomic_init(&f.calls,0);
    HfxIngressAbi raw=hfx_ingress_abi(base,&f);assert(hfx_f_init(&p,4,128,4));create(dir,"fail","fail-loss",&a,&b);
    atomic_store(&fail_fd,a.fd);assert(hfx_fwb_start(&bind,&raw,&p,&a,&b,4,4,4,&wrapped));send(wrapped,1);send(wrapped,2);
    assert(hfx_fw_stop(&bind.worker)&&!bind.worker.complete&&!bind.worker.worker_error);atomic_store(&fail_fd,-1);
    assert(atomic_load(&f.calls)==2&&atomic_load(&p.durable)==0&&atomic_load(&p.failed)==2&&bind.batch.uncertain==2&&bind.batch.loss_logged==2);
    assert(hfx_fw_destroy(&bind.worker));hfx_fs_close(&a);hfx_fs_close(&b);Seen s={.loss_flag=HFX_F_STORAGE};
    HfxFsScan scan=hfx_fs_scan(dir,"fail-loss",visit,&s);assert(scan.status==HFX_FS_ENDED&&scan.losses==2&&s.losses[0]&&s.losses[1]);
    scan=hfx_fs_scan(dir,"fail",NULL,NULL);assert(scan.status==HFX_FS_OPEN_PREFIX&&scan.frames>=1&&scan.frames<=2);hfx_f_destroy(&p);
    puts("PASS real writer injected fsync failure: zero durable frame ACKs, 2 durable uncertainty records, NDR result unchanged");
}
int main(void){char d[]="/tmp/ndr-fwb-XXXXXX";assert(mkdtemp(d));int fd=open(d,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(fd>=0);good(fd);stalled(fd);fail(fd);const char *names[]={"good","good-loss","stall","stall-loss","fail","fail-loss"};for(size_t i=0;i<sizeof names/sizeof names[0];i++)assert(!unlinkat(fd,names[i],0));assert(!close(fd)&&!rmdir(d));return 0;}
