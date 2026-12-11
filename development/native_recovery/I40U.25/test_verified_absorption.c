#define _GNU_SOURCE
#include <errno.h>
#include <unistd.h>
#include <assert.h>
#include <stdio.h>
static unsigned sync_count,fail_sync;
static int test_sync(int fd){sync_count++;if(sync_count==fail_sync){errno=EIO;return -1;}return fsync(fd);}
#define AA_SYNC test_sync
#include "ndr_verified_absorption.h"
#define N 4u
#define FRAME 96u
#define SZ (ET_HEAD+N*ET_REF+ET_TAIL)
typedef struct {NdrEvDescriptor d[N];EtRef r[N];uint8_t raw[N][FRAME];NdrEvPermit permit;EtPrepare p;NdrEvSpan spans[3];EvsSlab spec[2];} Fixture;
static unsigned checks;
static bool read_fixture(void*v,const NdrEvRef*r,uint8_t*b,size_t n){Fixture*f=v;if(n!=FRAME||!r->ordinal||r->ordinal>N)return false;memcpy(b,f->raw[r->ordinal-1],n);return true;}
static void build(Fixture*f,int dir,NdrEvidenceMode mode){
    *f=(Fixture){0};NdrEvFlow flow={.realm=123,.connection=77,.version=4,.protocol=6,.src={192,0,2,1},.dst={198,51,100,2},.sport=54321,.dport=80};
    f->permit=(NdrEvPermit){.run={7},.flow=flow,.authority=19,.first_ns=1,.last_ns=100,.reason=NDR_EV_ATTACK};f->p=(EtPrepare){.run={7},.tx=23,.authority=19,.mode=mode};
    for(unsigned j=0;j<2;j++){f->spec[j]=(EvsSlab){j?"slab1":"slab0",j+1,j*2,2};HfxPsSlab s;assert(hfx_ps_create(&s,dir,f->spec[j].name,f->p.run,j+1,(HfxPsMode)mode,FRAME,4096)==HFX_PS_OK);
        for(unsigned i=j*2;i<j*2+2;i++){memset(f->raw[i],(int)(i+1),FRAME);NdrEvRef ref={.run={7},.ordinal=i+1,.receive_ns=50+i,.capture_ns=10+i,.offset=24+i*128,.generation=1+i,.slot=i,.source=j,.dlt=1,.cap=FRAME,.wire=FRAME,.flow=flow};
            assert(ndr_ev_descriptor(&f->d[i],&ref,mode,f->raw[i],FRAME));HfxPsRecord p={.mono=ref.receive_ns,.utc=1000+i,.original=ref.capture_ns,.source_offset=ref.offset,.section=ref.section,.wire=ref.wire,.cap=ref.cap,.dlt=ref.dlt,.iface=ref.iface};HfxPersistentRef r;
            assert(hfx_ps_append(&s,&p,f->raw[i],&r)==HFX_PS_OK);f->r[i]=(EtRef){.offset=r.offset,.ordinal=ref.ordinal};memcpy(f->r[i].slab,r.slab_id,16);memcpy(f->r[i].binding,f->d[i].binding,32);
        }assert(hfx_ps_close(&s));}
    for(unsigned i=0;i<3;i++)f->spans[i]=(NdrEvSpan){i,54,10,i*10};
    uint8_t scratch[FRAME];assert(ndr_ev_manifest(f->d,N,f->spans,3,&f->permit,mode,30,read_fixture,f,scratch,FRAME,f->p.manifest));
    EtReceipt r;assert(et_publish(dir,"tx",&f->p,f->r,N,true,&r)==ET_OK);
}
static void mutate(int dir,const char*name,uint64_t off){int fd=openat(dir,name,O_RDWR);uint8_t b;assert(fd>=0&&pread(fd,&b,1,(off_t)off)==1);b^=1;assert(pwrite(fd,&b,1,(off_t)off)==1&&!close(fd));}
static void run(Va*a,Fixture*f,int dir,const char*tx,NaResult expected,uint64_t id){uint8_t scratch[FRAME];NaIdentity out={99,99};uint64_t slots=a->slots,end=a->end;unsigned before=sync_count;NaResult got=nv_absorb(a,dir,tx,&f->p,f->r,f->d,N,f->spec,2,&f->permit,f->spans,3,30,scratch,sizeof scratch,&out);assert(got==expected&&out.node==id&&out.root==(id?7u:0u));if(expected==NA_HOLD||expected==NA_DUPLICATE||expected==NA_CONFLICT){assert(a->slots==slots&&a->end==end&&sync_count==before);}checks++;}
static void exact(Va*a,int dir,const char*tx,uint64_t id){uint8_t x[SZ],y[SZ];AaSource s;assert(va_lookup(a,id,&s)&&s.size==SZ&&aa_source(&s,0,x,SZ));int fd=openat(dir,tx,O_RDONLY);assert(fd>=0&&et_read(fd,y,SZ,0)&&!close(fd)&&!memcmp(x,y,SZ));checks++;}
static bool open_store(Va*a,int dir,bool create){const uint8_t pair[16]={3,9};return va_open(a,dir,"desc","refs",pair,7,100,8,create);}
int main(void){for(unsigned m=0;m<2;m++){char path[]="/tmp/ndr-u25-XXXXXX";assert(mkdtemp(path));int dir=open(path,O_RDONLY|O_DIRECTORY);assert(dir>=0&&ndr_evidence_prepare((NdrEvidenceMode)m));Fixture f;build(&f,dir,(NdrEvidenceMode)m);Va a;assert(open_store(&a,dir,true));
    f.spec[0].owner++;run(&a,&f,dir,"tx",NA_HOLD,0);f.spec[0].owner--;
    f.permit.authority++;run(&a,&f,dir,"tx",NA_HOLD,0);f.permit.authority--;
    f.spans[0].length--;run(&a,&f,dir,"tx",NA_HOLD,0);f.spans[0].length++;
    f.r[0].offset++;EtReceipt receipt;assert(et_publish(dir,"inside",&f.p,f.r,N,true,&receipt)==ET_OK);run(&a,&f,dir,"inside",NA_HOLD,0);f.r[0].offset--;
    assert(et_publish(dir,"abort",&f.p,f.r,N,false,&receipt)==ET_ABORT);run(&a,&f,dir,"abort",NA_HOLD,0);
    mutate(dir,"tx",ET_HEAD+16);run(&a,&f,dir,"tx",NA_HOLD,0);mutate(dir,"tx",ET_HEAD+16);
    run(&a,&f,dir,"tx",NA_CREATED,100);exact(&a,dir,"tx",100);run(&a,&f,dir,"tx",NA_DUPLICATE,100);
    /* A separately valid transaction with same identity but different authority. */
    uint8_t saved[32],scratch[FRAME];memcpy(saved,f.p.manifest,32);f.p.authority++;f.permit.authority++;
    assert(ndr_ev_manifest(f.d,N,f.spans,3,&f.permit,(NdrEvidenceMode)m,30,read_fixture,&f,scratch,FRAME,f.p.manifest));
    assert(et_publish(dir,"conflict",&f.p,f.r,N,true,&receipt)==ET_OK);run(&a,&f,dir,"conflict",NA_CONFLICT,0);
    f.p.authority--;f.permit.authority--;memcpy(f.p.manifest,saved,32);
    assert(va_close(&a)&&open_store(&a,dir,false));run(&a,&f,dir,"tx",NA_DUPLICATE,100);exact(&a,dir,"tx",100);
    mutate(dir,"slab1",f.r[3].offset+HFX_PS_HEAD);run(&a,&f,dir,"tx",m?NA_DUPLICATE:NA_HOLD,m?100:0);mutate(dir,"slab1",f.r[3].offset+HFX_PS_HEAD);
    f.p.tx++;assert(et_publish(dir,"tx2",&f.p,f.r,N,true,&receipt)==ET_OK);sync_count=0;fail_sync=3;run(&a,&f,dir,"tx2",NA_UNCERTAIN,0);fail_sync=0;assert(va_close(&a)&&open_store(&a,dir,false));run(&a,&f,dir,"tx2",NA_DUPLICATE,101);exact(&a,dir,"tx2",101);
    int fd=openat(dir,"slab1",O_RDWR);struct stat st;assert(fd>=0&&!fstat(fd,&st)&&!ftruncate(fd,st.st_size-1)&&!close(fd));run(&a,&f,dir,"tx2",NA_HOLD,0);assert(va_close(&a));
    const char*names[]={"slab0","slab1","tx","tx2","inside","abort","conflict","desc","refs"};for(size_t j=0;j<sizeof names/sizeof *names;j++)assert(!unlinkat(dir,names[j],0));assert(!close(dir)&&!rmdir(path));}
    printf("PASS %u checks, native slabs, exact canonical bytes, fail-closed replay, uncertain sync recovery\n",checks);return 0;}
