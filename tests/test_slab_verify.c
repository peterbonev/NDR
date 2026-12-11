#define _POSIX_C_SOURCE 200809L
#include "ndr_evidence_slab_verify.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#define N 4u
#define FRAME 96u
typedef struct {NdrEvDescriptor d[N];EtRef r[N];uint8_t raw[N][FRAME];NdrEvPermit permit;EtPrepare p;NdrEvSpan spans[3];EvsSlab spec[2];} Fixture;
static bool read_fixture(void*v,const NdrEvRef*r,uint8_t*b,size_t n){Fixture*f=v;if(n!=FRAME||!r->ordinal||r->ordinal>N)return false;memcpy(b,f->raw[r->ordinal-1],n);return true;}
static void build(Fixture*f,int dir,NdrEvidenceMode mode){
    *f=(Fixture){0};NdrEvFlow flow={.realm=123,.connection=77,.version=4,.protocol=6,.src={192,0,2,1},.dst={198,51,100,2},.sport=54321,.dport=80};
    f->permit=(NdrEvPermit){.run={7},.flow=flow,.authority=19,.first_ns=1,.last_ns=100,.reason=NDR_EV_ATTACK};
    f->p=(EtPrepare){.run={7},.tx=23,.authority=19,.mode=mode};
    for(unsigned j=0;j<2;j++){
        f->spec[j]=(EvsSlab){j?"slab1":"slab0",j+1,j*2,2};HfxPsSlab s;assert(hfx_ps_create(&s,dir,f->spec[j].name,f->p.run,j+1,(HfxPsMode)mode,FRAME,4096)==HFX_PS_OK);
        for(unsigned i=j*2;i<j*2+2;i++){
            memset(f->raw[i],(int)(i+1),FRAME);NdrEvRef ref={.run={7},.ordinal=i+1,.receive_ns=50+i,.capture_ns=10+i,.offset=24+i*128,.generation=1+i,.slot=i,.source=j,.dlt=1,.cap=FRAME,.wire=FRAME,.flow=flow};
            assert(ndr_ev_descriptor(&f->d[i],&ref,mode,f->raw[i],FRAME));HfxPsRecord p={.mono=ref.receive_ns,.utc=1000+i,.original=ref.capture_ns,.source_offset=ref.offset,.section=ref.section,.wire=ref.wire,.cap=ref.cap,.dlt=ref.dlt,.iface=ref.iface};HfxPersistentRef r;
            assert(hfx_ps_append(&s,&p,f->raw[i],&r)==HFX_PS_OK);f->r[i]=(EtRef){.offset=r.offset,.ordinal=ref.ordinal};memcpy(f->r[i].slab,r.slab_id,16);memcpy(f->r[i].binding,f->d[i].binding,32);
        }assert(hfx_ps_close(&s));
    }
    /* Fourth descriptor is an unselected witness, still verified in full. */
    for(unsigned i=0;i<3;i++)f->spans[i]=(NdrEvSpan){i,54,10,i*10};
    uint8_t scratch[FRAME];assert(ndr_ev_manifest(f->d,N,f->spans,3,&f->permit,mode,30,read_fixture,f,scratch,FRAME,f->p.manifest));
    EtReceipt r;assert(et_publish(dir,"tx",&f->p,f->r,N,true,&r)==ET_OK);
}
static bool verify(Fixture*f,int dir,const char*tx){uint8_t scratch[FRAME];EtReceipt r;bool ok=evs_verify(dir,tx,&f->p,f->r,f->d,N,f->spec,2,&f->permit,f->spans,3,30,scratch,sizeof scratch,&r);assert(ok?r.count==N:!r.count&&!r.prepare.tx);return ok;}
static void mutate(int dir,const char*name,uint64_t off){int fd=openat(dir,name,O_RDWR);uint8_t b;assert(fd>=0&&pread(fd,&b,1,(off_t)off)==1);b^=1;assert(pwrite(fd,&b,1,(off_t)off)==1&&!close(fd));}
int main(void){char path[]="/tmp/ndr-u19-XXXXXX";assert(mkdtemp(path));int dir=open(path,O_RDONLY|O_DIRECTORY);assert(dir>=0);unsigned accepted=0,rejected=0;
    for(unsigned m=0;m<2;m++){Fixture f;NdrEvidenceMode mode=(NdrEvidenceMode)m;assert(ndr_evidence_prepare(mode));build(&f,dir,mode);
        for(unsigned i=0;i<100;i++){assert(verify(&f,dir,"tx"));accepted++;}
#define DENY() do{assert(!verify(&f,dir,"tx"));rejected++;}while(0)
        f.spec[0].owner++;DENY();f.spec[0].owner--;
        f.spec[1].first--;DENY();f.spec[1].first++;
        f.permit.flow.dport++;DENY();f.permit.flow.dport--;
        f.permit.authority++;DENY();f.permit.authority--;
        f.p.tx++;DENY();f.p.tx--;
        f.r[0].offset++;DENY();f.r[0].offset--;
        f.r[0].slab[0]^=1;DENY();f.r[0].slab[0]^=1;
        f.r[0].ordinal++;DENY();f.r[0].ordinal--;
        f.d[3].ref.offset++;DENY();f.d[3].ref.offset--;
        f.spans[0].length--;DENY();f.spans[0].length++;
        mutate(dir,"tx",ET_HEAD+16);DENY();mutate(dir,"tx",ET_HEAD+16);
        mutate(dir,"slab1",HFX_PS_BOOT+48);DENY();mutate(dir,"slab1",HFX_PS_BOOT+48);
        /* Correctly framed forged transaction points inside an actual record. */
        EtReceipt receipt;f.r[0].offset++;assert(et_publish(dir,"bad",&f.p,f.r,N,true,&receipt)==ET_OK);assert(!verify(&f,dir,"bad"));rejected++;f.r[0].offset--;assert(!unlinkat(dir,"bad",0));
        /* An unused witness is still checked: byte mutation must fail in forensic. */
        mutate(dir,"slab1",f.r[3].offset+HFX_PS_HEAD);if(!m){DENY();}else{assert(verify(&f,dir,"tx"));accepted++;}mutate(dir,"slab1",f.r[3].offset+HFX_PS_HEAD);
        assert(et_publish(dir,"abort",&f.p,f.r,N,false,&receipt)==ET_ABORT&&!verify(&f,dir,"abort"));rejected++;
        assert(!unlinkat(dir,"abort",0));
        int fd=openat(dir,"slab1",O_RDWR);struct stat st;assert(fd>=0&&!fstat(fd,&st)&&!ftruncate(fd,st.st_size-1)&&!close(fd));DENY();
        assert(!unlinkat(dir,"slab0",0)&&!unlinkat(dir,"slab1",0)&&!unlinkat(dir,"tx",0));
#undef DENY
    }assert(!close(dir)&&!rmdir(path));printf("PASS accepted=%u rejected=%u two slabs, actual offsets, witness, exact receipt and manifest\n",accepted,rejected);return 0;
}
