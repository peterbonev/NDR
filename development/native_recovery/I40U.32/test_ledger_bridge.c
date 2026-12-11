#define main u25_inherited_main
#include "../I40U.25/test_verified_absorption.c"
#undef main
#include "ndr_ledger_bridge.h"
#include <errno.h>
#include <sys/wait.h>
#define CK(x) do{assert(x);checks++;}while(0)
static const uint8_t ns[16]={2,8},p1[16]={3},p2[16]={4};
static NbEvidence evidence(Fixture*f,const char*tx){return (NbEvidence){tx,&f->p,f->r,f->d,N,f->spec,2,&f->permit,f->spans,3,30};}
static bool reg(Ir*r,int dir,bool create){return ir_open(r,dir,"registry",ns,7,100,8,4,create);}
static bool prov(Np*p,int dir,const char*name,bool create,uint8_t*scratch){return np_open(p,dir,name,ns,8,1048576,create,scratch,FRAME);}
static bool bridge(Nlb*b,Np*p,Ra*a,int dir,int nd,bool create,uint8_t*scratch){
    if(!create)return nlb_open(b,p,a,dir,scratch,FRAME,nd,NULL);
    HRNdrProvision v={0};memcpy(v.namespace_id,ns,16);hr_identity_allocator_init(&v.seed);
    v.seed.next_node_id=1000;v.seed.next_root_id=42;v.seed.next_arena_id=12;v.seed.next_descriptor_id=10;
    v.spec=(HRNodeBackingSpec){11,41,HR_NDR_NATIVE_SCHEMA,HR_NDR_NATIVE_BYTES,4096,10};v.descriptor=1;v.capacity=8;
    HRNdrProvision wrong=v;wrong.namespace_id[0]^=1;
    CK(!nlb_open(b,p,a,dir,scratch,FRAME,nd,&wrong));struct stat st;CK(fstatat(nd,"publication.hr",&st,0)<0&&errno==ENOENT);
    return nlb_open(b,p,a,dir,scratch,FRAME,nd,&v);
}
static void submit(Nlb*b,uint32_t root,uint64_t tx,NbResult want,uint64_t id){uint8_t run[16]={7};HRNodeRef out={.identity={99,99}};CK(nlb_absorb(b,root,run,tx,&out)==want);CK(out.identity.node_id==id&&out.identity.root_id==(id?41u:0u));}
static void seed_files(int dir,unsigned mode){Fixture f,g;build(&f,dir,(NdrEvidenceMode)mode);g=f;g.p.tx++;EtReceipt rec;CK(et_publish(dir,"tx2",&g.p,g.r,N,true,&rec)==ET_OK);uint8_t scratch[FRAME];Np p;CK(prov(&p,dir,"prov",true,scratch));Np other;CK(!prov(&other,dir,"prov",false,scratch));NbEvidence e=evidence(&f,"tx"),e2=evidence(&g,"tx2");
    f.permit.authority++;CK(!np_append(&p,dir,&e,scratch,FRAME)&&p.count==0);f.permit.authority--;
    CK(np_append(&p,dir,&e,scratch,FRAME));CK(!np_append(&p,dir,&e,scratch,FRAME)&&p.count==1);CK(np_append(&p,dir,&e2,scratch,FRAME));CK(p.count==2&&p.catalog[0].p!=&f.p&&p.catalog[0].d!=f.d);np_close(&p);
    CK(prov(&p,dir,"fault1",true,scratch));sync_count=0;fail_sync=1;CK(!np_append(&p,dir,&e,scratch,FRAME)&&p.hold&&!p.count);fail_sync=0;np_close(&p);CK(!prov(&p,dir,"fault1",false,scratch));
    CK(prov(&p,dir,"fault2",true,scratch));sync_count=0;fail_sync=2;CK(!np_append(&p,dir,&e,scratch,FRAME)&&p.hold&&!p.count);fail_sync=0;np_close(&p);sync_count=0;fail_sync=1;CK(!prov(&p,dir,"fault2",false,scratch));fail_sync=0;CK(prov(&p,dir,"fault2",false,scratch)&&p.count==1);np_close(&p);
    CK(np_open(&p,dir,"budget",ns,1,128,true,scratch,FRAME));CK(!np_append(&p,dir,&e,scratch,FRAME)&&!p.hold&&!p.count);np_close(&p);
}
static unsigned wrong_calls;
static HRStatus wrong_verify(void*ctx,const HRNdrLocator*l){(void)ctx;(void)l;wrong_calls++;return HR_ERR_INVALID;}
static void reject_namespace(int nd){
    uint8_t wrong[16]={9};struct stat before,after,native_before,native_after;
    CK(!fstatat(nd,"publication.hr",&before,0)&&!fstatat(nd,"nodes.hr",&native_before,0));
    wrong_calls=0;CK(!hr_ndr_ledger_open_bound(nd,NULL,wrong,wrong_verify,NULL)&&wrong_calls==0);
    CK(!fstatat(nd,"publication.hr",&after,0)&&!fstatat(nd,"nodes.hr",&native_after,0));
    CK(before.st_size==after.st_size&&native_before.st_size==native_after.st_size);
}
/* Executed in a fresh process image, with no inherited fixture arrays. */
static int recover(const char*path,bool create){int dir=open(path,O_RDONLY|O_DIRECTORY);CK(dir>=0);int nd=openat(dir,"native",O_RDONLY|O_DIRECTORY);CK(nd>=0);uint8_t scratch[FRAME];Np p;CK(prov(&p,dir,"prov",false,scratch)&&p.count==2);Ir r;Ra a;CK(reg(&r,dir,false)&&ra_open(&a,&r,dir));Nlb b;CK(bridge(&b,&p,&a,dir,nd,create,scratch));
    p.ns[0]^=1;submit(&b,7,23,NB_REFUSED,0);p.ns[0]^=1;
    submit(&b,7,23,create?NB_CREATED:NB_DUPLICATE,1000);submit(&b,8,23,NB_DUPLICATE,1000);submit(&b,8,24,create?NB_CREATED:NB_DUPLICATE,1001);uint64_t n;CK(hr_ndr_ledger_count(b.ledger,&n)==HR_OK&&n==2);HRNodeRef ref;HRNdrLocator l;CK(hr_ndr_ledger_lookup(b.ledger,1001,&ref,&l)==HR_OK&&l.source_node==108&&l.source_root==8);nlb_close(&b);reject_namespace(nd);ra_close(&a);CK(ir_close(&r));np_close(&p);CK(!close(nd)&&!close(dir));printf("child PASS %u checks, fresh process %s\n",checks,create?"attach":"replay");return 0;}
static void child(const char*exe,const char*path,const char*mode){fflush(stdout);pid_t p=fork();CK(p>=0);if(!p){execl(exe,exe,path,mode,(char*)NULL);_exit(99);}int st;CK(waitpid(p,&st,0)==p&&WIFEXITED(st)&&WEXITSTATUS(st)==0);}
int main(int argc,char**argv){if(argc==3)return recover(argv[1],!strcmp(argv[2],"create"));
    for(unsigned m=0;m<2;m++){char path[]="/tmp/ndr-u32-XXXXXX";CK(mkdtemp(path)!=NULL);int dir=open(path,O_RDONLY|O_DIRECTORY);CK(dir>=0&&ndr_evidence_prepare((NdrEvidenceMode)m));CK(!mkdirat(dir,"native",0700));seed_files(dir,m);Ir r;IrGrant x,y;Va v;CK(reg(&r,dir,true));CK(ir_reserve(&r,p1,&x)==IR_NEW&&ir_reserve(&r,p2,&y)==IR_NEW);CK(ir_open_arena(&r,&v,dir,&x,true)&&va_close(&v));CK(ir_open_arena(&r,&v,dir,&y,true)&&va_close(&v));CK(ir_close(&r));
        child(argv[0],path,"create");child(argv[0],path,"replay");uint8_t scratch[FRAME];Np p;CK(prov(&p,dir,"prov",false,scratch)&&p.count==2);uint64_t len=p.end;np_close(&p);
        uint8_t wrong[16]={9};CK(!np_open(&p,dir,"prov",wrong,8,1048576,false,scratch,FRAME));
        mutate(dir,"prov",64+NP_HEAD);CK(!prov(&p,dir,"prov",false,scratch));mutate(dir,"prov",64+NP_HEAD);
        mutate(dir,"prov",len-1);CK(!prov(&p,dir,"prov",false,scratch));mutate(dir,"prov",len-1);
        mutate(dir,"tx",ET_HEAD+16);CK(!prov(&p,dir,"prov",false,scratch));mutate(dir,"tx",ET_HEAD+16);
        CK(prov(&p,dir,"prov",false,scratch)&&p.count==2);np_close(&p);
        int fd=openat(dir,"prov",O_RDWR);CK(fd>=0&&!ftruncate(fd,(off_t)(len-1))&&!close(fd));CK(!prov(&p,dir,"prov",false,scratch));struct stat st;CK(!fstatat(dir,"prov",&st,0)&&(uint64_t)st.st_size==len-1);
        int nd=openat(dir,"native",O_RDONLY|O_DIRECTORY);CK(nd>=0&&!unlinkat(nd,"nodes.hr",0)&&!unlinkat(nd,"publication.hr",0)&&!close(nd)&&!unlinkat(dir,"native",AT_REMOVEDIR));const char*names[]={"slab0","slab1","tx","tx2","registry","node-00000007.desc","node-00000007.refs","node-00000008.desc","node-00000008.refs","prov","fault1","fault2","budget"};for(size_t j=0;j<sizeof names/sizeof *names;j++)assert(!unlinkat(dir,names[j],0));CK(!close(dir)&&!rmdir(path));
    }printf("parent PASS %u checks, ledger integration, two modes, sync faults and torn refusal\n",checks);return 0;}
