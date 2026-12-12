#define main u25_inherited_main
#include "../I40U.25/test_verified_absorption.c"
#undef main
#include "ndr_granted_bridge.h"
#include <errno.h>
#include <sys/wait.h>
#define CK(x) do{assert(x);checks++;}while(0)
static const uint8_t ns[16]={2,8},p1[16]={3},p2[16]={4};
static NbEvidence evidence(Fixture*f,const char*tx){return (NbEvidence){tx,&f->p,f->r,f->d,N,f->spec,2,&f->permit,f->spans,3,30};}
static bool reg(Ir*r,int dir,bool create){return ir_open(r,dir,"registry",ns,7,100,8,4,create);}
static bool prov(Np*p,int dir,const char*name,bool create,uint8_t*scratch){return np_open(p,dir,name,ns,8,1048576,create,scratch,FRAME);}
static const uint8_t install[16]={19,38},grantkey[16]={38,1};
static bool bridge(Nlb*b,Np*p,Ra*a,int dir,HRIdentityOwner*owner,bool create,uint8_t*scratch){
    HRNdrGrantGeometry geometry={4096,10};
    return ngb_open(b,p,a,dir,scratch,FRAME,owner,grantkey,create?&geometry:NULL);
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
static void reject_namespace(int nd,HRIdentityOwner*owner){
    uint8_t wrong[16]={9};struct stat before,after,native_before,native_after;
    CK(!fstatat(nd,"publication.hr",&before,0)&&!fstatat(nd,"nodes.hr",&native_before,0));
    wrong_calls=0;CK(!hr_ndr_ledger_open_granted(owner,grantkey,wrong,NULL,wrong_verify,NULL)&&wrong_calls==0);
    CK(!fstatat(nd,"publication.hr",&after,0)&&!fstatat(nd,"nodes.hr",&native_after,0));
    CK(before.st_size==after.st_size&&native_before.st_size==native_after.st_size);
}

/* Inject only into the two native files, after initial provisioning. */
static struct stat pub_stat,node_stat;
static unsigned injected_at,sequence;
static bool armed;
int __real_fdatasync(int fd);
int __wrap_fdatasync(int fd){
    if(armed){
        struct stat st;assert(!fstat(fd,&st));
        bool pub=st.st_dev==pub_stat.st_dev&&st.st_ino==pub_stat.st_ino;
        bool node=st.st_dev==node_stat.st_dev&&st.st_ino==node_stat.st_ino;
        if(pub||node){
            sequence++;assert(sequence<=3&&((sequence==2)?node:pub));
            if(sequence==injected_at){errno=EIO;return -1;}
        }
    }
    return __real_fdatasync(fd);
}
static HRStatus accept_verify(void*ctx,const HRNdrLocator*l){(void)ctx;(void)l;return HR_OK;}
static void reject_legacy(int nd){
    struct stat st;CK(!fstatat(nd,"nodes.hr",&st,0)&&st.st_size>=64&&(st.st_size-64)%136==0);
    uint64_t expected=(uint64_t)(st.st_size-64)/136;
    HRNodeBackingSpec s={11,41,HR_NDR_NATIVE_SCHEMA,HR_NDR_NATIVE_BYTES,4096,10};
    HRIdentityAllocator seed;hr_identity_allocator_init(&seed);seed.next_node_id=1000;seed.next_root_id=42;seed.next_arena_id=12;seed.next_descriptor_id=10;
    CK(!hr_node_backing_open(nd,0,&s,expected));
    CK(!hr_node_store_open(nd,0,&s,1,&seed,expected));
    CK(!hr_ndr_native_open(nd,0,&s,1,&seed,8,expected,accept_verify,NULL));
}
static int fault_child(const char*path,unsigned fault){
    int dir=open(path,O_RDONLY|O_DIRECTORY);CK(dir>=0);
    int install_dir=openat(dir,"native",O_RDONLY|O_DIRECTORY);CK(install_dir>=0);
    HRIdentityOwner*owner=hr_identity_owner_open(install_dir,install,NULL,0);CK(owner);
    int nd=-1;HRIdentityGrant grant;
    if(!fault)CK(hr_identity_owner_bind(owner,grantkey,0,&nd,&grant)==HR_OK);
    uint8_t scratch[FRAME];Np p;CK(prov(&p,dir,"prov",false,scratch)&&p.count==2);
    Ir r;Ra a;CK(reg(&r,dir,false)&&ra_open(&a,&r,dir));
    Nlb b;
    if(!fault){
        /* Mutate the original committed transaction AFTER catalog recovery,
         * so rejection must occur in the real native verifier, not np_open. */
        struct stat before,after,native_before,native_after;
        CK(!fstatat(nd,"publication.hr",&before,0)&&!fstatat(nd,"nodes.hr",&native_before,0));
        mutate(dir,"tx",ET_HEAD+16);
        CK(!bridge(&b,&p,&a,dir,owner,false,scratch));
        CK(!fstatat(nd,"publication.hr",&after,0)&&!fstatat(nd,"nodes.hr",&native_after,0));
        CK(before.st_size==after.st_size&&native_before.st_size==native_after.st_size);
        mutate(dir,"tx",ET_HEAD+16);
    }
    CK(bridge(&b,&p,&a,dir,owner,fault!=0,scratch));
    if(fault)CK(hr_identity_owner_bind(owner,grantkey,0,&nd,&grant)==HR_OK);
    CK(grant.root==41&&grant.arena==11&&grant.node_base==1000&&grant.descriptor_base==1&&grant.nodes==8);
    if(fault){
        CK(!fstatat(nd,"publication.hr",&pub_stat,0)&&!fstatat(nd,"nodes.hr",&node_stat,0));
        injected_at=fault;sequence=0;armed=true;
        submit(&b,7,23,NB_NATIVE_HOLD,0);
        armed=false;CK(sequence==fault);
        uint64_t n=99;CK(hr_ndr_ledger_count(b.ledger,&n)==HR_ERR_STATE&&n==0);
        submit(&b,8,24,NB_NATIVE_HOLD,0);
        uint8_t run[16]={7};HRNdrLocator loc;AaSource saved;
        CK(!nb_resolve(&b.context,run,24,&loc,&saved));
    }else{
        uint64_t n=99;CK(hr_ndr_ledger_count(b.ledger,&n)==HR_OK&&n==1);
        submit(&b,8,23,NB_DUPLICATE,1000);
        submit(&b,8,24,NB_CREATED,1001);
        CK(hr_ndr_ledger_count(b.ledger,&n)==HR_OK&&n==2);
    }
    nlb_close(&b);reject_namespace(nd,owner);reject_legacy(nd);
    CK(!hr_ndr_ledger_open_bound(nd,NULL,ns,accept_verify,NULL));
    HRNdrGrantGeometry geometry={4096,10};
    CK(!hr_ndr_ledger_open_granted(owner,grantkey,ns,&geometry,accept_verify,NULL));
    hr_identity_owner_close(owner);CK(!close(install_dir));
    ra_close(&a);CK(ir_close(&r));np_close(&p);CK(!close(nd)&&!close(dir));
    printf("U38 child PASS %u checks, fault=%u\n",checks,fault);return 0;
}
static void spawn(const char*exe,const char*path,unsigned fault){
    char mode[2]={(char)('0'+fault),0};fflush(stdout);
    pid_t pid=fork();CK(pid>=0);
    if(!pid){execl(exe,exe,path,mode,(char*)NULL);_exit(99);}
    int st;CK(waitpid(pid,&st,0)==pid&&WIFEXITED(st)&&WEXITSTATUS(st)==0);
}
int main(int argc,char**argv){
    if(argc==3){if(strlen(argv[2])!=1||argv[2][0]<'0'||argv[2][0]>'3')return 2;return fault_child(argv[1],(unsigned)(argv[2][0]-'0'));}
    for(unsigned m=0;m<2;m++)for(unsigned fault=1;fault<=3;fault++){
        char path[]="/tmp/ndr-u38-XXXXXX";CK(mkdtemp(path)!=NULL);
        int dir=open(path,O_RDONLY|O_DIRECTORY);CK(dir>=0&&ndr_evidence_prepare((NdrEvidenceMode)m));
        CK(!mkdirat(dir,"native",0700));seed_files(dir,m);
        int install_dir=openat(dir,"native",O_RDONLY|O_DIRECTORY);CK(install_dir>=0);
        HRIdentityAllocator seed;hr_identity_allocator_init(&seed);
        seed.next_node_id=1000;seed.next_root_id=41;seed.next_arena_id=11;seed.next_descriptor_id=1;
        HRIdentityOwner*owner=hr_identity_owner_open(install_dir,install,&seed,8);CK(owner);
        HRIdentityGrant grant;int created=0;
        CK(hr_identity_owner_reserve(owner,grantkey,8,&grant,&created)==HR_OK&&created==1);
        hr_identity_owner_close(owner);CK(!close(install_dir));
        Ir r;IrGrant x,y;Va v;CK(reg(&r,dir,true));
        CK(ir_reserve(&r,p1,&x)==IR_NEW&&ir_reserve(&r,p2,&y)==IR_NEW);
        CK(ir_open_arena(&r,&v,dir,&x,true)&&va_close(&v));CK(ir_open_arena(&r,&v,dir,&y,true)&&va_close(&v));CK(ir_close(&r));
        spawn(argv[0],path,fault);spawn(argv[0],path,0);
        install_dir=openat(dir,"native",O_RDONLY|O_DIRECTORY);CK(install_dir>=0);
        int nd=openat(install_dir,"root-00000029",O_RDONLY|O_DIRECTORY);
        CK(nd>=0&&!unlinkat(nd,"nodes.hr",0)&&!unlinkat(nd,"publication.hr",0)&&!unlinkat(nd,"identity-grant.hr",0)&&!close(nd));
        CK(!unlinkat(install_dir,"root-00000029",AT_REMOVEDIR)&&!unlinkat(install_dir,"root-00000029.claim",0)&&!unlinkat(install_dir,"identities.hr",0)&&!close(install_dir)&&!unlinkat(dir,"native",AT_REMOVEDIR));
        const char*names[]={"slab0","slab1","tx","tx2","registry","node-00000007.desc","node-00000007.refs","node-00000008.desc","node-00000008.refs","prov","fault1","fault2","budget"};
        for(size_t j=0;j<sizeof names/sizeof *names;j++)CK(!unlinkat(dir,names[j],0));
        CK(!close(dir)&&!rmdir(path));
    }
    printf("U38 parent PASS %u checks, six native sync fault/recovery pairs\n",checks);return 0;
}
