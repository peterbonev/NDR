/* Native U.25 slab fixtures; no mock source verifier. */
#define main u25_inherited_main
#include "../I40U.25/test_verified_absorption.c"
#undef main
#include "ndr_native_bridge.h"
static int fail_native;
static dev_t native_dev;static ino_t native_ino;
int __real_fdatasync(int fd);
int __wrap_fdatasync(int fd){struct stat st;if(fail_native&&!fstat(fd,&st)&&st.st_dev==native_dev&&st.st_ino==native_ino){errno=EIO;return -1;}return __real_fdatasync(fd);}
#define CK(x) do{assert(x);checks++;}while(0)
static const uint8_t ns[16]={2,8},p1[16]={3},p2[16]={4};
static NbEvidence evidence(Fixture*f,const char*tx){return (NbEvidence){tx,&f->p,f->r,f->d,N,f->spec,2,&f->permit,f->spans,3,30};}
static bool reg(Ir*r,int dir,bool create){return ir_open(r,dir,"registry",ns,7,100,8,4,create);}
static bool open_bridge(Nb*b,NbContext c,int nd,int create,uint64_t expected){HRIdentityAllocator seed;hr_identity_allocator_init(&seed);seed.next_node_id=1000;seed.next_root_id=42;seed.next_arena_id=12;seed.next_descriptor_id=10;HRNodeBackingSpec s={11,41,HR_NDR_NATIVE_SCHEMA,HR_NDR_NATIVE_BYTES,4096,10};return nb_open(b,c,nd,create,&s,1,&seed,8,expected);}
static void submit(Nb*b,uint32_t root,Fixture*f,NbResult want,uint64_t id){HRNodeRef out={.identity={99,99}};NbResult z=nb_absorb(b,root,f->p.run,f->p.tx,&out);if(z!=want)fprintf(stderr,"got %d want %d tx=%llu\n",z,want,(unsigned long long)f->p.tx);CK(z==want);CK(out.identity.node_id==id&&out.identity.root_id==(id?41u:0u));}
static void native_count(Nb*b,uint64_t want){uint64_t n=99;CK(hr_ndr_native_count(b->native,&n)==HR_OK&&n==want);}
int main(void){for(unsigned m=0;m<2;m++){
    char path[]="/tmp/ndr-u29-XXXXXX";CK(mkdtemp(path)!=NULL);int dir=open(path,O_RDONLY|O_DIRECTORY);CK(dir>=0&&ndr_evidence_prepare((NdrEvidenceMode)m));CK(!mkdirat(dir,"native",0700));int nd=openat(dir,"native",O_RDONLY|O_DIRECTORY);CK(nd>=0);
    Fixture f,g,h;build(&f,dir,(NdrEvidenceMode)m);g=f;h=f;g.p.tx++;h.p.tx+=2;EtReceipt rec;CK(et_publish(dir,"tx2",&g.p,g.r,N,true,&rec)==ET_OK);CK(et_publish(dir,"tx3",&h.p,h.r,N,true,&rec)==ET_OK);
    NbEvidence cat[]={evidence(&f,"tx"),evidence(&g,"tx2"),evidence(&h,"tx3")};uint8_t scratch[FRAME];Ir r;Ra a;IrGrant x,y;Va v;CK(reg(&r,dir,true));CK(ir_reserve(&r,p1,&x)==IR_NEW&&ir_reserve(&r,p2,&y)==IR_NEW);CK(ir_open_arena(&r,&v,dir,&x,true)&&va_close(&v));CK(ir_open_arena(&r,&v,dir,&y,true)&&va_close(&v));CK(ra_open(&a,&r,dir));
    NbContext c={&a,dir,cat,3,scratch,sizeof scratch};Nb b;NbEvidence dup[]={cat[0],cat[0]};NbContext bad=c;bad.catalog=dup;bad.count=2;CK(!open_bridge(&b,bad,nd,1,0));CK(open_bridge(&b,c,nd,1,0));native_count(&b,0);
    f.permit.authority++;submit(&b,7,&f,NB_REFUSED,0);f.permit.authority--;native_count(&b,0);CK(a.arenas[0].slots==0);
    submit(&b,7,&f,NB_CREATED,1000);submit(&b,8,&f,NB_DUPLICATE,1000);native_count(&b,1);CK(a.arenas[1].slots==0);
    HRNodeRef nr;HRNdrLocator l;CK(hr_ndr_native_lookup(b.native,1000,&nr,&l)==HR_OK&&l.source_node==100&&l.source_root==7&&l.descriptor_offset==64&&l.reference_offset==64&&l.reference_bytes==SZ);
    HRNdrLocator wrong=l;wrong.reference_offset++;CK(nb_verify(&b.context,&wrong)==HR_ERR_INVALID);wrong=l;wrong.pair[0]^=1;CK(nb_verify(&b.context,&wrong)==HR_ERR_INVALID);wrong=l;wrong.source_node++;CK(nb_verify(&b.context,&wrong)==HR_ERR_INVALID);
    mutate(dir,"slab1",f.r[3].offset+HFX_PS_HEAD);submit(&b,8,&f,m?NB_DUPLICATE:NB_REFUSED,m?1000:0);CK(hr_ndr_native_lookup(b.native,1000,&nr,&l)==(m?HR_OK:HR_ERR_INVALID));mutate(dir,"slab1",f.r[3].offset+HFX_PS_HEAD);
    /* A structurally valid but altered FAST stored source is not equivalent to the verified original; forensic also refuses. */
    mutate(dir,"node-00000007.refs",64+ET_HEAD+23);CK(hr_ndr_native_lookup(b.native,1000,&nr,&l)==HR_ERR_INVALID&&!nr.identity.node_id);mutate(dir,"node-00000007.refs",64+ET_HEAD+23);
    /* Staging fails after commit marker: no native attachment attempted. */
    sync_count=0;fail_sync=3;submit(&b,8,&g,NB_STAGE_UNCERTAIN,0);fail_sync=0;native_count(&b,1);nb_close(&b);ra_close(&a);CK(ir_close(&r)&&reg(&r,dir,false)&&ra_open(&a,&r,dir));CK(open_bridge(&b,c,nd,0,1));submit(&b,7,&g,NB_CREATED,1001);CK(hr_ndr_native_lookup(b.native,1001,&nr,&l)==HR_OK&&l.source_root==8&&l.source_node==108);native_count(&b,2);
    /* Native final sync fails, staging remains intact; independent count required. */
    struct stat st;CK(!fstatat(nd,"nodes.hr",&st,0));native_dev=st.st_dev;native_ino=st.st_ino;fail_native=1;submit(&b,7,&h,NB_NATIVE_HOLD,0);fail_native=0;CK(a.arenas[0].slots==2);uint64_t count=99;CK(hr_ndr_native_count(b.native,&count)==HR_ERR_STATE&&!count);nb_close(&b);
    CK(!open_bridge(&b,c,nd,0,2));fail_native=1;CK(!open_bridge(&b,c,nd,0,3));fail_native=0;CK(open_bridge(&b,c,nd,0,3));submit(&b,8,&h,NB_DUPLICATE,1002);native_count(&b,3);nb_close(&b);
    bad=c;bad.count=2;CK(!open_bridge(&b,bad,nd,0,3));CK(open_bridge(&b,c,nd,0,3));native_count(&b,3);nb_close(&b);ra_close(&a);CK(ir_close(&r));
    const char*names[]={"slab0","slab1","tx","tx2","tx3","registry","node-00000007.desc","node-00000007.refs","node-00000008.desc","node-00000008.refs"};for(size_t j=0;j<sizeof names/sizeof *names;j++)assert(!unlinkat(dir,names[j],0));CK(!unlinkat(nd,"nodes.hr",0)&&!close(nd)&&!unlinkat(dir,"native",AT_REMOVEDIR)&&!close(dir)&&!rmdir(path));
    }printf("PASS %u checks, actual native slabs to native Nodes, cross-root replay, exact source, two commit boundaries\n",checks);return 0;}
