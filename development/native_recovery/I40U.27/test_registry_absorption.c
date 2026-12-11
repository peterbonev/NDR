/* Reuse the exact native slab fixtures from U.25. */
#define main u25_inherited_main
#include "../I40U.25/test_verified_absorption.c"
#undef main
#include "ndr_registry_absorption.h"
static const uint8_t ns[16]={2,8},p1[16]={3},p2[16]={4};
static bool reg(Ir*r,int dir,bool create){return ir_open(r,dir,"registry",ns,7,100,8,4,create);}
static void rr(Ra*a,uint32_t root,Fixture*f,int dir,const char*tx,NaResult want,uint32_t actual,uint64_t id){
    uint8_t scratch[FRAME];NaIdentity out={99,99};unsigned before=sync_count;
    assert(ra_absorb(a,root,dir,tx,&f->p,f->r,f->d,N,f->spec,2,&f->permit,f->spans,3,30,scratch,sizeof scratch,&out)==want);
    assert(out.node==id&&out.root==actual);if(want==NA_HOLD||want==NA_DUPLICATE||want==NA_CONFLICT)assert(sync_count==before);checks++;
}
int main(void){
    for(unsigned m=0;m<2;m++){
        char path[]="/tmp/ndr-u27-XXXXXX";assert(mkdtemp(path));int dir=open(path,O_RDONLY|O_DIRECTORY);assert(dir>=0&&ndr_evidence_prepare((NdrEvidenceMode)m));
        Fixture f;build(&f,dir,(NdrEvidenceMode)m);Ir r;IrGrant g,h;Va v;Ra a;assert(reg(&r,dir,true));
        assert(ir_reserve(&r,p1,&g)==IR_NEW&&ir_reserve(&r,p2,&h)==IR_NEW);
        assert(ir_open_arena(&r,&v,dir,&g,true)&&va_close(&v));assert(!ra_open(&a,&r,dir));checks++;
        assert(ir_open_arena(&r,&v,dir,&h,true)&&va_close(&v));assert(ra_open(&a,&r,dir));
        rr(&a,7,&f,dir,"tx",NA_CREATED,7,100);rr(&a,8,&f,dir,"tx",NA_DUPLICATE,7,100);assert(a.arenas[1].slots==0);checks++;
        uint8_t saved[32],scratch[FRAME];EtReceipt receipt;memcpy(saved,f.p.manifest,32);f.p.authority++;f.permit.authority++;
        assert(ndr_ev_manifest(f.d,N,f.spans,3,&f.permit,(NdrEvidenceMode)m,30,read_fixture,&f,scratch,FRAME,f.p.manifest));
        assert(et_publish(dir,"conflict",&f.p,f.r,N,true,&receipt)==ET_OK);rr(&a,8,&f,dir,"conflict",NA_CONFLICT,0,0);
        f.p.authority--;f.permit.authority--;memcpy(f.p.manifest,saved,32);
        mutate(dir,"slab1",f.r[3].offset+HFX_PS_HEAD);rr(&a,8,&f,dir,"tx",m?NA_DUPLICATE:NA_HOLD,m?7:0,m?100:0);mutate(dir,"slab1",f.r[3].offset+HFX_PS_HEAD);
        f.p.tx++;assert(et_publish(dir,"tx2",&f.p,f.r,N,true,&receipt)==ET_OK);sync_count=0;fail_sync=3;rr(&a,8,&f,dir,"tx2",NA_UNCERTAIN,0,0);fail_sync=0;rr(&a,7,&f,dir,"tx2",NA_HOLD,0,0);
        ra_close(&a);assert(ir_close(&r)&&reg(&r,dir,false)&&ra_open(&a,&r,dir));rr(&a,7,&f,dir,"tx2",NA_DUPLICATE,8,108);f.p.tx--;rr(&a,8,&f,dir,"tx",NA_DUPLICATE,7,100);rr(&a,9,&f,dir,"tx",NA_HOLD,0,0);
        ra_close(&a);
        /* Legacy direct API can bypass the coordinator; rebuild must refuse. */
        assert(ir_open_arena(&r,&v,dir,&h,false));{uint8_t buf[FRAME];NaIdentity out;assert(nv_absorb(&v,dir,"tx",&f.p,f.r,f.d,N,f.spec,2,&f.permit,f.spans,3,30,buf,sizeof buf,&out)==NA_CREATED&&out.root==8&&out.node==109);}assert(va_close(&v));assert(!ra_open(&a,&r,dir));checks++;
        assert(ir_close(&r));const char*names[]={"slab0","slab1","tx","tx2","conflict","registry","node-00000007.desc","node-00000007.refs","node-00000008.desc","node-00000008.refs"};for(size_t j=0;j<sizeof names/sizeof *names;j++)assert(!unlinkat(dir,names[j],0));assert(!close(dir)&&!rmdir(path));
    }
    printf("PASS %u checks, cross-root replay/conflict, native slabs and restart\n",checks);return 0;
}
