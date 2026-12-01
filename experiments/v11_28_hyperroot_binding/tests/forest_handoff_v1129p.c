#define _POSIX_C_SOURCE 200809L
#include "hr_forest_authority.h"
#include <assert.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
/* Test-only provisioning and direct native lookup against K's public ABI. */
static uint64_t num(const char *s){return strtoull(s,NULL,10);}
int main(int argc,char **argv){
    assert(argc==13);
    HRForestTrust t={77,num(argv[7]),num(argv[8]),256+128*32,101,{0}};
    int fd=open(argv[4],O_RDONLY);assert(fd>=0&&read(fd,t.issuer,32)==32&&close(fd)==0);
    HRForestSlab p[2]={{argv[5],17,1024,num(argv[9]),num(argv[10])},{argv[6],29,1024,num(argv[11]),num(argv[12])}};
    int init=!strcmp(argv[1],"provision");assert(init||!strcmp(argv[1],"verify"));
    HRForestAuthority *a=NULL;HRForestGrant g={0};
    assert(hr_forest_open(&a,argv[2],&t,argv[3],init)==HR_OK);
    assert(hr_forest_reserve(a,7,1,6,&g)==HR_OK&&g.owner==7&&g.root==101&&g.first==UINT64_C(0xffffffff00000000)&&g.capacity==6);
    if(init){
        assert(hr_forest_register(a,7,p)==HR_OK&&hr_forest_register(a,7,p+1)==HR_OK);
    }else{
        HRForestIdentity id={0};
        assert(hr_forest_attach(a,7,p,2)==HR_OK);
        assert(hr_forest_lookup(a,g.first,g.root+1,&id)==HR_OK);
        assert(id.node==g.first&&id.root==g.root+1&&id.slab==17&&id.offset==256&&id.external==UINT64_C(0x4e44010200000001));
        printf("native_node=%" PRIu64 " root=%" PRIu32 " slab=%" PRIu64 " offset=%" PRIu64 " external=%" PRIu64 "\n",id.node,id.root,id.slab,id.offset,id.external);
        assert(hr_forest_lookup(a,g.first,g.root,&id)!=HR_OK&&!id.node);
    }
    hr_forest_close(a);return 0;
}
