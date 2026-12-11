#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <openssl/sha.h>
static unsigned hashes,syncs,fail_sync;
static long budget=-1;
static unsigned char *counted(const unsigned char*p,size_t n,unsigned char*d){hashes++;return SHA256(p,n,d);}
static ssize_t write_test(int fd,const void*p,size_t n){if(!budget){errno=ENOSPC;return -1;}if(budget>0&&(size_t)budget<n)n=(size_t)budget;ssize_t k=write(fd,p,n);if(k>0&&budget>=0)budget-=k;return k;}
static int sync_test(int fd){if(++syncs==fail_sync){errno=EIO;return -1;}return fdatasync(fd);}
static int dirsync_test(int fd){if(++syncs==fail_sync){errno=EIO;return -1;}return fsync(fd);}
#define NDR_EVIDENCE_HASH counted
#define ET_WRITE write_test
#define ET_SYNC sync_test
#define ET_DIRSYNC dirsync_test
#include "ndr_evidence_tx.h"
#define N 3u
#define LENGTH (ET_HEAD+N*ET_REF+ET_TAIL)
static void replace(int dir,const char*name,const uint8_t*b,size_t n){int fd=openat(dir,name,O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW,0600);assert(fd>=0&&write(fd,b,n)==(ssize_t)n&&!close(fd));}
static void load(int dir,const char*name,uint8_t*b){int fd=openat(dir,name,O_RDONLY);assert(fd>=0&&et_read(fd,b,LENGTH,0)&&!close(fd));}
static void empty(const EtReceipt*r){assert(!r->count&&!r->terminal_offset&&!r->prepare.tx&&!et_nonzero(r->seal,32));}
int main(void){
    char path[]="/tmp/ndr-tx-XXXXXX";assert(mkdtemp(path));int dir=open(path,O_RDONLY|O_DIRECTORY);assert(dir>=0);
    unsigned cuts=0,mutations=0,write_failures=0,sync_failures=0,commits=0,aborts=0;
    for(unsigned m=0;m<2;m++){
        NdrEvidenceMode mode=(NdrEvidenceMode)m;unsigned before=hashes;assert(ndr_evidence_prepare(mode));
        EtPrepare p={.run={7},.tx=23,.authority=19,.mode=mode};EtRef r[N]={0};
        if(!m)p.manifest[0]=1;
        for(unsigned i=0;i<N;i++){r[i].slab[0]=8+i;r[i].offset=96+64*i;r[i].ordinal=i+1;if(!m)r[i].binding[0]=3+i;}
        EtReceipt issued,recovered;uint8_t b[LENGTH+1];
        for(unsigned commit=0;commit<2;commit++){
            const char*name=commit?"commit":"abort";EtResult expected=commit?ET_OK:ET_ABORT;
            assert(et_publish(dir,name,&p,r,N,commit,&issued)==expected);
            assert(et_recover(dir,name,mode,&recovered)==expected);
            if(commit){assert(issued.count==N&&issued.terminal_offset==ET_HEAD+N*ET_REF&&issued.prepare.tx==23&&!memcmp(issued.seal,recovered.seal,32));commits++;}
            else{empty(&issued);empty(&recovered);aborts++;}
            load(dir,name,b);
            assert(et_publish(dir,name,&p,r,N,commit,&issued)==ET_IO);empty(&issued);
            assert(et_recover(dir,name,mode==NDR_FAST?NDR_FORENSIC:NDR_FAST,&recovered)==ET_CORRUPT);empty(&recovered);
            for(size_t n=0;n<LENGTH;n++){replace(dir,"scratch",b,n);assert(et_recover(dir,"scratch",mode,&recovered)==ET_TORN);empty(&recovered);cuts++;}
            b[LENGTH]=0;replace(dir,"scratch",b,LENGTH+1);assert(et_recover(dir,"scratch",mode,&recovered)==ET_CORRUPT);empty(&recovered);
            if(!m){for(unsigned i=0;i<LENGTH;i++){b[i]^=1;replace(dir,"scratch",b,LENGTH);EtResult bad=et_recover(dir,"scratch",mode,&recovered);assert(bad==ET_CORRUPT||bad==ET_TORN);empty(&recovered);b[i]^=1;mutations++;}}
            assert(!unlinkat(dir,name,0));
        }
        const long limits[]={0,1,95,96,97,159,160,287,288,289,LENGTH-1};
        for(unsigned i=0;i<sizeof limits/sizeof limits[0];i++){budget=limits[i];assert(et_publish(dir,"failed",&p,r,N,true,&issued)==ET_IO);empty(&issued);budget=-1;assert(et_recover(dir,"failed",mode,&recovered)==ET_TORN);empty(&recovered);assert(!unlinkat(dir,"failed",0));write_failures++;}
        for(unsigned i=1;i<=3;i++){syncs=0;fail_sync=i;assert(et_publish(dir,"failed",&p,r,N,true,&issued)==ET_IO);empty(&issued);fail_sync=0;EtResult actual=et_recover(dir,"failed",mode,&recovered);assert(actual==(i==3?ET_OK:ET_TORN));if(i<3)empty(&recovered);assert(!unlinkat(dir,"failed",0));sync_failures++;}
        /* A fresh transaction uses a fresh name and new transaction ID. */
        p.tx++;assert(et_publish(dir,"restart",&p,r,N,true,&issued)==ET_OK&&et_recover(dir,"restart",mode,&recovered)==ET_OK&&recovered.prepare.tx==24);commits++;assert(!unlinkat(dir,"restart",0));
        assert(et_publish(dir,"../escape",&p,r,N,true,&issued)==ET_INVALID);assert(et_publish(dir,"invalid",&p,r,0,true,&issued)==ET_INVALID);
        r[0].offset=0;assert(et_publish(dir,"invalid",&p,r,N,true,&issued)==ET_INVALID);r[0].offset=96;
        assert(!symlinkat("scratch",dir,"link"));assert(et_recover(dir,"link",mode,&recovered)==ET_IO);assert(et_publish(dir,"link",&p,r,N,true,&issued)==ET_IO);assert(!unlinkat(dir,"link",0));
        if(m)assert(hashes==before);
    }
    assert(!unlinkat(dir,"scratch",0)&&!close(dir)&&!rmdir(path));
    printf("PASS cuts=%u mutations=%u write_failures=%u sync_failures=%u commits=%u aborts=%u hashes=%u fast_hashes=0\n",cuts,mutations,write_failures,sync_failures,commits,aborts,hashes);return 0;
}
