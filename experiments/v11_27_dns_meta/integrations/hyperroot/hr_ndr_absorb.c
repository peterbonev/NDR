/* HF-X NDR V11.20 -> HyperROOT NDR evidence roots (cold synchronous bridge).
 * C11 / no mmap, DB, queue, scheduler, or network stack. Never replays permits.
 * Imports only independently signed/linked source records with matching durable
 * NDR PREPARED/FINAL journal evidence. Persistent root binary uses direct O(1)
 * offsets. Each source record is copied verbatim for immutable provenance.
 * This is a new HyperROOT NDR root backend; it is not the memory HRArena API.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <inttypes.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include "hr_ndr_evidence.h"
#define NDR_BOOT 128u
#define NDR_REC 512u
#define NDR_JBOOT 64u
#define NDR_JREC 256u
#define HR_BOOT 128u
#define HR_REC 640u
#define MAX_RECORDS 100000u
static const uint32_t ROOTS[3]={UINT32_C(0x4e440101),UINT32_C(0x4e440102),UINT32_C(0x4e440104)};
static const uint8_t BOOT_MAGIC[8]={'H','R','N','D','R','2','0',1};
static const uint8_t REC_MAGIC[8]={'H','R','N','D','R','R','2','0'};
static uint32_t be32(const uint8_t *p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static uint64_t be64(const uint8_t *p){return ((uint64_t)be32(p)<<32)|be32(p+4);}
static void put32(uint8_t *p,uint32_t v){p[0]=(uint8_t)(v>>24);p[1]=(uint8_t)(v>>16);p[2]=(uint8_t)(v>>8);p[3]=(uint8_t)v;}
static void put64(uint8_t *p,uint64_t v){put32(p,(uint32_t)(v>>32));put32(p+4,(uint32_t)v);}
static uint32_t crc32(const uint8_t *p,size_t n){uint32_t c=UINT32_MAX;for(size_t i=0;i<n;i++){c^=p[i];for(unsigned j=0;j<8;j++)c=(c>>1)^(UINT32_C(0xedb88320)&(0u-(c&1u)));}return ~c;}
static bool read_at(int fd,void *buf,size_t n,uint64_t off){
    if(off>INT64_MAX||(uint64_t)n>INT64_MAX-off)return false;
    uint8_t *p=buf;
    while(n){ssize_t t=pread(fd,p,n,(off_t)off);if(t<=0){if(t<0&&errno==EINTR)continue;return false;}p+=(size_t)t;n-=(size_t)t;off+=(uint64_t)t;}
    return true;
}
static bool append_all(int fd,const void *v,size_t n){const uint8_t *p=v;while(n){ssize_t t=write(fd,p,n);if(t<=0){if(t<0&&errno==EINTR)continue;return false;}p+=(size_t)t;n-=(size_t)t;}return true;}
static bool getsize(int fd,uint64_t *size){struct stat st;if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size<0||(st.st_mode&077u))return false;*size=(uint64_t)st.st_size;return true;}
static int root_index(uint8_t v){return v==1u?0:v==2u?1:v==4u?2:-1;}
static bool signed_permit(const uint8_t *p,const uint8_t pub[32]){
    EVP_PKEY *k=EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,NULL,pub,32);
    if(!k)return false;
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();
    int ok=ctx&&EVP_DigestVerifyInit(ctx,NULL,NULL,NULL,k)==1&&
           EVP_DigestVerify(ctx,p+178,64,p,178)==1;
    EVP_MD_CTX_free(ctx);EVP_PKEY_free(k);
    return ok==1;
}
typedef struct {int root,journal;uint8_t pub[32],root_boot[NDR_BOOT],journal_boot[NDR_JBOOT];
                 uint8_t source_digest[32];uint32_t totals[3];uint64_t records;} Source;
static bool validate_source(Source *s){
    uint64_t rsize=0,jsize=0;
    if(!getsize(s->root,&rsize)||!getsize(s->journal,&jsize)||rsize<NDR_BOOT||
       jsize<NDR_JBOOT||(rsize-NDR_BOOT)%NDR_REC||(jsize-NDR_JBOOT)%NDR_JREC||
       (rsize-NDR_BOOT)/NDR_REC>MAX_RECORDS)return false;
    if(!read_at(s->root,s->root_boot,NDR_BOOT,0)||
       memcmp(s->root_boot,"HFXNR16\1",8)||be32(s->root_boot+8)!=128||
       be32(s->root_boot+12)!=512||crc32(s->root_boot,124)!=be32(s->root_boot+124)||
       be32(s->root_boot+64)!=ROOTS[0]||be32(s->root_boot+68)!=ROOTS[1]||
       be32(s->root_boot+72)!=ROOTS[2])return false;
    if(!read_at(s->journal,s->journal_boot,NDR_JBOOT,0)||
       memcmp(s->journal_boot,"HFXJ15\0\1",8)||
       crc32(s->journal_boot,60)!=be32(s->journal_boot+60)||
       memcmp(s->root_boot+32,s->journal_boot+16,16))return false;
    if(!SHA256(s->root_boot,NDR_BOOT,s->source_digest))return false;
    uint64_t jcount=(jsize-NDR_JBOOT)/NDR_JREC;
    for(uint64_t j=1;j<=jcount;j++){
        uint8_t rec[NDR_JREC];if(!read_at(s->journal,rec,sizeof rec,NDR_JBOOT+(j-1u)*NDR_JREC)||
           memcmp(rec,"HFXR15\0\1",8)||crc32(rec,252)!=be32(rec+252)||be64(rec+212)!=j)return false;
    }
    uint64_t seq=1,last_final=0;
    uint8_t prev[32]={0};
    for(uint64_t off=NDR_BOOT;off<rsize;off+=NDR_REC,seq++){
        uint8_t rec[NDR_REC],digest[32],pre[NDR_JREC],fin[NDR_JREC],permit_sha[32];
        if(!read_at(s->root,rec,sizeof rec,off)||memcmp(rec,"HFXNRR1\6",8)||
           crc32(rec,508)!=be32(rec+508)||be64(rec+16)!=seq||rec[13]!=1||
           rec[14]||rec[15]||memcmp(rec+338,prev,32)||
           !SHA256(rec,370,digest)||CRYPTO_memcmp(rec+370,digest,32))return false;
        for(unsigned j=84;j<96;j++)if(rec[j])return false;
        for(unsigned j=402;j<508;j++)if(rec[j])return false;
        int v=root_index(rec[12]);if(v<0)return false;
        uint32_t ord=++s->totals[v];
        if(be32(rec+8)!=ROOTS[v]||be64(rec+24)!=(((uint64_t)ROOTS[v]<<32)|ord)||
           memcmp(rec+60,s->root_boot+48,16))return false;
        const uint8_t *permit=rec+96;
        if(memcmp(permit,"HFXP14\0\1",8)||!signed_permit(permit,s->pub)||
           memcmp(permit+8,s->root_boot+48,16)||permit[44]!=rec[12]||
           be32(permit+24)!=be32(rec+56)||be64(permit+28)!=be64(rec+48)||
           be64(permit+36)!=be64(rec+40))return false;
        uint64_t final=be64(rec+32);
        if(final<=last_final||final<2||final>jcount)return false;
        last_final=final;
        if(!read_at(s->journal,pre,NDR_JREC,NDR_JBOOT+(final-2u)*NDR_JREC)||
           !read_at(s->journal,fin,NDR_JREC,NDR_JBOOT+(final-1u)*NDR_JREC)||
           pre[8]!=1u||fin[8]!=2u||be32(fin+208)!=0u||
           memcmp(pre+12,permit+24,20)||memcmp(fin+12,permit+24,20)||
           memcmp(fin+32,permit+8,16)||memcmp(fin+48,rec+76,8)||
           memcmp(fin+56,permit+82,96)||
           be64(fin+48)<be64(permit+66)||be64(fin+48)>be64(permit+74)||
           !SHA256(permit,242,permit_sha)||CRYPTO_memcmp(pre+176,permit_sha,32)||
           CRYPTO_memcmp(fin+176,permit_sha,32))return false;
        memcpy(prev,digest,32);
    }
    s->records=seq-1;
    return true;
}
typedef struct {int fd;uint32_t root;uint64_t count;uint64_t *source_offsets;uint32_t source_count;char filename[32];} Dest;
static bool validate_dest(Dest *d,const uint8_t pub_hash[32],const uint8_t public_key[32],const uint8_t source_digest[32]){
    uint64_t size;
    if(!getsize(d->fd,&size))return false;
    if(size==0){
        uint8_t boot[HR_BOOT]={0};memcpy(boot,BOOT_MAGIC,8);put32(boot+8,d->root);
        put32(boot+12,HR_REC);memcpy(boot+16,pub_hash,32);
        put32(boot+124,crc32(boot,124));
        if(!append_all(d->fd,boot,sizeof boot)||fdatasync(d->fd))return false;
        size=HR_BOOT;
    }
    if(size<HR_BOOT||(size-HR_BOOT)%HR_REC)return false;
    uint8_t boot[HR_BOOT];
    if(!read_at(d->fd,boot,sizeof boot,0)||memcmp(boot,BOOT_MAGIC,8)||
       be32(boot+8)!=d->root||be32(boot+12)!=HR_REC||
       CRYPTO_memcmp(boot+16,pub_hash,32)||crc32(boot,124)!=be32(boot+124))return false;
    for(unsigned i=48;i<124;i++)if(boot[i])return false;
    d->count=(size-HR_BOOT)/HR_REC;
    if(d->count>MAX_RECORDS)return false;
    for(uint64_t n=1;n<=d->count;n++){
        uint8_t r[HR_REC],sha[32];
        if(!read_at(d->fd,r,sizeof r,HR_BOOT+(n-1u)*HR_REC)||
           memcmp(r,REC_MAGIC,8)||be32(r+8)!=d->root||be32(r+12)!=1u||
           be64(r+16)!=n||be64(r+24)!=(((uint64_t)d->root<<32)|n)||
           !SHA256(r,608,sha)||CRYPTO_memcmp(sha,r+608,32))return false;
        const uint8_t *ndr=r+96,*permit=ndr+96;
        if(memcmp(ndr,"HFXNRR1\6",8)||be32(ndr+8)!=d->root||
           crc32(ndr,508)!=be32(ndr+508)||
           !SHA256(ndr,370,sha)||CRYPTO_memcmp(sha,ndr+370,32)||
           !SHA256(permit,242,sha)||CRYPTO_memcmp(sha,r+64,32)||
           memcmp(permit,"HFXP14\0\1",8)||!signed_permit(permit,public_key))return false;
        if(!memcmp(r+32,source_digest,32)){
            uint64_t source_node=be64(r+96+24);
            uint32_t source_ord=(uint32_t)source_node;
            if((uint32_t)(source_node>>32)!=d->root||source_ord==0||source_ord>d->source_count||
               d->source_offsets[source_ord]!=0)return false;
            d->source_offsets[source_ord]=HR_BOOT+(n-1u)*HR_REC;
        }
    }
    return true;
}
static bool commit_record(Dest *d,const uint8_t source_digest[32],const uint8_t ndr[NDR_REC]){
    uint8_t rec[HR_REC]={0};
    if(d->count>=UINT32_MAX)return false;
    memcpy(rec,REC_MAGIC,8);put32(rec+8,d->root);put32(rec+12,1u);
    put64(rec+16,d->count+1);put64(rec+24,((uint64_t)d->root<<32)|(d->count+1));
    memcpy(rec+32,source_digest,32);
    if(!SHA256(ndr+96,242,rec+64))return false;
    memcpy(rec+96,ndr,NDR_REC);
    if(!SHA256(rec,608,rec+608)||!append_all(d->fd,rec,HR_REC)||fdatasync(d->fd))return false;
    d->count++;
    return true;
}
static bool absorb(Source *s,int dirfd,uint64_t appended[3]){
    uint8_t pub_hash[32];if(!SHA256(s->pub,32,pub_hash))return false;
    const char *names[3]={"ndr_g01.bin","ndr_g02.bin","ndr_g04.bin"};
    Dest dst[3]={0};bool ok=false;
    for(unsigned j=0;j<3;j++)dst[j].fd=-1;
    for(unsigned j=0;j<3;j++){
        Dest *d=&dst[j];d->root=ROOTS[j];d->source_count=s->totals[j];
        d->source_offsets=calloc((size_t)d->source_count+1,sizeof *d->source_offsets);
        if(!d->source_offsets)goto cleanup;
        d->fd=openat(dirfd,names[j],O_RDWR|O_CREAT|O_APPEND|O_CLOEXEC|O_NOFOLLOW,0600);
        if(d->fd<0||!validate_dest(d,pub_hash,s->pub,s->source_digest))goto cleanup;
    }
    /* Source was fully validated before target files were opened. Every new
     * record append is followed by fdatasync; interrupted import is safe to
     * retry, provided the last record is not torn. Torn tails require HOLD. */
    for(uint64_t n=0;n<s->records;n++){
        uint8_t rec[NDR_REC],old[HR_REC];
        if(!read_at(s->root,rec,sizeof rec,NDR_BOOT+n*NDR_REC))goto cleanup;
        int j=root_index(rec[12]);if(j<0)goto cleanup;
        Dest *d=&dst[j];uint32_t source_ord=(uint32_t)be64(rec+24);
        uint64_t off=d->source_offsets[source_ord];
        if(off){
            if(!read_at(d->fd,old,sizeof old,off)||memcmp(old+96,rec,NDR_REC))goto cleanup;
        }else{
            if(!commit_record(d,s->source_digest,rec))goto cleanup;
            appended[j]++;
            d->source_offsets[source_ord]=HR_BOOT+(d->count-1u)*HR_REC;
        }
    }
    if(fsync(dirfd)!=0)goto cleanup;
    ok=true;
cleanup:
    for(unsigned j=0;j<3;j++){
        if(dst[j].fd>=0)close(dst[j].fd);
        free(dst[j].source_offsets);
    }
    return ok;
}
int hr_ndr_read_record(const char *path,const uint8_t pub[32],uint32_t root_id,
                       uint32_t ordinal,uint8_t out[512]){
    if(!path||!pub||!out||!ordinal)return 1;
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return 1;
    uint8_t boot[HR_BOOT],r[HR_REC],hash[32],pubhash[32];uint64_t size=0;
    bool ok=false;
    if(!getsize(fd,&size)||size<HR_BOOT||(size-HR_BOOT)%HR_REC||
       ordinal>(size-HR_BOOT)/HR_REC||
       !read_at(fd,boot,sizeof boot,0)||memcmp(boot,BOOT_MAGIC,8)||
       be32(boot+8)!=root_id||be32(boot+12)!=HR_REC||
       crc32(boot,124)!=be32(boot+124)||!SHA256(pub,32,pubhash)||
       CRYPTO_memcmp(boot+16,pubhash,32))goto done;
    for(unsigned j=48;j<124;j++)if(boot[j])goto done;
    if(!read_at(fd,r,sizeof r,HR_BOOT+((uint64_t)ordinal-1u)*HR_REC)||
       memcmp(r,REC_MAGIC,8)||be32(r+8)!=root_id||be32(r+12)!=1u||
       be64(r+16)!=ordinal||be64(r+24)!=(((uint64_t)root_id<<32)|ordinal)||
       !SHA256(r,608,hash)||CRYPTO_memcmp(hash,r+608,32))goto done;
    const uint8_t *ndr=r+96,*permit=ndr+96;
    if(memcmp(ndr,"HFXNRR1\6",8)||be32(ndr+8)!=root_id||
       crc32(ndr,508)!=be32(ndr+508)||
       !SHA256(ndr,370,hash)||CRYPTO_memcmp(hash,ndr+370,32)||
       !SHA256(permit,242,hash)||CRYPTO_memcmp(hash,r+64,32)||
       memcmp(permit,"HFXP14\0\1",8)||!signed_permit(permit,pub))goto done;
    memcpy(out,ndr,512);ok=true;
done:
    close(fd);return ok?0:1;
}
int hr_ndr_import_verified(const char *rootpath,const char *journalpath,
                          const char *keypath,const char *dirpath,HRNdrImportReport *report){
    if(!rootpath||!journalpath||!keypath||!dirpath)return 1;
    Source s={.root=-1,.journal=-1};int pubfd=-1,dirfd=-1,rc=1;
    s.root=open(rootpath,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    s.journal=open(journalpath,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    pubfd=open(keypath,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    dirfd=open(dirpath,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    struct stat st;uint64_t pubsize=0;
    if(s.root<0||s.journal<0||pubfd<0||dirfd<0||fstat(dirfd,&st)||
       !S_ISDIR(st.st_mode)||(st.st_mode&077u)||!getsize(pubfd,&pubsize)||pubsize!=32||
       !read_at(pubfd,s.pub,32,0)||!validate_source(&s))goto done;
    uint64_t added[3]={0};
    if(flock(dirfd,LOCK_EX|LOCK_NB)!=0||!absorb(&s,dirfd,added))goto done;
    if(report)*report=(HRNdrImportReport){.source_records=s.records,
        .added_g01=added[0],.added_g02=added[1],.added_g04=added[2]};
    rc=0;
done:
    if(s.root>=0)close(s.root);
    if(s.journal>=0)close(s.journal);
    if(pubfd>=0)close(pubfd);
    if(dirfd>=0)close(dirfd);
    return rc;
}
#ifndef HR_NDR_LIB_ONLY
int main(int argc,char **argv){
    if(argc!=5){fputs("usage: hr_ndr_absorb NDR_root.bin NDR_journal.bin ed25519_pubkey.raw HyperROOT_dir\n",stderr);return 2;}
    HRNdrImportReport report={0};
    if(hr_ndr_import_verified(argv[1],argv[2],argv[3],argv[4],&report)){
        fputs("HOLD: source signature, journal, target integrity, permissions, or append failure\n",stderr);
        return 1;
    }
    printf("{\"status\":\"ABSORBED\",\"source_records\":%" PRIu64 ",\"added\":{\"G01\":%" PRIu64 ",\"G02\":%" PRIu64 ",\"G04\":%" PRIu64 "},\"mode\":\"COLD_APPEND_ONLY_ROOT_BY_ORDINAL\",\"reapplies_live_permits\":false}\n",
           report.source_records,report.added_g01,report.added_g02,report.added_g04);
    return 0;
}
#endif
