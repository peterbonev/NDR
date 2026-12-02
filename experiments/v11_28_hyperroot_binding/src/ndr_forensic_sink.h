/* V11.30B.2: single cold writer, append-only canonical forensic journal.
 * No signature or legal attestation is implied by a valid hash chain.
 * No recovery writes to an existing segment. Cooperating private-directory
 * owner, one writer, stable reader input. Call only outside packet hot path. */
#ifndef NDR_FORENSIC_SINK_H
#define NDR_FORENSIC_SINK_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <errno.h>
#include <openssl/evp.h>

#define HFX_FS_HEADER 64u
#define HFX_FS_RECORD 128u
#define HFX_FS_DIGEST 32u
#define HFX_FS_MAX_FRAME 65536u
#define HFX_FS_FRAME 1u
#define HFX_FS_LOSS 2u
#define HFX_FS_END 3u
#define HFX_FS_FLAGS 127u
/* Flags match ndr_forensic_pool.h; the codec itself is independent. */
typedef struct {
    uint64_t sequence,mode_epoch,original_ns,receive_utc_ns,receive_mono_ns;
    uint32_t source,interface_id,section,dlt,captured_len,wire_len,available_len;
    bool original_present,original_required;
} HfxFsMeta;
typedef struct {
    uint8_t run_nonce[16],segment_nonce[16];
} HfxFsIdentity;
typedef struct {
    uint64_t first_sequence,last_sequence,mode_epoch,count,lost_bytes;
    uint32_t source,interface_id,section,flags;
    bool sequence_known,bytes_known;
} HfxFsLoss;
typedef struct {
    int fd;
    bool failed,ended;
    uint64_t records,frames,losses;
    uint8_t chain[32];
} HfxFsSink;
typedef enum { HFX_FS_INVALID=0,HFX_FS_OPEN_PREFIX=1,HFX_FS_TORN=2,
               HFX_FS_ENDED=3,HFX_FS_CORRUPT=4,HFX_FS_IO_ERROR=5 } HfxFsStatus;
typedef struct {
    HfxFsStatus status;
    HfxFsIdentity identity;
    uint64_t records,frames,losses,valid_bytes;
    unsigned integrity;
    uint8_t chain[32];
} HfxFsScan;
typedef bool (*HfxFsVisit)(void *,const uint8_t *,const uint8_t *,size_t);
static inline void hfx_fs_u32(uint8_t *p,uint32_t v){for(unsigned i=0;i<4;i++)p[i]=(uint8_t)(v>>(24-8*i));}
static inline void hfx_fs_u64(uint8_t *p,uint64_t v){for(unsigned i=0;i<8;i++)p[i]=(uint8_t)(v>>(56-8*i));}
static inline uint32_t hfx_fs_r32(const uint8_t *p){uint32_t v=0;for(unsigned i=0;i<4;i++)v=(v<<8)|p[i];return v;}
static inline uint64_t hfx_fs_r64(const uint8_t *p){uint64_t v=0;for(unsigned i=0;i<8;i++)v=(v<<8)|p[i];return v;}
static inline bool hfx_fs_nonzero(const uint8_t *p,size_t n){uint8_t v=0;for(size_t i=0;i<n;i++)v|=p[i];return v!=0;}
static inline bool hfx_fs_hash(const uint8_t *a,size_t an,const uint8_t *b,size_t bn,uint8_t out[32]){
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();unsigned n=0;
    bool ok=ctx&&EVP_DigestInit_ex(ctx,EVP_sha256(),NULL)==1&&EVP_DigestUpdate(ctx,a,an)==1&&
        (!bn||EVP_DigestUpdate(ctx,b,bn)==1)&&EVP_DigestFinal_ex(ctx,out,&n)==1&&n==32;
    EVP_MD_CTX_free(ctx);return ok;
}
static inline bool hfx_fs_write(int fd,const uint8_t *p,size_t n){
    while(n){ssize_t k=write(fd,p,n);if(k<0&&errno==EINTR)continue;if(k<=0)return false;p+=k;n-=(size_t)k;}return true;
}
static inline bool hfx_fs_sync(int fd){int r;do{r=fsync(fd);}while(r<0&&errno==EINTR);return r==0;}
/* 1 exact, 0 clean EOF, -1 I/O error, -2 torn. */
static inline int hfx_fs_read(int fd,uint8_t *p,size_t n){size_t at=0;while(at<n){ssize_t k=read(fd,p+at,n-at);if(k<0&&errno==EINTR)continue;if(k<0)return -1;if(!k)return at?-2:0;at+=(size_t)k;}return 1;}
static inline bool hfx_fs_name(const char *n){return n&&*n&&strcmp(n,".")&&strcmp(n,"..")&&!strchr(n,'/');}
static inline bool hfx_fs_private_dir(int dirfd){struct stat s;return fstat(dirfd,&s)==0&&S_ISDIR(s.st_mode)&&s.st_uid==geteuid()&&!(s.st_mode&077u);}
static inline void hfx_fs_close(HfxFsSink *s){if(s&&s->fd>=0){close(s->fd);s->fd=-1;}}
/* New segment only; even failed creation leaves the bytes in place. */
static inline bool hfx_fs_create(HfxFsSink *s,int dirfd,const char *name,const HfxFsIdentity *id){
    if(!s)return false;
    memset(s,0,sizeof *s);s->fd=-1;
    if(!hfx_fs_private_dir(dirfd)||!hfx_fs_name(name)||!id||!hfx_fs_nonzero(id->run_nonce,16)||!hfx_fs_nonzero(id->segment_nonce,16))return false;
    s->fd=openat(dirfd,name,O_WRONLY|O_CREAT|O_EXCL|O_APPEND|O_CLOEXEC|O_NOFOLLOW,0600);
    if(s->fd<0)return false;
    uint8_t h[HFX_FS_HEADER]={0};memcpy(h,"HFXFS001",8);memcpy(h+8,id->run_nonce,16);memcpy(h+24,id->segment_nonce,16);
    if(!hfx_fs_hash(h,sizeof h,NULL,0,s->chain)||!hfx_fs_write(s->fd,h,sizeof h)||!hfx_fs_sync(s->fd)||!hfx_fs_sync(dirfd)){
        s->failed=true;hfx_fs_close(s);return false;
    }
    return true;
}
static inline void hfx_fs_base(uint8_t h[HFX_FS_RECORD],const HfxFsSink *s,unsigned type,unsigned flags,uint32_t n){
    memset(h,0,HFX_FS_RECORD);memcpy(h,"HFXREC01",8);h[8]=(uint8_t)type;hfx_fs_u32(h+12,flags);hfx_fs_u32(h+16,n);
    hfx_fs_u64(h+24,s->records+1);memcpy(h+32,s->chain,32);
}
/* No ACK before fsync. A failed operation poisons the writer; no rollback,
 * truncation or continuation of a questionable segment. */
static inline bool hfx_fs_append(HfxFsSink *s,const uint8_t h[HFX_FS_RECORD],const uint8_t *b,uint32_t n){
    uint8_t d[32];
    if(!s||s->fd<0||s->failed||s->ended||s->records==UINT64_MAX)return false;
    if(!hfx_fs_hash(h,HFX_FS_RECORD,b,n,d)||!hfx_fs_write(s->fd,h,HFX_FS_RECORD)||
       (n&&!hfx_fs_write(s->fd,b,n))||!hfx_fs_write(s->fd,d,32)||!hfx_fs_sync(s->fd)){
        s->failed=true;return false;
    }
    memcpy(s->chain,d,32);s->records++;return true;
}
static inline unsigned hfx_fs_frame_flags(const HfxFsMeta *m){
    unsigned f=0;if(!m->wire_len||m->captured_len>m->wire_len||m->available_len>m->captured_len)f|=8u;
    if(m->captured_len<m->wire_len)f|=1u;
    if(m->available_len<m->captured_len)f|=2u;
    if(!m->receive_utc_ns||!m->receive_mono_ns||(m->original_required&&!m->original_present))f|=4u;
    return f;
}
static inline bool hfx_fs_frame(HfxFsSink *s,const HfxFsMeta *m,unsigned flags,const uint8_t *b){
    if(!s||!m||!m->sequence||!m->mode_epoch||m->available_len>HFX_FS_MAX_FRAME||(m->available_len&&!b)||
       (flags&~15u)||flags!=hfx_fs_frame_flags(m))return false;
    uint8_t h[HFX_FS_RECORD];hfx_fs_base(h,s,HFX_FS_FRAME,flags,m->available_len);
    h[9]=(uint8_t)((m->original_present?1u:0u)|(m->original_required?2u:0u));
    hfx_fs_u64(h+64,m->sequence);hfx_fs_u64(h+72,m->mode_epoch);hfx_fs_u64(h+80,m->original_ns);
    hfx_fs_u64(h+88,m->receive_utc_ns);hfx_fs_u64(h+96,m->receive_mono_ns);
    hfx_fs_u32(h+104,m->source);hfx_fs_u32(h+108,m->interface_id);hfx_fs_u32(h+112,m->section);
    hfx_fs_u32(h+116,m->dlt);hfx_fs_u32(h+120,m->captured_len);hfx_fs_u32(h+124,m->wire_len);
    if(!hfx_fs_append(s,h,b,m->available_len))return false;
    s->frames++;return true;
}
static inline bool hfx_fs_loss_valid(const HfxFsLoss *l){
    return l&&l->mode_epoch&&l->count&&l->flags&&(l->flags&~HFX_FS_FLAGS)==0&&
        (l->sequence_known?(l->first_sequence&&l->last_sequence>=l->first_sequence&&l->last_sequence-l->first_sequence==l->count-1):(!l->first_sequence&&!l->last_sequence))&&
        (l->bytes_known||!l->lost_bytes);
}
static inline bool hfx_fs_loss_record(HfxFsSink *s,const HfxFsLoss *l){
    if(!s||!hfx_fs_loss_valid(l))return false;
    uint8_t h[HFX_FS_RECORD];hfx_fs_base(h,s,HFX_FS_LOSS,l->flags,0);
    h[9]=(uint8_t)((l->sequence_known?1u:0u)|(l->bytes_known?2u:0u));
    hfx_fs_u64(h+64,l->first_sequence);hfx_fs_u64(h+72,l->mode_epoch);hfx_fs_u64(h+80,l->last_sequence);
    hfx_fs_u64(h+88,l->count);hfx_fs_u64(h+96,l->lost_bytes);hfx_fs_u32(h+104,l->source);
    hfx_fs_u32(h+108,l->interface_id);hfx_fs_u32(h+112,l->section);
    if(!hfx_fs_append(s,h,NULL,0))return false;
    s->losses++;return true;
}
/* END is a durable unsigned structural terminator, never a signature. */
static inline bool hfx_fs_end(HfxFsSink *s){
    if(!s||s->fd<0||s->failed||s->ended)return false;
    uint8_t h[HFX_FS_RECORD];hfx_fs_base(h,s,HFX_FS_END,0,0);
    hfx_fs_u64(h+64,s->frames);hfx_fs_u64(h+72,s->losses);
    if(!hfx_fs_append(s,h,NULL,0))return false;
    s->ended=true;return true;
}
static inline bool hfx_fs_zero(const uint8_t *p,size_t n){return !hfx_fs_nonzero(p,n);}
static inline HfxFsMeta hfx_fs_decode_meta(const uint8_t h[HFX_FS_RECORD]){
    return (HfxFsMeta){.sequence=hfx_fs_r64(h+64),.mode_epoch=hfx_fs_r64(h+72),.original_ns=hfx_fs_r64(h+80),
        .receive_utc_ns=hfx_fs_r64(h+88),.receive_mono_ns=hfx_fs_r64(h+96),.source=hfx_fs_r32(h+104),
        .interface_id=hfx_fs_r32(h+108),.section=hfx_fs_r32(h+112),.dlt=hfx_fs_r32(h+116),
        .captured_len=hfx_fs_r32(h+120),.wire_len=hfx_fs_r32(h+124),.available_len=hfx_fs_r32(h+16),
        .original_present=(h[9]&1u)!=0,.original_required=(h[9]&2u)!=0};
}
/* Read-only recovery. Valid prefix is not automatically certified/durable.
 * Caller may inspect it, but must not reopen an old segment for append. */
static inline HfxFsScan hfx_fs_scan(int dirfd,const char *name,HfxFsVisit visit,void *arg){
    HfxFsScan r={0};if(!hfx_fs_private_dir(dirfd)||!hfx_fs_name(name))return r;
    int fd=openat(dirfd,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);if(fd<0)return r;
    struct stat st;if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=geteuid()||(st.st_mode&077u)){close(fd);return r;}
    uint8_t h[HFX_FS_RECORD],b[HFX_FS_MAX_FRAME],d[32],expect[32];
    int k=hfx_fs_read(fd,h,HFX_FS_HEADER);
    if(k!=1){r.status=k==-1?HFX_FS_IO_ERROR:HFX_FS_TORN;goto done;}
    if(memcmp(h,"HFXFS001",8)||!hfx_fs_nonzero(h+8,16)||!hfx_fs_nonzero(h+24,16)||!hfx_fs_zero(h+40,24))goto done;
    memcpy(r.identity.run_nonce,h+8,16);memcpy(r.identity.segment_nonce,h+24,16);
    if(!hfx_fs_hash(h,HFX_FS_HEADER,NULL,0,r.chain)){r.status=HFX_FS_IO_ERROR;goto done;}
    r.valid_bytes=HFX_FS_HEADER;r.status=HFX_FS_OPEN_PREFIX;
    for(;;){
        k=hfx_fs_read(fd,h,sizeof h);if(!k)break;
        if(k!=1){r.status=k==-1?HFX_FS_IO_ERROR:HFX_FS_TORN;break;}
        uint32_t n=hfx_fs_r32(h+16),flags=hfx_fs_r32(h+12);unsigned type=h[8];
        if(memcmp(h,"HFXREC01",8)||h[9]>3||!hfx_fs_zero(h+10,2)||!hfx_fs_zero(h+20,4)||
           r.records==UINT64_MAX||hfx_fs_r64(h+24)!=r.records+1||memcmp(h+32,r.chain,32)||n>HFX_FS_MAX_FRAME){r.status=HFX_FS_CORRUPT;break;}
        if(type==HFX_FS_FRAME){HfxFsMeta m=hfx_fs_decode_meta(h);if(!m.sequence||!m.mode_epoch||flags!=hfx_fs_frame_flags(&m)){r.status=HFX_FS_CORRUPT;break;}}
        else if(type==HFX_FS_LOSS){HfxFsLoss l={.first_sequence=hfx_fs_r64(h+64),.mode_epoch=hfx_fs_r64(h+72),.last_sequence=hfx_fs_r64(h+80),.count=hfx_fs_r64(h+88),.lost_bytes=hfx_fs_r64(h+96),.source=hfx_fs_r32(h+104),.interface_id=hfx_fs_r32(h+108),.section=hfx_fs_r32(h+112),.flags=flags,.sequence_known=(h[9]&1u)!=0,.bytes_known=(h[9]&2u)!=0};if(n||!hfx_fs_zero(h+116,12)||!hfx_fs_loss_valid(&l)){r.status=HFX_FS_CORRUPT;break;}}
        else if(type==HFX_FS_END){if(n||flags||h[9]||hfx_fs_r64(h+64)!=r.frames||hfx_fs_r64(h+72)!=r.losses||!hfx_fs_zero(h+80,48)){r.status=HFX_FS_CORRUPT;break;}}
        else {r.status=HFX_FS_CORRUPT;break;}
        if(n&&(k=hfx_fs_read(fd,b,n))!=1){r.status=k==-1?HFX_FS_IO_ERROR:HFX_FS_TORN;break;}
        k=hfx_fs_read(fd,d,32);if(k!=1){r.status=k==-1?HFX_FS_IO_ERROR:HFX_FS_TORN;break;}
        if(!hfx_fs_hash(h,sizeof h,b,n,expect)){r.status=HFX_FS_IO_ERROR;break;}
        if(memcmp(d,expect,32)){r.status=HFX_FS_CORRUPT;break;}
        if(visit&&!visit(arg,h,b,n)){r.status=HFX_FS_IO_ERROR;break;}
        memcpy(r.chain,d,32);r.records++;r.valid_bytes+=HFX_FS_RECORD+(uint64_t)n+32u;r.integrity|=flags;
        if(type==HFX_FS_FRAME)r.frames++;else if(type==HFX_FS_LOSS)r.losses++;
        else {uint8_t x;k=hfx_fs_read(fd,&x,1);r.status=k==0?HFX_FS_ENDED:k==-1?HFX_FS_IO_ERROR:HFX_FS_CORRUPT;break;}
    }
done:close(fd);return r;
}
#endif
