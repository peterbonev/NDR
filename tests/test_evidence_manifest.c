#define _POSIX_C_SOURCE 200809L
#include <openssl/sha.h>
#include <assert.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
static _Atomic unsigned long calls;
static unsigned char *counted(const unsigned char*p,size_t n,unsigned char*d){atomic_fetch_add(&calls,1);return SHA256(p,n,d);}
#define NDR_EVIDENCE_HASH counted
#include "ndr_evidence_manifest.h"
#define FRAME 96u
#define NUM 3u
static const char payload[]="GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n";
typedef struct {int fd;NdrEvRef refs[NUM];NdrEvDescriptor d[NUM];NdrEvSpan spans[NUM];NdrEvPermit permit;uint8_t expected[32];NdrEvidenceMode mode;} Fixture;
static bool read_frame(void*v,const NdrEvRef*r,uint8_t*b,size_t n){
    Fixture*f=v;if(r->source!=0||r->ordinal<1||r->ordinal>NUM||r->offset!=(r->ordinal-1)*FRAME||n!=FRAME)return false;
    size_t off=0;while(off<n){ssize_t k=pread(f->fd,b+off,n-off,(off_t)(r->offset+off));if(k<0&&errno==EINTR)continue;if(k<=0)return false;off+=(size_t)k;}return true;
}
static bool verify(Fixture*f,uint8_t out[32]){uint8_t scratch[FRAME];return ndr_ev_manifest(f->d,NUM,f->spans,NUM,&f->permit,f->mode,sizeof payload-1,read_frame,f,scratch,sizeof scratch,out);}
static void build(Fixture*f,FILE*file,NdrEvidenceMode mode){
    *f=(Fixture){.fd=fileno(file),.mode=mode};NdrEvFlow flow={.realm=123,.connection=77,.version=4,.protocol=6,.tags=2,.src={192,0,2,1},.dst={198,51,100,2},.sport=54321,.dport=80,.tpid={0x88a8,0x8100},.vid={10,20}};
    f->permit=(NdrEvPermit){.run={1},.flow=flow,.authority=9,.first_ns=1,.last_ns=100,.reason=NDR_EV_ATTACK};
    unsigned at=0;for(unsigned i=0;i<NUM;i++){
        uint8_t b[FRAME]={0};unsigned len=i<2?13u:(unsigned)(sizeof payload-1-at);memcpy(b+54,payload+at,len);
        /* Synthetic frame-shaped bytes; payload boundaries are caller inputs,
         * not a TCP decoder or independently reconstructed sequence oracle. */
        b[0]=(uint8_t)i;b[12]=8;b[14]=0x45;b[23]=6;
        assert(pwrite(f->fd,b,FRAME,(off_t)i*FRAME)==FRAME);
        f->refs[i]=(NdrEvRef){.run={1},.ordinal=i+1,.receive_ns=50+i,.capture_ns=10+i,.offset=(uint64_t)i*FRAME,.generation=1+i,.slot=i,.source=0,.dlt=1,.cap=FRAME,.wire=FRAME,.flow=flow};
        assert(ndr_ev_descriptor(&f->d[i],&f->refs[i],mode,b,FRAME));f->spans[i]=(NdrEvSpan){i,54,len,at};at+=len;
    }assert(at==sizeof payload-1);assert(verify(f,f->expected));
}
static void *worker(void*v){Fixture*f=v;for(unsigned i=0;i<1000;i++){uint8_t out[32];assert(verify(f,out)&&!memcmp(out,f->expected,32));}return NULL;}
int main(void){
    assert(ndr_evidence_prepare(NDR_FORENSIC));FILE*file=tmpfile();assert(file);Fixture f;build(&f,file,NDR_FORENSIC);uint8_t out[32],raw[FRAME];assert(ndr_ev_nonzero(f.expected,32));
    char reconstructed[sizeof payload]={0};for(unsigned i=0;i<NUM;i++){NdrEvSpan z=f.spans[i];assert(read_frame(&f,&f.d[z.packet].ref,raw,FRAME));memcpy(reconstructed+z.stream_offset,raw+z.offset,z.length);}assert(!memcmp(reconstructed,payload,sizeof payload));
    pthread_t workers[4];for(unsigned i=0;i<4;i++)assert(!pthread_create(&workers[i],NULL,worker,&f));
    for(unsigned i=0;i<4;i++)assert(!pthread_join(workers[i],NULL));
    NdrEvDescriptor saved=f.d[0];assert(read_frame(&f,&saved.ref,raw,FRAME));assert(ndr_ev_lease(&saved,saved.ref.run,0,1)&&!ndr_ev_lease(&saved,saved.ref.run,0,2));
    /* Validly shaped changes to every identity field still break binding. */
#define CHANGE(field, value) do{f.d[0]=saved;f.d[0].ref.field=(value);assert(!ndr_ev_verify(&f.d[0],NDR_FORENSIC,raw,FRAME));}while(0)
    CHANGE(ordinal,2);CHANGE(receive_ns,99);CHANGE(capture_ns,99);CHANGE(offset,1);CHANGE(generation,2);CHANGE(slot,5);CHANGE(source,1);CHANGE(section,1);CHANGE(iface,1);CHANGE(dlt,101);CHANGE(wire,FRAME+1);CHANGE(flow.realm,124);CHANGE(flow.connection,78);CHANGE(flow.sport,54322);CHANGE(flow.dport,81);CHANGE(flow.vid[1],21);CHANGE(flow.src[0],193);CHANGE(run[0],2);f.d[0]=saved;
#undef CHANGE
    NdrEvRef r=saved.ref;NdrEvPermit p=f.permit;assert(ndr_ev_allowed(&p,&r));r.flow.dport=81;assert(!ndr_ev_allowed(&p,&r));r=saved.ref;r.flow.dst[0]=199;assert(!ndr_ev_allowed(&p,&r));r=saved.ref;r.run[0]=2;assert(!ndr_ev_allowed(&p,&r));r=saved.ref;r.flow.vid[0]=11;assert(!ndr_ev_allowed(&p,&r));r=saved.ref;r.flow.connection++;assert(!ndr_ev_allowed(&p,&r));r=saved.ref;r.capture_ns=101;assert(!ndr_ev_allowed(&p,&r));r=saved.ref;p.authority=0;assert(!ndr_ev_allowed(&p,&r));p=f.permit;p.reason=(NdrEvReason)9;assert(!ndr_ev_allowed(&p,&r));p=f.permit;p.reason=NDR_EV_QUARANTINE;assert(ndr_ev_allowed(&p,&r));
    uint8_t ip[16];memcpy(ip,r.flow.src,16);memcpy(r.flow.src,r.flow.dst,16);memcpy(r.flow.dst,ip,16);uint16_t port=r.flow.sport;r.flow.sport=r.flow.dport;r.flow.dport=port;assert(!ndr_ev_allowed(&p,&r));p.reverse=true;assert(ndr_ev_allowed(&p,&r));
    NdrEvSpan span=f.spans[1];f.spans[1].stream_offset++;assert(!verify(&f,out)&&!ndr_ev_nonzero(out,32));f.spans[1]=span;f.spans[1].stream_offset--;assert(!verify(&f,out));f.spans[1]=span;f.spans[1].offset=FRAME;assert(!verify(&f,out));f.spans[1]=span;f.spans[1].packet=NUM;assert(!verify(&f,out));f.spans[1]=span;
    /* A different but structurally valid mapping is not the trusted manifest. */
    f.spans[1].offset++;assert(verify(&f,out)&&memcmp(out,f.expected,32));f.spans[1]=span;
    f.permit.authority++;assert(verify(&f,out)&&memcmp(out,f.expected,32));f.permit.authority--;
    uint8_t changed=0xff;assert(pwrite(f.fd,&changed,1,55)==1&&!verify(&f,out));assert(pwrite(f.fd,raw+55,1,55)==1&&verify(&f,out)&&!memcmp(out,f.expected,32));
    unsigned long before=atomic_load(&calls);assert(ndr_evidence_prepare(NDR_FAST));build(&f,file,NDR_FAST);assert(!ndr_ev_nonzero(f.expected,32)&&atomic_load(&calls)==before);
    for(unsigned i=0;i<4;i++)assert(!pthread_create(&workers[i],NULL,worker,&f));
    for(unsigned i=0;i<4;i++)assert(!pthread_join(workers[i],NULL));
    assert(atomic_load(&calls)==before);
    assert(pwrite(f.fd,&changed,1,55)==1&&verify(&f,out)&&!ndr_ev_nonzero(out,32)); /* fast path does not detect byte mutation */
    f.spans[0].offset=FRAME;assert(!verify(&f,out)&&atomic_load(&calls)==before);assert(!fclose(file));
    printf("PASS 8000 concurrent manifests, 24000 contribution reads, metadata binding, exact-flow gates, gap/overlap/bounds, mutation, zero fast hashes; forensic calls=%lu\n",before);return 0;
}
