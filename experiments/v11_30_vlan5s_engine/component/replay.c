#define main fixture_main
#include "test.c"
#undef main
#include <errno.h>
static void w32(FILE *f,uint32_t v){uint8_t b[4];for(unsigned i=0;i<4;i++)b[i]=(uint8_t)(v>>(i*8));assert(fwrite(b,1,4,f)==4);}
static uint32_t r32(FILE *f){uint8_t b[4];assert(fread(b,1,4,f)==4);return (uint32_t)b[0]|((uint32_t)b[1]<<8)|((uint32_t)b[2]<<16)|((uint32_t)b[3]<<24);}
static void seed(PacketRecord *p,uint64_t i,uint32_t n,uint32_t dlt){
    memset(p,0,sizeof *p);p->receive_realtime_ns=1700000000000000000ULL+i;p->receive_monotonic_ns=i+1;p->original_capture_ns=i;p->event_order_ns=i;p->sequence=i+1;p->source_capture=2;p->source_interface=3;p->source_section=4;p->wire_bytes=n+8;p->captured_bytes=n;p->prefix_bytes=n;p->frame_offset=24+i;p->frame_caplen=n;p->frame_dlt=(uint16_t)dlt;p->frame_ref_valid=1;p->actual_read_bytes=n;p->directory_bucket=64;p->directory_epoch=9;
}
static void nondecode(const PacketRecord *a,const PacketRecord *b){
#define EQ(X) assert(a->X==b->X)
    EQ(receive_realtime_ns);EQ(receive_monotonic_ns);EQ(original_capture_ns);EQ(event_order_ns);EQ(sequence);EQ(source_capture);EQ(source_interface);EQ(source_section);EQ(wire_bytes);EQ(captured_bytes);EQ(prefix_bytes);EQ(frame_offset);EQ(frame_caplen);EQ(frame_dlt);EQ(frame_ref_valid);EQ(frame_mem_ref);EQ(shard);EQ(header_only);EQ(actual_read_bytes);EQ(directory_bucket);EQ(directory_epoch);
#undef EQ
}
int main(void){
    uint8_t f[256],saved[256];unsigned dlt[]={1,113,276,101};unsigned proto[]={6,17,1,58,50,59};unsigned total=0;
    for(unsigned d=0;d<4;d++){
        FILE *pc=tmpfile();assert(pc);w32(pc,0xa1b2c3d4);w32(pc,0x00040002);w32(pc,0);w32(pc,0);w32(pc,256);w32(pc,dlt[d]);
        for(unsigned i=0;i<10000;i++){unsigned v=(i&1)?4:6;size_t n=make(f,dlt[d],i%6,v,proto[(i/7)%6],v==6?(i/13)%10:0,(i/17)%6);size_t cut=i%3?n:(i/3)%(n+1);w32(pc,1700000000u+i/1000000);w32(pc,i%1000000);w32(pc,(uint32_t)cut);w32(pc,(uint32_t)n);assert(fwrite(f,1,cut,pc)==cut);}
        rewind(pc);assert(r32(pc)==0xa1b2c3d4);assert(r32(pc)==0x00040002);assert(!r32(pc));assert(!r32(pc));assert(r32(pc)==256);assert(r32(pc)==dlt[d]);
        for(unsigned i=0;i<10000;i++){(void)r32(pc);(void)r32(pc);uint32_t n=r32(pc),wire=r32(pc);assert(n<=wire&&wire<=sizeof f);assert(fread(f,1,n,pc)==n);memcpy(saved,f,n);
            PacketRecord a,b,orig;seed(&orig,i,n,dlt[d]);a=orig;b=orig;bool x=decode(f,n,dlt[d],&a),y=direct_decode(f,n,dlt[d],&b,NULL);assert(x==y);nondecode(&a,&orig);nondecode(&b,&orig);assert(!memcmp(f,saved,n));check_one(2,f,n,dlt[d],NULL);total++;}
        assert(fgetc(pc)==EOF);assert(!ferror(pc));fclose(pc);
    }
    printf("PASS synthetic classic-PCAP decoder replay: %u records, 4 link types; full PacketRecord %zu bytes; metadata and bytes preserved\n",total,sizeof(PacketRecord));return 0;
}
