#ifndef HFX_NDR_IOC_OFFLINE_WORKER_H
#define HFX_NDR_IOC_OFFLINE_WORKER_H
/* I40R: include after native PacketRecord. Candidate-only offline screen.
 * No retention or alarm decisions. One registered reader per track-0 shard.
 * Copy only validated metadata, never a borrowed packet/slot or payload.
 * A capture-local sequence is not a trusted persistent identity. */
#include "ndr_ioc.h"
#include <stdbool.h>
#include <string.h>
typedef struct {
    ni_worker reader;
    ni_packet pending[NI_MAX_PACKETS];
    unsigned used;
    uint64_t count[4],generation,errors;
} NrScreen;
static inline bool nr_screen_open(NrScreen *s,hr_store *store,uint64_t generation){
    if(!s||!store||!generation||!hr_is_history(store)||s->reader.store)return false;
    const uint8_t *p=NULL;size_t bytes=0;uint64_t actual=0;
    if(!hr_history_prefix(store,&p,&bytes,&actual)||!p||!bytes||actual!=generation)return false;
    *s=(NrScreen){.generation=generation};return ni_open(&s->reader,store)!=0;
}
static inline void nr_count(NrScreen*s,ni_status status){
    if(s->count[status]!=UINT64_MAX)++s->count[status];else s->errors=UINT64_MAX;
}
static inline void nr_error(NrScreen*s){if(s->errors!=UINT64_MAX)++s->errors;}
static inline void nr_flush(NrScreen*s){
    if(!s||!s->used)return;
    ni_result r[NI_MAX_PACKETS];unsigned n=s->used;s->used=0;
    if(!ni_packets(&s->reader,s->pending,r,n)){
        nr_error(s);for(unsigned i=0;i<n;i++)nr_count(s,NI_HOLD);return;
    }
    for(unsigned i=0;i<n;i++){
        ni_status st=r[i].status;
        if(st!=NI_MISS&&st!=NI_CANDIDATE){nr_count(s,NI_HOLD);continue;}
        if(r[i].generation!=s->generation){nr_error(s);nr_count(s,NI_HOLD);continue;}
        nr_count(s,st);
    }
}
static inline void nr_feed(NrScreen*s,const PacketRecord*p,bool endpoint_valid,uint64_t capture){
    if(!s||!s->reader.store)return;
    if(!p||!p->sequence||!capture){nr_count(s,NI_HOLD);return;}
    if(p->vlan_status==HFX_VLAN_NON_IP){nr_count(s,NI_SKIP);return;}
    if(!endpoint_valid||p->vlan_status!=HFX_VLAN_OK||(p->ip_version!=4&&p->ip_version!=6)||p->original_capture_ns<UINT64_C(1000000000)){
        nr_count(s,NI_HOLD);return;
    }
    ni_packet x={.ref={capture,p->sequence,0,p->source_section,p->source_interface},.utc_sec=p->original_capture_ns/UINT64_C(1000000000),.ip_version=p->ip_version,.protocol=p->protocol,.have_ports=p->have_ports,.fragment=p->fragment,.sport=p->sport,.dport=p->dport};
    size_t n=p->ip_version==4?4u:16u;memcpy(x.src,p->src,n);memcpy(x.dst,p->dst,n);
    /* Original file offset is not needed for this aggregate candidate screen. */
    s->pending[s->used++]=x;if(s->used==NI_MAX_PACKETS)nr_flush(s);
}
static inline void nr_screen_close(NrScreen*s){if(s&&s->reader.store){nr_flush(s);ni_close(&s->reader);}}
#endif
