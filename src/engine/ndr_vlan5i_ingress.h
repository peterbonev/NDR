/* Exact ingress identity binding for the VLAN.3b PacketRecord ABI.
 * Include after PacketRecord. One exclusive registered capture worker per ID.
 * This is a bridge to the sole 5h authority, not a second alarm authority.
 * No packet-byte access, no hot allocations, no live or proof authorization. */
#ifndef NDR_VLAN5I_INGRESS_H
#define NDR_VLAN5I_INGRESS_H
#include "ndr_vlan5h_authority.h"
typedef enum { I_PCAP, I_PCAPNG, I_LIVE } IOrigin;
typedef struct {
    uint64_t utc,mono,original,offset;
    uint32_t section,wire,cap;
    uint16_t capture,iface;
    IOrigin origin;
} IIdentity;
typedef struct {
    uint64_t started,finished,cancelled,rejected,begin_errors,account_errors;
    uint64_t source_attempts,source_accounted,source_failed,last_sequence;
    uint64_t headers,wire,captured,fetched,skipped;
} IStats;
typedef struct {HTicket ticket; IIdentity id; bool pending;} IPending;
typedef struct {Ndr5h authority; IPending pending[ndr5_W]; IStats stats[ndr5_W];} Ndr5i;
static inline bool i_add_ok(uint64_t a,uint64_t b){return UINT64_MAX-a>=b;}
static inline ndr5_Status i_init(Ndr5i *g,unsigned buckets,unsigned journal){if(!g)return ndr5_INVALID;memset(g,0,sizeof *g);return h_init(&g->authority,buckets,journal);}
static inline bool i_register(Ndr5i *g,unsigned w){return g&&h_register(&g->authority,w);}
static inline bool i_worker(Ndr5i *g,unsigned w){return g&&ndr5_registered(&g->authority.p,w);}
static inline ndr5_Status i_unregister(Ndr5i *g,unsigned w){if(!i_worker(g,w)||g->pending[w].pending)return ndr5_STALE;return h_unregister(&g->authority,w);}
static inline bool i_id(IIdentity *id,const PacketRecord *p,unsigned w,IOrigin origin,uint64_t offset){
    if(!id||!p||w>=ndr5_W||p->source_capture!=w||!p->receive_realtime_ns||!p->receive_monotonic_ns||!p->wire_bytes||p->captured_bytes>p->wire_bytes||p->vlan_status!=HFX_VLAN_OK)return false;
    if(origin==I_PCAP){if(p->source_section||p->source_interface||offset<40)return false;}
    else if(origin==I_PCAPNG){if(!p->source_section||!offset)return false;}
    else if(origin==I_LIVE){if(p->source_section||p->source_interface||offset||p->original_capture_ns)return false;}
    else return false;
    *id=(IIdentity){p->receive_realtime_ns,p->receive_monotonic_ns,p->original_capture_ns,offset,p->source_section,p->wire_bytes,p->captured_bytes,p->source_capture,p->source_interface,origin};return true;
}
static inline bool i_same(const IIdentity *a,const IIdentity *b){return a->utc==b->utc&&a->mono==b->mono&&a->original==b->original&&a->offset==b->offset&&a->section==b->section&&a->wire==b->wire&&a->cap==b->cap&&a->capture==b->capture&&a->iface==b->iface&&a->origin==b->origin;}
/* Caller fills prefix metadata from the capture envelope before this call.
 * A failure always leaves full-read selected. Keep the error visible in the
 * run completion gate; never silently retry with an invented identity. */
static inline ndr5_Status i_begin(Ndr5i *g,unsigned w,const PacketRecord *p,IOrigin origin,uint64_t offset,uint64_t ns,uint64_t gap,bool *header){
    if(!header)return ndr5_INVALID;
    *header=false;if(!i_worker(g,w)||g->pending[w].pending)return ndr5_STALE;
    IStats *z=&g->stats[w];IIdentity id;HTicket t;
    if(z->started==UINT64_MAX||z->begin_errors==UINT64_MAX)return ndr5_EXHAUSTED;
    if(!i_id(&id,p,w,origin,offset)){z->begin_errors++;return ndr5_INVALID;}
    ndr5_Status rc=h_begin(&g->authority,w,p,ns,gap,&t);
    if(rc!=ndr5_OK){z->begin_errors++;return rc;}
    z->started++;g->pending[w]=(IPending){t,id,true};*header=t.bound;return ndr5_OK;
}
static inline ndr5_Status i_cancel(Ndr5i *g,unsigned w){
    if(!i_worker(g,w)||!g->pending[w].pending)return ndr5_MISSING;
    IStats *z=&g->stats[w];if(z->cancelled==UINT64_MAX)return ndr5_EXHAUSTED;
    ndr5_Status rc=h_cancel(&g->authority,w,g->pending[w].ticket);
    if(rc==ndr5_OK){z->cancelled++;g->pending[w].pending=false;}return rc;
}
/* Source accounting is separate from atomic incident accounting. Target
 * generation is rechecked under a pin. Never reassign a stale source.
 * Failure is reported explicitly rather than retrying the incident account. */
static inline ndr5_Status i_source(Ndr5i *g,unsigned w,const HTicket *ticket,const PacketRecord *p,uint64_t ns){
    Ndr5h *h=&g->authority;ndr5_Token t,s;
    ndr5_Status rc=h_pin(h,w,ticket->key,0,false,&t);
    if(rc!=ndr5_OK)return rc;
    if(t.r.slot!=ticket->ref.slot||t.r.generation!=ticket->ref.generation)rc=ndr5_STALE;
    else{
        rc=ndr5_packet_source(&h->p,w,t,p,ns,&s);
        if(rc==ndr5_OK){rc=ndr5_source_add(&h->p,w,t,s,ns,p->wire_bytes);ndr5_Status end=ndr5_source_release(&h->p,w,s);if(end!=ndr5_OK)rc=end;}
    }
    ndr5_Status end=h_unpin(h,w,t);return end==ndr5_OK?rc:end;
}
/* The actual packet receives its engine sequence only at ingest. Check it
 * strictly increases per worker and compare the pre-read capture envelope.
 * frame_offset may be a payload-pool token by ingest: caller supplies the
 * original capture byte offset separately. A mismatch consumes via cancel. */
static inline ndr5_Status i_finish(Ndr5i *g,unsigned w,const PacketRecord *p,IOrigin origin,uint64_t offset,uint64_t ns){
    if(!i_worker(g,w)||!g->pending[w].pending)return ndr5_STALE;
    IStats *z=&g->stats[w];IPending *q=&g->pending[w];IIdentity id;
    if(z->rejected==UINT64_MAX||z->account_errors==UINT64_MAX||z->finished==UINT64_MAX||z->source_attempts==UINT64_MAX||z->source_accounted==UINT64_MAX||z->source_failed==UINT64_MAX)return ndr5_EXHAUSTED;
    if(!i_id(&id,p,w,origin,offset)||!i_same(&q->id,&id)||!p->sequence||p->sequence<=z->last_sequence||p->header_only>1||p->prefix_bytes>p->captured_bytes||p->actual_read_bytes>p->captured_bytes||p->prefix_bytes>p->actual_read_bytes||(p->header_only&&!q->ticket.bound)){
        ndr5_Status rc=i_cancel(g,w);if(rc!=ndr5_OK)return rc;z->rejected++;return ndr5_INVALID;
    }
    uint64_t skipped=(uint64_t)p->captured_bytes-p->actual_read_bytes;
    if(!i_add_ok(z->headers,p->header_only)||!i_add_ok(z->wire,p->wire_bytes)||!i_add_ok(z->captured,p->captured_bytes)||!i_add_ok(z->fetched,p->actual_read_bytes)||!i_add_ok(z->skipped,skipped))return ndr5_EXHAUSTED;
    HTicket t=q->ticket;
    ndr5_Status rc=h_finish(&g->authority,w,t,p,ns,p->header_only!=0,p->wire_bytes,p->captured_bytes,p->actual_read_bytes);
    if(g->authority.ticket[w].pending){ndr5_Status end=i_cancel(g,w);if(end!=ndr5_OK)return end;z->rejected++;return rc;}
    q->pending=false;z->finished++;z->last_sequence=p->sequence;z->headers+=p->header_only;z->wire+=p->wire_bytes;z->captured+=p->captured_bytes;z->fetched+=p->actual_read_bytes;z->skipped+=skipped;
    if(rc!=ndr5_OK){z->account_errors++;return rc;}
    if(t.bound){z->source_attempts++;rc=i_source(g,w,&t,p,ns);if(rc==ndr5_OK)z->source_accounted++;else z->source_failed++;}
    return rc;
}
typedef struct {uint64_t started,finished,cancelled,rejected,begin_errors,account_errors,journal_full,source_attempts,source_accounted,source_failed,headers,wire,captured,fetched,skipped;unsigned committed,abandoned,active,stranded,allocated;bool complete;} ISummary;
/* Cold-path only after all workers join/unregister. A pending closed record
 * can be helped; active incidents remain active-at-EOF, not quiet recovery.
 * Nothing is claimed durable; active snapshots still reside in target arena. */
static inline ndr5_Status i_summary(Ndr5i *g,ISummary *out){
    if(!g||!out)return ndr5_INVALID;
    ISummary s={0};Ndr5h *h=&g->authority;
    for(unsigned w=0;w<ndr5_W;w++){if(ndr5_registered(&h->p,w)||g->pending[w].pending||h->ticket[w].pending)return ndr5_STALE;
        IStats *z=&g->stats[w];
#define I_SUM(field) do{if(!i_add_ok(s.field,z->field))return ndr5_EXHAUSTED;s.field+=z->field;}while(0)
        I_SUM(started);I_SUM(finished);I_SUM(cancelled);I_SUM(rejected);I_SUM(begin_errors);I_SUM(account_errors);I_SUM(source_attempts);I_SUM(source_accounted);I_SUM(source_failed);I_SUM(headers);I_SUM(wire);I_SUM(captured);I_SUM(fetched);I_SUM(skipped);
        if(!i_add_ok(s.journal_full,h->stats[w].journal_full))return ndr5_EXHAUSTED;
        s.journal_full+=h->stats[w].journal_full;
#undef I_SUM
    }
    unsigned cursor=atomic_load(&h->cursor);if(cursor>h->capacity)return ndr5_INVALID;
    uint8_t *seen=calloc((size_t)cursor+1,1);if(!seen)return ndr5_NOMEM;
    ndr5_Pool *p=&h->p.target;uint64_t b[ndr5_WAYS*ndr5_SW];HState state;bool good=true;
    for(unsigned r=0;r<p->structural.roots;r++){ndr5_read_state(&p->structural,r,b);for(unsigned j=0;j<ndr5_WAYS;j++){uint64_t *key=b+j*ndr5_SW;if(!key[ndr5_SG])continue;unsigned slot=r*ndr5_WAYS+j;if(key[ndr5_SP])good=false;
        for(unsigned v=0;v<3;v++){ndr5_read_state(&p->hot,slot*3+v,state.v);if(state.v[H_GEN]!=key[ndr5_SG]||!state.v[H_EPOCH])continue;
            uint64_t id=state.v[H_JOURNAL];if(!id||id>cursor||seen[id]){good=false;continue;}seen[id]=1;
            if(state.v[H_ACTIVE]){if(atomic_load(&h_journal(h)[id-1].status)!=H_RESERVED)good=false;else s.active++;}
            else if(!h_archive(h,key,slot,v,&state))good=false;
        }
    }}
    for(unsigned j=0;j<cursor;j++){unsigned status=atomic_load(&h_journal(h)[j].status);if(status==H_COMMITTED)s.committed++;else if(status==H_ABANDONED)s.abandoned++;else if(status==H_RESERVED&&!seen[j+1])s.stranded++;else if(status!=H_RESERVED)good=false;}
    free(seen);s.allocated=cursor;
    s.complete=good&&s.allocated==s.committed+s.abandoned+s.active+s.stranded&&s.started>=s.finished&&s.started-s.finished==s.cancelled&&s.source_attempts>=s.source_accounted&&s.source_attempts-s.source_accounted==s.source_failed&&s.captured>=s.fetched&&s.captured-s.fetched==s.skipped&&!s.stranded&&!s.begin_errors&&!s.account_errors&&!s.source_failed&&!s.rejected&&!s.cancelled&&!s.journal_full;
    *out=s;return ndr5_OK;
}
static inline ndr5_Status i_end(Ndr5i *g){if(!g)return ndr5_INVALID;for(unsigned w=0;w<ndr5_W;w++)if(g->pending[w].pending)return ndr5_STALE;return h_end(&g->authority);}
#endif
