#ifndef NDR_IOC_H
#define NDR_IOC_H
#include "ioc_root.h"
/* Caller owns the decoded record and frame lease. No payload pointers retained.
 * utc_sec is Unix seconds, NOT the monotonic event ordering timestamp.
 * packet identity is scoped by capture, interface, section and sequence. */
typedef struct {uint64_t capture,sequence,frame_offset;uint32_t section,interface;} ni_ref;
typedef struct {ni_ref ref;uint64_t utc_sec;uint8_t ip_version,protocol,have_ports,fragment;uint8_t src[16],dst[16];uint16_t sport,dport;} ni_packet;
typedef enum {NI_SKIP=0,NI_MISS=1,NI_CANDIDATE=2,NI_HOLD=3} ni_status;
#define NI_MAX_PACKETS 16u
#define NI_PER_PACKET 4u
typedef struct {ni_status status;ni_ref ref;uint64_t generation;unsigned count,evaluated_mask;hr_batch_hit match[NI_PER_PACKET];} ni_result;
typedef struct {hr_store *store;int reader;} ni_worker;
/* Init with zeroed storage; one worker thread owns it until close. */
int ni_open(ni_worker *w,hr_store *s);
void ni_close(ni_worker *w);
/* Metadata has been validated by upstream decoder; ports are host-order.
 * Match slots: source IP, destination IP, source endpoint, destination endpoint.
 * All packets in this bounded batch use one immutable intelligence generation.
 * On pin failure returns 0, eligible outputs HOLD (not MISS). */
int ni_packets(ni_worker *w,const ni_packet *p,ni_result *r,unsigned n);
/* Wire DNS name from validated native DNS parser, label lengths plus root zero.
 * Forensic packet-list reference is supplied by reconstruction owner. Never
 * retain a caller pointer. L7 key is already canonical as for hr_add. */
int ni_dns_key(const uint8_t *wire,size_t len,uint8_t out[253],unsigned *n);
typedef struct {uint64_t capture,event_id,packet_list_offset;uint32_t packet_count;uint64_t utc_sec;unsigned type;const uint8_t *key;unsigned len;} ni_l7;
typedef struct {ni_status status;uint64_t capture,event_id,packet_list_offset;uint32_t packet_count;hr_hits hits;} ni_l7_result;
int ni_l7_batch(ni_worker *w,const ni_l7 *e,ni_l7_result *out,unsigned n);
/* Offline fixture decoder only. Returns 1 decoded IP, 0 unsupported, -1
 * malformed/truncated. No checksums or IPv6 extension processing here. */
int ni_ethernet(const uint8_t *frame,size_t n,ni_packet *out);
#endif
