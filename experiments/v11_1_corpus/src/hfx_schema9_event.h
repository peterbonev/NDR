#ifndef HFX_SCHEMA9_EVENT_H
#define HFX_SCHEMA9_EVENT_H
#include <stdint.h>
/* V11.1 planning ABI only. Not a complete C11 extractor or an on-disk ABI.
   Encode fields explicitly to disk; never fwrite this struct. No raw IPs,
   exact incident time, capture IDs, ground-truth labels or neural weights. */
#define HFX_SCHEMA9_FEATURE_VERSION 9u
#define HFX_STAGE1_WATERMARK10 10u
#define HFX_STAGE1_WATERMARK15 15u
#define HFX_STAGE1_HISTORY_SECONDS 600u
#define HFX_STAGE1_RING_SECONDS 616u /* 600 + 15 + rollover margin */
typedef struct {
    uint32_t version;
    uint32_t scope_local_id; /* ephemeral within one capture */
    uint32_t lookback_seconds; /* 1,5,10,60,600 */
    uint32_t watermark_seconds; /* 10,15 or 0 offline-only */
    uint64_t relative_time_seconds;
    uint64_t packets, bytes;
    uint64_t packets_in, packets_out, bytes_in, bytes_out;
    uint64_t syn, syn_ack, ack_only, rst, fin;
    uint64_t udp_in, udp_out;
    uint64_t udp_response_port_hint, udp_response_hint_bytes;
    uint64_t icmp, icmpv6, gre, esp, nonfirst_fragment;
    uint64_t peers_lower_bound, response_peers_lower_bound;
    uint64_t port_unknown_packets, truncated_packets;
    uint32_t observation_mask; /* bit assignments frozen in production spec */
    uint32_t saturation_mask;  /* bounded cardinality lower-bound flags */
} hfx_schema9_evidence_v11;
/* Ground truth is stored in a separate training-target artifact, NEVER in this
   evidence frame. Response-port hint is not proof of reflection. */
#endif
