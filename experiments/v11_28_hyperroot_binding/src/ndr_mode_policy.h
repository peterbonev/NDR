/* V11.30A: autonomous operational decisions, optional forensic preservation.
 * Pure C11 policy. Startup configuration is immutable once ingress begins.
 * No cryptography, I/O, allocation, locks, or packet-byte writes here.
 * ON is not a grant of legal authority. Actual capture/sink readiness is
 * checked before ingress; runtime epoch switching is a later subsystem.
 */
#ifndef NDR_MODE_POLICY_H
#define NDR_MODE_POLICY_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

typedef enum { HFX_MODE_OFF=0, HFX_MODE_ON=1 } HfxMode;
typedef struct { HfxMode mode; bool specified; } HfxModeConfig;
typedef enum {
    HFX_MODE_READY=0, HFX_MODE_BAD_CONFIG=1,
    HFX_MODE_AUTHORITY_DISABLED=2, HFX_MODE_FORENSIC_UNREADY=3
} HfxModeStart;
typedef enum {
    HFX_FINDING_NONE=0, HFX_FINDING_CANDIDATE=1, HFX_FINDING_RECOGNIZED=2
} HfxFinding;
typedef struct {
    HfxMode mode;
    HfxFinding finding;
    bool raise_alarm, header_analysis, allow_payload_skip;
    bool preserve_raw, forensic_seal_required;
} HfxModePlan;

/* Duplicate flags are rejected, even when equal: no ambiguous configuration. */
static inline bool hfx_mode_parse(HfxModeConfig *c,const char *value){
    if(!c||!value||c->specified)return false;
    HfxMode mode;
    if(!strcmp(value,"off"))mode=HFX_MODE_OFF;
    else if(!strcmp(value,"on"))mode=HFX_MODE_ON;
    else return false;
    c->mode=mode;c->specified=true;return true;
}
static inline bool hfx_mode_valid(HfxMode mode){return mode==HFX_MODE_OFF||mode==HFX_MODE_ON;}
/* readiness means full acquisition, immutable pool, durable evidence sink,
 * and sealing implementation are all wired and qualified. Never infer it
 * merely from a private key, control socket or successful signature. */
static inline HfxModeStart hfx_mode_start(const HfxModeConfig *c,bool legacy_authority_requested,
                                          bool forensic_ready){
    if(!c||!hfx_mode_valid(c->mode))return HFX_MODE_BAD_CONFIG;
    if(c->mode==HFX_MODE_OFF&&legacy_authority_requested)return HFX_MODE_AUTHORITY_DISABLED;
    if(c->mode==HFX_MODE_ON&&!forensic_ready)return HFX_MODE_FORENSIC_UNREADY;
    return HFX_MODE_READY;
}
/* rule_qualified is a local, independently benchmarked rule property, NOT
 * a reviewer permit. A candidate alarm remains a candidate; enabling or
 * disabling forensic preservation cannot change operational recognition. */
static inline HfxModePlan hfx_mode_plan(HfxMode mode,bool monitor_alarm,bool rule_qualified){
    HfxModePlan p={0};
    if(!hfx_mode_valid(mode))return p;
    p.mode=mode;p.raise_alarm=monitor_alarm;p.header_analysis=monitor_alarm;
    p.finding=monitor_alarm?(rule_qualified?HFX_FINDING_RECOGNIZED:HFX_FINDING_CANDIDATE):HFX_FINDING_NONE;
    p.allow_payload_skip=mode==HFX_MODE_OFF&&monitor_alarm;
    p.preserve_raw=mode==HFX_MODE_ON;p.forensic_seal_required=p.preserve_raw;
    return p;
}
/* Metadata is separate from original bytes. Consumers receive a const view,
 * not a mutable frame pointer. The eventual pool must enforce ownership and
 * reference lifetimes; a const pointer alone is NOT an immutability proof. */
typedef struct {
    const uint8_t *bytes;
    uint32_t captured_len,wire_len,available_len;
    uint64_t original_ns,receive_utc_ns,receive_mono_ns;
    uint32_t source_id,interface_id,section_id;
    bool original_timestamp_present,original_timestamp_required;
} HfxRawView;
enum {
    HFX_RAW_BAD_LENGTH=1u<<0, HFX_RAW_SOURCE_TRUNCATION=1u<<1,
    HFX_RAW_INCOMPLETE_READ=1u<<2, HFX_RAW_CLOCK_MISSING=1u<<3,
    HFX_RAW_SINK_MISSED=1u<<4, HFX_RAW_CAPTURE_LOSS=1u<<5,
    HFX_RAW_STORAGE_FAILURE=1u<<6
};
/* Returns separately reported integrity flags. These never suppress an NDR
 * alarm or change its finding. An expected normal-mode header skip is not
 * a forensic failure. All raw bytes still present must be retained in ON
 * even when a flag is set; never manufacture missing bytes. */
static inline unsigned hfx_mode_raw_flags(HfxModePlan p,const HfxRawView *v){
    if(!v)return HFX_RAW_BAD_LENGTH;
    unsigned f=0;
    if(!v->wire_len||v->captured_len>v->wire_len||v->available_len>v->captured_len||
       (v->available_len&&!v->bytes))f|=HFX_RAW_BAD_LENGTH;
    if(v->captured_len<v->wire_len)f|=HFX_RAW_SOURCE_TRUNCATION;
    if(v->available_len<v->captured_len&&!p.allow_payload_skip)f|=HFX_RAW_INCOMPLETE_READ;
    if(!v->receive_utc_ns||!v->receive_mono_ns||
       (v->original_timestamp_required&&!v->original_timestamp_present))f|=HFX_RAW_CLOCK_MISSING;
    return f;
}
/* Evaluated by the separate cold evidence path, not by packet workers.
 * Seal/commit status cannot authorize detection or automatic pattern promotion. */
static inline bool hfx_mode_evidence_complete(HfxModePlan p,unsigned flags,
                                               bool durable_commit,bool segment_sealed){
    return p.mode==HFX_MODE_ON&&p.preserve_raw&&p.forensic_seal_required&&
        flags==0&&durable_commit&&segment_sealed;
}
#endif
