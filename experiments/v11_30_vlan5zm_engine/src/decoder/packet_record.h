typedef struct {
    uint64_t receive_realtime_ns; /* local machine UTC at receipt */
    uint64_t receive_monotonic_ns;/* local monotonic for ordering & delays */
    uint64_t original_capture_ns; /* PCAP-sourced, not used as live ID */
    uint64_t event_order_ns; /* live receive monotonic OR offline original capture */
    uint64_t sequence;            /* collision breaker across identical tuples/timestamps */
    uint16_t source_capture;
    uint16_t source_interface; /* original PCAPNG interface ID; 0 for classic PCAP/live */
    uint32_t source_section; /* 1-based PCAPNG section, 0 for classic PCAP/live */
    uint8_t ip_version,protocol;
    HfxVlanStack vlan;
    HfxVlanDomain vlan_domain;
    HfxVlanStatus vlan_status;
    uint8_t src[16],dst[16];
    uint16_t sport,dport;
    uint8_t have_ports,tcp_flags,fragment;
    uint32_t wire_bytes,captured_bytes,prefix_bytes;
    uint64_t frame_offset; /* immutable offline capture file byte offset */
    uint32_t frame_caplen;
    uint16_t frame_dlt;
    uint8_t frame_ref_valid, frame_mem_ref;
    uint8_t shard,header_only;
    uint32_t actual_read_bytes;
    uint8_t directory_bucket; /* 0..63 or TIME_BUCKETS for fallback */
    uint64_t directory_epoch; /* local monotonic second */
} PacketRecord;
