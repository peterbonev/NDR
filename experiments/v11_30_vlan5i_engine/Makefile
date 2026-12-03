CC ?= cc
CFLAGS=-std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread
SRC=src/ndr_live_pools.c
HDR=src/ndr_dns_meta.h src/ndr_udp_checksum.h src/ndr_udp_fragment.h src/ndr_flow_pool.h src/ndr_scope_monitor.h src/ndr_service_history.h src/ndr_attack_index.h src/ndr_tcp_http.h src/ndr_ip_frag.h src/ndr_frame_pool.h src/ndr_pcapng_stream.h src/ndr_tls_meta.h
all: build/ndr_live_pools
build/ndr_live_pools: $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) $(SRC) -lm -o $@
ubsan: build/ndr_live_pools_ubsan
build/ndr_live_pools_ubsan: $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all $(SRC) -lm -o $@
build/timewheel_unit: tests/timewheel_unit.c $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) tests/timewheel_unit.c -lm -o $@
build/timewheel_unit_ubsan: tests/timewheel_unit.c $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all tests/timewheel_unit.c -lm -o $@
build/history_unit: tests/history_unit.c $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) tests/history_unit.c -lm -o $@
build/history_unit_ubsan: tests/history_unit.c $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all tests/history_unit.c -lm -o $@
test: integration_build test_frame_pool test_pressure test_retirement pcapng_converter test_ipc test_root test_claim test_mailbox test_proof all ubsan build/timewheel_unit build/timewheel_unit_ubsan build/history_unit build/history_unit_ubsan build/attack_index_unit build/attack_index_unit_ubsan build/target_recycle_unit build/target_recycle_unit_ubsan
	./build/attack_index_unit
	./build/attack_index_unit_ubsan
	./build/target_recycle_unit
	./build/target_recycle_unit_ubsan
	python3 -m unittest discover -s tests -v
clean:
	rm -rf build
.PHONY: all clean ubsan test
build/attack_index_unit: tests/attack_index_unit.c $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) tests/attack_index_unit.c -lm -o $@
build/attack_index_unit_ubsan: tests/attack_index_unit.c $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all tests/attack_index_unit.c -lm -o $@

build/target_recycle_unit: tests/target_recycle_unit.c $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) tests/target_recycle_unit.c -lm -o $@
build/target_recycle_unit_ubsan: tests/target_recycle_unit.c $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all tests/target_recycle_unit.c -lm -o $@
.PHONY: test_v1112
test_v1112: build/target_recycle_unit build/target_recycle_unit_ubsan
	./build/target_recycle_unit
	./build/target_recycle_unit_ubsan

# Detached cold/admin path (OpenSSL linked ONLY into proof test binary).
build/proof_bridge_unit: tests/proof_bridge_unit.c $(SRC) $(HDR) src/ndr_proof_bridge.h
	mkdir -p build
	$(CC) $(CFLAGS) tests/proof_bridge_unit.c -lm -lcrypto -o $@
build/proof_bridge_unit_ubsan: tests/proof_bridge_unit.c $(SRC) $(HDR) src/ndr_proof_bridge.h
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all tests/proof_bridge_unit.c -lm -lcrypto -o $@
test_proof: build/proof_bridge_unit build/proof_bridge_unit_ubsan
	./build/proof_bridge_unit
	./build/proof_bridge_unit_ubsan
.PHONY: test_proof

# V11.15 cold/admin components. No OpenSSL dependency in the hot packet binary.
build/control_mailbox_unit: tests/control_mailbox_unit.c $(SRC) $(HDR) src/ndr_proof_bridge.h src/ndr_control_mailbox.h
	mkdir -p build
	$(CC) $(CFLAGS) -DHFX_TEST_FAULTS tests/control_mailbox_unit.c -lm -lcrypto -o $@
build/control_mailbox_unit_ubsan: tests/control_mailbox_unit.c $(SRC) $(HDR) src/ndr_proof_bridge.h src/ndr_control_mailbox.h
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -DHFX_TEST_FAULTS -fsanitize=undefined -fno-sanitize-recover=all tests/control_mailbox_unit.c -lm -lcrypto -o $@
test_mailbox: build/control_mailbox_unit build/control_mailbox_unit_ubsan
	./build/control_mailbox_unit
	./build/control_mailbox_unit_ubsan
.PHONY: test_mailbox

# V11.16 cold-path authenticated AF_UNIX IPC and root export tests.
build/control_ipc_unit: tests/control_ipc_unit.c src/ndr_control_ipc.h src/ndr_control_mailbox.h $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) tests/control_ipc_unit.c -lm -lcrypto -o $@
build/control_ipc_unit_ubsan: tests/control_ipc_unit.c src/ndr_control_ipc.h src/ndr_control_mailbox.h $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all tests/control_ipc_unit.c -lm -lcrypto -o $@
.PHONY: test_ipc
test_ipc: build/control_ipc_unit build/control_ipc_unit_ubsan
	./build/control_ipc_unit
	./build/control_ipc_unit_ubsan

build/root_export_unit: tests/root_export_unit.c src/ndr_root_export.h src/ndr_control_mailbox.h $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) -DHFX_TEST_FAULTS tests/root_export_unit.c -lm -lcrypto -o $@
build/root_export_unit_ubsan: tests/root_export_unit.c src/ndr_root_export.h src/ndr_control_mailbox.h $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -DHFX_TEST_FAULTS -fsanitize=undefined -fno-sanitize-recover=all tests/root_export_unit.c -lm -lcrypto -o $@
.PHONY: test_root
test_root: build/root_export_unit build/root_export_unit_ubsan
	./build/root_export_unit
	./build/root_export_unit_ubsan

# Opt-in integrated runtime: the cold worker alone touches OpenSSL and files.
build/ndr_live_pools_control: $(SRC) $(HDR) src/ndr_control_runtime.h src/ndr_control_ipc.h src/ndr_root_export.h
	mkdir -p build
	$(CC) $(CFLAGS) -DHFX_CONTROL_ENABLED $(SRC) -lm -lcrypto -o $@
.PHONY: integration_build
integration_build: build/ndr_live_pools_control

build/runtime_claim_unit: tests/runtime_claim_unit.c src/ndr_runtime_claim.h $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) tests/runtime_claim_unit.c -lm -lcrypto -o $@
build/runtime_claim_unit_ubsan: tests/runtime_claim_unit.c src/ndr_runtime_claim.h $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all tests/runtime_claim_unit.c -lm -lcrypto -o $@
.PHONY: test_claim
test_claim: build/runtime_claim_unit build/runtime_claim_unit_ubsan
	./build/runtime_claim_unit
	./build/runtime_claim_unit_ubsan

.PHONY: integration_check
integration_check: all ubsan integration_build
	python3 tools/full_integration_check.py --require-corpus

# V11.17: read-only sorted session/TCP/HTTP regression; live NIC intentionally out of scope.
.PHONY: test_l7 l7_corpus
test_l7: all ubsan test_frame_pool
	python3 -m unittest discover -s tests -p test_session_l7_v1117.py -v
l7_corpus: all
	python3 tools/run_real_l7.py --root /mnt/data --bin build/ndr_live_pools --output reports/v11_17_corpus.json

# V11.18 generation-safe live frame retention unit tests.
build/frame_pool_unit: tests/frame_pool_unit.c src/ndr_frame_pool.h src/ndr_pcapng_stream.h
	mkdir -p build
	$(CC) $(CFLAGS) tests/frame_pool_unit.c -o $@
build/frame_pool_unit_ubsan: tests/frame_pool_unit.c src/ndr_frame_pool.h src/ndr_pcapng_stream.h
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all tests/frame_pool_unit.c -o $@
.PHONY: test_frame_pool
test_frame_pool: build/frame_pool_unit build/frame_pool_unit_ubsan
	./build/frame_pool_unit
	./build/frame_pool_unit_ubsan

# V11.19: bounded bitmap claims, ABA-safe generation/refcount lease and pressure/recovery.
build/frame_pool_pressure_unit: tests/frame_pool_pressure_unit.c src/ndr_frame_pool.h src/ndr_pcapng_stream.h
	mkdir -p build
	$(CC) $(CFLAGS) tests/frame_pool_pressure_unit.c -o $@
build/frame_pool_pressure_unit_ubsan: tests/frame_pool_pressure_unit.c src/ndr_frame_pool.h src/ndr_pcapng_stream.h
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all tests/frame_pool_pressure_unit.c -o $@
.PHONY: test_pressure
test_pressure: build/frame_pool_pressure_unit build/frame_pool_pressure_unit_ubsan
	./build/frame_pool_pressure_unit
	./build/frame_pool_pressure_unit_ubsan

# Offline, strict capture-format conversion only; never used on the live NIC.
build/ndr_pcapng_convert: tools/ndr_pcapng_convert.c
	mkdir -p build
	$(CC) $(CFLAGS) tools/ndr_pcapng_convert.c -o $@
.PHONY: pcapng_converter
pcapng_converter: build/ndr_pcapng_convert

# V11.19: both sorted analyzer tracks rendezvous on one acq_rel RMW.
build/slot_completion_unit: tests/slot_completion_unit.c $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) tests/slot_completion_unit.c -lm -o $@
build/slot_completion_unit_ubsan: tests/slot_completion_unit.c $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all tests/slot_completion_unit.c -lm -o $@
.PHONY: test_retirement
test_retirement: build/slot_completion_unit build/slot_completion_unit_ubsan
	./build/slot_completion_unit
	./build/slot_completion_unit_ubsan

# V11.20 cold, synchronous HyperROOT NDR evidence root backend.
build/hr_ndr_absorb: integrations/hyperroot/hr_ndr_absorb.c integrations/hyperroot/hr_ndr_evidence.h
	mkdir -p build
	$(CC) $(CFLAGS) $< -lcrypto -o $@
build/hr_ndr_absorb_ubsan: integrations/hyperroot/hr_ndr_absorb.c integrations/hyperroot/hr_ndr_evidence.h
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all $< -lcrypto -o $@
.PHONY: hr_ndr_bridge
hr_ndr_bridge: build/hr_ndr_absorb build/hr_ndr_absorb_ubsan

# Compile the same code as a linkable HyperROOT component without main.
build/hr_ndr_evidence.o: integrations/hyperroot/hr_ndr_absorb.c integrations/hyperroot/hr_ndr_evidence.h
	mkdir -p build
	$(CC) $(CFLAGS) -DHR_NDR_LIB_ONLY -c $< -o $@
.PHONY: hr_ndr_library
hr_ndr_library: build/hr_ndr_evidence.o

build/libhr_ndr_evidence.so: integrations/hyperroot/hr_ndr_absorb.c integrations/hyperroot/hr_ndr_evidence.h
	mkdir -p build
	$(CC) $(CFLAGS) -DHR_NDR_LIB_ONLY -fPIC -shared $< -lcrypto -o $@
.PHONY: hr_ndr_api
hr_ndr_api: build/libhr_ndr_evidence.so

# Make plain `make test` reproducible from clean sources with new tests.
test: hr_ndr_bridge hr_ndr_api

# V11.22: strict sorted-stream TLS metadata and hostile-record native fuzz gate.
build/tls_metadata_unit: tests/tls_metadata_unit.c src/ndr_tls_meta.h
	mkdir -p build
	$(CC) $(CFLAGS) tests/tls_metadata_unit.c -o $@
build/tls_metadata_unit_ubsan: tests/tls_metadata_unit.c src/ndr_tls_meta.h
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all tests/tls_metadata_unit.c -o $@
.PHONY: test_tls
# TLS test also uses PCAP-file/memory Python parity fixtures.
test_tls: all ubsan build/tls_metadata_unit build/tls_metadata_unit_ubsan
	./build/tls_metadata_unit
	./build/tls_metadata_unit_ubsan
	python3 -m unittest discover -s tests -p test_tls_metadata_v1122.py -v
test: test_tls

# V11.23: deterministic first-Hello boundary across all TCP chunk layouts.
.PHONY: test_tls_chunks
test_tls_chunks: build/tls_chunk_regression build/tls_chunk_regression_ubsan
	./build/tls_chunk_regression
	./build/tls_chunk_regression_ubsan
build/tls_chunk_regression: tests/tls_chunk_regression.c src/ndr_tls_meta.h
	mkdir -p build
	$(CC) $(CFLAGS) -Isrc $< -o $@
build/tls_chunk_regression_ubsan: tests/tls_chunk_regression.c src/ndr_tls_meta.h
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all -Isrc $< -o $@
test: test_tls_chunks

.PHONY: test_flow_pool
test_flow_pool: build/flow_pool_unit build/flow_pool_unit_ubsan
	./build/flow_pool_unit
	./build/flow_pool_unit_ubsan
build/flow_pool_unit: tests/flow_pool_unit.c src/ndr_flow_pool.h
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@
build/flow_pool_unit_ubsan: tests/flow_pool_unit.c src/ndr_flow_pool.h
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all $< -o $@
test: test_flow_pool

.PHONY: test_udp_fragment
test_udp_fragment: build/udp_fragment_unit build/udp_fragment_unit_ubsan
	./build/udp_fragment_unit
	./build/udp_fragment_unit_ubsan
build/udp_fragment_unit: tests/udp_fragment_unit.c src/ndr_udp_fragment.h
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@
build/udp_fragment_unit_ubsan: tests/udp_fragment_unit.c src/ndr_udp_fragment.h
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all $< -o $@
test: test_udp_fragment

.PHONY: test_udp_checksum
test_udp_checksum: build/udp_checksum_unit build/udp_checksum_unit_ubsan
	./build/udp_checksum_unit
	./build/udp_checksum_unit_ubsan
build/udp_checksum_unit: tests/udp_checksum_unit.c src/ndr_udp_checksum.h src/ndr_udp_fragment.h
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@
build/udp_checksum_unit_ubsan: tests/udp_checksum_unit.c src/ndr_udp_checksum.h src/ndr_udp_fragment.h
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all $< -o $@
test: test_udp_checksum

.PHONY: test_dns_meta
test_dns_meta: build/dns_meta_unit build/dns_meta_unit_ubsan
	./build/dns_meta_unit
	./build/dns_meta_unit_ubsan
build/dns_meta_unit: tests/dns_meta_unit.c src/ndr_dns_meta.h
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@
build/dns_meta_unit_ubsan: tests/dns_meta_unit.c src/ndr_dns_meta.h
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all $< -o $@
test: test_dns_meta
