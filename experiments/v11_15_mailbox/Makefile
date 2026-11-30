CC ?= cc
CFLAGS=-std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread
SRC=src/ndr_live_pools.c
HDR=src/ndr_scope_monitor.h src/ndr_service_history.h src/ndr_attack_index.h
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
test: test_mailbox test_proof all ubsan build/timewheel_unit build/timewheel_unit_ubsan build/history_unit build/history_unit_ubsan build/attack_index_unit build/attack_index_unit_ubsan build/target_recycle_unit build/target_recycle_unit_ubsan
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
