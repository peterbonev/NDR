CC ?= cc
CFLAGS=-std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread
SRC=src/ndr_live_pools.c
HDR=src/ndr_scope_monitor.h
all: build/ndr_live_pools
build/ndr_live_pools: $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) $(SRC) -o $@
ubsan: build/ndr_live_pools_ubsan
build/ndr_live_pools_ubsan: $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all $(SRC) -o $@
build/timewheel_unit: tests/timewheel_unit.c $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) tests/timewheel_unit.c -o $@
build/timewheel_unit_ubsan: tests/timewheel_unit.c $(SRC) $(HDR)
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all tests/timewheel_unit.c -o $@
test: all ubsan build/timewheel_unit build/timewheel_unit_ubsan
	python3 -m unittest discover -s tests -v
clean:
	rm -rf build
.PHONY: all clean ubsan test
