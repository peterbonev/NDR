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
test: all ubsan
	python3 -m unittest discover -s tests -v
clean:
	rm -rf build
.PHONY: all clean ubsan test
