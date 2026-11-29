CC ?= cc
CFLAGS=-std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread
all: build/ndr_live_pools
build/ndr_live_pools: src/ndr_live_pools.c
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@
ubsan:
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all src/ndr_live_pools.c -o build/ndr_live_pools_ubsan
clean:
	rm -rf build
.PHONY: all clean ubsan
