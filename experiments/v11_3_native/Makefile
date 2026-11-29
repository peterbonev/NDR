# Local-only build. No CI or GitHub Actions.
CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror
all: build/ndr_stage1
build/ndr_stage1: src/ndr_stage1.c
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@
.PHONY: all test clean
test: build/ndr_stage1
	python3 tests/test_stage1.py
clean:
	rm -rf build
