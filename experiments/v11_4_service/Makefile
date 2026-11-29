CC ?= cc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wpedantic -Werror
build/ndr_stage1_service: ndr_stage1_service.c
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@
.PHONY: clean test
test: build/ndr_stage1_service
	python3 -m unittest discover -s tests -v
clean:
	rm -rf build
