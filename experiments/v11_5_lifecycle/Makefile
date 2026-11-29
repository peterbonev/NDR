CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -pedantic
BIN = build/ndr_stage1_lifecycle
all: $(BIN)
$(BIN): ndr_stage1_lifecycle.c
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@
test: $(BIN)
	python3 -m unittest discover -s tests -p 'test_*.py' -v
ubsan:
	$(CC) -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic -fsanitize=undefined -fno-sanitize-recover=all ndr_stage1_lifecycle.c -o build/ndr_stage1_lifecycle_ubsan
	cp build/ndr_stage1_lifecycle build/ndr_stage1_lifecycle_release_backup
	cp build/ndr_stage1_lifecycle_ubsan build/ndr_stage1_lifecycle
	python3 -m unittest discover -s tests -p 'test_*.py' -q
	mv build/ndr_stage1_lifecycle_release_backup build/ndr_stage1_lifecycle
.PHONY: all test ubsan
