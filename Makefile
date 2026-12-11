CC ?= cc
PYTHON ?= python3
BUILD ?= build
CPPFLAGS += -Iinclude
CFLAGS ?= -O2
STRICT = -std=c11 -Wall -Wextra -Werror -pedantic
LDLIBS += -pthread
CORE = src/ioc/ioc_root.c src/ioc/ndr_ioc.c
HEADERS = include/ioc_root.h include/ndr_ioc.h
.PHONY: all test clean
all: $(BUILD)/ndr-offline-screen
$(BUILD):
	mkdir -p $@
$(BUILD)/ndr-offline-screen: tools/ndr_offline_screen.c $(CORE) $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(STRICT) $(CORE) $< $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/test-%: tests/%.c $(CORE) $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(STRICT) -UNDEBUG $(CORE) $< $(LDFLAGS) $(LDLIBS) -o $@
test: all $(BUILD)/test-root_transactions $(BUILD)/test-concurrent $(BUILD)/test-fixture_journal
	$(PYTHON) tests/qualify.py $(BUILD)
clean:
	rm -rf -- $(BUILD)
include tests/index.mk
test: test-index
