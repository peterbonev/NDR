# Standalone offline index regression. Included from the repository Makefile.
INDEX_HEADERS = $(wildcard include/index/*.h)
.PHONY: test-index
test-index: $(BUILD)/test-hybrid-merge $(BUILD)/test-external-index
	$(BUILD)/test-hybrid-merge
	$(BUILD)/test-external-index tests/fixtures/mixed.pcap 1
	$(BUILD)/test-external-index tests/fixtures/mixed.pcap 4
$(BUILD)/test-hybrid-merge: tests/test_hybrid_merge.c $(INDEX_HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) -Iinclude/index $(CFLAGS) $(STRICT) -UNDEBUG $< $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/test-external-index: tests/index_test.c $(INDEX_HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) -Iinclude/index $(CFLAGS) $(STRICT) -UNDEBUG $< $(LDFLAGS) $(LDLIBS) -o $@
test-index: test-stream-frontier
.PHONY: test-stream-frontier
test-stream-frontier: $(BUILD)/test-stream-frontier
	$(BUILD)/test-stream-frontier
$(BUILD)/test-stream-frontier: tests/test_stream_frontier.c $(INDEX_HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) -Iinclude/index $(CFLAGS) $(STRICT) -UNDEBUG $< $(LDFLAGS) $(LDLIBS) -o $@
test-index: test-rank-admission
.PHONY: test-rank-admission
test-rank-admission: $(BUILD)/test-rank-admission
	$(BUILD)/test-rank-admission
$(BUILD)/test-rank-admission: tests/test_rank_admission.c $(INDEX_HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) -Iinclude/index $(CFLAGS) $(STRICT) -UNDEBUG $< $(LDFLAGS) $(LDLIBS) -o $@
