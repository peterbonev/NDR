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
test-index: test-evidence-integrity
.PHONY: test-evidence-integrity
test-evidence-integrity: $(BUILD)/test-evidence-integrity
	$(BUILD)/test-evidence-integrity
$(BUILD)/test-evidence-integrity: tests/test_evidence_integrity.c include/index/ndr_evidence_integrity.h | $(BUILD)
	$(CC) $(CPPFLAGS) -Iinclude/index $(CFLAGS) $(STRICT) -UNDEBUG $< $(LDFLAGS) -lcrypto -o $@
test-index: test-evidence-manifest
.PHONY: test-evidence-manifest
test-evidence-manifest: $(BUILD)/test-evidence-manifest
	$(BUILD)/test-evidence-manifest
$(BUILD)/test-evidence-manifest: tests/test_evidence_manifest.c $(INDEX_HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) -Iinclude/index $(CFLAGS) $(STRICT) -UNDEBUG $< $(LDFLAGS) $(LDLIBS) -lcrypto -o $@
test-index: test-evidence-tx
.PHONY: test-evidence-tx
test-evidence-tx: $(BUILD)/test-evidence-tx
	$(BUILD)/test-evidence-tx
$(BUILD)/test-evidence-tx: tests/test_evidence_tx.c $(INDEX_HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) -Iinclude/index $(CFLAGS) $(STRICT) -UNDEBUG $< $(LDFLAGS) $(LDLIBS) -lcrypto -o $@
test-index: test-slab-verify
.PHONY: test-slab-verify
test-slab-verify: $(BUILD)/test-slab-verify
	$(BUILD)/test-slab-verify
$(BUILD)/test-slab-verify: tests/test_slab_verify.c src/engine/ndr_persistent_slab.c src/engine/ndr_persistent_slab.h src/engine/ndr_arena_ref.h src/engine/ndr_evidence_slab_verify.h $(INDEX_HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) -Iinclude/index -Isrc/engine $(CFLAGS) $(STRICT) -UNDEBUG $(LDFLAGS) src/engine/ndr_persistent_slab.c tests/test_slab_verify.c $(LDLIBS) -lcrypto -o $@
