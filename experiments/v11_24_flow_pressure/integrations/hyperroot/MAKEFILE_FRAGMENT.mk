# HF-X NDR evidence roots: separate cold-path library + CLI. Only this optional
# component links OpenSSL. No changes to the main HyperROOT engine or KV path.
HR_NDR_OBJ := $(BUILD)/obj/src/foundation/hr_ndr_evidence.o
$(HR_NDR_OBJ): src/foundation/hr_ndr_evidence.c include/hr_ndr_evidence.h
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DHR_NDR_LIB_ONLY -c -o $@ $<

$(BUILD)/libhyperroot_ndr.a: $(HR_NDR_OBJ)
	$(AR) rcs $@ $^

$(BUILD)/hr_ndr_absorb: tools/hr_ndr_absorb.c $(BUILD)/libhyperroot_ndr.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< $(BUILD)/libhyperroot_ndr.a -lcrypto

$(BUILD)/hr_ndr_absorb_ubsan: tools/hr_ndr_absorb.c src/foundation/hr_ndr_evidence.c include/hr_ndr_evidence.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all \
	    -DHR_NDR_LIB_ONLY -o $@ tools/hr_ndr_absorb.c src/foundation/hr_ndr_evidence.c -lcrypto

$(BUILD)/libhr_ndr_evidence.so: src/foundation/hr_ndr_evidence.c include/hr_ndr_evidence.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -DHR_NDR_LIB_ONLY -fPIC -shared -o $@ $< -lcrypto

.PHONY: test-ndr-evidence
test-ndr-evidence: $(BUILD)/hr_ndr_absorb $(BUILD)/hr_ndr_absorb_ubsan $(BUILD)/libhr_ndr_evidence.so
	$(PYTHON) -m unittest discover -s tests/py -p 'test_hr_ndr_evidence.py' -v
