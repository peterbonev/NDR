# Canonical layout baseline qualification

Source: pinned IOC reference candidate b9ea49f0390917e86bb780bbeb1411a428e7ed2b, previously qualified at U.3/U.4. Runtime C/header blobs, three C regression sources, and the ten-frame synthetic PCAP match their recovered Git blob identities. The Makefile and Python regression driver were built and tested locally before promotion.

Final regression driver executed successfully against four locally built configurations: GCC 14.2 -O2; Clang 17 -O2; Clang ASan+UBSan (-fno-sanitize-recover=all); GCC ThreadSanitizer (-no-pie). Strict C11 warnings as errors. Each run: 1170 transaction assertions, 103 commits, 25 aborts, eight readers, 824 generation observations, 16 batch widths and 160 fixture comparisons, exact exit-code refusal of absent generation and truncated input, input immutability. Aggregate final driver runs: 4680 transaction checks, 412 commits, 100 aborts, 3296 generation observations, 2,813,792 successful concurrent packet-metadata evaluations, 640 fixture comparisons, eight negative cases. No reported sanitizer errors. Scheduling-dependent stress counts are not throughput measurements.

Reproduce from repository root:
```sh
make BUILD=build-gcc CC=gcc test
make BUILD=build-clang CC=clang test
make BUILD=build-asan CC=clang CFLAGS='-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer' test
make BUILD=build-tsan CC=gcc CFLAGS='-O1 -g -fsanitize=thread -no-pie' test
```

Full native executable remains HOLD: direct Git clone failed DNS in the execution environment. The stable baseline is deliberately a component, not a full production deployment. P0/P1 HOLD; P2 DENIED. Native engine and all U.5–U.12 candidates remain on dev. No claim of independent real-world detection accuracy or live throughput.
