# V11.30-VLAN.5p — canonical immutable wire prefixes

Baseline: 977ddc7d088f88682d7fdf1c79c093305f212194.
Standalone candidate, no engine cutover. Fifteen byte-array layouts, compile-time size/alignment and selected offsets, checked const byte views, network byte-order reads. Do not cast capture storage to a struct, mutate bytes or outlive the capture lease. Access macros require the full validated prefix; use correct field width. Variable-length options, extensions and L7 framing remain protocol-specific. Existing VLAN identity, auxiliary provenance and maximum depth are not changed.

Local GCC and Clang optimized strict C11 and ASan/UBSan builds: 7360 assertions each (29440 executions of assertions). Synthetic component tests only. No live NIC, no GitHub Actions. No throughput claim. Guarded L2 migration script prepared, not yet exercised against exact engine or replay. It requires the 5k engine header and writes a new file, never overwriting the engine.

Run locally: cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic test.c -o wiretest && ./wiretest.
Remaining: differential replay of candidate L2; migrate L3/L4 and downstream parsers; verify bounds, protocol-specific length rules and capture lifetime; full engine replay, forensic evidence parity, throughput. Prior 5o admission and alarm gates remain open.
