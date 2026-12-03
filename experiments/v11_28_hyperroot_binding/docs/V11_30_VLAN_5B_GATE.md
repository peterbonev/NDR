# VLAN.5b — concurrent attack-scope gate

Status: HOLD / experimental scratch overlay only. Baseline 1f0ec8f902d58fb5a59950085ce4069beb534fad (VLAN.5 sequential component pass; engine HOLD).
Race gate commits 4ce36b40f1772c9987cd8a7860f6985375cd0ade and fd1a6c445a2f9fbe490e7dbb0ae1fa9db0ddbc13.
No production runtime replacement; no GitHub Actions, live capture or packet transmission.

## Actual execution in this turn
The full pinned tree could not be cloned in the local environment (DNS resolution failed); the repository connector returned the frozen headers and VLAN overlay for static review. The ProductOS connection only exposed the unrelated trading project. The new full-header gate was committed and its transformation anchors checked against connector source, but was not materialized, compiled or executed here.

An independent reduced C11 two-thread witness, NOT the production source, was compiled with -std=c11 -Wall -Wextra -Werror -pedantic -pthread and run in native -O2, UBSan, ASan/UBSan and TSan modes; all four exited 0 with expected witness outcomes. Baseline stale recycle evicted a refreshed identity; candidate post-claim recheck preserved it. Baseline competing recyclers published two copies; candidate post-claim scan published one. Baseline alarm state became inactive (epoch word 2) with active mask 1. Baseline stale recovery closed despite refresh before CAS; candidate recheck avoided that case but failed when refresh occurred after recheck. TSan did not report a data race on this reduced witness; it does not detect all atomic logical races. The tested host reports atomic_uint and atomic_uint_fast64_t lock-free.

Independent finite sequential-consistency abstraction (two preselected ways/two publishers):
- duplicate admission: baseline 6/6 schedules duplicate; candidate 0/20 duplicate, 8/20 both abort.
- pinned freshness: baseline 2/17 legal schedules stale publication; candidate 0/26.
- monitor freshness: baseline 2/4 stale closure; candidate 1/5 (refresh after recheck).
- split episode/mask: 2/6 schedules end in inconsistent state.
Counts describe the abstraction only, not probabilities, packet loss, or a full C11 weak-memory proof.

## Candidate and remaining blockers
The scratch candidate claims each slot with SC CAS, rechecks all other ways using SC loads, pins READY entries before key access, and aborts on BUSY or matching identity. It revalidates TTL and active state while exclusively owning a recyclable slot. Source observations remain scoped to (target slot, target generation). Candidate drops/aborts are accounted, not silently counted as successful admission. The monitor candidate rereads last_observed_ns after claiming FINISHING; this is only a partial mitigation.

A BUSY owner may prevent successful admission in its set; simultaneous candidates may both abort. Fail-fast bounded calls are not proof of lock-free successful progress. Do not mark the lock-free admission gate PASS or replace production files with this scratch overlay. The active_vectors mirror and episode_state are independently updated and can disagree. The monitor checks mode and freshness separately, and a delayed recovery callback can close a newly opened target episode. The next design must make alarm epoch and activity authoritative in one CAS transition and use epoch/generation-fenced recovery and observations; a full-width immutable descriptor or a proven lock-free representation must preserve timestamp semantics. Do not assume 128-bit atomics are lock-free. If exact incident accounting cannot be atomically coupled, expose rejected/stale observations explicitly. Candidate-only status is not proof of malicious identity.

## Full repository reproduction (not run here)
From experiments/v11_28_hyperroot_binding on a full local clone, run each in a new output directory:
    python3 tools/test_vlan_scope_races.py . /tmp/ndr-vlan5b-baseline --mode native
    python3 tools/test_vlan_scope_races.py . /tmp/ndr-vlan5b-candidate --candidate --mode native
    python3 tools/test_vlan_scope_races.py . /tmp/ndr-vlan5b-candidate-tsan --candidate --mode tsan
Repeat baseline/candidate for ubsan and asan. Nonzero is expected for known unresolved semantic defects; a timeout, build error, or unsupported sanitizer is not PASS. Hooks and pthread barriers are test-only. Never ship instrumented scratch headers. VLAN.3d, VLAN.4/4b 144 replay runs, full VLAN.5 multithreaded engine qualification, VLAN.6 forensic persistence, VLAN.7 offline end-to-end remain HOLD.
