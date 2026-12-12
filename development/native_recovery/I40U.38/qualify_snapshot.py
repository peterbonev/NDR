#!/usr/bin/env python3
"""Pinned, minimal source export and native recovery qualification (Linux)."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import urllib.request

NDR_PIN = "89714e8ff77625a5ff329f28a0fe8cef7294736b"
HR_PIN = "4edf3e443828eb6f9e891142e8beeb3f0e0519d3"
B = "development/native_recovery/"
STAGES = (20, 22, 23, 24, 25, 26, 27, 29, 30, 32, 38)
NDR_FILES = tuple(B + p for p in (
    "I40U.20/ndr_absorb_contract.h", "I40U.22/ndr_absorb_arena.h",
    "I40U.23/ndr_absorb_radix.h", "I40U.24/ndr_variable_arena.h",
    "I40U.25/ndr_verified_absorption.h", "I40U.25/test_verified_absorption.c",
    "I40U.26/ndr_identity_registry.h", "I40U.27/ndr_registry_absorption.h",
    "I40U.29/ndr_native_bridge.h", "I40U.30/ndr_provenance.h",
    "I40U.30/test_provenance.c", "I40U.32/ndr_ledger_bridge.h",
    "I40U.32/test_ledger_bridge.c", "I40U.33/test_ledger_faults.c",
    "I40U.38/ndr_granted_bridge.h", "I40U.38/test_granted_bridge.c",
)) + (
    "src/engine/ndr_evidence_slab_verify.h", "src/engine/ndr_persistent_slab.c",
    "src/engine/ndr_persistent_slab.h", "src/engine/ndr_arena_ref.h",
    "include/index/ndr_evidence_integrity.h", "include/index/ndr_evidence_manifest.h",
    "include/index/ndr_evidence_tx.h",
)
NATIVE = (
    "src/foundation/hr_ndr_native.c", "src/foundation/hr_node_store.c",
    "src/foundation/hr_node_backing.c", "src/foundation/hr_unattached_node.c",
    "src/foundation/hr_arena.c", "src/identity/hr_identity.c",
    "src/descriptors/hr_descriptor.c", "src/realization/hr_realization.c",
)
LEDGER = "src/foundation/hr_ndr_ledger.c"
OWNER = "tests/c/test_hr_backing_owner.c"
HR_FILES = tuple("include/" + p for p in (
    "hr_config.h", "hr_identity.h", "hr_descriptor.h", "hr_realization.h",
    "hr_arena.h", "hr_unattached_node.h", "hr_node_membership.h",
    "hr_node_store.h", "hr_ndr_native.h", "hr_ndr_ledger.h",
    "hr_status.h", "hr_node_backing.h",
)) + NATIVE + (LEDGER, "src/foundation/hr_ndr_ledger_internal.h",
    "src/foundation/hr_node_backing_internal.h", "tests/c/test_hr_ndr_ledger.c", OWNER,
    "include/hr_identity_owner.h", "include/hr_ndr_granted.h",
    "src/identity/hr_identity_owner.c", "src/foundation/hr_ndr_granted.c",
    "src/foundation/hr_ndr_granted_internal.h", "tests/c/test_hr_identity_owner.c",
    "tests/c/test_hr_identity_binding.c", "tests/c/test_hr_ndr_granted.c")
SPECS = {
    "ndr": ("peterbonev/NDR", NDR_PIN, NDR_FILES),
    "hyperroot": ("peterbonev/hyperroot", HR_PIN, HR_FILES),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def blob_id(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()


def api(path):
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    require(token, "Set GH_TOKEN or GITHUB_TOKEN locally with read access to both repositories")
    request = urllib.request.Request("https://api.github.com/" + path, headers={
        "Accept": "application/vnd.github+json", "Authorization": "Bearer " + token,
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "ndr-qualification-snapshot",
    })
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def fetch_snapshot(destination, specs=SPECS, get=api):
    destination = Path(destination).absolute()
    require(not destination.exists() and not destination.is_symlink(), "destination already exists")
    require(destination.parent.is_dir(), "destination parent must exist")
    temp = Path(tempfile.mkdtemp(prefix=".ndr-qualify-", dir=destination.parent))
    try:
        manifest = {"version": 1, "repositories": {}}
        for name, (repo, pin, paths) in specs.items():
            base = f"repos/{repo}/git/"
            commit = get(base + "commits/" + pin)
            require(commit["sha"] == pin, "commit mismatch: " + name)
            tree_id = commit["tree"]["sha"]
            tree = get(base + "trees/" + tree_id + "?recursive=1")
            require(tree["sha"] == tree_id and tree.get("truncated") is False, "incomplete tree: " + name)
            entries = {item["path"]: item for item in tree["tree"]}
            records = {}
            for path in paths:
                item = entries[path]
                require(item["type"] == "blob" and item["mode"] in ("100644", "100755"), "not a regular blob: " + path)
                blob = get(base + "blobs/" + item["sha"])
                require(blob["sha"] == item["sha"] and blob["encoding"] == "base64", "blob response mismatch: " + path)
                data = base64.b64decode("".join(blob["content"].split()), validate=True)
                require(len(data) == item["size"] == blob["size"] and blob_id(data) == item["sha"], "blob bytes mismatch: " + path)
                target = temp / name / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                records[path] = {"sha": item["sha"], "size": len(data)}
            manifest["repositories"][name] = {"repo": repo, "commit": pin, "tree": tree_id, "files": records}
        (temp / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        verify_snapshot(temp, specs)
        require(not destination.exists() and not destination.is_symlink(), "destination appeared during export")
        temp.rename(destination)
    finally:
        if temp.exists():
            shutil.rmtree(temp)


def verify_snapshot(root, specs=SPECS):
    root = Path(root)
    require(root.is_dir() and not root.is_symlink(), "invalid snapshot directory")
    manifest_path = root / "manifest.json"
    require(manifest_path.is_file() and not manifest_path.is_symlink(), "invalid manifest")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    require(manifest.get("version") == 1 and set(manifest["repositories"]) == set(specs), "manifest schema mismatch")
    expected = {"manifest.json"}
    for name, (repo, pin, paths) in specs.items():
        entry = manifest["repositories"][name]
        require(entry["repo"] == repo and entry["commit"] == pin and set(entry["files"]) == set(paths), "manifest pin or file set mismatch: " + name)
        expected.update(name + "/" + path for path in paths)
    actual = set()
    for p in root.rglob("*"):
        mode = p.lstat().st_mode
        require(not stat.S_ISLNK(mode), "symlink in snapshot: " + str(p))
        if not stat.S_ISDIR(mode):
            require(stat.S_ISREG(mode), "nonregular snapshot entry: " + str(p))
            actual.add(p.relative_to(root).as_posix())
    require(actual == expected, "missing or unexpected snapshot files")
    for name, (_, _, paths) in specs.items():
        for path in paths:
            rel = name + "/" + path
            record = manifest["repositories"][name]["files"][path]
            data = (root / rel).read_bytes()
            require(len(data) == record["size"] and blob_id(data) == record["sha"], "local blob mismatch: " + rel)
    return len(expected) - 1


def qualify(root):
    print(f"Verified {verify_snapshot(root)} source files", flush=True)
    root = Path(root).resolve()
    ndr, hr = root / "ndr", root / "hyperroot"
    includes = [ndr / "src/engine", ndr / "include/index", hr / "include"]
    includes += [ndr / B / f"I40U.{stage}" for stage in STAGES]
    configs = {"gcc": ("gcc", ["-O2"]), "clang": ("clang", ["-O2"]),
        "sanitize": ("clang", ["-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"])}
    tests = {
        "owner": ([hr / OWNER, hr / "src/foundation/hr_node_backing.c"], [], [hr / "src/foundation"]),
        "U30": ([ndr / B / "I40U.30/test_provenance.c", ndr / "src/engine/ndr_persistent_slab.c"] + [hr / p for p in NATIVE], ["-lcrypto"], []),
        "U31": ([hr / "tests/c/test_hr_ndr_ledger.c", hr / LEDGER] + [hr / p for p in NATIVE], ["-Wl,--wrap=fdatasync"], []),
        "U32": ([ndr / B / "I40U.32/test_ledger_bridge.c", ndr / "src/engine/ndr_persistent_slab.c", hr / LEDGER] + [hr / p for p in NATIVE], ["-lcrypto"], []),
        "U33": ([ndr / B / "I40U.33/test_ledger_faults.c", ndr / "src/engine/ndr_persistent_slab.c", hr / LEDGER] + [hr / p for p in NATIVE], ["-Wl,--wrap=fdatasync", "-lcrypto"], []),
    }
    identity = hr / "src/identity/hr_identity_owner.c"
    granted = hr / "src/foundation/hr_ndr_granted.c"
    common = [hr / LEDGER, identity, granted] + [hr / p for p in NATIVE]
    tests.update({
        "U36": ([hr / "tests/c/test_hr_identity_owner.c", identity], ["-Wl,--wrap=fdatasync"], []),
        "U37_binding": ([hr / "tests/c/test_hr_identity_binding.c", identity], ["-Wl,--wrap=fdatasync"], []),
        "U37_granted": ([hr / "tests/c/test_hr_ndr_granted.c"] + common, [], []),
        "U38": ([ndr / B / "I40U.38/test_granted_bridge.c", ndr / "src/engine/ndr_persistent_slab.c"] + common, ["-Wl,--wrap=fdatasync", "-lcrypto"], []),
    })
    env = os.environ.copy()
    for key in ("GH_TOKEN", "GITHUB_TOKEN", "CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "LIBRARY_PATH", "COMPILER_PATH", "GCC_EXEC_PREFIX"):
        env.pop(key, None)
    env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
    env["UBSAN_OPTIONS"] = "halt_on_error=1"
    with tempfile.TemporaryDirectory(prefix="ndr-u34-build-") as out:
        for label, (compiler, opt) in configs.items():
            for suite, (sources, libs, extra) in tests.items():
                exe = str(Path(out) / f"{label}-{suite}")
                print(f"=== {label} {suite} ===", flush=True)
                cmd = [compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic", *opt]
                cmd += ["-I" + str(p) for p in includes + extra]
                subprocess.run(cmd + [str(p) for p in sources] + libs + ["-o", exe], check=True, cwd=out, env=env)
                subprocess.run([exe], check=True, cwd=out, env=env, timeout=120)
    print(f"{len(configs)*len(tests)} compile-and-run configurations PASS", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("fetch", "verify", "qualify"))
    parser.add_argument("snapshot", type=Path)
    args = parser.parse_args()
    if args.action == "fetch":
        fetch_snapshot(args.snapshot)
    elif args.action == "verify":
        print(f"Verified {verify_snapshot(args.snapshot)} source files")
    else:
        qualify(args.snapshot)


if __name__ == "__main__":
    main()
