#!/usr/bin/env python3
"""Candidate-only offline regression; no network access or live authority."""
import csv
import pathlib
import subprocess
import sys
import tempfile

build = pathlib.Path(sys.argv[1]).resolve()
fixture = pathlib.Path(__file__).resolve().parent / "fixtures" / "mixed.pcap"
expected = ["candidate", "candidate", "candidate", "miss", "miss", "candidate", "miss", "miss", "hold", "skip"]
with tempfile.TemporaryDirectory() as work:
    work = pathlib.Path(work)
    def run(name, *args, ok=True):
        p = subprocess.run([str(build / name), *map(str, args)], capture_output=True, text=True, timeout=60)
        if p.returncode != (0 if ok else 2) or any(s in p.stderr for s in ("runtime error:", "Sanitizer", "WARNING: ThreadSanitizer")):
            raise RuntimeError((name, p.returncode, p.stdout, p.stderr))
        return p
    for name in ("root_transactions", "concurrent", "fixture_journal"):
        print(run("test-" + name, work / (name + ".bin")).stdout.strip())
    journal = work / "fixture_journal.bin"
    before = journal.read_bytes()
    cap_before = fixture.read_bytes()
    rows0 = None
    for width in range(1, 17):
        p = run("ndr-offline-screen", fixture, journal, 1, 64, 1048576, width)
        rows = list(csv.DictReader(p.stdout.splitlines()))
        assert len(rows) == 10, rows
        assert [r["status"] for r in rows] == expected, rows
        if rows0 is None:
            rows0 = rows
        assert rows == rows0
    run("ndr-offline-screen", fixture, journal, 99, 64, 1048576, 1, ok=False)
    truncated = work / "truncated.pcap"
    truncated.write_bytes(cap_before[:-1])
    run("ndr-offline-screen", truncated, journal, 1, 64, 1048576, 1, ok=False)
    assert journal.read_bytes() == before and fixture.read_bytes() == cap_before
    print("PASS 16 batch widths, 160 packet comparisons, 2 refusals, immutable inputs")
