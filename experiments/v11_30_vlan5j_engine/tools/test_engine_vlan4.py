#!/usr/bin/env python3
"""Offline-only VLAN isolation fixtures and full-engine gate; no live capture."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

A = bytes((10, 0, 0, 1))
B = bytes((10, 0, 0, 2))
# Same VIDs, different ordered TPID/VID pairs. PCP/DEI variants share identity.
X = ((0x88a8, 100), (0x8100, 200))
Y = ((0x8100, 200), (0x88a8, 100))
XP = ((0x88a8, 100 | 0xe000), (0x8100, 200 | 0x1000))
DNS_ID = 0x1234
IP_ID = 0x4567


def checksum(data):
    if len(data) & 1:
        data += b'\0'
    total = sum(struct.unpack('!%dH' % (len(data)//2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def dns(response=False):
    return (struct.pack('!6H', DNS_ID, 0x8180 if response else 0x0100, 1, 0, 0, 0)
            + b'\x05local\x04test\0' + struct.pack('!HH', 1, 1))


def udp(response=False):
    src, dst = (B, A) if response else (A, B)
    sport, dport = (53, 50000) if response else (50000, 53)
    payload = dns(response)
    head = struct.pack('!4H', sport, dport, 8 + len(payload), 0)
    pseudo = src + dst + struct.pack('!BBH', 0, 17, 8 + len(payload))
    value = checksum(pseudo + head + payload) or 65535
    return head[:6] + struct.pack('!H', value) + payload


def frame(tags, response=False, fragment=None):
    src, dst = (B, A) if response else (A, B)
    data = udp(response)
    offset = 0
    if fragment == 0:
        data, offset = data[:24], 0x2000
    elif fragment == 1:
        data, offset = data[24:], 3
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(data), IP_ID, offset, 64, 17, 0, src, dst)
    ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
    return bytes(12) + b''.join(struct.pack('!HH', *tag) for tag in tags) + b'\x08\x00' + ip + data


def cases():
    return {
        'dns_positive': ([frame(X), frame(Y), frame(XP, True), frame(Y, True)], (2, 2, 2, 0, 0, 0, 0)),
        'dns_negative': ([frame(X), frame(Y, True)], (1, 1, 0, 1, 1, 0, 0)),
        'frag_positive': ([frame(X, fragment=0), frame(Y, fragment=0), frame(XP, fragment=1), frame(Y, fragment=1)], (2, 0, 0, 0, 2, 2, 0)),
        'frag_negative': ([frame(X, fragment=0), frame(Y, fragment=1)], (0, 0, 0, 0, 0, 0, 2)),
    }


def residue(data):
    # Independent bytewise checksum oracle, not the fixture builder.
    acc = 0
    for i, b in enumerate(data):
        acc += b << (8 if i % 2 == 0 else 0)
        acc = (acc & 65535) + (acc >> 16)
    return (acc & 65535) + (acc >> 16)


def oracle(frames):
    pending, fragments = set(), {}
    q = r = matched = unmatched = completed = 0
    for pkt in frames:
        off, tags = 12, []
        while int.from_bytes(pkt[off:off+2], 'big') in (0x8100, 0x88a8):
            tags.append((int.from_bytes(pkt[off:off+2], 'big'), int.from_bytes(pkt[off+2:off+4], 'big') & 4095))
            off += 4
        assert int.from_bytes(pkt[off:off+2], 'big') == 0x0800
        ip = pkt[off+2:]
        assert len(ip) == int.from_bytes(ip[2:4], 'big') and residue(ip[:20]) == 65535
        assert ip[0] == 0x45 and ip[9] == 17
        flags = int.from_bytes(ip[6:8], 'big')
        src, dst, data = ip[12:16], ip[16:20], ip[20:]
        domain = tuple(tags)
        if flags & 0x3fff:
            key = (domain, src, dst, ip[4:6], ip[9])
            parts, end = fragments.setdefault(key, ({}, None))
            pos = (flags & 8191) * 8
            assert pos not in parts
            parts[pos] = data
            if flags & 0x2000:
                assert len(data) % 8 == 0
            else:
                end = pos + len(data)
            fragments[key] = (parts, end)
            cursor, joined = 0, bytearray()
            for start in sorted(parts):
                if start != cursor:
                    break
                joined += parts[start]
                cursor += len(parts[start])
            if end is None or cursor != end:
                continue
            data = bytes(joined)
            del fragments[key]
            completed += 1
        assert len(data) == int.from_bytes(data[4:6], 'big')
        assert residue(src + dst + b'\0\x11' + len(data).to_bytes(2, 'big') + data) == 65535
        sport, dport = struct.unpack('!HH', data[:4])
        ident = data[8:10]
        question = data[20:]
        assert ident == DNS_ID.to_bytes(2, 'big') and question == b'\x05local\x04test\0\0\x01\0\x01'
        if data[10] & 128:
            assert sport == 53
            r += 1
            key = (domain, dst, src, dport, ident, question)
            if key in pending:
                matched += 1
                pending.remove(key)
            else:
                unmatched += 1
        else:
            assert dport == 53
            q += 1
            pending.add((domain, src, dst, sport, ident, question))
    return q, r, matched, unmatched, len(pending), completed, len(fragments)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--fixtures-only', action='store_true')
    mode.add_argument('--build', type=Path)
    a = ap.parse_args()
    for name, (frames, expected) in cases().items():
        actual = oracle(frames)
        if actual != expected:
            raise AssertionError((name, actual, expected))
        print('FIXTURE PASS', name, len(frames), expected, flush=True)
    if a.fixtures_only:
        return
    from test_engine_vlan import pcap, pcapng
    with tempfile.TemporaryDirectory(prefix='ndr-vlan4-') as td:
        root = Path(td)
        for name, (frames, expected) in cases().items():
            for fmt, write in (('pcap', pcap), ('pcapng', pcapng)):
                path = root / (name + '.' + fmt)
                write(path, frames)
                before = hashlib.sha256(path.read_bytes()).digest()
                for compiler in ('native', 'ubsan', 'asan'):
                    for l7 in ('--l7', '--l7-memory'):
                        exe = a.build.resolve() / ('ndr_vlan_' + compiler)
                        cmd = [str(exe), '--mode', 'fast', '--pcap', str(path), '--sort-clock', 'capture', '--rate-clock', 'capture', '--history-clock', 'capture', '--slots', '1024', '--shards', '1', '--reorder-ms', '0', l7]
                        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                        if result.returncode != 0:
                            raise AssertionError((cmd, result.returncode, result.stdout, result.stderr))
                        report = json.loads(result.stdout)
                        assert report['status'] == 'COMPLETE' and report['completion_failures'] == 0
                        assert report['recorded'] == len(frames) and report['equal_track_count']
                        assert report['vlan']['tagged_packets'] == len(frames) and report['vlan']['rejected_l2'] == 0
                        layer = report['l7']
                        d, frag, udpfrag = layer['dns'], layer['fragment_reassembly'], layer['udp_fragment_reassembly']
                        actual = (d['queries'], d['responses'], d['matched'], d['unmatched_responses'], d['pending_at_end'], udpfrag['structurally_complete'], frag['incomplete_datagrams'])
                        assert actual == expected, (name, fmt, compiler, l7, actual, expected)
                        assert not any(d[k] for k in ('malformed', 'checksum_hold', 'reference_hold', 'capacity_hold', 'profile_hold', 'late_hold'))
                        assert frag['conflicting_fragments'] == 0 and frag['pool_overflows'] == 0
                        assert hashlib.sha256(path.read_bytes()).digest() == before
                        print('ENGINE PASS', name, fmt, compiler, l7, flush=True)


if __name__ == '__main__':
    main()
