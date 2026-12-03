#!/usr/bin/env python3
"""Offline IPv4/IPv6 TCP fragment and HTTP stream VLAN isolation gate."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from collections import Counter
from test_engine_vlan4 import X, Y, XP, checksum, residue

DOM_X = tuple((t, v & 4095) for t, v in X)
DOM_Y = tuple((t, v & 4095) for t, v in Y)
REQ_X = b'GET /alpha HTTP/1.1\r\nHost: local\r\n\r\n'
REQ_Y = b'POST /beta HTTP/1.1\r\nHost: local\r\nContent-Length: 0\r\n\r\n'


def addresses(version):
    if version == 4:
        return bytes((10, 0, 0, 1)), bytes((10, 0, 0, 2))
    return bytes.fromhex('20010db8000000000000000000000001'), bytes.fromhex('20010db8000000000000000000000002')


def tcp_segment(version, seq, ack, flags, payload=b'', reverse=False):
    a, b = addresses(version)
    src, dst = (b, a) if reverse else (a, b)
    sp, dp = (80, 50000) if reverse else (50000, 80)
    segment = struct.pack('!HHIIBBHHH', sp, dp, seq, ack, 0x50, flags, 4096, 0, 0) + payload
    pseudo = src + dst + (struct.pack('!BBH', 0, 6, len(segment)) if version == 4 else struct.pack('!I3xB', len(segment), 6))
    return segment[:16] + struct.pack('!H', checksum(pseudo + segment)) + segment[18:]


def frame(version, tags, segment, reverse=False, fragment=None):
    a, b = addresses(version)
    src, dst = (b, a) if reverse else (a, b)
    # Split beyond the complete TCP header, at an eight-byte boundary.
    piece = segment if fragment is None else segment[:32] if fragment == 0 else segment[32:]
    if version == 4:
        flags = 0 if fragment is None else 0x2000 if fragment == 0 else 4
        head = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(piece), 0x4567, flags, 64, 6, 0, src, dst)
        ip = head[:10] + struct.pack('!H', checksum(head)) + head[12:] + piece
    else:
        if fragment is not None:
            piece = struct.pack('!BBHI', 6, 0, 1 if fragment == 0 else 32, 0x12345678) + piece
        ip = struct.pack('!IHBB16s16s', 0x60000000, len(piece), 6 if fragment is None else 44, 64, src, dst) + piece
    return bytes(12) + b''.join(struct.pack('!HH', *tag) for tag in tags) + struct.pack('!H', 0x0800 if version == 4 else 0x86dd) + ip


def cases():
    for version in (4, 6):
        def make(tags, seq, ack, flags, payload=b'', reverse=False, fragment=None):
            return frame(version, tags, tcp_segment(version, seq, ack, flags, payload, reverse), reverse, fragment)
        handshake = [p for tags in (X, Y) for p in (make(tags, 100, 0, 2), make(tags, 200, 101, 18, reverse=True), make(tags, 101, 201, 16))]
        expected = Counter({(DOM_X, 1): 1, (DOM_Y, 3): 1})
        yield f'ipv{version}_fragment_positive', handshake + [make(X, 101, 201, 24, REQ_X, fragment=0), make(Y, 101, 201, 24, REQ_Y, fragment=0), make(XP, 101, 201, 24, REQ_X, fragment=1), make(Y, 101, 201, 24, REQ_Y, fragment=1)], (2, 0, expected)
        # Complementary pieces of the SAME datagram on distinct domains.
        yield f'ipv{version}_fragment_negative', handshake + [make(X, 101, 201, 24, REQ_X, fragment=0), make(Y, 101, 201, 24, REQ_X, fragment=1)], (0, 2, Counter())
        cut = 12
        yield f'ipv{version}_stream_positive', handshake + [make(X, 101, 201, 24, REQ_X[:cut]), make(Y, 101, 201, 24, REQ_Y[:cut]), make(XP, 101+cut, 201, 24, REQ_X[cut:]), make(Y, 101+cut, 201, 24, REQ_Y[cut:])], (0, 0, expected)
        yield f'ipv{version}_stream_negative', handshake + [make(X, 101, 201, 24, REQ_X[:cut]), make(Y, 101+cut, 201, 24, REQ_X[cut:])], (0, 0, Counter())


def oracle(frames):
    """Independent bounded decoder for the fixture profile; not an engine."""
    fragments, streams = {}, {}
    complete = 0
    for raw in frames:
        off, domain = 12, []
        while int.from_bytes(raw[off:off+2], 'big') in (0x8100, 0x88a8):
            domain.append((int.from_bytes(raw[off:off+2], 'big'), int.from_bytes(raw[off+2:off+4], 'big') & 4095))
            off += 4
        domain = tuple(domain)
        ip = raw[off+2:]
        version = ip[0] >> 4
        if version == 4:
            assert raw[off:off+2] == b'\x08\x00' and len(ip) == int.from_bytes(ip[2:4], 'big') and residue(ip[:20]) == 65535
            assert ip[0] == 0x45 and ip[9] == 6
            src, dst, body = ip[12:16], ip[16:20], ip[20:]
            field = int.from_bytes(ip[6:8], 'big')
            pos, more, ident = (field & 8191)*8, bool(field & 8192), ip[4:6]
        else:
            assert version == 6 and raw[off:off+2] == b'\x86\xdd' and len(ip)-40 == int.from_bytes(ip[4:6], 'big')
            src, dst, body = ip[8:24], ip[24:40], ip[40:]
            pos, more, ident = 0, False, b''
            if ip[6] == 44:
                assert body[:2] == b'\x06\0'
                field = int.from_bytes(body[2:4], 'big')
                pos, more, ident = field & 65528, bool(field & 1), body[4:8]
                body = body[8:]
            else:
                assert ip[6] == 6
        if pos or more:
            key = (version, domain, src, dst, ident)
            pieces, end = fragments.get(key, ({}, None))
            assert pos not in pieces and (not more or len(body) % 8 == 0)
            pieces[pos] = body
            if not more:
                end = pos + len(body)
            fragments[key] = (pieces, end)
            cursor, joined = 0, bytearray()
            for start in sorted(pieces):
                if start != cursor:
                    break
                joined += pieces[start]
                cursor += len(pieces[start])
            if end is None or cursor != end:
                continue
            body = bytes(joined)
            del fragments[key]
            complete += 1
        pseudo = src + dst + (b'\0\x06' + len(body).to_bytes(2, 'big') if version == 4 else len(body).to_bytes(4, 'big') + b'\0\0\0\x06')
        assert residue(pseudo + body) == 65535
        sp, dp = struct.unpack('!HH', body[:4])
        seq = int.from_bytes(body[4:8], 'big')
        assert body[12] >> 4 == 5
        if dp != 80:
            assert sp == 80
            continue
        key = (version, domain, src, dst, sp, dp)
        if body[13] & 2:
            assert seq == 100
            streams[key] = {}
        elif body[20:]:
            assert key in streams
            for i, b in enumerate(body[20:]):
                assert seq+i not in streams[key]
                streams[key][seq+i] = b
    events = Counter()
    for key, stream in streams.items():
        cursor, text = 101, bytearray()
        while cursor in stream:
            text.append(stream[cursor]); cursor += 1
        if text.endswith(b'\r\n\r\n'):
            assert bytes(text) in (REQ_X, REQ_Y)
            events[(key[1], 1 if text.startswith(b'GET ') else 3)] += 1
    return complete, len(fragments), events


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--fixtures-only', action='store_true')
    mode.add_argument('--build', type=Path)
    a = ap.parse_args()
    for name, frames, expected in cases():
        assert oracle(frames) == expected, name
        print('FIXTURE PASS', name, len(frames), expected, flush=True)
    if a.fixtures_only:
        return
    from test_engine_vlan import pcap, pcapng
    with tempfile.TemporaryDirectory(prefix='ndr-vlan4b-') as td:
        for name, frames, expected in cases():
            for fmt, writer in (('pcap', pcap), ('pcapng', pcapng)):
                path = Path(td) / (name + '.' + fmt)
                writer(path, frames)
                before = hashlib.sha256(path.read_bytes()).digest()
                for compiler in ('native', 'ubsan', 'asan'):
                    for l7 in ('--l7', '--l7-memory'):
                        exe = a.build.resolve() / ('ndr_vlan_' + compiler)
                        cmd = [str(exe), '--mode', 'fast', '--pcap', str(path), '--sort-clock', 'capture', '--rate-clock', 'capture', '--history-clock', 'capture', '--slots', '1024', '--shards', '1', '--reorder-ms', '0', l7]
                        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                        assert result.returncode == 0, (cmd, result.returncode, result.stdout, result.stderr)
                        r = json.loads(result.stdout)
                        assert r['status'] == 'COMPLETE' and r['completion_failures'] == 0 and r['recorded'] == len(frames) and r['equal_track_count']
                        assert r['vlan']['tagged_packets'] == len(frames) and r['vlan']['rejected_l2'] == 0
                        layer = r['l7']; frag = layer['fragment_reassembly']
                        events = Counter((tuple((t['tpid'], t['vid']) for t in e['vlan_domain']['tags']), e['method']) for e in layer['http_event_samples'])
                        actual = (frag['completed_tcp_datagrams'], frag['incomplete_datagrams'], events)
                        assert actual == expected, (name, fmt, compiler, l7, actual, expected)
                        assert layer['sessions'] == 2 and layer['requests'] == sum(expected[2].values()) and layer['responses'] == 0
                        assert layer['overlap_conflicts'] == 0 and frag['conflicting_fragments'] == 0 and frag['pool_overflows'] == 0
                        assert layer['http_event_overflow'] == 0 and layer['read_errors'] == 0
                        assert hashlib.sha256(path.read_bytes()).digest() == before
                        print('ENGINE PASS', name, fmt, compiler, l7, flush=True)


if __name__ == '__main__':
    main()
