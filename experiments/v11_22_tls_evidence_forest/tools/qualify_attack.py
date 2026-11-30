#!/usr/bin/env python3
"""HF-X NDR V11.13 detached packet-window proof admission.

Offline and read-only; no PCAP playback/network APIs. Two distinct trusted Ed25519
reviewer signatures + a third independent, signed impact/control witness are
required for PROVEN_ATTACK. Trusted keys must be provisioned OUT OF BAND. This
verifies integrity/admission contracts; it cannot replace actual expert review.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from verify_packet_window import measured_counts, UnsupportedCapture

SCHEMA = 'hfx.ndr.qualification.bundle.v1'
HEXDIGEST = re.compile(r'^[0-9a-f]{64}$')
ID = re.compile(r'^[a-zA-Z0-9_.-]{1,128}$')
ONE_MB = 1 << 20

class Hold(ValueError):
    pass

def require(test: bool, code: str) -> None:
    if not test:
        raise Hold(code)

def unique_pairs(items: list) -> dict:
    result = {}
    for key, value in items:
        if key in result:
            raise Hold('DUPLICATE_JSON_KEY')
        result[key] = value
    return result

def read_json(path: Path) -> tuple[dict, bytes]:
    if not path.is_file() or path.stat().st_size > ONE_MB:
        raise Hold('MISSING_OR_OVERSIZED_METADATA')
    data = path.read_bytes()
    try:
        obj = json.loads(data, object_pairs_hook=unique_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as ex:
        raise Hold('INVALID_JSON') from ex
    require(isinstance(obj, dict), 'INVALID_METADATA_OBJECT')
    return obj, data

def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def digest_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()

def fixed_digest(value: Any) -> bool:
    return isinstance(value, str) and HEXDIGEST.fullmatch(value) is not None

def canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=True,
                      separators=(',', ':'), allow_nan=False).encode('ascii')

def safe_ref(root: Path, value: Any) -> Path:
    require(isinstance(value, str) and value and not Path(value).is_absolute(), 'INVALID_RELATIVE_PATH')
    require('\\' not in value, 'INVALID_RELATIVE_PATH')
    path = (root / value).resolve()
    require(path.is_relative_to(root), 'OUT_OF_BUNDLE_PATH')
    return path

def target_normalized(value: Any) -> dict:
    require(isinstance(value, dict), 'TARGET_REQUIRED')
    require(set(value) == {'ip_version', 'ip', 'protocol', 'kind', 'port'}, 'INVALID_TARGET_FIELDS')
    version, protocol, port, kind = (value[x] for x in ('ip_version', 'protocol', 'port', 'kind'))
    require(type(version) is int and version in (4, 6), 'INVALID_IP_VERSION')
    require(type(protocol) is int and 0 <= protocol <= 255, 'INVALID_PROTOCOL')
    require(type(port) is int and 0 <= port <= 65535, 'INVALID_PORT')
    require(kind in ('service', 'reflection', 'protocol'), 'INVALID_TARGET_KIND')
    require((kind != 'protocol' or port == 0) and (kind == 'protocol' or protocol in (6, 17)),
            'INCONSISTENT_TARGET')
    try:
        addr = ipaddress.ip_address(value['ip'])
    except (ValueError, TypeError) as ex:
        raise Hold('INVALID_TARGET_IP') from ex
    require(addr.version == version, 'IP_VERSION_MISMATCH')
    return {'ip_version': version, 'ip': str(addr), 'protocol': protocol, 'kind': kind, 'port': port}

def valid_window(item: dict) -> bool:
    return (type(item.get('start_ns')) is int and type(item.get('end_ns')) is int and
            0 <= item['start_ns'] < item['end_ns'] < 2**64)

def load_trust(path: Path) -> dict[str, tuple[str, str, Ed25519PublicKey]]:
    obj, _ = read_json(path)
    require(obj.get('schema') == 'hfx.ndr.trusted_keys.v1', 'BAD_TRUST_SCHEMA')
    require(isinstance(obj.get('keys'), list) and len(obj['keys']) <= 256, 'INVALID_TRUST_KEYS')
    result = {}
    fingerprints = set()
    for item in obj['keys']:
        require(isinstance(item, dict), 'INVALID_TRUST_ENTRY')
        key_id, role, value = item.get('key_id'), item.get('role'), item.get('public_key_hex')
        principal = item.get('principal_id')
        require(isinstance(key_id, str) and ID.fullmatch(key_id) and key_id not in result, 'INVALID_KEY_ID')
        require(role in ('reviewer', 'impact'), 'INVALID_KEY_ROLE')
        require(isinstance(principal, str) and ID.fullmatch(principal), 'INVALID_PRINCIPAL_ID')
        require(isinstance(value, str) and bool(re.fullmatch(r'[0-9a-f]{64}', value)), 'INVALID_PUBLIC_KEY')
        require(value not in fingerprints, 'DUPLICATE_TRUST_KEY')
        fingerprints.add(value)
        result[key_id] = (role, principal, Ed25519PublicKey.from_public_bytes(bytes.fromhex(value)))
    return result

def authenticated(doc: dict, expected_schema: str, role: str,
                  trust: dict[str, tuple[str, str, Ed25519PublicKey]]) -> tuple[dict, str, str]:
    require(doc.get('schema') == expected_schema, 'INVALID_SIGNED_SCHEMA')
    sig = doc.get('signature_hex')
    require(isinstance(sig, str) and len(sig) == 128 and bool(re.fullmatch('[0-9a-f]{128}', sig)),
            'MISSING_OR_INVALID_SIGNATURE')
    body = {k: v for k, v in doc.items() if k != 'signature_hex'}
    kid = body.get('key_id')
    require(isinstance(kid, str) and kid in trust and trust[kid][0] == role, 'UNTRUSTED_SIGNING_KEY')
    require(body.get('principal_id') == trust[kid][1], 'SIGNER_PRINCIPAL_MISMATCH')
    try:
        trust[kid][2].verify(bytes.fromhex(sig), canonical(body))
    except InvalidSignature as ex:
        raise Hold('SIGNATURE_VERIFICATION_FAILED') from ex
    return body, kid, trust[kid][1]

def evaluate(bundle_path: Path, trust_path: Path) -> dict:
    root = bundle_path.resolve().parent
    # A bundle cannot provide its own anchors of trust.
    require(not trust_path.resolve().is_relative_to(root), 'TRUST_MUST_BE_OUT_OF_BAND')
    trust = load_trust(trust_path)
    bundle, _ = read_json(bundle_path)
    require(bundle.get('schema') == SCHEMA, 'BAD_BUNDLE_SCHEMA')
    candidate, cb = read_json(safe_ref(root, bundle.get('candidate_file')))
    require(candidate.get('schema') == 'hfx.ndr.candidate.v1', 'BAD_CANDIDATE_SCHEMA')
    require(isinstance(candidate.get('candidate_id'), str) and bool(ID.fullmatch(candidate['candidate_id'])),
            'INVALID_CANDIDATE_ID')
    require(candidate.get('timestamp_basis') == 'capture_event_ns', 'UNSUPPORTED_TIME_BASIS')
    require(valid_window(candidate), 'INVALID_CANDIDATE_WINDOW')
    require(candidate.get('vector') in ('G01', 'G02', 'G04'), 'INVALID_VECTOR')
    target = target_normalized(candidate.get('target'))
    require(candidate['vector'] != 'G02' or target['protocol'] == 6, 'INVALID_G02_PROTOCOL')
    require(candidate['vector'] != 'G04' or target['kind'] == 'reflection', 'INVALID_G04_TARGET')
    require(fixed_digest(candidate.get('capture_sha256')) and fixed_digest(candidate.get('evidence_sha256')) and
            fixed_digest(candidate.get('label_sha256')), 'UNBOUND_CANDIDATE_DIGEST')
    cap_path = safe_ref(root, bundle.get('capture_file'))
    require(cap_path.is_file(), 'CAPTURE_NOT_PRESENT')
    require(digest_file(cap_path) == candidate['capture_sha256'], 'CAPTURE_SHA256_MISMATCH')
    evidence, eb = read_json(safe_ref(root, bundle.get('evidence_file')))
    require(digest(eb) == candidate['evidence_sha256'], 'EVIDENCE_SHA256_MISMATCH')
    require(evidence.get('schema') == 'hfx.ndr.evidence.v1', 'BAD_EVIDENCE_SCHEMA')
    for key in ('candidate_id', 'capture_sha256', 'vector', 'start_ns', 'end_ns'):
        require(evidence.get(key) == candidate[key], 'EVIDENCE_FIELD_MISMATCH')
    require(target_normalized(evidence.get('target')) == target, 'EVIDENCE_TARGET_MISMATCH')
    counts = evidence.get('counts')
    require(isinstance(counts, dict) and type(counts.get('packets')) is int and counts['packets'] > 0 and
            type(counts.get('wire_bytes')) is int and counts['wire_bytes'] >= counts['packets'],
            'MISSING_PACKET_EVIDENCE')
    try:
        independently_measured = measured_counts(cap_path, candidate)
    except UnsupportedCapture as ex:
        raise Hold(str(ex)) from ex
    require(set(counts).issubset(independently_measured) and
            all(type(value) is int and independently_measured[key] == value for key, value in counts.items()),
            'PACKET_FACT_REPLAY_MISMATCH')
    if candidate['vector'] == 'G02':
        require(independently_measured['tcp_syn'] > 0, 'NO_OBSERVED_SYN_FOR_G02')
    if candidate['vector'] == 'G04':
        require(independently_measured['response_packets'] > 0, 'NO_OBSERVED_REFLECTION_CHANNEL')
    label, lb = read_json(safe_ref(root, bundle.get('label_file')))
    require(digest(lb) == candidate['label_sha256'], 'LABEL_SHA256_MISMATCH')
    require(label.get('schema') == 'hfx.ndr.labels.v1' and
            label.get('capture_sha256') == candidate['capture_sha256'], 'BAD_LABEL_SOURCE')
    require(isinstance(label.get('windows'), list), 'INVALID_LABEL_WINDOWS')
    matching = False
    conflicts = False
    for w in label['windows']:
        if not isinstance(w, dict) or w.get('vector') != candidate['vector'] or not valid_window(w):
            continue
        try:
            match_target = target_normalized(w.get('target')) == target
        except Hold:
            continue
        overlaps = w['start_ns'] < candidate['end_ns'] and candidate['start_ns'] < w['end_ns']
        if match_target and overlaps and w.get('label') != 'ATTACK':
            conflicts = True
        if match_target and w.get('label') == 'ATTACK' and \
           w['start_ns'] <= candidate['start_ns'] and w['end_ns'] >= candidate['end_ns']:
            matching = True
    require(not conflicts, 'CONFLICTING_GROUND_TRUTH_WINDOW')
    require(matching, 'NO_INDEPENDENT_MATCHING_LABEL_WINDOW')
    expected = {'candidate_sha256': digest(cb), 'label_sha256': digest(lb),
                'evidence_sha256': digest(eb)}
    refs = bundle.get('reviews')
    require(isinstance(refs, list) and len(refs) >= 2 and len(refs) <= 8, 'TWO_REVIEWS_REQUIRED')
    review_keys = set()
    review_principals = set()
    for ref in refs:
        doc, _ = read_json(safe_ref(root, ref))
        body, key, principal = authenticated(doc, 'hfx.ndr.review.v1', 'reviewer', trust)
        for field, val in expected.items():
            require(body.get(field) == val, 'REVIEW_EVIDENCE_BINDING_FAILED')
        require(body.get('verdict') == 'ATTACK_CONFIRMED' and
                body.get('method') == 'independent_packet_review', 'REVIEW_NOT_CONFIRMED')
        require(key not in review_keys and principal not in review_principals, 'DUPLICATE_REVIEWER')
        review_keys.add(key)
        review_principals.add(principal)
    require(len(review_keys) >= 2, 'TWO_INDEPENDENT_REVIEWERS_REQUIRED')
    support, sb = read_json(safe_ref(root, bundle.get('independent_support_file')))
    require(support.get('schema') == 'hfx.ndr.independent_support.v1', 'BAD_SUPPORT_SCHEMA')
    require(support.get('source') in ('service_telemetry', 'controlled_experiment'), 'BAD_SUPPORT_SOURCE')
    require(valid_window(support) and support['start_ns'] < candidate['end_ns'] and
            candidate['start_ns'] < support['end_ns'], 'SUPPORT_OUTSIDE_CANDIDATE_WINDOW')
    require(isinstance(support.get('observation_id'), str) and
            bool(ID.fullmatch(support['observation_id'])), 'UNIDENTIFIED_SUPPORT')
    impact, _ = read_json(safe_ref(root, bundle.get('impact_file')))
    body, impact_key, impact_principal = authenticated(impact, 'hfx.ndr.impact.v1', 'impact', trust)
    for field, val in expected.items():
        require(body.get(field) == val, 'IMPACT_EVIDENCE_BINDING_FAILED')
    require(impact_key not in review_keys and impact_principal not in review_principals, 'IMPACT_WITNESS_NOT_INDEPENDENT')
    require(body.get('support_sha256') == digest(sb), 'IMPACT_SUPPORT_DIGEST_MISMATCH')
    require(body.get('observation') in ('SERVICE_DEGRADATION', 'CONTROLLED_ATTACK'),
            'NO_SERVICE_IMPACT_OR_CONTROLLED_ORIGIN')
    require(valid_window(body) and body['start_ns'] < candidate['end_ns'] and
            candidate['start_ns'] < body['end_ns'], 'IMPACT_OUTSIDE_CANDIDATE_WINDOW')
    require(body.get('source') == ('service_telemetry' if body['observation'] == 'SERVICE_DEGRADATION' else 'controlled_experiment'),
            'IMPACT_ORIGIN_UNSUPPORTED')
    require(support['source'] == body['source'] and support.get('observation') == body['observation'] and
            support['start_ns'] == body['start_ns'] and support['end_ns'] == body['end_ns'],
            'SUPPORT_IMPACT_DISAGREEMENT')
    # Proven applies to the validated incident/target/window, NOT to source IPs,
    # model accuracy, or all future observations of the attack family.
    certificate = {
        'schema': 'hfx.ndr.qualification.certificate.v1',
        'status': 'PROVEN_ATTACK', 'scope': 'SPECIFIC_CAPTURE_TARGET_INTERVAL',
        'candidate_id': candidate['candidate_id'],
        'candidate_sha256': expected['candidate_sha256'],
        'capture_sha256': candidate['capture_sha256'],
        'evidence_sha256': expected['evidence_sha256'],
        'label_sha256': expected['label_sha256'],
        'vector': candidate['vector'],
        'timestamp_basis': 'capture_event_ns',
        'interval_ns': [candidate['start_ns'], candidate['end_ns']],
        'review_key_ids': sorted(review_keys), 'impact_key_id': impact_key,
        'impact_observation': body['observation'], 'support_sha256': digest(sb),
        'proven_attacker_ip_count': 0,
        'live_activation': False, 'hyperroot_published': False,
        'ssm_training_admitted': False,
    }
    certificate['certificate_sha256'] = digest(canonical(certificate))
    return certificate

def qualify(bundle_path: Path, trust_path: Path) -> dict:
    try:
        return evaluate(bundle_path, trust_path)
    except (Hold, OSError, ValueError, TypeError, KeyError) as ex:
        reason = str(ex) if isinstance(ex, Hold) else 'INVALID_OR_UNAVAILABLE_INPUT'
        return {'schema': 'hfx.ndr.qualification.certificate.v1', 'status': 'HOLD',
                'reason': reason, 'live_activation': False,
                'hyperroot_published': False, 'ssm_training_admitted': False,
                'proven_attacker_ip_count': 0}

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bundle', required=True, type=Path)
    ap.add_argument('--trust', required=True, type=Path,
                    help='independently provisioned Ed25519 public key registry, outside bundle directory')
    ap.add_argument('--out', required=True, type=Path)
    args = ap.parse_args()
    verdict = qualify(args.bundle, args.trust)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    # Replace atomically, never leave a half-written proof record.
    fd, temporary = tempfile.mkstemp(prefix='hfx-qualification-', dir=args.out.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as fp:
            json.dump(verdict, fp, indent=2, sort_keys=True)
            fp.write('\n')
        os.replace(temporary, args.out)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    print(verdict['status'], verdict.get('reason', verdict.get('candidate_id', '')))
    return 0 if verdict['status'] == 'PROVEN_ATTACK' else 2

if __name__ == '__main__':
    raise SystemExit(main())
