#!/usr/bin/env python3
"""Meridian CTF Stage 17: 29-case validation-order matrix.

Usage (Windows): py stage17_validation_matrix.py 89.108.127.99 8097
Offline:         py stage17_validation_matrix.py --offline original.xml

Only reads the signed document and POSTs to /api/imports/reconcile. NEVER calls commit.
Does not store raw XML, cookies, signatures, or tokens in the output report.
For an organizer-authorized CTF target only.
"""

import argparse
import datetime as dt
import json
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.request

DOC = '/api/documents/CLR-2610-071.xml'
RECONCILE = '/api/imports/reconcile'
SIGNED_PATTERN = re.compile(rb'<m:Instruction\s+Id="INST-071-A">[\s\S]*?</m:Instruction>')
PACKAGE = b'<m:Package>CLR-2610-071</m:Package>'


def replace_once(src: bytes, old: bytes, new: bytes) -> bytes:
    count = src.count(old)
    if count != 1:
        raise ValueError(f'Expected exactly one occurrence of {old[:60]!r}, got {count}')
    return src.replace(old, new, 1)


def build_cases(src: bytes):
    match = SIGNED_PATTERN.search(src)
    if not match:
        raise ValueError('Signed instruction INST-071-A not found')
    signed = match.group(0)
    old_operations = b'<m:Operations>' + signed + b'</m:Operations>'
    if src.count(old_operations) != 1 or src.count(b'<m:Extensions/>') != 1:
        raise ValueError('Unexpected source structure; stop')
    cases = [('baseline', 'original_control', src)]
    active = (b'<m:Instruction Id="INST-071-PROBE"><m:Batch>CLR-2610-071</m:Batch>'
              b'<m:Account>QA-PREVIEW-ONLY</m:Account><m:Operation>reconcile</m:Operation>'
              b'<m:Amount>0.00</m:Amount><m:Currency>PLN</m:Currency></m:Instruction>')
    def wrapped(name, group, new_active, header_change=None):
        xml = replace_once(src, old_operations,
                           b'<m:Operations>' + new_active + b'</m:Operations>')
        xml = replace_once(xml, b'<m:Extensions/>',
                           b'<m:Extensions><m:Archive>' + signed
                           + b'</m:Archive></m:Extensions>')
        if header_change:
            a, b = header_change
            xml = replace_once(xml, a, b)
        if xml.count(signed) != 1:
            raise ValueError('Signed instruction bytes changed: ' + name)
        cases.append((group, name, xml))
    wrapped('wrapped_control', 'control', active)
    batch = b'<m:Batch>CLR-2610-071</m:Batch>'
    curr = b'<m:Currency>PLN</m:Currency>'
    normalized = [
        ('batch_leading_space', batch, b'<m:Batch> CLR-2610-071</m:Batch>'),
        ('batch_trailing_space', batch, b'<m:Batch>CLR-2610-071 </m:Batch>'),
        ('batch_lowercase', batch, b'<m:Batch>clr-2610-071</m:Batch>'),
        ('batch_newline', batch, b'<m:Batch>\nCLR-2610-071</m:Batch>'),
        ('currency_leading_space', curr, b'<m:Currency> PLN</m:Currency>'),
        ('currency_trailing_space', curr, b'<m:Currency>PLN </m:Currency>'),
        ('currency_lowercase', curr, b'<m:Currency>pln</m:Currency>'),
        ('currency_newline', curr, b'<m:Currency>PLN\n</m:Currency>'),
    ]
    for name, old, new in normalized:
        wrapped(name, 'normalization', replace_once(active, old, new))
    repeated = [
        ('missing_batch', batch, b''),
        ('empty_batch', batch, b'<m:Batch/>'),
        ('duplicate_batch_good_first', batch, batch + b'<m:Batch>CLR-2610-068</m:Batch>'),
        ('duplicate_batch_good_last', batch, b'<m:Batch>CLR-2610-068</m:Batch>' + batch),
        ('missing_currency', curr, b''),
        ('empty_currency', curr, b'<m:Currency/>'),
        ('duplicate_currency_good_first', curr, curr + b'<m:Currency>EUR</m:Currency>'),
        ('duplicate_currency_good_last', curr, b'<m:Currency>EUR</m:Currency>' + curr),
    ]
    for name, old, new in repeated:
        wrapped(name, 'field_cardinality', replace_once(active, old, new))
    swapped = active.replace(batch, b'__TEMP_BATCH__')
    swapped = replace_once(swapped, curr, batch)
    swapped = replace_once(swapped, b'__TEMP_BATCH__', curr)
    wrapped('swapped_batch_currency_element_positions', 'field_cardinality', swapped)
    for name, new_id in [
        ('active_id_missing', b''),
        ('active_id_empty', b'Id=""'),
        ('active_id_duplicate_signed', b'Id="INST-071-A"'),
        ('active_id_case_variant', b'Id="inst-071-probe"'),
        ('active_id_alt', b'Id="INST-071-POST"'),
    ]:
        wrapped(name, 'active_identifier',
                replace_once(active, b'Id="INST-071-PROBE"', new_id))
    metadata = [
        ('created_at_future', b'<m:CreatedAt>2026-10-14T09:42:17Z</m:CreatedAt>',
         b'<m:CreatedAt>2099-01-01T00:00:00Z</m:CreatedAt>'),
        ('created_at_empty', b'<m:CreatedAt>2026-10-14T09:42:17Z</m:CreatedAt>',
         b'<m:CreatedAt/>'),
        ('created_at_missing', b'<m:CreatedAt>2026-10-14T09:42:17Z</m:CreatedAt>', b''),
        ('origin_empty', b'<m:Origin>MBR-PL-084</m:Origin>', b'<m:Origin/>'),
        ('destination_empty', b'<m:Destination>NET-SETTLEMENT</m:Destination>',
         b'<m:Destination/>'),
    ]
    # Read live header values: no dependence on one hard-coded timestamp or origin.
    for name, old, new in metadata:
        tag = old.split(b'>', 1)[0] + b'>'
        match_header = re.search(re.escape(tag) + rb'[^<]*</[^>]+>', src)
        if not match_header:
            raise ValueError('Source header changed: ' + name)
        wrapped(name, 'unsigned_header', active, (match_header.group(0), new))
    if len(cases) != 29:
        raise ValueError('Incorrect variant count: ' + str(len(cases)))
    return cases


def check_xml(xml):
    # Local syntax validation without fetching external DTD, no network requests.
    sanitized = re.sub(rb'<!DOCTYPE\s+[^>]*>', b'', xml, count=1)
    sanitized = sanitized.replace(b'&footer;', b'Meridian Clearing Network')
    import xml.etree.ElementTree as ET
    ET.fromstring(sanitized)


def make_request(base: str, path: str, body=None):
    method = 'POST' if body is not None else 'GET'
    headers = {'User-Agent': 'Meridian-CTF-Validation-Matrix/1.0',
               'Accept': 'application/json, */*'}
    if body is not None:
        headers['Content-Type'] = 'application/xml'
    req = urllib.request.Request(base + path, data=body, headers=headers,
                                 method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=16) as resp:
            return resp.status, resp.read(300000)
    except urllib.error.HTTPError as ex:
        return ex.code, ex.read(300000)


def sanitize(raw):
    try:
        obj = json.loads(raw.decode('utf-8', 'replace'))
    except ValueError:
        return {'detail': '(non-JSON body omitted)', 'token_returned': False}
    if not isinstance(obj, dict):
        return {'detail': '(unexpected response omitted)', 'token_returned': False}
    return {
        'ok': obj.get('ok') if isinstance(obj.get('ok'), bool) else None,
        'error': str(obj.get('error', ''))[:160],
        'detail': str(obj.get('detail', ''))[:240],
        'token_returned': bool(obj.get('reconciliation_token')),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('host', nargs='?', default='89.108.127.99')
    p.add_argument('port', nargs='?', type=int, default=8097)
    p.add_argument('--offline', type=Path)
    p.add_argument('--delay', type=float, default=2.0)
    p.add_argument('--output', type=Path,
                   default=Path('meridian_stage17_summary.json'))
    a = p.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9.\-]+', a.host) or not 1 <= a.port <= 65535:
        p.error('Invalid host or port')
    if not 0 <= a.delay <= 30:
        p.error('Delay out of range')
    base = f'http://{a.host}:{a.port}'
    if a.offline:
        source = a.offline.read_bytes()
    else:
        try:
            status, source = make_request(base, DOC)
        except Exception as exc:
            print('Source download failed:', exc)
            return 2
        if status != 200:
            print('Source HTTP', status, '— stop')
            return 2
    if not a.offline:
        try:
            status_b, raw_b = make_request(base, '/api/batches')
            if status_b != 200:
                raise ValueError(f'/api/batches returned HTTP {status_b}')
            rows = json.loads(raw_b).get('items', [])
            known = {item['id']: item['currency'] for item in rows}
            expected = {'CLR-2610-071': 'PLN', 'CLR-2610-068': 'EUR',
                        'CLR-2610-062': 'PLN', 'CLR-2610-058': 'EUR'}
            if any(known.get(k) != v for k, v in expected.items()):
                raise ValueError('Public batch/currency mapping changed')
        except Exception as exc:
            print('Batch preflight failed (no POSTs sent):', exc)
            return 2
    if b'<ds:SignatureValue>' not in source:
        print('Unexpected source: missing SignatureValue')
        return 2
    try:
        cases = build_cases(source)
    except ValueError as exc:
        print('XML generation aborted:', exc)
        return 2
    try:
        for group, name, xml in cases:
            check_xml(xml)
    except Exception as exc:
        print('XML syntax preflight failed:', exc)
        return 2
    if a.offline:
        for group, name, xml in cases:
            print(f'{name:30} bytes={len(xml)}, signed_id_count={xml.count(b"INST-071-A")}')
        print('Offline check completed. No network calls.')
        return 0
    report = {
        'stage': 17,
        'utc': dt.datetime.now(dt.timezone.utc).isoformat(),
        'hypothesis': 'How do normalization, field cardinality, active identifiers and unsigned headers affect routing vs historical authorization?',
        'note': 'GET source and POST reconcile only. No commit; no raw XML or tokens saved.',
        'results': [],
    }
    for index, (group, name, xml) in enumerate(cases):
        if index:
            time.sleep(a.delay)
        try:
            status, body = make_request(base, RECONCILE, xml)
        except Exception as exc:
            print(name, 'connection error:', exc)
            break
        info = sanitize(body)
        report['results'].append({'group': group, 'name': name, 'status': status, **info})
        print(f'{name:30} HTTP {status} {info.get("detail") or info.get("error")}')
        if status == 429:
            print('Rate limiting detected, stopping.')
            break
        if info['token_returned']:
            print('Reconciliation token returned; stopping WITHOUT commit.')
            break
    # Aggregate results by response and test group for fast team triage.
    response_counts = {}
    group_counts = {}
    unusual_cases = []
    expected = {'Historic authorization reference missing', 'Batch routing mismatch'}
    for item in report['results']:
        outcome = str(item['status']) + ': ' + (item.get('detail') or item.get('error', ''))
        response_counts[outcome] = response_counts.get(outcome, 0) + 1
        group_counts.setdefault(item['group'], {})
        grp = group_counts[item['group']]
        grp[outcome] = grp.get(outcome, 0) + 1
        if item.get('detail') not in expected or item['status'] not in (200, 422):
            unusual_cases.append(item['name'])
    report['analysis'] = {
        'response_counts': response_counts,
        'group_counts': group_counts,
        'distinctive_cases': unusual_cases,
    }
    a.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n',
                        encoding='utf-8')
    print('Saved:', a.output.resolve())
    print('Distinctive error cases:', report['analysis']['distinctive_cases'])
    return 0


if __name__ == '__main__':
    sys.exit(main())
