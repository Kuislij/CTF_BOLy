#!/usr/bin/env python3
"""Stage 19: investigate signatures changing for byte-identical signed documents.

Run: py stage19_signature_lifecycle.py 89.108.127.99 8097
Optional: --baseline-zip meridian_stage8_real_dump.zip
Needs stage18_error_precedence.py and stage17_validation_matrix.py beside it.
Default: 10 GET original XML + 10 POST reconcile of that unchanged original;
four GET public metadata (24 calls), optional 1 old-original reconcile.
Never calls /api/imports/commit. Authorized CTF use only.
"""
import argparse
from collections import Counter
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import sys
import time
import zipfile

import stage18_error_precedence as base

SIG = re.compile(rb'<ds:SignatureValue>([^<]+)</ds:SignatureValue>')
INFO = re.compile(rb'<ds:SignedInfo>.*?</ds:SignedInfo>', re.S)
DIGEST = re.compile(rb'<ds:DigestValue>([^<]+)</ds:DigestValue>')
INST = re.compile(rb'<m:Instruction\s+Id="INST-071-A">.*?</m:Instruction>', re.S)
DOC = '/api/documents/CLR-2610-071.xml'
RECON = '/api/imports/reconcile'

def sha(b):
    return hashlib.sha256(b).hexdigest()[:20]

def fingerprint(doc):
    a, b, c, d = [pat.search(doc) for pat in [SIG, INFO, DIGEST, INST]]
    if not all([a, b, c, d]) or len(SIG.findall(doc)) != 1:
        raise ValueError('Signature and signed instruction expected exactly once')
    return {
        'signature_value_hash': sha(a.group(1)),
        'signed_info_hash': sha(b.group(0)),
        'digest_value_hash': sha(c.group(1)),
        'signed_instruction_hash': sha(d.group(0)),
        'without_signature_hash': sha(SIG.sub(b'<ds:SignatureValue>[redacted]</ds:SignatureValue>',doc)),
        'length':len(doc)
    }

def baseline(zip_path):
    with zipfile.ZipFile(zip_path) as z:
        for path in ('payloads/signature_original.xml',
                     'payloads/reconcile_original_control.xml',
                     'payloads/original_control.xml','payloads/reconcile_original.xml'):
            if path in z.namelist():
                body=z.read(path)
                fingerprint(body)
                return path,body
    raise ValueError('No unmodified original XML fixture in ZIP')

def public_get(baseurl,path):
    try:
        return base.send(baseurl,path)
    except Exception:
        return 0,b''

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('host',nargs='?',default='89.108.127.99')
    p.add_argument('port',nargs='?',type=int,default=8097)
    p.add_argument('--samples',type=int,default=10)
    p.add_argument('--delay',type=float,default=2.0)
    p.add_argument('--baseline-zip',type=Path)
    p.add_argument('--output',type=Path,default=Path('meridian_stage19_summary.json'))
    args=p.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9.\-]+',args.host) or not 1<=args.port<=65535:
        p.error('Invalid host or port')
    if not 1<=args.samples<=12 or not 0<=args.delay<=30:
        p.error('Samples must be 1..12 and delay 0..30')
    previous=None
    if args.baseline_zip:
        try:
            old_path, previous=baseline(args.baseline_zip)
        except (ValueError,OSError,zipfile.BadZipFile) as e:
            print('Invalid baseline ZIP:',e)
            return 2
    url=f'http://{args.host}:{args.port}'
    report={'stage':19,'utc':dt.datetime.now(dt.timezone.utc).isoformat(),
       'hypothesis':'Does server generate multiple signatures for an otherwise byte-identical signed document?',
       'notes':'No commit; no raw XML, cookie or token persisted.',
       'public_statuses':{},'samples':[],'old_signed_original':None}
    for key,path in [('status_before','/api/status'),('batches','/api/batches'),
                     ('manifest','/api/documents/compatibility/manifest.json')]:
        code,_=public_get(url,path)
        report['public_statuses'][key]=code
        print(key,code)
        if code==429:
            print('Rate limiting, stop.')
            return 2
    for i in range(args.samples):
        if i:time.sleep(args.delay)
        try:
            status,xml=base.send(url,DOC)
            if status!=200:
                print('Source HTTP',status)
                report['samples'].append({'index':i+1,'get_status':status})
                break
            row={'index':i+1,'get_status':status,**fingerprint(xml)}
            time.sleep(min(args.delay,1))
            status,raw=base.send(url,RECON,xml)
            row.update({'reconcile_status':status,**base.brief(raw)})
            report['samples'].append(row)
            print('%02d'% (i+1),row['signature_value_hash'],status,row.get('detail'))
            if status==429 or row.get('token_returned'):
                print('Rate limit or token detected, stop without commit.')
                break
        except Exception as e:
            print('Sampling stopped:',type(e).__name__)
            break
    latest=next((x for x in reversed(report['samples']) if 'signature_value_hash'in x),None)
    if previous is not None and latest and latest.get('reconcile_status')!=429:
        old=fingerprint(previous)
        result={'zip_entry':old_path,'signature_value_hash':old['signature_value_hash'],
                'same_sign_info':old['signed_info_hash']==latest['signed_info_hash'],
                'same_unsigned_document':old['without_signature_hash']==latest['without_signature_hash']}
        try:
            time.sleep(args.delay)
            status,raw=base.send(url,RECON,previous)
            result.update({'reconcile_status':status,**base.brief(raw)})
            print('Old original',status,result.get('detail'))
        except Exception as e:
            result['diagnostic_error']=type(e).__name__
        report['old_signed_original']=result
    code,_=public_get(url,'/api/status')
    report['public_statuses']['status_after']=code
    sig=Counter(row['signature_value_hash'] for row in report['samples']
                if 'signature_value_hash'in row)
    inf=Counter(row['signed_info_hash'] for row in report['samples']
                if 'signed_info_hash'in row)
    report['analysis']={'distinct_signatures':len(sig),'distinct_signed_infos':len(inf),
                        'signature_frequencies':dict(sig),
                        'different_signatures_same_signed_info':len(sig)>1 and len(inf)==1}
    args.output.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print('Saved:',args.output.resolve())
    return 0

if __name__=='__main__':
    sys.exit(main())
