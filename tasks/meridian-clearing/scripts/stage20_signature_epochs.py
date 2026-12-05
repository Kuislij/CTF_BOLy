#!/usr/bin/env python3
"""Stage 20: compare historic signed XML epochs and legacy compatibility.

Run: py stage20_signature_epochs.py 89.108.127.99 8097
Optional: --stage8 'meridian_stage8_real_dump(1).zip' --stage10 meridian_stage10_dump.zip
Needs stage18_error_precedence.py and stage17_validation_matrix.py beside it.
With two historic archives: 3 public GET, 1 fresh XML GET, 3 preview POST, 15 reconcile POST, and 1 status GET (23 requests).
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


def version_24(xml):
    if xml.count(b'Version="3.1"') != 1:
        raise ValueError('Document version changed unexpectedly')
    return xml.replace(b'Version="3.1"', b'Version="2.4"', 1)

def wrap_epoch(xml, release=False):
    m = INST.search(xml)
    if not m:
        raise ValueError('Signed instruction not found')
    signed = m.group(0)
    old = b'<m:Operations>'+signed+b'</m:Operations>'
    if xml.count(old)!=1 or xml.count(b'<m:Extensions/>')!=1:
        raise ValueError('Unexpected signed XML structure')
    active = (b'<m:Instruction Id="INST-071-POST"><m:Batch>CLR-2610-071</m:Batch>'
              b'<m:Account>ESCROW-AUDIT-71</m:Account><m:Operation>release</m:Operation>'
              b'<m:Amount>0.00</m:Amount><m:Currency>PLN</m:Currency></m:Instruction>') if release else (
              signed.replace(b'Id="INST-071-A"',b'Id="INST-071-POST"'))
    out = xml.replace(old,b'<m:Operations>'+active+b'</m:Operations>',1)
    out = out.replace(b'<m:Extensions/>',
                      b'<m:Extensions><m:Archive>'+signed+b'</m:Archive></m:Extensions>',1)
    if out.count(signed)!=1:
        raise ValueError('Signed node not retained exactly once')
    return out

def epoch_cases(label, xml):
    return [
        (label+'_v31_original',xml),
        (label+'_v24_original',version_24(xml)),
        (label+'_v31_wrapped_same',wrap_epoch(xml)),
        (label+'_v31_wrapped_release',wrap_epoch(xml,True)),
        (label+'_v24_wrapped_release',version_24(wrap_epoch(xml,True))),
    ]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('host',nargs='?',default='89.108.127.99')
    p.add_argument('port',nargs='?',type=int,default=8097)
    p.add_argument('--stage8',type=Path)
    p.add_argument('--stage10',type=Path)
    p.add_argument('--delay',type=float,default=2.0)
    p.add_argument('--output',type=Path,default=Path('meridian_stage20_summary.json'))
    args=p.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9.\-]+',args.host) or not 1<=args.port<=65535:
        p.error('Invalid target address')
    if not 0<=args.delay<=30:
        p.error('Delay must be 0..30')
    url=f'http://{args.host}:{args.port}'
    archives={}
    for key,path in [('stage8',args.stage8),('stage10',args.stage10)]:
        if path:
            try: _, archives[key]=baseline(path)
            except Exception as e:
                print('Cannot read',key,'archive:',e)
                return 2
    try:
        status,current=base.send(url,DOC)
        if status!=200:
            print('Source HTTP',status);return 2
        samples={'current':current,**archives}
        fp={k:fingerprint(xml) for k,xml in samples.items()}
        for k,f in fp.items():
            if f['signed_info_hash']!=fp['current']['signed_info_hash'] or f['signed_instruction_hash']!=fp['current']['signed_instruction_hash']:
                print('Historic signed content differs from current; aborting:',k)
                return 2
        print('Validated signature epochs:',{k:v['signature_value_hash'] for k,v in fp.items()})
        cases=[case for key,xml in samples.items() for case in epoch_cases(key,xml)]
    except Exception as e:
        print('Source validation failed:',str(e));return 2

    report={'stage':20,'utc':dt.datetime.now(dt.timezone.utc).isoformat(),
       'hypothesis':'Does current verifier recognize old signatures under MCL 2.4 / archive replay contexts?',
       'notes':'No commit; no raw XML, cookie or token persisted.',
       'signature_fingerprints':fp,'results':[]}
    def record(name,method,path,body=None):
        status,raw=base.send(url,path,body)
        row={'name':name,'method':method,'status':status}
        if method in ('PREVIEW','RECONCILE'):
            row.update(base.brief(raw))
            if method=='PREVIEW':
                try:
                    decoded=json.loads(raw)
                    row['signature_state']=str(decoded.get('signature_state',''))[:60]
                except Exception: pass
        report['results'].append(row)
        print(f'{name:40} [{status}] {row.get("detail") or row.get("error","")}')
        return status,row
    def pause():
        if args.delay:time.sleep(args.delay)

    try:
        for name,path in [('public_status','/api/status'),('public_batches','/api/batches'),
                          ('public_manifest','/api/documents/compatibility/manifest.json')]:
            code,row=record(name,'GET',path)
            if code==429:break
            pause()
        else:
            for label,xml in samples.items():
                code,row=record(label+'_preview','PREVIEW','/api/imports/preview',xml)
                if code==429 or row.get('token_returned'):break
                pause()
            else:
                for name,xml in cases:
                    code,row=record(name,'RECONCILE',RECON,xml)
                    if code==429 or row.get('token_returned'):
                        print('Rate limit or token detected. No commit will be sent.')
                        break
                    pause()
                code,row=record('public_status_end','GET','/api/status')
    except Exception as e:
        report['stopped_for']=type(e).__name__
        print('Stopped for',type(e).__name__)
    report['analysis']={
        'count':len(report['results']),
        'reconcile_counts':dict(Counter(f"{x.get('status')}: {x.get('detail')}" for x in report['results'] if x['method']=='RECONCILE')),
        'signature_epochs':{k:v['signature_value_hash'] for k,v in fp.items()},
    }
    args.output.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print('Saved:',args.output.resolve())
    return 0

if __name__=='__main__':
    sys.exit(main())
