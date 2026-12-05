#!/usr/bin/env python3
"""Stage 21: read-only Meridian historic authorization discovery.

Run: py stage21_authorization_discovery.py 89.108.127.99 8097
No credential headers, no XXE, no reconcile, no commit.
Creates meridian_stage21_summary.json without raw responses/secrets.
Run only against the organizer-approved CTF target.
"""
import argparse
from collections import Counter
import datetime as dt
import hashlib
from html import unescape
import json
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE_DOCS = [
    '/', '/static/app.js', '/api/status', '/api/batches',
    '/api/documents/compatibility/manifest.json',
    '/api/documents/compatibility/resolver-2026-10.log',
    '/api/documents/compatibility/clearing-dtd.diff',
    '/api/documents/compatibility/route-review.txt',
    '/api/documents/clearing-migration-note.txt',
    '/api/documents/CLR-2610-071.xml',
    '/robots.txt', '/sitemap.xml',
    '/openapi.json', '/swagger.json', '/api/openapi.json', '/api/docs'
]
AUTH_ROUTES = [
    '/api/authorizations', '/api/authorizations/historic',
    '/api/historic-authorizations', '/api/authorization-history',
    '/api/archive', '/api/archives', '/api/audit', '/api/audit/history',
    '/api/ledger', '/api/reconciliation', '/api/operations',
    '/api/documents/archive'
]
METHOD_ROUTES = [
    '/api/imports/preview', '/api/imports/reconcile', '/api/imports/commit',
    '/api/authorizations', '/api/authorizations/historic',
    '/api/historic-authorizations', '/api/archive',
    '/api/reconciliation', '/api/__stage21_negative_control__'
]
NEGATIVE = '/api/__stage21_negative_control__'
HINT = re.compile(r'(?i)historic|authori[sz]|audit|archive|migration|replay|issuer|reference|ledger|mapping|register|posting|compatib|route')
POSSIBLE_DOC = re.compile(r'(?<![A-Za-z0-9])(?:/api/documents/[A-Za-z0-9_./-]+\.(?:txt|json|log|diff|md|xml)|[A-Za-z0-9_.-]+\.(?:txt|json|log|diff|md|xml))')
SECRET = re.compile(r'(?:CTF365\{[^}]*\}|[a-fA-F0-9]{36,}|[A-Za-z0-9+/=_-]{70,})')
TAG = re.compile(r'<[^>]+>')
MAX_BODY = 130000


def redact(s):
    s = SECRET.sub('[redacted]', s)
    return re.sub(r'(?i)\b(?:token|secret|password)\s*[=:]\s*[^ \t,;]+', '[credential omitted]', s)


def extracts(body, content_type):
    s = body.decode('utf-8', 'replace')
    s = re.sub(r'<ds:(?:SignatureValue|DigestValue)>.*?</ds:(?:SignatureValue|DigestValue)>',
               '[signature omitted]', s, flags=re.I | re.S)
    if 'html' in content_type.lower():
        s = re.sub(r'<script\b.*?</script>', ' ', s, flags=re.I | re.S)
        s = TAG.sub(' ', s)
    s = re.sub(r'\s+', ' ', unescape(s))
    spans = []
    for m in HINT.finditer(s):
        a,b = max(0, m.start()-85), min(len(s),m.end()+130)
        if spans and a <= spans[-1][1]:
            spans[-1] = (spans[-1][0], max(b,spans[-1][1]))
        else:
            spans.append((a,b))
        if len(spans)>=8: break
    return [redact(s[a:b])[:300] for a,b in spans]


def links(body, parent):
    text = body.decode('utf-8','replace')
    found = set()
    for entry in POSSIBLE_DOC.findall(text)[:120]:
        u = urllib.parse.urljoin(parent, entry)
        p = urllib.parse.urlsplit(u)
        par = urllib.parse.urlsplit(parent)
        if p.netloc != par.netloc or p.query or p.fragment:
            continue
        if not (p.path.startswith('/api/documents/') and '..' not in p.path.split('/')):
            continue
        found.add(p.path)
    return found


def collect(base, method, path, tag, opener, delay, state, timeout):
    if (method,path) in state['seen'] or state['stop']:
        return
    state['seen'].add((method,path))
    elapsed = time.monotonic()-state['last']
    if elapsed < delay: time.sleep(delay-elapsed)
    request = urllib.request.Request(base+path, method=method, headers={
        'User-Agent':'Meridian-Stage21-PublicInventory/1.0',
        'Accept':'application/json,text/plain,application/xml,text/html,*/*'
    })
    try:
        state['last']=time.monotonic()
        with opener.open(request,timeout=timeout) as response:
            status=response.status
            body=response.read(MAX_BODY+1)
            ctype=response.headers.get('Content-Type','')
            allow=response.headers.get('Allow','')
    except urllib.error.HTTPError as ex:
        status=ex.code
        body=ex.read(MAX_BODY+1)
        ctype=ex.headers.get('Content-Type','')
        allow=ex.headers.get('Allow','')
    except Exception as ex:
        state['rows'].append({'phase':tag,'method':method,'path':path,
                              'status':-1,'issue':type(ex).__name__})
        print(method,path,type(ex).__name__)
        return
    row={'phase':tag,'method':method,'path':path,'status':status}
    if allow: row['allow']=allow[:150]
    if method=='GET':
        row['content_type']=ctype[:90]
        row['length_seen']=len(body)
        row['sha256_prefix']=hashlib.sha256(body).hexdigest()[:14]
        if status==200 and len(body)<=MAX_BODY:
            if tag in ('public','linked'):
                row['snippets']=extracts(body,ctype)
                state['found_links'].update(links(body,base+path))
                if 'json' in ctype or path.endswith('.json'):
                    try:
                        obj=json.loads(body)
                        if isinstance(obj,dict):row['json_keys']=list(obj.keys())[:40]
                    except (ValueError,UnicodeError):pass
            elif tag=='candidate':
                row['auth_keyword_seen']=bool(HINT.search(body.decode('utf-8','replace')))
    if status==429:state['stop']=True
    state['rows'].append(row)
    print(f'{method:7} {path:55} {status}')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('host',nargs='?',default='89.108.127.99')
    p.add_argument('port',nargs='?',type=int,default=8097)
    p.add_argument('--delay',type=float,default=1.5)
    p.add_argument('--timeout',type=float,default=12)
    p.add_argument('--max-linked',type=int,default=12)
    p.add_argument('--output',type=Path,default=Path('meridian_stage21_summary.json'))
    args=p.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9.-]+',args.host) or not 1<=args.port<=65535:
        p.error('Invalid target')
    if not 0<=args.delay<=30 or not 1<=args.timeout<=60 or not 0<=args.max_linked<=20:
        p.error('Invalid limits')
    base=f'http://{args.host}:{args.port}'
    state={'rows':[],'last':0.0,'seen':set(),'found_links':set(),'stop':False}
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def probe(method,path,phase):
        collect(base,method,path,phase,opener,args.delay,state,args.timeout)
    try:
        for path in BASE_DOCS:
            probe('GET',path,'public')
            if state['stop']:break
        if not state['stop']:
            for path in sorted(state['found_links']-set(BASE_DOCS))[:args.max_linked]:
                probe('GET',path,'linked')
                if state['stop']:break
        if not state['stop']:
            for path in AUTH_ROUTES+[NEGATIVE]:
                probe('GET',path,'candidate' if path!=NEGATIVE else 'negative')
                if state['stop']:break
        if not state['stop']:
            for path in METHOD_ROUTES:
                probe('OPTIONS',path,'method_inventory')
                if state['stop']:break
    except KeyboardInterrupt:
        print('Interrupted; saving partial report')
    rows=state['rows']
    analysis={
        'requests':len(rows),
        'status_counts':dict(Counter(str(row['status']) for row in rows)),
        'promising_candidates':[{'path':r['path'],'status':r['status']} for r in rows
            if r['phase']=='candidate' and r['status'] in (200,201,202,401,403,405)],
        'method_inventory':[{'path':r['path'],'status':r['status'],'allow':r.get('allow','')}
                            for r in rows if r['phase']=='method_inventory'],
        'linked_paths':sorted(state['found_links'])[:60],
        'rate_limit':state['stop']
    }
    report={'stage':21,'utc':dt.datetime.now(dt.timezone.utc).isoformat(),
       'goal':'Find the historic-authorization reference source from public docs and endpoints',
       'note':'GET and OPTIONS only. No commit, reconcile, preview, XXE, cookies or raw XML saved.',
       'results':rows,'analysis':analysis}
    args.output.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print('Saved',args.output.resolve(),'requests',len(rows))
    return 0


if __name__=='__main__':
    sys.exit(main())
