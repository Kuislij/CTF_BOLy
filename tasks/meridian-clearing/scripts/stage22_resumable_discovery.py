#!/usr/bin/env python3
"""Stage 22: rate-limited, resumable Meridian API discovery.

Run: py stage21_authorization_discovery.py 89.108.127.99 8097
No credential headers, no XXE, no reconcile, no commit.
Creates meridian_stage22_summary.json without raw responses/secrets.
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

PLAN = [("GET","/api/__stage22_absent_control__","negative_control"),("GET","/api/authorizations","authorization"),("GET","/api/authorizations/historic","authorization"),("GET","/api/historic-authorizations","authorization"),("GET","/api/authorization-history","authorization"),("GET","/api/authorization","authorization"),("GET","/api/authorizations/CLR-2610-071","authorization"),("GET","/api/historic-authorizations/CLR-2610-071","authorization"),("GET","/api/archives","authorization"),("GET","/api/archive","authorization"),("GET","/api/archive/replay","authorization"),("GET","/api/audit","authorization"),("GET","/api/audit/history","authorization"),("GET","/api/ledger","authorization"),("GET","/api/reconciliation","authorization"),("GET","/api/operations","authorization"),("GET","/api/documents/archive","authorization"),("GET","/api/batches/CLR-2610-071","batch_context"),("GET","/api/batches/CLR-2610-071/history","batch_context"),("GET","/api/batches/CLR-2610-071/authorization","batch_context"),("GET","/api/batches/CLR-2610-071/authorizations","batch_context"),("GET","/api/imports/history","batch_context"),("GET","/api/imports/authorizations","batch_context"),("GET","/api/imports/authorization","batch_context"),("GET","/api/reconciliation/history","batch_context"),("GET","/api/reconciliation/authorization","batch_context"),("GET","/api/reconciliations","batch_context"),("GET","/api/receipts","batch_context"),("GET","/api/receipts/CLR-2610-071","batch_context"),("GET","/api/documents/archive/CLR-2610-071","compatibility"),("GET","/api/documents/compatibility/authorization-history.txt","compatibility"),("GET","/api/documents/compatibility/issuer-authorizations.json","compatibility"),("GET","/api/migration","compatibility"),("GET","/api/migration/manifest","compatibility"),("GET","/api/legacy","compatibility"),("GET","/api/legacy/authorizations","compatibility"),("GET","/api/audit/replay","compatibility"),("GET","/openapi.json","documentation"),("GET","/swagger.json","documentation"),("GET","/api/openapi.json","documentation"),("GET","/api/docs","documentation"),("GET","/robots.txt","documentation"),("GET","/sitemap.xml","documentation"),("OPTIONS","/api/imports/preview","method_inventory"),("OPTIONS","/api/imports/reconcile","method_inventory"),("OPTIONS","/api/imports/commit","method_inventory"),("OPTIONS","/api/authorizations","method_inventory"),("OPTIONS","/api/__stage22_absent_control__","method_inventory")]
NEGATIVE = '/api/__stage22_absent_control__'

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
    p.add_argument('--delay',type=float,default=4)
    p.add_argument('--batch-size',type=int,default=5)
    p.add_argument('--batch-pause',type=float,default=75)
    p.add_argument('--max-requests',type=int,default=48)
    p.add_argument('--timeout',type=float,default=12)
    p.add_argument('--state',type=Path,default=Path('meridian_stage22_state.json'))
    p.add_argument('--output',type=Path,default=Path('meridian_stage22_summary.json'))
    p.add_argument('--self-test',action='store_true')
    args=p.parse_args()
    if args.self_test:
        assert len(PLAN)==48
        assert len({(m,route) for m,route,group in PLAN})==48
        assert all(m in ('GET','OPTIONS') for m,route,group in PLAN)
        print('48 read-only tests; no network call')
        return 0
    if not re.fullmatch(r'[A-Za-z0-9.-]+',args.host) or not 1<=args.port<=65535:
        p.error('Invalid target')
    if not 0<=args.delay<=60 or not 0<=args.batch_pause<=3600 or not 1<=args.batch_size<=20:
        p.error('Invalid pacing')
    if not 1<=args.max_requests<=100:
        p.error('Invalid request count')
    if args.state.exists():
        saved=json.loads(args.state.read_text(encoding='utf-8'))
        if saved.get('target') != f'{args.host}:{args.port}':
            p.error('State belongs to a different target')
        rows=saved.get('rows',[])
        before=saved.get('retry_after_utc')
        if before and dt.datetime.now(dt.timezone.utc)<dt.datetime.fromisoformat(before):
            print('429 cooldown in effect until',before)
            return 3
    else:
        rows=[]
    completed={(r['method'],r['path']) for r in rows if r.get('status')!=429}
    queue=[(m,path,phase) for m,path,phase in PLAN if (m,path) not in completed]
    state={'rows':rows,'last':0.0,'seen':set(completed),'found_links':set(),'stop':False}
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    ran=0
    rate_at=None
    def save():
        persistent={'stage':22,'target':f'{args.host}:{args.port}',
                    'rows':[r for r in state['rows'] if r.get('status')!=429],
                    'retry_after_utc':rate_at}
        tmp=args.state.with_suffix('.tmp')
        tmp.write_text(json.dumps(persistent,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        tmp.replace(args.state)
        valid=persistent['rows']
        seen={(r['method'],r['path']) for r in valid}
        report={'stage':22,'utc':dt.datetime.now(dt.timezone.utc).isoformat(),
                'note':'GET/OPTIONS only, no raw HTTP responses or credentials stored',
                'results':valid,
                'analysis':{'completed':len(valid),
                            'remaining':len([1 for m,p,g in PLAN if (m,p) not in seen]),
                            'by_status':dict(Counter(str(r['status']) for r in valid)),
                            'interesting':[{'path':r['path'],'status':r['status']}
                                           for r in valid if r['method']=='GET'
                                           and r['path']!=NEGATIVE
                                           and r['status'] in (200,401,403,405)],
                            'rate_limited':bool(rate_at),
                            'retry_after_utc':rate_at}}
        args.output.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',
                               encoding='utf-8')
    try:
        for method,path,phase in queue:
            if ran>=args.max_requests: break
            if ran>0:
                time.sleep(args.batch_pause if ran%args.batch_size==0 else args.delay)
            collect(f'http://{args.host}:{args.port}',method,path,phase,opener,0,
                    state,args.timeout)
            ran+=1
            if state['stop']:
                rate_at=(dt.datetime.now(dt.timezone.utc)+
                         dt.timedelta(seconds=120)).isoformat()
                state['rows']=[r for r in state['rows'] if r.get('status')!=429]
                state['seen'].discard((method,path))
                print('429: stop, no more requests. Resume after',rate_at)
                save()
                break
            save()
    except KeyboardInterrupt:
        print('Interrupted; saving progress')
    finally:
        save()
    print('Completed total:',len(state['rows']),
          'Still pending:',len([1 for m,path,g in PLAN if (m,path) not in state['seen']]))
    print('Summary:',args.output.resolve())
    print('State:',args.state.resolve())
    return 0

if __name__=='__main__':
    sys.exit(main())
