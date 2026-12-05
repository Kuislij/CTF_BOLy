#!/usr/bin/env python3
"""E-ALT-005: audited, offline-only analysis of existing private Meridian trace ZIPs.
Python stdlib; no network, raw responses or secret values are written.
Usage:
py meridian_alt05_trace_audit.py --input "meridian_ctf_handoff(1).zip" --input meridian_stage10_dump.zip --input meridian_stage12_dump.zip
"""
import argparse
from collections import Counter, defaultdict
import io
import json
from pathlib import Path
import re
import zipfile

ROUTE = re.compile(r'^/api/[a-zA-Z0-9._/-]{1,140}$')
SENSITIVE = re.compile(r'(?i)\b(token|secret|cookie|password|signature|flag|auth-key|private-key)\b|CTF365\{')

def walk(data, location, depth=0):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for entry in archive.infolist():
            if entry.is_dir() or entry.file_size>1500000:continue
            body=archive.read(entry.filename)
            path=location+'/'+entry.filename
            if entry.filename.lower().endswith('.zip') and depth<2:
                yield from walk(body,path,depth+1)
            else:
                yield path,body

def clean_path(value):
    if not isinstance(value,str):return None
    path=value.split('?',1)[0].split('#',1)[0]
    return path if ROUTE.fullmatch(path) else None

def analyze(rows,location):
    if not isinstance(rows,list):return None
    status=Counter(); methods=Counter(); errors=Counter(); paths=defaultdict(Counter)
    for row in rows:
        if not isinstance(row,dict) or not isinstance(row.get('status'),int):continue
        code=row['status'];status[code]+=1
        methods[str(row.get('method','UNKNOWN')).upper()]+=1
        path=clean_path(row.get('path'))
        if path:paths[path][str(code)]+=1
        body=row.get('response_body',row.get('response'))
        if isinstance(body,str) and len(body)<10000:
            try: obj=json.loads(body)
            except ValueError:obj=None
            if isinstance(obj,dict):
                detail=obj.get('detail')
                if isinstance(detail,str) and len(detail)<128 and not SENSITIVE.search(detail):
                    errors[detail]+=1
    return {'trace':location,'status_counts':dict(status),'methods':dict(methods),
            'details':dict(errors),'route_statuses':{p:dict(v) for p,v in sorted(paths.items())}}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--input',type=Path,action='append',required=True)
    ap.add_argument('--output',type=Path,default=Path('meridian_alt05_audit.json'))
    args=ap.parse_args()
    traces=[]; manifest=None; mock_members=0
    for source in args.input:
        for name,body in walk(source.read_bytes(),source.name):
            if 'smoketest' in name.lower() or 'mock' in name.lower():
                mock_members+=1;continue
            if name.endswith('trace.json'):
                try:raw=json.loads(body)
                except ValueError:continue
                if isinstance(raw,dict):raw=raw.get('trace',raw.get('results',raw.get('requests')))
                row=analyze(raw,name)
                if row:traces.append(row)
            if name.endswith('/manifest.json') and 'meridian_dump.zip' in name:
                try:raw=json.loads(body)
                except ValueError:continue
                if isinstance(raw,list):
                    controls=[{'path':clean_path(r.get('path')),'status':r.get('status')}
                        for r in raw if isinstance(r,dict) and clean_path(r.get('path'))
                        and isinstance(r.get('status'),int)]
                    manifest={'source':name,'rows':len(raw),'public_api_get_results':controls}
    live=defaultdict(Counter)
    for t in traces:
        for route,codes in t['route_statuses'].items():live[route].update(codes)
    report={'experiment':'E-ALT-005','status':'OFFLINE_REVIEW',
        'target_requests':0,'input_names':[p.name for p in args.input],
        'real_trace_count':len(traces),'real_traces':traces,
        'initial_recon_manifest':manifest,
        'live_route_statuses':{p:dict(v) for p,v in sorted(live.items())},
        'excluded_mock_members':mock_members,
        'caveats':['HTTP 429 does not prove a nonexistent endpoint',
          'Observed source mentions are not confirmed live routes',
          'RCPT-local in excluded mock files is NOT a real receipt',
          'Old snapshots do not prove current deployment behavior',
          'No raw signed XML, response body, token, cookie, secret, or flag saved']}
    args.output.write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n',encoding='utf8')
    print('Real traces:',len(traces),'live unique paths:',len(live),
          'mock files excluded:',mock_members)
    print('Saved:',args.output.resolve())

if __name__=='__main__':main()
