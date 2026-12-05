#!/usr/bin/env python3
"""ALT014: safe malformed-XML commit proof-header comparison. CTF use only.
Never sends a valid XML document or real proof; impossible to request a settlement.
"""
import json,time,urllib.error,urllib.request
TARGET='http://89.108.127.99:8097/api/imports/commit'
BODY=b'<not-xml'
OP=urllib.request.build_opener(urllib.request.ProxyHandler({}))
def request(with_bogus_header):
    hdr={'User-Agent':'Meridian-CTF-ALT014/1.0','Accept':'application/json',
         'Content-Type':'application/xml'}
    if with_bogus_header:hdr['X-Meridian-Reconciliation']='ALT014_INVALID_NONCE'
    req=urllib.request.Request(TARGET,data=BODY,method='POST',headers=hdr)
    try:
        with OP.open(req,timeout=12) as res:return res.status,res.read(10000)
    except urllib.error.HTTPError as ex:return ex.code,ex.read(10000)
def safe(status,data):
    try:v=json.loads(data)
    except ValueError:v={}
    if not isinstance(v,dict):v={}
    detail=v.get('detail') if isinstance(v.get('detail'),str) else ''
    known={'Reconciliation proof expired or invalid','One active instruction is required',
           'Invalid signature container','Historic authorization reference missing',
           'Document rejected','Missing content'}
    return {'status':status,'known_detail':detail if detail in known else 'other',
            'detail_length':len(detail),'has_token':bool(v.get('reconciliation_token')),
            'flag_like':b'CTF365{' in data}
def main():
    first_status,first=request(False)
    print('ALT014 missing_header',json.dumps(safe(first_status,first)))
    if first_status==429:return
    time.sleep(2.4)
    other_status,other=request(True)
    print('ALT014 bogus_nonempty_header',json.dumps(safe(other_status,other)))
if __name__=='__main__':main()
