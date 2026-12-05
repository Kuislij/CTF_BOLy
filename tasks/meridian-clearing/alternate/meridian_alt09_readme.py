#!/usr/bin/env python3
"""ALT-009: single read-only CTF check for source README documentation; encrypted results."""
import json,time,hashlib
from meridian_alt07_git_metadata import request,make,seal
def main():
    s,raw=request('/api/documents/CLR-2610-071.xml')
    print('ALT009 published document HTTP',s,'length',len(raw))
    if s!=200:return
    time.sleep(2.4)
    code,response=request('/api/imports/preview',make(raw,'/app/README.md'))
    try:obj=json.loads(response)
    except ValueError:obj={}
    if not isinstance(obj,dict):obj={}
    narrative=obj.get('narrative','')
    detail=obj.get('detail','')
    if not isinstance(narrative,str):narrative=''
    if not isinstance(detail,str):detail=''
    print('ALT009 encrypted result',json.dumps({'http':code,
      'narrative_len':len(narrative),'narrative_sha256':hashlib.sha256(narrative.encode()).hexdigest(),
      'detail_len':len(detail),'encrypted_narrative':seal(narrative),
      'encrypted_detail':seal(detail),
      'possible_flag': 'CTF365{' in narrative+detail}))
if __name__=='__main__':main()
