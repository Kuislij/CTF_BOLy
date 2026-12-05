#!/usr/bin/env python3
"""Stage 18: 36-case validation matrix for the organizer-authorized Meridian CTF.

Requires stage17_validation_matrix.py (GitHub) or meridian_stage17_validation_matrix.py
(previous downloaded Stage 17) in the same folder. Python stdlib only.
Usage: py stage18_error_precedence.py 89.108.127.99 8097
Offline: py stage18_error_precedence.py --offline original.xml
Only GET signed document + POST reconcile. NEVER calls commit.
"""
import argparse, datetime as dt, json, re, sys, time
from pathlib import Path
from collections import defaultdict, Counter
import urllib.error, urllib.request
import xml.etree.ElementTree as ET
try:
    import stage17_validation_matrix as base
except ImportError:
    try:
        import meridian_stage17_validation_matrix as base
    except ImportError as e:
        raise SystemExit("Place the Stage 17 Python module beside this file") from e

BATCH = b"<m:Batch>CLR-2610-071</m:Batch>"
CURRENCY = b"<m:Currency>PLN</m:Currency>"
DOC = "/api/documents/CLR-2610-071.xml"
ENDPOINT = "/api/imports/reconcile"
DTD = b'<!DOCTYPE m:ClearingEnvelope SYSTEM "file:///app/private/clearing.dtd">'
ACTIVE = re.compile(rb"(<m:Operations>)(<m:Instruction\b[\s\S]*?</m:Instruction>)(</m:Operations>)")

def field(xml, old, new):
    m = ACTIVE.search(xml)
    if not m or m.group(2).count(old) != 1:
        raise ValueError(f"Unexpected active instruction or field {old[:40]!r}")
    return xml[:m.start(2)] + m.group(2).replace(old, new, 1) + xml[m.end(2):]

def corrupt(xml, kind):
    marker = ("<ds:" + kind + ">").encode()
    at = xml.find(marker)
    if at < 0:
        raise ValueError("Missing signature field " + kind)
    p = at + len(marker)
    x = xml[p:p+1]
    if x not in [bytes([v]) for v in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"]:
        raise ValueError("Unexpected base64 signature field")
    return xml[:p] + (b"A" if x != b"A" else b"B") + xml[p+1:]

def prefix(xml, uri):
    return xml.replace(b"<m:ClearingEnvelope ",
                       b'<m:ClearingEnvelope xmlns:q="' + uri + b'" ', 1)

def cases(source):
    index = {name: xml for _, name, xml in base.make_cases(source)}
    original, wrapped = index["original_control"], index["wrapped_control"]
    signed = base.SIGNED_PATTERN.search(source).group(0)
    out = [("baseline", "original_control", original), ("baseline", "wrapped_control", wrapped)]
    def add(group, name, xml):
        if xml.count(signed) != 1: raise ValueError("Signed node changed: "+name)
        out.append((group,name,xml))
    batch_bad = field(wrapped, BATCH, b"<m:Batch>CLR-2610-999</m:Batch>")
    currency_bad = field(wrapped, CURRENCY, b"<m:Currency>EUR</m:Currency>")
    no_batch = field(wrapped, BATCH, b"")
    no_currency = field(wrapped, CURRENCY, b"")
    duplicate_id = field(wrapped, b'Id="INST-071-PROBE"', b'Id="INST-071-A"')
    for name,xml in [
        ("batch_bad_only",batch_bad),
        ("currency_bad_only",currency_bad),
        ("signature_bad_only",corrupt(wrapped,"SignatureValue")),
        ("digest_bad_only",corrupt(wrapped,"DigestValue")),
        ("batch_bad_signature_bad",corrupt(batch_bad,"SignatureValue")),
        ("batch_bad_digest_bad",corrupt(batch_bad,"DigestValue")),
        ("currency_bad_signature_bad",corrupt(currency_bad,"SignatureValue")),
        ("currency_bad_digest_bad",corrupt(currency_bad,"DigestValue")),
        ("missing_batch_signature_bad",corrupt(no_batch,"SignatureValue")),
        ("missing_currency_digest_bad",corrupt(no_currency,"DigestValue")),
        ("duplicate_signed_id_signature_bad",corrupt(duplicate_id,"SignatureValue")),
        ("missing_batch_currency_bad",field(no_batch,CURRENCY,b"<m:Currency>EUR</m:Currency>")),
    ]: add("precedence",name,xml)
    lexical = [
        ("batch_cdata",BATCH,b"<m:Batch><![CDATA[CLR-2610-071]]></m:Batch>"),
        ("currency_cdata",CURRENCY,b"<m:Currency><![CDATA[PLN]]></m:Currency>"),
        ("batch_decimal_ncr",BATCH,b"<m:Batch>CLR-2610-0&#55;1</m:Batch>"),
        ("currency_decimal_ncr",CURRENCY,b"<m:Currency>PL&#78;</m:Currency>"),
        ("batch_hex_ncr",BATCH,b"<m:Batch>CLR-2610-0&#x37;1</m:Batch>"),
        ("currency_hex_ncr",CURRENCY,b"<m:Currency>P&#x4C;N</m:Currency>"),
        ("batch_comment_split",BATCH,b"<m:Batch>CLR-2610-0<!-- split -->71</m:Batch>"),
        ("currency_comment_split",CURRENCY,b"<m:Currency>P<!-- split -->LN</m:Currency>"),
        ("batch_zero_width",BATCH,"<m:Batch>CLR-2610-071\u200b</m:Batch>".encode()),
        ("currency_zero_width",CURRENCY,"<m:Currency>PLN\u200b</m:Currency>".encode()),
        ("batch_nbsp",BATCH,"<m:Batch>\u00a0CLR-2610-071</m:Batch>".encode()),
        ("currency_nbsp",CURRENCY,"<m:Currency>PLN\u00a0</m:Currency>".encode()),
    ]
    for name,old,new in lexical: add("text_encoding",name,field(wrapped,old,new))
    for name,old,tag,entity,value in [
        ("batch_internal_entity",BATCH,b"m:Batch",b"routeBatch",b"CLR-2610-071"),
        ("currency_internal_entity",CURRENCY,b"m:Currency",b"routeCurrency",b"PLN"),
    ]:
        xml = field(wrapped,old,b"<"+tag+b">&"+entity+b";</"+tag+b">")
        if xml.count(DTD)!=1: raise ValueError("Unexpected DTD")
        new_dtd=(b'<!DOCTYPE m:ClearingEnvelope SYSTEM "file:///app/private/clearing.dtd" '
                 b'[<!ENTITY '+entity+b' "'+value+b'">]>')
        add("text_encoding",name,xml.replace(DTD,new_dtd,1))
    uri=b"urn:meridian:clearing:2024"
    wrong=b"urn:meridian:clearing:invalid"
    batch_alias=field(wrapped,BATCH,b"<q:Batch>CLR-2610-071</q:Batch>")
    curr_alias=field(wrapped,CURRENCY,b"<q:Currency>PLN</q:Currency>")
    add("selectors","same_uri_alias_batch",prefix(batch_alias,uri))
    add("selectors","same_uri_alias_currency",prefix(curr_alias,uri))
    add("selectors","wrong_uri_alias_batch",prefix(batch_alias,wrong))
    add("selectors","wrong_uri_alias_currency",prefix(curr_alias,wrong))
    add("selectors","nested_bad_batch_before_good",field(wrapped,BATCH,b"<m:Meta><m:Batch>CLR-2610-999</m:Batch></m:Meta>"+BATCH))
    add("selectors","nested_bad_currency_before_good",field(wrapped,CURRENCY,b"<m:Meta><m:Currency>EUR</m:Currency></m:Meta>"+CURRENCY))
    add("selectors","no_ns_bad_batch_before_good",field(wrapped,BATCH,b"<Batch>CLR-2610-999</Batch>"+BATCH))
    add("selectors","no_ns_bad_currency_before_good",field(wrapped,CURRENCY,b"<Currency>EUR</Currency>"+CURRENCY))
    assert len(out)==36 and len({n for _,n,_ in out})==36
    return out

def local_check(xml):
    copy=re.sub(rb'<!DOCTYPE\s+m:ClearingEnvelope\s+SYSTEM\s+"[^"]*"\s*(?:\[[\s\S]*?\])?\s*>',b"",xml,count=1)
    for k,v in [(b"&footer;",b"Internal use"),(b"&routeBatch;",b"CLR-2610-071"),(b"&routeCurrency;",b"PLN")]:
        copy=copy.replace(k,v)
    ET.fromstring(copy)

def request(baseurl,path,body=None):
    hdr={"User-Agent":"Meridian-CTF-Stage18/1.0","Accept":"application/json"}
    if body is not None: hdr["Content-Type"]="application/xml"
    req=urllib.request.Request(baseurl+path,data=body,headers=hdr,method="POST" if body is not None else "GET")
    op=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with op.open(req,timeout=20) as r: return r.status,r.read(300000)
    except urllib.error.HTTPError as ex: return ex.code,ex.read(300000)

def brief(raw):
    try: obj=json.loads(raw.decode("utf-8","replace"))
    except ValueError: return {"detail":"Non-JSON omitted","token_returned":False}
    if not isinstance(obj,dict): return {"detail":"Unexpected JSON omitted","token_returned":False}
    return {"ok":obj.get("ok") if isinstance(obj.get("ok"),bool) else None,
            "error":str(obj.get("error",""))[:120],
            "detail":str(obj.get("detail",""))[:200],
            "token_returned":bool(obj.get("reconciliation_token"))}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("host",nargs="?",default="89.108.127.99")
    p.add_argument("port",nargs="?",type=int,default=8097)
    p.add_argument("--offline",type=Path)
    p.add_argument("--delay",type=float,default=2.0)
    p.add_argument("--output",type=Path,default=Path("meridian_stage18_summary.json"))
    a=p.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9.\-]+",a.host) or not 1<=a.port<=65535:p.error("Bad host/port")
    if not 0<=a.delay<=30:p.error("Delay 0..30")
    root=f"http://{a.host}:{a.port}"
    if a.offline: src=a.offline.read_bytes()
    else:
        try: status,src=request(root,DOC)
        except Exception as e: print("Source unavailable:",e);return 2
        if status!=200: print("Source HTTP",status);return 2
    try:
        variants=cases(src)
        for group,name,xml in variants: local_check(xml)
    except (ValueError,ET.ParseError) as e:
        print("Offline XML check failed. No server requests:",e);return 2
    if a.offline:
        for group,name,xml in variants: print(f"{group:16} {name:40} {len(xml)} bytes")
        print("All 36 XML documents validated offline. No network calls.")
        return 0
    report={"stage":18,"utc":dt.datetime.now(dt.timezone.utc).isoformat(),
            "hypothesis":"Error precedence, text normalization, selector scope",
            "note":"Only GET source and POST reconcile; no commit/secret persistence",
            "results":[]}
    try:
        for i,(group,name,xml) in enumerate(variants):
            if i:time.sleep(a.delay)
            try: status,raw=request(root,ENDPOINT,xml)
            except Exception as e: print(name,"connection:",e);break
            data=brief(raw)
            report["results"].append({"group":group,"name":name,"status":status,**data})
            print(f"{i+1:02}/{len(variants)} {name:40} HTTP {status} {data.get('detail') or data.get('error')}")
            if status==429: print("Rate-limited: stop");break
            if status==200 or data["token_returned"]:print("New success/token: stop WITHOUT commit");break
    finally:
        counts=Counter(f"{r['status']}: {r.get('detail') or r.get('error')}" for r in report["results"])
        pergroup=defaultdict(Counter)
        for r in report["results"]:
            pergroup[r["group"]][f"{r['status']}: {r.get('detail') or r.get('error')}"]+=1
        report["analysis"]={"responses":dict(counts),"groups":{k:dict(v) for k,v in pergroup.items()}}
        a.output.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
        print("Saved:",a.output.resolve())
    return 0
if __name__=="__main__":sys.exit(main())
