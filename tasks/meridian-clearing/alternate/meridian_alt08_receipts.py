#!/usr/bin/env python3
"""ALT-008: three grounded settled-batch receipt lookups, no mutation.
A positive response is RSA-OAEP encrypted BEFORE writing to GitHub logs.
Repo holds only the public key; private key stays off GitHub.
"""
import base64
import datetime as dt
import hashlib
import json
from pathlib import Path
import subprocess
import time
import urllib.error
import urllib.request

BASE="http://89.108.127.99:8097"
IDS=["CLR-2610-068","CLR-2610-062","CLR-2610-058"]
PUB=Path(__file__).with_name("alt08_public.pem")

def encrypt(data):
    chunks=[]
    for i in range(0,len(data),240):
        proc=subprocess.run(["openssl","pkeyutl","-encrypt","-pubin",
          "-inkey",str(PUB),"-pkeyopt","rsa_padding_mode:oaep",
          "-pkeyopt","rsa_oaep_md:sha256"],input=data[i:i+240],
          stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True)
        chunks.append(base64.b64encode(proc.stdout).decode("ascii"))
    return chunks

def get(batch):
    path="/api/receipts/"+batch
    request=urllib.request.Request(BASE+path,method="GET",
             headers={"User-Agent":"Meridian-CTF-ALT08/1.0","Accept":"application/json"})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request,timeout=12) as res:return res.status,res.read(12001),res.headers.get("Content-Type","")
    except urllib.error.HTTPError as ex:return ex.code,ex.read(12001),ex.headers.get("Content-Type","")

def main():
    report={"experiment":"E-ALT-008","timestamp_utc":dt.datetime.now(dt.timezone.utc).isoformat(),
       "method":"3 GET known settled-batch IDs; encrypted full bodies on any non-404 response",
       "results":[],"raw_positive_published":False}
    for i,batch in enumerate(IDS):
        if i:time.sleep(2.5)
        try:
            status,body,ctype=get(batch)
            row={"id":batch,"status":status,"bytes":len(body),
                 "content_type":ctype[:80],"sha256":hashlib.sha256(body).hexdigest(),
                 "body_truncated":len(body)>12000}
            if status not in (404,429):
                row["ciphertext_oaep_sha256_3072"]=encrypt(body[:12000])
                row["ciphertext_chunks"]=len(row["ciphertext_oaep_sha256_3072"])
            report["results"].append(row)
            if status==429:break
        except Exception as e:
            report["results"].append({"id":batch,"error_type":type(e).__name__})
            break
    print(json.dumps(report,indent=2))
    Path("meridian_alt08_summary.json").write_text(json.dumps(report,indent=2)+"\n")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
