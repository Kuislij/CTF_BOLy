#!/usr/bin/env python3
"""E-ALT-005 offline SHA256 reference digest audit of historic Stage 3/4 XML.

Run: py meridian_alt05_digest_audit.py "meridian_ctf_handoff(1).zip"
Requires: py -m pip install lxml
No network calls. Output contains only sanitized metadata, no raw XML or keys.
"""
import argparse
import base64
import datetime as dt
import hashlib
import io
import json
from pathlib import Path
import zipfile

from lxml import etree

NS = {"m":"urn:meridian:clearing:2024",
      "ds":"http://www.w3.org/2000/09/xmldsig#"}
STAGES = ["meridian_stage3_dump.zip","meridian_stage4_dump.zip"]

def inspect_document(raw):
    parser=etree.XMLParser(load_dtd=False,no_network=True,
                           resolve_entities=False,recover=False)
    root=etree.fromstring(raw,parser)
    refs=root.xpath(".//ds:Signature/ds:SignedInfo/ds:Reference",namespaces=NS)
    if len(refs)!=1:return {"reference_count":len(refs)}
    ref=refs[0]
    uri=ref.get("URI","")
    if not uri.startswith("#"):return {"invalid_reference_uri":True}
    matching=root.xpath("//*[@Id=$name]",name=uri[1:])
    if len(matching)!=1:return {"matching_reference_nodes":len(matching)}
    signed=matching[0]
    canonical=etree.tostring(signed,method="c14n",exclusive=True,
                             with_comments=False)
    actual=base64.b64encode(hashlib.sha256(canonical).digest()).decode()
    expected=ref.xpath("./ds:DigestValue/text()",namespaces=NS)
    active=root.xpath("./m:Operations/m:Instruction",namespaces=NS)
    op=active[0].xpath("./m:Operation/text()",namespaces=NS) if active else []
    account=active[0].xpath("./m:Account/text()",namespaces=NS) if active else []
    return {
       "digest_matches":len(expected)==1 and expected[0].strip()==actual,
       "signed_and_active_same":bool(active and active[0] is signed),
       "active_instruction_count":len(active),
       "active_operation":op[0] if op else "",
       "active_account":account[0] if account else "",
       "reference_transform_correct":
          ref.xpath("./ds:Transforms/ds:Transform/@Algorithm",namespaces=NS)==
          ["http://www.w3.org/2001/10/xml-exc-c14n#"],
       "digest_algorithm_sha256":
          ref.xpath("./ds:DigestMethod/@Algorithm",namespaces=NS)==
          ["http://www.w3.org/2001/04/xmlenc#sha256"]
    }

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("handoff_zip",type=Path)
    parser.add_argument("--output",type=Path,default=Path("alt05_digest_audit.json"))
    args=parser.parse_args()
    result={"experiment":"E-ALT-005",
            "status":"OFFLINE_REVIEW_HISTORIC_TARGET_TRACES",
            "utc":dt.datetime.now(dt.timezone.utc).isoformat(),
            "target_requests":0,"flag_found":False,"stages":[]}
    with zipfile.ZipFile(args.handoff_zip) as outer:
        for stage in STAGES:
            raw=outer.read("materials/"+stage)
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                trace=json.loads(z.read("trace.json"))
                by_name={r.get("name"):r for r in trace}
                rows=[]
                for filename in z.namelist():
                    if not filename.startswith("payloads/") or not filename.endswith(".xml"):continue
                    label=filename.split("/")[-1][:-4]
                    evidence=by_name.get("reconcile_"+label,{})
                    try:
                        response=json.loads(evidence.get("response","{}"))
                    except (ValueError,TypeError):
                        response={}
                    rows.append({"test":label,**inspect_document(z.read(filename)),
                       "historic_http":evidence.get("status"),
                       "historic_detail":str(response.get("detail",""))[:120]})
                totals={
                   "stage":stage,"payloads":len(rows),
                   "matching_digests":sum(x.get("digest_matches") is True for x in rows),
                   "release_active":sum(x.get("active_operation")=="release" and
                                x.get("active_account")=="ESCROW-AUDIT-71" for x in rows),
                   "signed_node_differs":sum(x.get("signed_and_active_same") is False for x in rows),
                   "historic_auth_missing":sum(x.get("historic_http")==422 and
                         x.get("historic_detail")=="Historic authorization reference missing" for x in rows),
                }
                result["stages"].append(totals)
    result["total_tested"]=sum(s["payloads"] for s in result["stages"])
    result["all_38_match"]=result["total_tested"]==38 and all(
       all(stage[field]==stage["payloads"] for field in
           ("matching_digests","release_active","signed_node_differs","historic_auth_missing"))
       for stage in result["stages"])
    result["limitations"]=[
       "Reference digest match is NOT RSA SignatureValue verification.",
       "Historical server traces do not imply those signatures remain valid today.",
       "No authorization reference, receipt, token, or flag has been obtained."]
    args.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(result,ensure_ascii=False,indent=2))
    return 0 if result["all_38_match"] else 2

if __name__=="__main__":
    raise SystemExit(main())
