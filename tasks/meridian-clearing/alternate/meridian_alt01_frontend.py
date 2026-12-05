#!/usr/bin/env python3
"""E-ALT-001: read-only Meridian frontend archaeology. Python stdlib only.
Run: py meridian_alt01_frontend.py
Returns: meridian_alt01_dump.zip (KEEP PRIVATE, upload to chat for analysis).
"""
import datetime as dt
import hashlib
from html.parser import HTMLParser
import io
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

BASE="http://89.108.127.99:8097"
WATCH=re.compile(r"(?i)historic|authori[sz]|receipt|archive|escrow|replay|reconcil|proof|/api/")
MAP=re.compile(r"sourceMappingURL\s*=\s*(\S+)")
API=re.compile(r"""['"`](/api/[a-zA-Z0-9_/.?={}&%:-]+)""")
class Parser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts=[]
    def handle_starttag(self,tag,attrs):
        x=dict(attrs)
        if tag=="script" and x.get("src"): self.scripts.append(x["src"])
        if tag=="link" and x.get("rel") in ("preload","modulepreload") and x.get("href") and x.get("as") in (None,"script"):
            self.scripts.append(x["href"])
def resolve(value,parent=BASE+"/"):
    u=urllib.parse.urljoin(parent,value)
    p=urllib.parse.urlsplit(u)
    return u if p.scheme+"://"+p.netloc==BASE else None
def digest(b): return hashlib.sha256(b).hexdigest()
def main():
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    seen={}; rows=[]; previous=0.; stopped=False
    def get(url,name,limit=1000000):
        nonlocal previous,stopped
        if not url or url in seen or stopped: return seen.get(url)
        if resolve(url)!=url: return None
        time.sleep(max(0,2.1-(time.monotonic()-previous))) if previous else None
        previous=time.monotonic()
        req=urllib.request.Request(url,method="GET",headers={"User-Agent":"Meridian-CTF-ALT01/1.0"})
        try:
            with opener.open(req,timeout=12) as res: status=res.status; data=res.read(limit+1); headers=dict(res.headers.items())
        except urllib.error.HTTPError as ex: status=ex.code; data=ex.read(limit+1); headers=dict(ex.headers.items())
        except (OSError,ValueError) as ex:
            rows.append({"name":name,"status":0,"error_type":type(ex).__name__}); stopped=True; return None
        data=data[:limit]
        row={"name":name,"path":urllib.parse.urlsplit(url).path,"status":status,"sha256":digest(data),"bytes":len(data),"source_map_header":headers.get("SourceMap",headers.get("X-SourceMap",""))}
        rows.append(row)
        if status==429: stopped=True
        if status!=200: return None
        seen[url]=(data,row); return seen[url]
    scripts=[]
    for page in ["/","/receipts","/settlements"]:
        u=BASE+page; got=get(u,"page:"+page,350000)
        if not got: continue
        p=Parser(); p.feed(got[0].decode("utf8","replace"))
        for href in p.scripts:
            v=resolve(href,u)
            if v and (".js" in urllib.parse.urlsplit(v).path) and v not in scripts: scripts.append(v)
    maps=[]
    for i,url in enumerate(scripts[:6]):
        got=get(url,"script:"+str(i))
        if not got: continue
        src=got[0].decode("utf8","replace")
        for value in MAP.findall(src)+[got[1]["source_map_header"],urllib.parse.urlsplit(url).path+".map"]:
            if not value: continue
            v=resolve(value,url)
            if v and v not in maps: maps.append(v)
    for i,url in enumerate(maps[:4]): get(url,"map:"+str(i),1200000)
    assets=[]; apis=set()
    for url,(raw,row) in seen.items():
        src=raw.decode("utf8","replace"); matches=WATCH.findall(src)
        for route in API.findall(src): apis.add(route.split("?")[0][:140])
        item={"path":row["path"],"sha256":row["sha256"],"keyword_matches":len(matches)}
        if row["path"].endswith(".map"):
            try:
                obj=json.loads(src)
                sources=obj.get("sources",[]); bodies=obj.get("sourcesContent",[])
                item["map_source_count"]=len(sources)
                item["interesting_sources"]=[{"index":i,"name":str(p)[:200]} for i,p in enumerate(sources[:250]) if WATCH.search(str(p)) or (i<len(bodies) and isinstance(bodies[i],str) and WATCH.search(bodies[i]))][:40]
            except (ValueError,AttributeError,TypeError): item["map_parse_error"]=True
        assets.append(item)
    report={"experiment":"E-ALT-001","time_utc":dt.datetime.now(dt.timezone.utc).isoformat(),"target":BASE,
            "method":"GET-only, 3 public pages, max 6 linked JS and 4 maps",
            "results":rows,"assets":assets,"api_literals":sorted(apis)[:70],"stopped":stopped,
            "finding":"Local helper output, not proof of an authorization bypass. No reconcile or commit requests."}
    with zipfile.ZipFile("meridian_alt01_dump.zip","w",compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("summary.json",json.dumps(report,indent=2,ensure_ascii=False))
        for i,(url,(raw,row)) in enumerate(seen.items()):
            z.writestr("raw/%02d_%s.bin"%(i,re.sub("[^A-Za-z0-9_-]","_",row["path"])[:80]),raw)
    print("Saved meridian_alt01_dump.zip; HTTP requests",len(rows),"assets",len(seen))
    for row in rows: print(row.get("status"),row["name"],row.get("path",""))
    if stopped: print("Stopped on rate limiting/network failure")
    print("Share ZIP privately in chat; NEVER commit raw responses.")
if __name__=="__main__": main()
