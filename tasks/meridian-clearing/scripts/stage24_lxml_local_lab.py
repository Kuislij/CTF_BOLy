#!/usr/bin/env python3
"""Stage 24: local XML entity and XInclude behavior laboratory.

Usage: py -m pip install lxml
       py stage24_lxml_local_lab.py

Uses synthetic files in a temporary directory, never reaches any remote host.
Writes a sanitized meridian_stage24_local_results.json.
"""
import json
from pathlib import Path
import tempfile
from lxml import etree

def run(name, xml, verify, xinclude=False):
    parser=etree.XMLParser(load_dtd=True,resolve_entities=True,no_network=True)
    parsed=False
    observed=""
    error=None
    has_xi=False
    try:
        root=etree.fromstring(xml.encode(),parser)
        if xinclude:
            etree.ElementTree(root).xinclude()
        parsed=True
        observed="".join(root.itertext())
        has_xi=bool(root.xpath("//*[local-name()='include' and namespace-uri()='http://www.w3.org/2001/XInclude']"))
    except (etree.XMLSyntaxError,etree.XIncludeError) as e:
        error=type(e).__name__
    ok=verify(parsed,observed,has_xi)
    print(f"{name:42} {'PASS' if ok else 'FAIL'}")
    return {"name":name,"parsed":parsed,"xinclude_node_remains":has_xi,
            "error_class":error,"matches_expected":ok}

def main():
    outcomes=[]
    with tempfile.TemporaryDirectory(prefix="meridian_local_") as folder:
        root=Path(folder)
        plain=root/"sample.txt";plain.write_text("Meridian local mapping fixture",encoding="utf-8")
        app=root/"synthetic_app.py"
        code='check = 3 < 5 and a & b\nprint("test")\n'
        app.write_text(code,encoding="utf-8")
        pu=plain.as_uri();au=app.as_uri()
        xi="http://www.w3.org/2001/XInclude"
        def add(*a,**kw):outcomes.append(run(*a,**kw))
        add("plain_text_external_entity",
            f'<!DOCTYPE r [<!ENTITY file SYSTEM "{pu}">]><r>&file;</r>',
            lambda p,t,x:p and t=="Meridian local mapping fixture")
        add("python_external_entity",
            f'<!DOCTYPE r [<!ENTITY file SYSTEM "{au}">]><r>&file;</r>',
            lambda p,t,x:not p)
        add("cdata_literal",
            f'<!DOCTYPE r [<!ENTITY file SYSTEM "{au}">]><r><![CDATA[&file;]]></r>',
            lambda p,t,x:p and t=="&file;")
        add("cdata_entity_wrapper",
            f'<!DOCTYPE r [<!ENTITY file SYSTEM "{au}"><!ENTITY begin "<![CDATA["><!ENTITY end "]]>">]><r>&begin;&file;&end;</r>',
            lambda p,t,x:not p)
        body=f'<r xmlns:xi="{xi}"><xi:include href="{au}" parse="text"/></r>'
        add("xinclude_text_without_processing",body,
            lambda p,t,x:p and x and code not in t)
        add("xinclude_text_with_processing",body,
            lambda p,t,x:p and not x and code in t,xinclude=True)
        add("xinclude_xml_with_processing",
            f'<r xmlns:xi="{xi}"><xi:include href="{au}" parse="xml"/></r>',
            lambda p,t,x:not p,xinclude=True)
        dtd=root/"external.dtd";dtd.write_text(
            f'<!ENTITY % code SYSTEM "{au}">\n%code;\n',encoding="utf-8")
        add("external_dtd_parameter_entity",
            f'<!DOCTYPE r SYSTEM "{dtd.as_uri()}"><r>test</r>',
            lambda p,t,x:not p)
        add("internal_dtd_parameter_entity",
            f'<!DOCTYPE r [<!ENTITY % code SYSTEM "{au}"><!ENTITY % wrapper "<!ENTITY x &#37;code;>">%wrapper;]><r>test</r>',
            lambda p,t,x:not p)
    report={
        "stage":24,"scope":"local-only","lxml_version":etree.LXML_VERSION,
        "libxml2_version":etree.LIBXML_VERSION,
        "tests":outcomes,"count":len(outcomes),
        "passed":sum(x["matches_expected"] for x in outcomes),
        "interpretation":"Raw Python source fails as a parsed XML entity. XInclude parse=text works only with explicit .xinclude(). Stage 5 remote XInclude did not return content.",
        "server_probes":0
    }
    Path("meridian_stage24_local_results.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    print("Saved meridian_stage24_local_results.json")
    return 0 if report["passed"]==report["count"] else 1

if __name__=="__main__":
    raise SystemExit(main())
