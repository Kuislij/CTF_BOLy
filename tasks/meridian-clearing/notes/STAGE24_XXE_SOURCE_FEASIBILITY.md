# Stage 24 — local feasibility check for reading /app/app.py

**Status:** completed offline, 2026-12-05. No new target requests.

## Grounded target evidence

Re-opened the team's previously captured Stage 5 archive at `materials/meridian_stage5_dump.zip` in the user's Meridian handoff ZIP, specifically `trace.json`:

- `xxe_app_app_py`: **422**, `Document rejected`, `StartTag: invalid element name, line 49, column 35 (app.py, line 49)`. This establishes that the XML parser attempted to process source bytes; it does **not** show source contents or prove a way to exfiltrate source.
- `xxe_app_requirements_txt`: **200**, with actual package names in `narrative`, confirming that simple text without XML syntax conflict can be included through the entity.
- `xinclude_app_py`: **200**, `signature_state=Pending validation`, `narrative=""`. Attempts with `main.py` and `server.py` likewise had empty narrative. A successful preview is **not** successful text-mode XInclude expansion.
- Other guessed file paths with empty narrative are not proven absent.

## Reproducible local laboratory

Two matching offline variants of the script are available, plus a captured sanitized outcome:

- [scripts/stage24_lxml_local_lab.py](../scripts/stage24_lxml_local_lab.py)
- [results/stage24_lxml_local_results.json](../results/stage24_lxml_local_results.json)

Local runtime: lxml **6.1.1**, libxml2 **2.14.6**. Nine synthetic tests passed:

| Test | Result |
| --- | --- |
| General external entity containing simple text | Parsed; text available |
| General external entity containing Python with `<` and `&` | `XMLSyntaxError` |
| Literal CDATA around `&file;` | Parsed literal text, **no expansion** |
| Split CDATA tokens as adjacent entities | Parser error |
| `xi:include parse="text"` during ordinary XML parse | Include remains as an element |
| Same include followed by explicit `ElementTree.xinclude()` | Source text included, properly escaped |
| `xi:include parse="xml"` followed by explicit expansion | `XIncludeError` |
| Raw Python content as external DTD parameter entity | Parser error |
| Parameter-entity trick inside internal DTD subset | Parser error |

The tests use only synthetic files in a temporary directory, **not** server files; no network or private data is involved.

Official lxml documentation: https://lxml.de/parsing.html and https://lxml.de/apidoc/lxml.etree.html . XInclude is an explicit processing step, not an ordinary parser side effect.

## Decision and next high-value step

No proven way was found to read an arbitrary non-XML Python source file using the already documented in-band `preview` entity expansion. It would be unjustified to advertise CDATA/XInclude as a working remote exploit or schedule dozens more blind XML requests.

Next: obtain the **full original CTF task statement** / organizer hint or a specifically documented historic authorization artifact. The current record says the original signed XML itself reaches `Historic authorization reference missing`, and 48 speculative API routes had no hits; an independent server-side prerequisite is plausible but unproven.

If a new capability is demonstrated locally that works with **actual server parser behavior**, design one bounded target validation case, do not call commit, and keep confidential bytes out of GitHub. Preserve the verified signed original and avoid legacy signature replays.
