# E-ALT-001 — frontend / receipt provenance (independent track)

**Status:** HYPOTHESIS; helper unit-tested locally only. Not executed against the live target by this researcher.

The parallel research track already completed 36-way XML validation precedence tests (Stage 18) and is pursuing signature provenance (Stage 19). This experiment deliberately avoids both.

**New hypothesis:** public HTML/JS and published source maps may contain route names, reference schema, or receipt lookup logic that can identify the historic authorization's actual source. A generic user-entered receipt ID would *not* prove there is a discoverable historical reference.

**Control limits:** only GET /, /receipts, /settlements and at most six linked same-origin JS assets and four associated source maps. 2.1 second delay, 12 second timeout, no POST, no commit, no guessing receipts/IDs, stop at 429. No authentication or brute force. Target is the CTF organizer-authorized IP in the script.

Run on Windows:

```powershell
py tasks/meridian-clearing/alternate/meridian_alt01_frontend.py
```

Upload `meridian_alt01_dump.zip` in the chat for analysis. **Do not commit the ZIP**: the public repository must not hold any sensitive content discovered in pages/assets. The script prints HTTP status for each attempted GET; `summary.json` distinguishes positive routing clues from mere keyword hits.

**Differentiating outcomes:**
- Actual named schema/path to historical authorization in JS or source map: follow the one documented lead, with controlled read-only request first.
- Only a generic receipt lookup: no known receipt ID or authorization format, avoid guessing.
- No JS/source map useful: close this hypothesis, revisit only with new evidence.

**Baseline facts from other researchers:** XXE in preview was confirmed; unchanged original reconcile returned 422 Historic authorization reference missing; neither reconciliation token nor flag confirmed. These are historical observations, *not results of E-ALT-001*.

Tracking: GitHub Issue #1, research/meridian-alt01-frontend. The independent track should keep evidence here and avoid editing the other track's STATE/ATTEMPTS concurrently.
