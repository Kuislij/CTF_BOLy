# Meridian independent track — STATE

**Updated:** 2026-12-05 UTC. **Flag:** not found. **Independent experiment:** E-ALT-001 completed on the authorized CTF server by participant; five GET responses obtained and analyzed from `meridian_alt01_dump.zip`.

## Conclusion

No new archived-authorization API, receipt identifier, or source map was found in the observed frontend code. The site's four sections (including Receipts) are client-side views of **one** `/` document. Direct URLs `/receipts` and `/settlements` returned HTTP 404. `/static/app.js` is readable and `/static/app.js.map` returned 404.

Notably, the frontend persists `reconciliationToken` after the user picks a different XML file. This is a **code observation only**, not a proven server token replay/binding issue; a successful reconciliation token has never been observed. There is no reason to attempt cross-document commit without a legitimate token and explicit design evidence.

**Status:** E-ALT-001 CONFIRMED (read-only observations); historic authorization schema still UNKNOWN; no flag.
**Related branch/PR:** `research/meridian-alt01-frontend`, PR #2. See ATTEMPTS, EVIDENCE and NEXT in this directory.

Do not re-run the same five GETs without changed deployment/source hashes, and do not conflate client UI build 2.4.18 with gateway build 3.1.7.
