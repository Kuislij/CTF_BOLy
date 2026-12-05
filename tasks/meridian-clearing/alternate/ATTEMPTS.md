# Independent Meridian experiments — ATTEMPTS (append-only)

| ID | Date (UTC) | Method | Live results | Status | Private evidence |
|---|---|---|---|---|---|
| E-ALT-001 | 2026-12-05 10:09:01 | GET /, /receipts, /settlements, /static/app.js, /static/app.js.map | 200, 404, 404, 200, 404 respectively. Root page is a single document with client-side tabs; app.js exposes known API routes but no historic authorization reference. No useful source map. | CONFIRMED / NEGATIVE FINDING | User ZIP `meridian_alt01_dump.zip` (not committed) |

## E-ALT-001 details

- **Reason:** test whether frontend or source map reveals an undiscovered historic-authorization flow/receipt schema, avoiding dozens of known unsuccessful XML mutations.
- **Expected distinguishing signal:** previously unknown documented route, actual receipt identifier/schema, or source map with relevant implementation detail.
- **Command:** `py meridian_alt01_frontend_archaeology.py` on participant's machine (script supplied in previous chat). The repository contains a comparable GET-only collector `meridian_alt01_frontend.py`; keep their output formats distinct.
- **Exact evidence:** `summary.json` from private ZIP plus `raw/01__.bin` and `raw/02__static_app.js.bin` inspected, not just filenames.
- **Actual:** no previously unknown API endpoints; `/static/app.js.map` absent (404); no historic authorization format or valid receipt ID revealed; `/api/receipts/` already known.
- **Conclusion:** stop frontend/sourcemap path unless UI build or app.js hash changes. Not a bypass. No flag, receipt, proof, reconcile or commit occurred in this experiment.
- **Commit policy:** raw assets remain private; sanitized result in `results/E-ALT-001_summary.json`.
