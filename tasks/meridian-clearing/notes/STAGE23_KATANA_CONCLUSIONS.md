# Stage 23 — Katana crawl triage (5 Dec 2026)

User supplied these six URLs from an authorized, rate-limited Katana crawl of `http://89.108.127.99:8097`:

```text
http://89.108.127.99:8097
http://89.108.127.99:8097/static/style.css
http://89.108.127.99:8097/static/app.js
http://89.108.127.99:8097/api/batches
http://89.108.127.99:8097/api/imports/preview
http://89.108.127.99:8097/api/receipts/
```

All six are already explained by the index page and client JS known from earlier reconnaissance:
- `/` app shell, `/static/style.css` styles, `/static/app.js` JavaScript, `/api/batches` register, `/api/imports/preview` preview
- `/api/receipts/` is only the prefix in `fetch('/api/receipts/' + encodeURIComponent(id))`. The real receipt handler expects a receipt identifier. An empty prefix is **not evidence of an additional API**.

Other documented routes not listed by Katana are `/api/imports/reconcile`, `/api/imports/commit`, and the document/compatibility endpoints; their absence from crawler output does not disprove existence.

**Result:** zero new paths. See [../results/stage23_katana_triage.json](../results/stage23_katana_triage.json).

## Decision

Do **not** broaden a generic URL dictionary, repeat Stage 22, or infer hidden historical auth data from nonexistent links. Client code confirms only preview / reconcile / commit and receipt lookup; it does not expose a separate historic-authorization flow. Previous wrapping/tag/header probes and signature checks also failed, and the original signed XML is refused with `Historic authorization reference missing`.

Next work should be **source/evidence led**, not volume led: inspect original official challenge statement and migration-related documents for a concrete mechanism; investigate the known `/app/app.py` XML parsing failure using local, controlled lxml experiments before attempting new remote probes, or reproduce a suspected parser/data mismatch offline. Avoid declaring source code read possible until demonstrated. No untested exploit path is claimed.

Do not upload raw XML signatures, cookies or secrets to a public repo. No `commit` unless authorization is independently established.
