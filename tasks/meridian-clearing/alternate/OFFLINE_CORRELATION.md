# E-ALT-002 — offline cross-correlation with pre-existing target archives

**Status:** LOCAL_REVIEW of historical, user-provided target dumps. **No new network requests.** This does not claim a new vulnerability, a token, or a flag.

### Inputs reviewed privately

- `meridian_ctf_handoff(1).zip`, including nested `meridian_probe_dump.zip`, `meridian_stage2_dump.zip`, `meridian_stage5_dump.zip`, `meridian_stage6_dump.zip`, `meridian_stage7_dump.zip` and initial reconnaissance manifest.
- `meridian_stage10_dump.zip`.
- `meridian_stage20_bundle.zip` to avoid conflict with the parallel signature-epochs experiment; this is a **prepared Stage 20 script bundle**, NOT a target result.
- `meridian_alt01_dump.zip` for current frontend hashes.

### Exact evidence relevant to independent frontend / receipts theory

1. Original public `GET /api/batches`: JSON contains exactly four items with fields `amount,counterparty,currency,date,id,state`. There is **no receipt_id** or historic authorization field in the captured response. The UI does not hide a richer batch response.
2. Original public `GET /api/documents/compatibility/manifest.json`: `artifacts` lists exactly three known resources: resolver log, DTD diff and route-review text. There is no named authorization/receipt source in that manifest.
3. Resolver log explicitly records `outbound fetch disabled; compatibility files are local`. This is a historical logged configuration statement, not proof of present-day network egress policy.
4. The route-review text speaks of separate signed reference and posting contexts, but provides **no concrete historic authorization reference syntax or ID**.
5. The old reconnaissance `/static/app.js` was already obtained by the main track; ALT01's JS discovery is independently confirmed but **not a new endpoint**.
6. Historic `/app/app.py` via XXE hit an XML parse error at line 49. It was **not disclosed as source text**; no claim of full application-code access.
7. Stage 7 also attempted GET `/app.py` and several `/api/documents/../app.py` forms, all HTTP 404. Any future path-normalization test must differ from these specific recorded requests and include a positive existing-file control.
8. The prepared Stage 20 bundle already works on historical signatures/versions, so the alternate track should not duplicate it.

### Result and next decision

The original public response bodies rule out the narrow hypothesis that `/api/batches` or the published compatibility manifest already contains an overlooked receipt ID/authorization reference. This **does not** exclude server-side or unpublished records.

**Next independent candidate:** H-001 from `tasks/meridian-8097/NEXT.md` — controlled differential HTTP path canonicalization for document retrieval. It is explicitly marked **PREPARED, NOT RUN ON TARGET** there, but Stage 7 already covered some naive traversal forms. Retrieve and inspect its exact script/results before running; do **not** regenerate or execute the same cases without an identifiable new condition. Otherwise, pause this branch pending a documented historic-authorization reference source. No further speculative XML tag guesses or receipt-ID brute force.
