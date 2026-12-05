# Stage 22 — confirmed remote findings, 2026-12-05

Inputs: user-provided `meridian_stage22_summary.json` and `meridian_stage22_state.json`.

## Completion
- All **48** requests finished; **pending = 0**; **no HTTP 429**.
- 43 GET and 5 OPTIONS; HTTP response counts: **45 × 404**, **3 × 200**.
- All three 200s were OPTIONS on already-known POST routes: `/api/imports/preview`, `/api/imports/reconcile`, `/api/imports/commit`, with `Allow: POST, OPTIONS`.
- No new historical-authorization API found from this list of guessed paths. Do not equate this with proof that no private backend route exists.

## Meaningful outlier
- Negative control `GET /api/__stage22_absent_control__` → `404 text/html`, **207 bytes**, response hash prefix `e9639e3c4681ce85`.
- 42 other GET 404 replies use exactly the same HTML length/hash.
- `GET /api/receipts/CLR-2610-071` → **404 application/json, 30 bytes**, response hash prefix `ae106a6bb9c3486d`.
- This is consistent with the previously-known **dynamic receipt lookup** (`/api/receipts/<receipt_id>`), and the supplied batch ID not being a receipt ID. It is not evidence that a receipt or authorization was recovered.

## Decision
Stage 22 successfully finished the URL inventory but **did not identify the source of `Historic authorization reference missing`**. Stop blind path guessing. The user is currently running **Katana** against the authorized challenge service.

After Katana finishes, compare its actual discovered paths against known public routes and these 48 tested paths. A crawler result is only evidence that a URL was referenced, *not* that the route exists. Focus on the actual JS/API request flow, archived record data relationships, and the challenge statement; do not generate another large list of imaginary authorization endpoints.

There should be **no additional concurrent probing** while Katana is running, both to avoid confusion and reduce rate-limit pressure. No `commit` without a valid reconciliation token.
