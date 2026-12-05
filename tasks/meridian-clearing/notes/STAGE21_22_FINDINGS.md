# Stage 21 → Stage 22: rate-limited historic-authorization discovery

## Observed (5 December 2026)

- Stage 21 made 11 GET requests: 10 HTTP 200, then HTTP 429 on `/robots.txt`.
- It **did not test any** proposed authorization API routes or OPTIONS methods. Therefore the absence of `promising_candidates` is not a negative result for these endpoints.
- `/static/app.js` shows the normal `preview → reconcile → commit` workflow, not an additional historic-authorization route.
- The compatibility manifest references only the resolver log, DTD diff and route-review text, all already known.
- `/static/r.json` and `/static/res.json` were extracted path-like text, **not verified URLs**.

## Stage 22 plan (48 requests, not run on Meridian)

The new [Stage 22 script](../scripts/stage22_resumable_discovery.py) probes the unvisited candidate families: authorization catalog, per-batch history, archive/migration documents, OpenAPI/robots, and OPTIONS method inventory. Includes negative control `/api/__stage22_absent_control__`.

The script is **GET/OPTIONS-only**, avoids the ten Stage 21 already verified paths, keeps progress in `meridian_stage22_state.json`, and uses paced batches (5 requests and a longer pause). On HTTP 429 it stops and records a retry time. The participant can re-run the command to continue from untested items. Any HTTP 200, 401, 403 or 405 on a candidate must be checked against the negative control: a generic method handler is not proof of an authorization route.

If no meaningful endpoint exists, do not repeat broad path guessing. Next focus: grounded clues from organizer description, permitted source code / documented audit history; `Historic authorization reference missing` occurs even for the unmodified signed original, so XML wrapping alone cannot be assumed sufficient.

No successful reconciliation token or flag reported.
