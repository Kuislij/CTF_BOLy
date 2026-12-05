# Stage 22 results and next discovery plan — 5 Dec 2026

Stage 22 completed **48/48** requests (pending 0): **45 × HTTP 404**, **3 × HTTP 200**. No 429. The 200s were OPTIONS on the three already-known routes `/api/imports/{preview,reconcile,commit}` returning `Allow: POST, OPTIONS`.

Of the candidate GET paths for historic authorization, archives, audit history, ledgers, and OpenAPI, no new available endpoint was identified. Almost all returned the same **207-byte text/html** generic 404, identical SHA-256 prefix `e9639e3c4681ce85` to negative control `/api/__stage22_absent_control__`.

**Special case**: `GET /api/receipts/CLR-2610-071` yielded **404 application/json (30 bytes)** with different hash `ae106a6bb9c3486d`. This is consistent with the previously known dynamic `/api/receipts/<receipt_id>` handler, but no receipt exists for the batch ID. It is not evidence that an authorization API was discovered.

The completed report is at [../results/stage22_summary.json](../results/stage22_summary.json).

## Next step

Do not repeat Stage 22 or increase blind URL guessing. The user is running a **Katana** crawl of the organizer-authorized target. Recommended command (low rate):
```powershell
.\katana.exe -u http://89.108.127.99:8097 -d 2 -jc -c 1 -p 1 -rd 10 -rlm 6 -mdp 30 -silent -o meridian_routes.txt
```
At 6 requests/minute, the delay alone is about **10 seconds per request**; `-mdp 30` caps pages per domain, not necessarily every auxiliary request. Crawl cannot discover unlinked backend records.

On receipt of `meridian_routes.txt`: normalize/deduplicate paths, compare them to the known asset/API list, investigate only novel real links, inspect JavaScript sources, and reconsider whether historical authorization is a server-side prerequisite instead of an HTTP route. Do not send commit. Avoid posting raw signatures, cookies or secrets.

Interpretation of Stage 22 is constrained to GET and OPTIONS results; it cannot prove the absence of POST-only or unlinked routes.
