# Meridian CTF — Stage 20 result and Stage 21 decision tree

Date: 2026-12-05

## Stage 20: confirmed remote observations

The supplied Stage 20 result includes three signed snapshots, all 1607 bytes. Their `SignedInfo`, signed instruction and declared digest hashes match, but `SignatureValue` hashes differ:

| Epoch | Signature SHA-256 prefix | Five reconcile attempts |
|---|---|---|
| Current | `f4c490cd67092ed32312` | All `422 Historic authorization reference missing` |
| Stage 8 | `76ae3f66f93161d545d7` | All `422 Signature verification failed` |
| Stage 10 | `a658195578d229ff7f6d` | All `422 Signature verification failed` |

Three GETs with different cache headers returned the current signature unchanged. All three `preview` requests returned HTTP 200 / `Pending validation`, **not** a signature verification result. `Version="2.4"` and archive wrapping did not change reconciliation behavior. No token, no commit.

Interpretation: current signature passes verification far enough to reach the authorization check, while the two historical snapshots do not. This is compatible with a changed verifier key/context; no proof of key rotation or access to public keys exists. Repeating archived signatures is low-value.

## Stage 21 — change of approach

Stop trying to guess tags and values in `HistoricAuthorizationRef`. Instead inventory **publicly reachable** historic-authorization evidence.

Script `scripts/stage21_authorization_discovery.py`:

1. Fetch the known compatibility documents and currently published front-end/static references.
2. Follow only bounded, same-host `/api/documents/` files mentioned in the public documents.
3. Compare a short, explicit list of potential authorization/audit API routes using GET, including an impossible route as the negative control.
4. Compare OPTIONS for known endpoints and selected authorization-related names.
5. Produce `meridian_stage21_summary.json`, with HTTP codes, content-type, selected documentation snippets and discovered JSON keys — no full XML, cookies, tokens or private file contents.

No `POST` is sent, and no `commit` is performed. Large response bodies are truncated; rate limits stop the run.

### Interpret the results, not just HTTP status

- A non-404 response that differs from the negative control may indicate a relevant route, but **200 from generic catch-all routing is not proof the API exists**.
- A public document pointing to a concrete authorization object/reference should be inspected **before** constructing a single reconciliation test. Do not equate replay/audit references with permission to post.
- If documentation has no specific authorization linkage, use the actual CTF description/organizer hint to identify its source; do not generate hundreds of random endpoints.
- Public XML SignatureValue differences alone cannot establish key rotation, historical authorization semantics or a working exploit.

## Next fork after Stage 21

- **Documented resource found**: extract and validate the source/structure of its *public* reference, and design one targeted test against a fresh signed original.
- **Relevant API route found**: assess public response semantics (401, 403, 405 etc.) and documented read-only operations; do not spoof credentials or submit actions blindly.
- **Only 404/generic routes**: stop endpoint enumeration and focus on official challenge text / migration notes / disclosed application logic.

Source: Stage 20 user-supplied result (2026-12-05 10:11 UTC); subsequent Stage 21 remote results are **not yet available**.
