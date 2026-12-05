# Meridian CTF — verified state after autonomous Stage 25–32, 5 December 2026

**Flag:** NOT FOUND. **Reconciliation token:** NOT FOUND. **Commit:** NOT ATTEMPTED (no authorized reconciliation proof). Do not report `CTF365{LOCAL_TEST_ONLY}`; that was a local mock fixture.

## New operational capability

GitHub Actions `ubuntu-latest` in the team's GitHub repo can reach the authorized Meridian target at `http://89.108.127.99:8097`, unlike the assistant's local container. Connectivity was confirmed by GET `/api/status` returning service `Meridian Settlement Gateway`, build `3.1.7` and HTTP 200.

All remote tests were rate-limited to about one request every 13–16 seconds. Live evidence was inspected in Actions job logs, then sanitized result summaries saved under `../results/`.

## Verified Stage 25–32

| Stage | Actual outcome | Sanitized report |
|---|---|---|
| 25 | 12 reconciliation probes (control, wrapped, Account/Operation payloads, Amount NaN/negative/huge) all HTTP 422 `Historic authorization reference missing`. 4 candidate private-key XXE paths returned empty narrative. Two CI runs performed; no token/flag. | [stage25](../results/stage25_github_ci_summary.json) |
| 26 | 5 properly RSA-signed replacement XMLs, including X509 and RSAKeyValue, all HTTP 422 `Signature verification failed`. Server does not trust arbitrary client public keys. | [stage26](../results/stage26_github_ci_summary.json) |
| 27 | XXE control successfully exposed the already-known internal catalog (229 characters); 5 guessed flag-related paths returned empty; `/proc/self/mountinfo` is readable (3469 chars). | [stage27](../results/stage27_github_ci_summary.json) |
| 28 | Realistic browser flow GET homepage, GET batches, GET XML, preview, reconcile, subsequent raw reconcile: no cookies; both reconciles HTTP 422 historic auth missing. | [stage28](../results/stage28_github_ci_summary.json) |
| 29 | 13 tests of historical reference **values** (three settled batch IDs, archive account, legacy profile, signed instruction ID), in two archived XML placements, all HTTP 422 historic auth missing. | [stage29](../results/stage29_github_ci_summary.json) |
| 30 | 6 `flag.txt` local XXE paths returned empty; 5 GET attempts at `app.py` / constrained static-path variations returned generic HTML 404. | [stage30](../results/stage30_github_ci_summary.json) |
| 31 | 12 tests of `xml:id`, lowercase/uppercase `id`, namespace `m:Id`, and authorization ref aliases, all HTTP 422 historic auth missing. Original issuer-signed node preserved. | [stage31](../results/stage31_github_ci_summary.json) |
| 32 | Fresh GET, preview, reconcile response headers show no `X-Meridian-*`, `Link`, `Location`, or `WWW-Authenticate` hint; original still HTTP 422 historic auth missing. | [stage32](../results/stage32_github_ci_summary.json) |

## What remains the actual blocker

`POST /api/imports/reconcile` returns the **same error for its own freshly downloaded signed original** as for all structurally valid wrappers: `422 Historic authorization reference missing`. The current digital signature verifies but an unlocated historical authorization record or code path is demanded afterward. Public docs only mention that historical authorizations are retained for audit replay and signing and posting follow different routes.

This is strong evidence that the missing prerequisite is **not a routine XML tag/value or browser session**, but not proof that no exploit exists.

The likely most informative missing artifact is the **official challenge statement/organizer hint explaining how historic authorization records are referenced**, or the actual server-side authorization schema (if available through authorized materials). No verified method to retrieve `/app/app.py`: read-through-XXE fails parsing at line 49, and constrained static routes return 404.

## Responsible continuation

- Do not repeat the exhausted URL dictionary, untrusted X509 signing, file path guessing, or XML ID variations.
- Pursue only **new evidence-backed hypotheses**, preferably official challenge hints, protocol samples, or a legitimate historic authorization record.
- Avoid broad scans or further GitHub Actions minute consumption without a grounded reason.
- A valid `reconciliation_token` is required **before** attempting `/api/imports/commit`; no commit was submitted.
- Do not claim flag obtained until the actual remote response contains `CTF365{...}`.
