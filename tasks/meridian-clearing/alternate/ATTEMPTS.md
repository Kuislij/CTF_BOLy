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


## E-ALT-003 (2026-12-05 10:21:06 UTC; CONFIRMED_NEGATIVE)

- **Hypothesis:** an encoded path-segment alias might resolve to the known public manifest, allowing a controlled parent-path equivalence check and, only if positive, a known-file source check.
- **Run:** `py meridian_alt03_paths.py` from PR #2; seven GETs, max twelve, no POST or commit. User-submitted private archive `meridian_alt03_dump.zip` (all seven raw bodies reviewed).
- **Observed:** controls 200 manifest, 200 migration note, 404 nonexistent. `%6danifest.json` 200 and byte-identical. `%2e`, `x/%2e%2e`, `x%2f..%2f` paths all 404 and same hash as nonexistent control.
- **Result:** `dot_alias_verified=false`, `parent_public_equivalent_verified=false`; deeper parent and `app.py` requests intentionally skipped. No newly found document, flag, or reconciliation token.
- **Evidence:** `results/alt03_sanitized.json` on this branch, Issue #3. Raw ZIP stays private.


## E-ALT-004 — LOCAL_TEST_ONLY (2026-12-05)

- **Hypothesis:** an advanced XML entity construction can read Python source even though ordinary XXE fails on XML-special characters.
- **Method:** `py meridian_alt04_lxml_offline.py`; nine tests against throwaway synthetic local files; `lxml 6.1.1`, `libxml2 2.14.6`; **zero requests to Meridian**.
- **Distinguishing outcomes:** direct external entity on normal text succeeded; on `<` or `<`+`&` failed. Internal subset CDATA/PE joining rejected. Controlled external DTD CDATA succeeded on `<`-only fixture, but failed on raw `&`. `data:` DTD did not resolve. XInclude required an explicit post-parse invocation.
- **Status:** local technical finding, not a bypass, token, or flag.
- **Archive:** `results/alt04_local.json` contains sanitized test results and versions. Script saved as `meridian_alt04_lxml_offline.py`.
- **Next:** no server payload until evidence for a controllable DTD or another actual code-disclosure surface appears. Do not repeat old target `/app/app.py` XXE just to obtain the same parse error.


## E-ALT-005 — historical raw XML vs HTTP trace (OFFLINE_REVIEW, 2026-12-05)

- **Hypothesis:** prior Stage 3/4 422 rejections could be due to malformed signed-node canonicalization, even when the response only mentions historic authorization.
- **Method:** `py meridian_alt05_digest_audit.py "meridian_ctf_handoff(1).zip"` with `lxml`; inspect nested `meridian_stage3_dump.zip` and `meridian_stage4_dump.zip`, compute exclusive-C14N SHA256 of element identified by `ds:Reference URI`, compare to `ds:DigestValue`, correlate with each matching `reconcile_*` trace entry.
- **Actual:** Stage 3 = 21/21 matching digest, active account/operation `ESCROW-AUDIT-71/release`, separate signed node, and historic 422 error; Stage 4 = 17/17 same. All 38/38 checks pass. Zero new target requests.
- **Status:** independent offline corroboration using historical real server traces. Neither new token nor flag. Does not verify RSA or prove authorization.
- **Saved:** helper `meridian_alt05_digest_audit.py`, sanitized `results/alt05_digest_audit.json`; source ZIP remains private. Issue #5.


## E-ALT-005 — OFFLINE_REVIEW (2026-12-05)

**Гипотеза:** в прежних исходных HTTP-архивах мог остаться неучтённый публичный API или источник `Historic authorization reference`, скрытый за разрозненными отчётами.

**Метод:** рекурсивно извлечены манифест разведки и реальный `trace.json` из ZIP `meridian_ctf_handoff(1).zip`, `meridian_stage10_dump.zip`, `meridian_stage12_dump.zip`. Сбор кодов ответа, названий маршрутов, методов и диагностических ошибок. Mock-архивы исключены. Исполнение **только локально**, 0 HTTP-запросов.

**Результат:** 10 реальных trace, 13 путей с HTTP-статусами, 64 `reconcile` 422, 47 `preview` 200 в этом наборе. Все доступные 200 API — уже документированные. Реальных receipt IDs и дополнительных authorization routes не получено; `RCPT-local` — фиктивный id в mock, не реальная квитанция.

**Статус:** CONFIRMED по старым архивам, но только OFFLINE_REVIEW, без новой эксплуатации. Код `meridian_alt05_trace_audit.py`, результат `results/alt05_sanitized.json`. Избегать утверждения, будто это вся история запросов или текущий серверный статус.


## E-ALT-006 — live bounded PE probe (CONFIRMED_NEGATIVE, 2026-12-05)

- **Hypothesis:** an older libxml2 behavior might allow nested parameter entities to bypass internal-subset restrictions, enabling controlled file text inclusion despite XML metacharacters.
- **Run:** one-shot GitHub Actions workflow `meridian-alt06-once.yml`, run 47512347525, job 145650256852, from PR #2. The script `meridian_alt06_pe_version_probe.py` sent GET `/api/documents/CLR-2610-071.xml` and POST `/api/imports/preview`, no reconcile/commit.
- **Safe reference only:** `file:///app/requirements.txt`, whose text was already disclosed in prior authorized XXE controls; no app.py, secrets or flag paths requested.
- **Actual:** GET 200, 1607 bytes; POST 422 `PEReferences forbidden in internal subset, line 7, column 4 (<string>, line 7)`; `narrative_length=0`, `known_requirements_reflected=false`.
- **Conclusion:** server rejects this nested PE technique. Do not retry the same mutation or infer the server's precise library version. No token, receipt, authorization or flag. Sanitized metadata in `results/alt06_target.json`.


## E-ALT-007 — harmless external-DTD canary (CONFIRMED_NEGATIVE)

- **Hypothesis:** an attacker-controlled remote DTD may be loadable despite historical resolver log saying outbound fetch disabled. Such support would materially change ALT-004 possibilities.
- **Source:** fixed public DTD `alt07_canary.dtd`, containing only an innocuous literal text entity; pinned to commit `d3cc2ec9ddfb33513253b170001e3abf0b406cdb`. Preflight GET from GitHub runner succeeded.
- **Command:** one-shot GitHub Actions `.github/workflows/meridian-alt07-once.yml`, workflow run 47512713737. Script `meridian_alt07_canary.py`, fresh original GET + one modified preview POST.
- **Real response:** source GET 200, preview POST 422 `Entity 'alt07' not defined`; no canary in narrative.
- **Status:** negative for this public HTTPS DTD. No proof all network schemes are blocked; no token or flag. Sanitized metadata in `results/alt07_target.json`.


## E-ALT-008 — settled batch receipt IDs (CONFIRMED_NEGATIVE)

- **Hypothesis:** Stage22's pending batch 071 returned receipt 404 because it was not settled, whereas already settled batches might be accepted as receipt identifiers.
- **Run:** Github Actions one-shot workflow `meridian-alt08-once.yml`, run 47513103341, job 145652613056, 2026-12-05. Exactly three GETs to `/api/receipts/CLR-2610-{068,062,058}`, bounded and spaced. No POST, commit or random ID scans.
- **Actual:** three `404 application/json` responses of length 30 and identical SHA256 `ae106a6bb9c3486d9c8f5656db6d4e275bf2a20b234620783b30183bc3dceb3c`. No 429 or positive content.
- **Conclusion:** registered batch IDs are not receipt identifiers in this API. Stop this specific cross-lookup. Real `RCPT-...` ID still unknown. Sanitized metadata in `results/alt08_target.json`; issue #12.


## E-ALT-009 — cryptographic trust-boundary check (CONFIRMED_NEGATIVE)

- **Hypothesis:** the verifier might use attacker-supplied `ds:KeyInfo` to verify arbitrary self-signed XML rather than a trusted issuer key.
- **Experiment:** GitHub Actions run 47513387257/job 145653480581; fetch fresh signed source, preserve signed Instruction/digest and SignedInfo, generate ephemeral 2048-bit RSA key, insert KeyInfo RSAKeyValue, compare unchanged issuer signature (A) with re-signed SignedInfo (B). Exactly one GET and two POST /api/imports/reconcile; no release or commit.
- **A:** issuer signature + foreign KeyInfo -> `422 Historic authorization reference missing`.
- **B:** self-signed + same foreign KeyInfo -> `422 Signature verification failed`.
- **Conclusion:** server does not trust foreign KeyInfo as signing authority, despite the locally valid self-signature. No token, flag, or receipt. See `results/alt09_target.json`, Issue #14.


## E-ALT-011, 012, 013 — completed
- **E-ALT-011 / CONFIRMED_NEGATIVE / live 2026-12-05 11:17 UTC** — GET published XML 200; POST unchanged original `reconcile` 422 missing historic auth; POST locally valid self-signed RSA2048 `KeyInfo` XML 422 signature verification failed. Max 3 requests; no commit. Run 47513650617 job 145654300511; `results/alt11_keyinfo_target.json`. Signed reference digest preserved. No token.
- **E-ALT-012 / CONFIRMED_NEGATIVE / live 2026-12-05 11:18 UTC** — GET original 200; POST preview with literal `{{7*7}}` Narrative 200, returned identical seven-character literal, not computed 49. Run 47513794351 job 145654736127; `results/alt12_ssti_safe_target.json`. No reconcile/commit.
- **E-ALT-013 / OFFLINE_REVIEW ONLY** — audited response `headers` in original `meridian_dump.zip` manifest (59 entries) and `meridian_probe_dump.zip` trace (four 422 reconcile requests). No authorization Link/custom headers. A planned live probe was blocked before code publication, hence no network request. Issue #18.


## E-ALT-014 — INVALID PROOF CONTROL (CONFIRMED_NEGATIVE)
Live CI run 47514700866, job 145657556428, 2026-12-05 11:29 UTC. Two POSTs to `/api/imports/commit`, BOTH bodies intentionally invalid XML `<not-xml`, first without reconciliation header, second with bogus nonempty `ALT014_INVALID_NONCE`. Both 422 `Reconciliation proof expired or invalid`. No valid document or state mutation, no flag. Contrasts with previous Stage6 missing-token-only test. `results/alt14_proof_gate_target.json`.

## E-ALT-015 — LOOPBACK ENTITY (CONFIRMED_NEGATIVE)
Live CI run 47514892555, job 145658123723, 2026-12-05 11:31 UTC. GET published XML 200 / 1607 bytes; POST preview with one general external entity `SYSTEM "http://127.0.0.1:8097/api/status"` returned 422, network-related parser diagnostic, empty Narrative. Did not fetch a third-party host, scan internal ports or call reconcile/commit. This excludes the tested localhost public-status reflection, not every SSRF configuration. `results/alt15_loopback_xxe_target.json`.
