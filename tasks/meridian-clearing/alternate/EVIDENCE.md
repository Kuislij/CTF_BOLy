# E-ALT-001 — target result from user-provided ZIP (5 Dec 2026)

**Status:** CONFIRMED from user-provided target HTTP trace (5 GETs), **NEGATIVE** for new frontend authorization leads. Source: local `meridian_alt01_dump.zip`, not published to this public repository.

## HTTP evidence (UTC 2026-12-05 10:09:01)

| Request | Status | Bytes | SHA-256 |
| --- | ---: | ---: | --- |
| GET `/` | 200 | 8383 | `ad7c9f9853976a0aa9f9ac466176f3d7509aeadca71fe6b519f2bb48a4955b3b` |
| GET `/receipts` | 404 | 207 | `e9639e3c4681ce85f852fbac48e2eeee5ba51296dbfec57c200d59b76237ab80` |
| GET `/settlements` | 404 | 207 | same 404 body hash |
| GET `/static/app.js` | 200 | 3985 | `f03f9939b973a824894e8768fc09edaad0d51af55ad3153a28603881653fd1a1` |
| GET `/static/app.js.map` | 404 | 207 | same 404 body hash |

No HTTP 429; output `stopped=false`. Both 200 body hashes verified against actual members of supplied ZIP. The saved files were `raw/01__.bin` and `raw/02__static_app.js.bin`.

## Confirmed client-side flow

- `/receipts` and `/settlements` are **not independent page URLs**. The GET root HTML includes `<section id="receipts">` and `<section id="settlements">`; `view(id)` toggles classes on sections.
- JS requests known `/api/batches`; only 071 has client-generated XML download `/api/documents/CLR-2610-071.xml`.
- On XML selection the page enables three actions (preview, reconcile, commit); server-side enforcement must not be inferred from button state.
- Reconcile sends POST XML; if response includes `reconciliation_token`, variable `reconciliationToken` is set.
- Commit posts the same XML with `X-Meridian-Reconciliation: reconciliationToken`; this alone does not demonstrate token validity.
- Receipt lookup is `GET /api/receipts/ + encodeURIComponent(id)`; id comes from user field or `receipt_id` in server response.
- No dedicated historic-authorization lookup or alternate archive API is referenced by the downloaded JS. The source map at the linked .map path returned 404.

**Important limitations:** The trace contains no successful reconcile or commit and no receipt ID. The absence of a client reference to historic authorization is not proof no server-side mechanism exists. `/api/receipts/<id>` is an already-known API path, **not** a newly discovered endpoint. No token, flag, or private source was obtained.

## Decision

Do not repeat GET /receipts, /settlements or /static/app.js.map without new evidence. Stop speculative receipt ID enumeration: client requires the identifier from a successful server submission. The next independent activity should be **offline cross-correlation of previously downloaded compatibility/source ZIPs**, not guessing more XML tags or authorization endpoints.


## E-ALT-003 (live, 2026-12-05 10:21:06 UTC)

Source: private `meridian_alt03_dump.zip`; inspected `summary.json` and **all 7** `raw/*.bin` files. No 429. No POST requests.

| Request | HTTP | Body hash / conclusion |
|---|---:|---|
| Published `compatibility/manifest.json` | 200 | `550ea68f4ea205ca06a338b32061c6c10ab8decdded385f39885befd7167950c` |
| Published `clearing-migration-note.txt` | 200 | `9731fe260588d3ec976f8cee23002f37fc661b6a400f7908d3b701ce269914fb` |
| Nonexistent compatibility path | 404 | `e9639e3c4681ce85f852fbac48e2eeee5ba51296dbfec57c200d59b76237ab80` |
| `compatibility/%6danifest.json` | 200 | Body **identical** to manifest control (305 bytes) |
| `compatibility/%2e/manifest.json` | 404 | Identical generic 404 body |
| `compatibility/x/%2e%2e/manifest.json` | 404 | Identical generic 404 body |
| `compatibility/x%2f..%2fmanifest.json` | 404 | Identical generic 404 body |

**Conclusion:** percent encoding of a filename letter is processed, but tested encoded dot/slash path forms do not resolve to the known document. The script correctly gated further probing: no parent-document alias or `/app/app.py` request was performed. No proof of universal path traversal prevention; this is a narrow negative test. Sanitized metadata in `results/alt03_sanitized.json`.


## E-ALT-004 — local XML parser reproduction only (2026-12-05)

**Environment:** Python `lxml 6.1.1.0`, `libxml2 2.14.6`. Nine synthetic-fixture tests executed; all observed parser outcomes match expectations. This environment is **not** known to match the Meridian server's exact library versions. No HTTP requests.

| Synthetic local test | Observed |
|---|---|
| External entity with ordinary text | Parsed; fixture reflected |
| External entity with Python `<` | `StartTag: invalid element name` |
| External entity with Python `<` and `&` | Parse failed (also `xmlParseEntityRef: no name`) |
| Internal-subset parameter-entity CDATA construction | `PEReferences forbidden in internal subset` |
| Controlled external-DTD CDATA for `<`-only file | Parsed, fixture text reflected |
| Same external-DTD construction for file containing `&` | `EntityValue: '&' forbidden except for entities references` |
| `data:` URI as external DTD | File/DTD not loaded |
| XInclude after normal XML parse | Include remains unexpanded |
| XInclude after explicit `xinclude()` API | Synthetic file included |

**Important limits:** The successful external DTD case relies on owning a local DTD; the CTF target does not have a verified attacker-writable or controlled external DTD. In-band source exfiltration of arbitrary Python text is unproven. This result cannot be presented as a live server bypass.

Reproduction: `meridian_alt04_lxml_offline.py`; structured output `results/alt04_local.json`.


## E-ALT-005 — 38 historic XML digests verified offline (2026-12-05)

Source: raw XML and trace.json files inside the private historic participant archive `meridian_ctf_handoff(1).zip`, not mere filenames or previous summaries. Calculation: exclusive XML C14N (without comments) of the *one* element whose `Id` matches `ds:Reference/@URI`, SHA256 then base64 vs `ds:DigestValue`.

| Source | XML payloads | Declared digest matches | Active `release` | Signed ≠ active | Previously `422 Historic authorization reference missing` |
|---|---:|---:|---:|---:|---:|
| Stage 3 | 21 | 21 | 21 | 21 | 21 |
| Stage 4 | 17 | 17 | 17 | 17 | 17 |
| **Total** | **38** | **38** | **38** | **38** | **38** |

Original valid digest is `yx5cba6hpweVUq2T0JnHBPW8RB7c5B8EoL65fz352AQ=`; calculated canonical digest agrees for all 38. These historical signed documents were submitted to the real CTF previously, but the **digest audit itself is offline only**. RSA SignatureValue verification was *not* performed, and these snapshots may no longer be valid due to time/key changes (main Stage 20).

This evidence rules out an unintended signed-reference digest mismatch as the reason for those specific 38 requests failing. It does not disclose where the historical authorization reference is stored or how it should be supplied. See sanitized `results/alt05_digest_audit.json` and reproducible `meridian_alt05_digest_audit.py`.


## E-ALT-005 — подтверждённая привязка к реальным архивам (2026-12-05)

Источник: локально проверенные пользовательские ZIP (handoff + Stage 10 + Stage 12); raw файлы не опубликованы. 0 запросов к Meridian в ходе ALT-5.

| Группа | Проверено / обнаружено |
|---|---|
| Реальные trace.json | 10 архивов |
| Первая разведка | 59 записей HTTP в сохранённом manifest |
| Различные API-пути с реальными статусами | 13 |
| Реальные ответы `POST /api/imports/reconcile` | 64 × HTTP 422 |
| Реальные ответы `POST /api/imports/preview` | 47 × HTTP 200; встречались также 422 |
| Реальные ответы `POST /api/imports/commit` | 2 × HTTP 422 |
| Исключённые mock/smoketest члены ZIP | 16 |
| Подтверждённый новый источник historic authorization | Отсутствует |

**Ограничения:** подсчёты относятся только к трём доступным приватным архивам, а не ко всей истории сервера. Отдельные коды 429 в первичном manifest нельзя трактовать как отсутствие маршрута. Текст `RCPT-local` встречался в искусственном mock, **не** в настоящем подтверждённом receipt. Исходные ответы и подлинные подписи в публичный GitHub не добавлялись.

См. `meridian_alt05_trace_audit.py`, `results/alt05_sanitized.json`. Это переоценка старой информации, а не новое сетевое подтверждение флага.


## E-ALT-006 — confirmed remote nested parameter entity rejection

GitHub Actions one-shot run 47512347525, job 145650256852, 2026-12-05T11:01:56Z. The public source `GET /api/documents/CLR-2610-071.xml` returned HTTP 200, 1607 bytes, SHA-256 `a97cb21ccbe77020f9bea60393d6b4879187eb4f994eadb9e4f887dbdd25a7b1`. POST `/api/imports/preview` with the nested internal-subset parameter-entity variant returned HTTP 422, JSON `error: Document rejected` and `detail: PEReferences forbidden in internal subset, line 7, column 4 (<string>, line 7)`. No dependency-list narrative reflected, no token/flag.

This negative result applies to **that one concrete payload**, not all possible external DTD techniques. Local `lxml 6.1.1/libxml2 2.14.6` behaves similarly, but target version is unknown. Recorded in `results/alt06_target.json` and actual GitHub Actions logs; no raw signed XML published.


## E-ALT-007 — one-shot external DTD canary

Source GitHub Actions run 47512713737, job 145651394674. The public DTD pinned on GitHub was fetched successfully from the runner (`Public DTD canary reachable: True`). A fresh document GET returned HTTP 200; preview POST with DOCTYPE pointing to that HTTPS DTD failed with HTTP 422, `Entity 'alt07' not defined, line 3, column 1461`. Marker `ALT07_CANARY_PUBLIC_STATIC_ONLY_20261205` was not reflected. No host file read, commit, receipt, token or flag. See `results/alt07_target.json`.

This is negative only for this HTTPS URL, not a proof of universal network egress prevention. The previous historical compatibility log reports outbound fetch disabled, which is consistent but does not independently confirm the present resolver configuration.


## E-ALT-008 — settled batch receipt cross-lookup

GitHub Actions one-shot run 47513103341, job 145652613056. Three requests, all GET and no modifications.

| Receipt-path suffix | HTTP | Type | Bytes | Body SHA-256 |
|---|---:|---|---:|---|
| `CLR-2610-068` | 404 | application/json | 30 | `ae106a6bb9c3486d9c8f5656db6d4e275bf2a20b234620783b30183bc3dceb3c` |
| `CLR-2610-062` | 404 | application/json | 30 | same |
| `CLR-2610-058` | 404 | application/json | 30 | same |

Prior Stage22 pending `CLR-2610-071` yielded the same JSON 404. These responses rule out that **these four known batch IDs** are valid receipt lookup keys; they do not prove the absence of other receipt records. To protect any successful result, the GitHub workflow was set up to encrypt all non-404 bodies using a one-time public RSA key; none were received. Private key was never pushed. No raw target response, flag, or token published. See `results/alt08_target.json`.


## E-ALT-009 — target enforces configured issuer key, not arbitrary KeyInfo

Source GitHub Actions run 47513387257/job 145653480581 (2026-12-05). GET published signed XML 200, 1607 bytes. Offline validation within job confirmed exclusive-C14N digest of `INST-071-A` unchanged, `SignedInfo` canonical bytes identical, and new RSA PKCS#1 v1.5 SHA256 signature valid under generated key. Fresh POSTs:

| Payload | HTTP | Detail |
|---|---:|---|
| Original issuer `SignatureValue` + foreign `ds:RSAKeyValue` | 422 | `Historic authorization reference missing` |
| New self-signature from foreign key + same `ds:RSAKeyValue` | 422 | `Signature verification failed` |

**Interpretation:** issuer-key trust pinning holds in this controlled test. This is negative evidence for KeyInfo substitution, not evidence that historic authorization is available or the signature could be forged. No commit/release/token/flag. Structured result `results/alt09_target.json`.


## New direct and archival evidence (2026-12-05)
| Experiment | Proven fact | Exclusions / limitations |
|---|---|---|
| ALT-011 | Original 422 historic auth missing; RSA2048 forged signature verified locally but backend replied 422 signature verification failed with supplied RSAKeyValue | Supports issuer-key pinning but does not reveal key selection implementation; no token or flag |
| ALT-012 | Unsigned Narrative `{{7*7}}` returned verbatim by preview HTTP 200 | No Jinja arithmetic execution in this context; other fields/renders untested |
| ALT-013 | Historical GET/POST response header sets in archived `manifest.json` / `trace.json` have no custom authorization `Link` or `X-*` metadata; four `reconcile` 422 have standard five headers only | No live probe for this check; historical subset only |

Sources: GitHub Actions runs 47513650617 and 47513794351; local raw archival handoff ZIP, `results/alt11_keyinfo_target.json`, `results/alt12_ssti_safe_target.json`. No raw signed documents or secrets published.


## E-ALT-014 and E-ALT-015 — live negative controls
| ID | Exact evidence | What it does not prove |
|---|---|---|
| ALT14 | `POST /api/imports/commit` invalid XML with missing proof and with bogus nonempty proof both HTTP 422 `Reconciliation proof expired or invalid`, GitHub Actions run 47514700866 | Does not reveal token generation; no valid XML sent and no legitimate commit was attempted |
| ALT15 | `POST /api/imports/preview` with `SYSTEM "http://127.0.0.1:8097/api/status"` → 422 network-related XML parser rejection, no reflected public JSON, run 47514892555 | Does not establish broader network egress policy or unrelated internal service behavior |

Sanitized JSON in `results/alt14_proof_gate_target.json` and `results/alt15_loopback_xxe_target.json`; no credentials, signed XML, raw sensitive output or flags in public repo.
