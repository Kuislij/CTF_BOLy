# Meridian independent track — STATE

**Updated:** 2026-12-05 UTC. **Flag:** not found. **Independent experiment:** E-ALT-001 completed on the authorized CTF server by participant; five GET responses obtained and analyzed from `meridian_alt01_dump.zip`.

## Conclusion

No new archived-authorization API, receipt identifier, or source map was found in the observed frontend code. The site's four sections (including Receipts) are client-side views of **one** `/` document. Direct URLs `/receipts` and `/settlements` returned HTTP 404. `/static/app.js` is readable and `/static/app.js.map` returned 404.

Notably, the frontend persists `reconciliationToken` after the user picks a different XML file. This is a **code observation only**, not a proven server token replay/binding issue; a successful reconciliation token has never been observed. There is no reason to attempt cross-document commit without a legitimate token and explicit design evidence.

**Status:** E-ALT-001 CONFIRMED (read-only observations); historic authorization schema still UNKNOWN; no flag.
**Related branch/PR:** `research/meridian-alt01-frontend`, PR #2. See ATTEMPTS, EVIDENCE and NEXT in this directory.

Do not re-run the same five GETs without changed deployment/source hashes, and do not conflate client UI build 2.4.18 with gateway build 3.1.7.


## E-ALT-003 (2026-12-05, CONFIRMED_NEGATIVE)

Reviewed real target ZIP `meridian_alt03_dump.zip` with seven HTTP GET responses. Public manifest and migration note returned 200; unknown file returned 404. Encoding filename letter `m` as `%6d` produced a byte-identical manifest (200); encoded dot/slash variants returned the same generic 404 as nonexistent control. Therefore `dot_alias_verified=false`, and the script **did not** request parent-path references or `app.py`. No flag/proof/token. Historic authorization still unknown. Avoid further ungrounded path guesses.


## E-ALT-004 — offline lxml source-read feasibility (2026-12-05)

**Status: LOCAL_TEST_ONLY / 9 of 9 checks match expectations; 0 live Meridian requests.**

Using `lxml 6.1.1.0` with `libxml2 2.14.6`, local synthetic Python text containing `<` failed when inserted as a general external XML entity. An internal DTD subset attempting to join parameter entities into CDATA failed with `PEReferences forbidden in internal subset`. A separately controllable *external* DTD could wrap a synthetic `<`-containing file, but the same construction failed when the file included a raw `&`. A `data:` external DTD URL was not loaded. XInclude processed a local text file only when the application explicitly invoked `xinclude()`, unlike an ordinary XML parse.

**No end-to-end remote file-source disclosure has been established.** Target `/app/app.py` remains unread; the previously observed target line-49 parse error was NOT re-tested. There is no evidence of an attacker-controlled external DTD on Meridian. Do not send speculative payloads solely because a local controlled-DTD fixture works.

See `meridian_alt04_lxml_offline.py`, `results/alt04_local.json`, Issue #4.


## E-ALT-005 — forensic digest audit (2026-12-05)

**CONFIRMED from historical target evidence + independent offline digest recomputation; NO new requests.** Inspected actual raw XML and original HTTP trace JSON from 21 Stage 3 and 17 Stage 4 payloads. In **38/38**, the referenced `INST-071-A` node has correct SHA256 over exclusive XML canonicalization; **38/38** have a distinct active `ESCROW-AUDIT-71/release` instruction; **38/38** previously received HTTP 422 `Historic authorization reference missing`. The two nodes are different in every case. This rules out *accidental DigestValue alteration* as the explanation for these 38 errors, but not a signature key/issuer issue in future samples. It does NOT prove RSA signature success or posting permission.

**Decision:** further XML wrapping without obtaining a real historic authorization source has very low discriminating value. The unmodified original also fails at historic authorization; server records/specification are the primary unknown. See Issue #5 and `results/alt05_digest_audit.json`. Do not publish raw handoff.


## E-ALT-005 — архивный аудит происхождения доказательств (OFFLINE_REVIEW, 2026-12-05)

В рамках отдельного анализа трёх уже сохранённых ZIP (`meridian_ctf_handoff(1).zip`, Stage 10 и Stage 12) изучено **10 реальных trace.json** и стартовый манифест разведки (59 строк). Никаких запросов к серверу. В этих трассах обнаружено 13 конкретных API-путей со статусами, включая **64 ответа 422 на reconcile** и **47 ответов 200 на preview**. Все пути с HTTP 200 уже известны по предыдущему исследованию. Нового источника historic authorization или валидного receipt ID не найдено.

**Принципиально:** в прежних smoke-тестах была фиктивная квитанция `RCPT-local`; этот источник исключён из реальных подтверждений. Всего проигнорированы 16 файлов внутри mock/smoketest ZIP. Находка не свидетельствует о получении флага. См. `results/alt05_sanitized.json`, `meridian_alt05_trace_audit.py`, Issue #6.


## E-ALT-006 — target result (2026-12-05)

**CONFIRMED_NEGATIVE:** a one-shot GitHub Actions run (workflow run 47512347525) reached actual Meridian and issued one GET of published source XML (200, 1607 bytes) plus one safe POST to `preview` using an internal-subset nested parameter entity that referenced only the previously disclosed `/app/requirements.txt`. Target returned HTTP 422 `PEReferences forbidden in internal subset, line 7, column 4`. No `narrative` dependency text, token or flag. Thus this exact technique does not bypass the target parser; target library version remains unknown. GitHub Actions connectivity is confirmed and can support carefully bounded further tests. See Issue #7 and `results/alt06_target.json`.


## E-ALT-007 — real external DTD canary (2026-12-05)

**CONFIRMED_NEGATIVE:** GitHub Actions run 47512713737 (job 145651394674) confirmed harmless public DTD file is reachable from GitHub runner. POST `/api/imports/preview` using this HTTPS DTD in DOCTYPE returned HTTP 422 `Entity 'alt07' not defined`, and the benign canary was not expanded. One GET of original XML plus one POST, no secret files, reconcile or commit. This does not exclude other external DTD transports, but no attacker-controlled external DTD route is supported by current evidence. See Issue #8 and `results/alt07_target.json`.


## E-ALT-008 — settled batch receipt cross-lookup (2026-12-05)

**CONFIRMED_NEGATIVE:** three read-only GETs against the known receipt handler for registered **Settled** batch IDs `CLR-2610-068`, `CLR-2610-062`, `CLR-2610-058` all returned identical 404 `application/json` (30 bytes; SHA256 `ae106a6bb9c3486d9c8f5656db6d4e275bf2a20b234620783b30183bc3dceb3c`). Therefore these settled batch IDs are not valid receipt identifiers. The pending batch 071 had already returned the same error in Stage22. No receipt ID, authorization, token or flag obtained. The one-time public encryption key was prepared to protect any positive data but was not used. See Issue #12 and `results/alt08_target.json`.


## E-ALT-009 — public-key substitution ruled out (2026-12-05)

**CONFIRMED_NEGATIVE:** live three-request KeyInfo trust-boundary differential in GitHub Actions run 47513387257. Original issuer signature plus arbitrary foreign `ds:KeyInfo/ds:RSAKeyValue` still reaches `422 Historic authorization reference missing`. Replacing SignatureValue with a locally cryptographically valid signature generated under that same foreign key changes the outcome to `422 Signature verification failed`. Signed node digest and SignedInfo are unchanged. Therefore this XMLDSig verifier uses the configured issuer trust key, not arbitrary supplied KeyInfo. No history reference or flag. Issue #14, `results/alt09_target.json`.


## Current ALT branch summary — 2026-12-05
- **E-ALT-011 (LIVE):** unchanged signed XML returns 422 `Historic authorization reference missing`; locally verified RSA2048 self-signed `ds:KeyInfo/RSAKeyValue` returns 422 `Signature verification failed`. No issuer-key substitution, no flag. GitHub Actions run 47513650617. See `results/alt11_keyinfo_target.json`.
- **E-ALT-012 (LIVE):** harmless literal `{{7*7}}` in unsigned Narrative returned unchanged in preview HTTP 200; no Jinja SSTI evaluation. Run 47513794351; `results/alt12_ssti_safe_target.json`.
- **E-ALT-013 (OFFLINE ONLY):** raw historical `meridian_probe_dump.zip/trace.json` includes 4 reconcile 422 responses whose headers contain only `Server, Date, Connection, Content-Type, Content-Length`. Initial recon manifest includes no custom Link/authorization headers in public 200 responses. The attempted live-header script was blocked and was **not run**.
No validated flag, reconciliation token or historic authorization reference. Main branch independently reproduced pinned signing key and is investigating grounded historical-reference IDs; do not duplicate.

## E-ALT-013 (2026-12-05): evidence-boundary analysis

Reviewed exact recently added ALT-006 through ALT-012 and main Stage 22–29 GitHub records. This is OFFLINE_REVIEW only: zero new requests. The immediate blocker remains a **real historic authorization reference**, not an unverified claim that XML signing, cookie/session initialization, receipt IDs, or client-state reuse works. See `notes/AUTHORIZATION_GAP_MATRIX.md` for concrete confirmed errors and per-hypothesis limits. Main Stage29 workflow is prepared; no server result was present at last check. Do not duplicate its probes.


## E-ALT-014 and E-ALT-015 — LIVE results (2026-12-05)
- **ALT-014 (GitHub Actions 47514700866, CONFIRMED_NEGATIVE):** deliberately malformed XML POST to `/api/imports/commit` gave 422 `Reconciliation proof expired or invalid` **both without** and **with a nonempty bogus `X-Meridian-Reconciliation`** header. Confirms proof isn't bypassed by simple header presence. No valid settlement or mutation. `results/alt14_proof_gate_target.json`.
- **ALT-015 (GitHub Actions 47514892555, CONFIRMED_NEGATIVE):** attempt to reflect same-service public `http://127.0.0.1:8097/api/status` using an XML external entity in preview returned 422 with a network-related parser error, empty Narrative. No loopback HTTP SSRF read. `results/alt15_loopback_xxe_target.json`.
- **No confirmed CTF365 flag, authorization reference, receipt ID or reconciliation proof.** The current blocker remains actual source/schema for `Historic authorization reference`. Main Stage29 tested existing batch and escrow values without progress; Stage31/32 may be in progress. Do not retry crypto, SSTI, arbitrary proof tokens, loopback XXE, or path enumeration without new evidence.
