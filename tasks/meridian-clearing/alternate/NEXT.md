# Alternate Meridian track — next steps and experiment register

| ID | Status | Summary |
| --- | --- | --- |
| E-ALT-001 | **CONFIRMED_NEGATIVE** | Live GET root, two SPA paths, one JS and source map. No client-side historical auth reference / no receipt ID. See [EVIDENCE.md](EVIDENCE.md). |
| E-ALT-002 | **LOCAL_REVIEW** | Re-read older raw target archives locally; no new HTTP requests. Public batch JSON and compatibility manifest contain no hidden receipt/auth references. See [OFFLINE_CORRELATION.md](OFFLINE_CORRELATION.md). |

## Priority order

1. Do not retry the frontend/receipts exploration without a new public asset or genuine receipt ID. The web client exposes no alternative flow.
2. Investigate `tasks/meridian-8097/NEXT.md` H-001 **only after obtaining the exact prepared `meridian_stage12_paths.py`** and checking it against Stage 7's already-tested path forms. Do not duplicate those requests.
3. The parallel researcher's Stage 20 targets signature epochs and legacy compatibility. Avoid overlapping that work.
4. If H-001 also returns only known 404s, focus on obtaining a *genuine* historical authorization source / documented format, rather than producing another XML mutation matrix.

**Secrets policy:** target ZIP files, XML signatures, tokens and potential flags remain private. Public GitHub stores sanitized metadata and conclusions only.


## E-ALT-003 — adaptive path canonicalization (PREPARED, NOT RUN)

[Read-only script](meridian_alt03_paths.py); [issue #3](https://github.com/Kuislij/CTF_BOLy/issues/3).

A narrowly controlled alternative to repeated XML guessing. First GET known published \`compatibility/manifest.json\`, \`clearing-migration-note.txt\`, and a nonexistent control. Then compare encoded aliases of the manifest byte-for-byte; only if an encoded dot-segment alias has identical bytes, attempt a parent-path reference to the **already published** migration note. Only if the latter matches exactly, check two encoded paths ending in the **already evidenced** \`app.py\`. No paths are enumerated.

**Bounds:** no POST/commit, no auto-followed redirects, >=1.5 s delay, max 12 GET, stop on HTTP 429. ZIP raw bodies kept private; public repo gets sanitized results only.

**Overlap caution:** the first researcher's H-001 \`meridian_stage12_paths.py\` is listed as prepared but its exact contents are not available in GitHub or the Library search, so exact test-set non-overlap cannot be proved. This ALT-003 specifically requires a *byte-identical positive published-file control* before attempting deeper reads. If H-001's exact cases become available and duplicate ALT-003, do not repeat it.

Run on Windows from downloaded script directory:
\`\`\`powershell
py meridian_alt03_paths.py
\`\`\`

Upload \`meridian_alt03_dump.zip\` privately into this chat. **No live result yet.**


## E-ALT-003 — CONFIRMED_NEGATIVE (live 2026-12-05)

Seven real GETs: ordinary encoded filename letter `%6d` resolves, but `%2e`, `%2e%2e` and `%2f` segment checks produce generic 404. No verified path-segment normalization foothold, so the script never tested a parent-path or `app.py`. Do not repeat these requests or brute-force more path encodings without new evidence.

**Next evidence requirement:** a real historical authorization record, official specification/organizer hint, or genuinely novel observed protocol artifact. The current alternatives (frontend JavaScript/sourcemaps and these URL aliases) provide no new archive/authorization information. Also no known valid receipt or reconciliation token. Related Issue #3 and `results/alt03_sanitized.json`.


## E-ALT-004 — LOCAL_TEST_ONLY / complete

Nine local parser checks distinguish direct XXE, internal-subset entity restrictions, controlled external-DTD CDATA, `data:` DTD, and XInclude. No supported remote source-read payload emerged, and **no target probes were sent**.

**Trigger for any next experiment:** actual access to an attacker-controlled DTD on the organizer-authorized target, a newly identified XML-parsing operation that explicitly processes XInclude, or concrete challenge evidence of the historic authorization schema. Until one of those appears, do **not** automate DTD filename guesses, remote callbacks, or unrelated routes; doing so would repeat low-information prior trials.

The previous target `app.py` line-49 error is evidence of XML parser interpreting source as markup, not evidence that a CDATA wrapper would work there.

See `meridian_alt04_lxml_offline.py`, `results/alt04_local.json`, Issue #4.


## E-ALT-005 (2026-12-05) — OFFLINE_REVIEW complete

Confirmed by reprocessing raw historical XML/trace archives that **all 38** Stage 3/4 active `release` / archived-signed variants retained the correct exclusive-C14N SHA256 digest, while each previously returned `Historic authorization reference missing`. Do not retry those wrapping layouts or claim a digest bypass: RSA validity and archival authorization are separate.

A useful new test must start from a **concrete archived authorization artifact**, an official schema/hint, or a new target response with a specific reference. Main branch's ongoing API inventory (Stage 22) is already working on route discovery; do not duplicate it. The offline evidence does not justify another blind XML or URL matrix.

See `meridian_alt05_digest_audit.py` / `results/alt05_digest_audit.json` / Issue #5.


## После E-ALT-005 — приоритеты

- **E-ALT-005 закрыт как OFFLINE_REVIEW:** в трёх ранее полученных архивах не осталось подтверждённого нового адреса источника historical authorization; не повторять тот же набор архивов как новую разведку.
- **Не использовать RCPT-local:** это mock-заглушка, а не подтверждённый receipt ID.
- **Не пересекаться со Stage 22 основной ветки:** она уже выполняет GET/OPTIONS по недостигнутым публичным маршрутам; наша ветка не должна создавать дополнительную волну проб.
- **Следующий реально оправданный сетевой шаг** возможен только при появлении новой документированной ссылки/идентификатора исторической авторизации, нового оригинального документа или другой чёткой первичной улике. Тогда следует проверять **одну** дифференциальную гипотезу, а не 40 угадываемых XML-тегов/URL.
- **Никакой флаг не подтверждён.** ALT-005 не обращался к серверу и не вызывал `commit`.

Issue #6, `meridian_alt05_trace_audit.py`, `results/alt05_sanitized.json`.


## E-ALT-006 — remote COMPLETE (negative)

The target accepts a normal fresh public signed XML GET, but rejects the nested-PE `preview` variant with `PEReferences forbidden in internal subset`. No further trial of this same technique. Unlike local container, GitHub Actions can reach CTF host; prefer it for a *few bounded, evidence-derived* future checks rather than asking the participant to run many scripts, and keep public logs/commits secret-free. Current historic-authorization reference source is still unknown.


## E-ALT-007 — complete negative

Harmless public HTTPS DTD did not resolve on the Meridian XML parser. Do not retry the same remote DTD or escalate to broad external URL guessing absent concrete support. An internally controlled external DTD is still **not** known on the target, so the ALT-004 external-DTD CDATA approach is not a demonstrated exploit.

Main Stage 25 is concurrently testing historical-reference values; avoid overlapping it. Continue only with an independent, evidence-driven unknown reference source or novel parser semantics.


## E-ALT-008 — completed; settled batch IDs not receipt IDs

Three known settled batch references all produce identical JSON 404 from the existing receipt route, matching Stage22 pending batch 071. A real separate `RCPT-...` identifier is required for this lookup; guessing random 12-character IDs is not justified. Stop trying batch IDs as receipt keys.

Current independently tested dead ends: client JS/sourcemap, a limited encoded document path canonicalization, classic and nested local DTD tricks, external HTTPS DTD canary, signed digest alterations, and settled batch receipt cross-lookup. Main Stage25 likewise returned `Historic authorization reference missing` for all 13 reference-value cases. The only strongly evidenced unresolved prerequisite is the actual historical authorization reference's format/source; avoid speculative large-scale brute forcing and fabricated flag claims.


## E-ALT-009 — verified negative

Randomly provided ds:KeyInfo RSAKeyValue is not trusted by Meridian: original issuer signature survives, but a mathematically correct self-signature under the foreign key is rejected. This eliminates KeyInfo key substitution as an alternative to the still-missing historical authorization reference. Do not retry with arbitrary keys or broaden malformed RSA signatures without new server evidence.

**Critical remaining gap:** actual source/format of historic authorization. Known public docs/JS/API inventory, DTD variants, receipt lookups and 13 new Stage25 ref values have not supplied it. Do not fabricate a flag or claim progress merely from repeated 422.


## 2026-12-05 decision after ALT-011–013
Issuer-key substitution via document-supplied X509/RSAKeyValue has been rejected live (ALT-011 and main Stage26). Standard in-page client flow (main Stage28), arithmetic template evaluation in Narrative (ALT-012), and response-header source discovery (ALT-013) provide no new historic authorization reference. No valid `reconciliation_token` or real receipt ID is known.
**Avoid retrying** KeyInfo variants, Jinja arithmetic, response headers, blind XXE file names, or URL encodings. Main Stage29 is already running a small grounded historic-ref ID comparison; do not overlap it. A useful next test requires a novel documented authorization artifact/schema or substantive response differing from `Historic authorization reference missing`. Explicitly distinguish this blocker from a demonstrated inability to obtain the flag. Any further live access should remain bounded and documented.

## E-ALT-013 — next evidence gate

Cross-track matrix saved at `notes/AUTHORIZATION_GAP_MATRIX.md` (Issue #20). Main Stage29 was prepared when last checked. **Wait for an actual new target signal** (historical authorization artifact, documented schema, or Stage29 error transition) before issuing further experiments. Stop speculative URL/XML/key/receipt enumerations. No new CTF server requests were made for ALT-013.


## After ALT014–015
Stop repeating generic proof-header guesses: `commit` rejects a bogus nonempty proof before even malformed XML parsing. Plain HTTP loopback XML external entity also failed in a targeted 2-request experiment, giving a network-related parser error. These do not resolve the historical authorization requirement.
Main Stage29 (13 grounded historic-ref values) yielded 13 identical 422 responses; Stage31/32 pursue XML ID aliases and may yield new evidence — monitor their **actual server reports**, not just prepared scripts.
**Actionable condition:** resume active exploitation only if a new *verified* authorization record/schema, server source snippet, functioning text-mode file read, or differing authoritative validation response appears. No real flag or reconciliation token. Keep future probes narrow, respect 429 and repository AGENTS.
