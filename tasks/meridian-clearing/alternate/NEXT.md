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
