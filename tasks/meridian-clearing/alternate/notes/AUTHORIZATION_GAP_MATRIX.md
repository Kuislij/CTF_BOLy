# E-ALT-013 — authorization evidence boundary (2026-12-05)

**Status:** OFFLINE_REVIEW, no target traffic. **Flag:** not found. **Scope:** reconcile the existing independent ALT-006 through ALT-012 summaries and main Stage 22–29 without running duplicate CTF probes. Origin: individual sanitized JSON and workflow source, *not an inference from filenames*.

## Current necessary chain

1. **Published XML:** `GET /api/documents/CLR-2610-071.xml` succeeds and supplies an issuer-signed `INST-071-A`.
2. **Signature gate:** fresh original reaches `Historic authorization reference missing`. Corrupted signed digest / signature returns specific earlier errors. Main Stage 20 showed historical snapshots rejected (`Signature verification failed`); main Stage 26 and ALT-009/011 showed valid *self-signed* XML rejected. **Do not infer that merely adding arbitrary `ds:KeyInfo` establishes a trusted issuer.**
3. **Batch route gate:** active batch/currency must match the signed context (Stage 14–18). The alternate `ESCROW-AUDIT-71 / release` branch is indicated by the internal catalog but has not been authorized.
4. **Historic authorization gate:** *even the exact published XML* is rejected by `422 Historic authorization reference missing`. Main Stage 25's 13 plausible XML ref additions did not alter the error. No validated identifier/format/source has been observed.
5. **Proof/commit:** `commit` with no valid reconciliation proof was rejected; no successful proof or authentic receipt ID is known. A frontend variable persisting through file selection is not evidence that the server permits token replay.

## Recent evidence after ALT-005

| Result | Verified fact | Does NOT prove |
|---|---|---|
| ALT-006 | Nested parameter-entity preview: HTTP 422 `PEReferences forbidden in internal subset` | Exact libxml2 version |
| ALT-007 | Public HTTPS DTD canary did not define the expected entity; metadata `.git` paths yielded empty narratives | All DTD fetches forbidden; files absent |
| ALT-008 | Three settled batch IDs passed to receipt lookup returned JSON 404; double-encoded manifest filename also 404 | No receipt IDs exist |
| ALT-009 / ALT-011 | Original signature with foreign KeyInfo still reaches historic error; self-signed foreign key gives `Signature verification failed` | Which trusted public key or issuer registry the server uses |
| ALT-010 | GET /console yielded standard HTTP 404 | No other debug interfaces exist |
| ALT-012 | `{{7*7}}` remained literal narrative in preview | No template injection anywhere in service |
| Main Stage 22 | 48 tested GET/OPTIONS: 45 HTTP 404, 3 HTTP 200 on known import OPTIONS; receipt path with batch ID returned JSON 404 | Every possible API endpoint has been ruled out |
| Main Stage 25 | 13 historic-reference XML variations still return the same missing error | Correct historic reference syntax is necessarily XML |
| Main Stage 26 | 5 client-signed variants rejected at issuer validation, despite local valid RSA signatures | Key rotation details |
| Main Stage 27 | Six known file probes via preview gave no flag narrative; positive catalog control worked | Any file with empty narrative is absent |
| Main Stage 28 | Standard browser workflow & same-session reconcile still reject historic authorization; no cookies | Other state channels impossible |
| Main Stage 29 | GitHub workflow `meridian-stage29.yml` prepared to test known record IDs | No live result was present in the last audited main results tree; **do not claim outcome** |

## Remaining discriminating evidence

**A. Exact authorization artifact.** A real, previously unreviewed archive/audit record that specifies a historic reference value, element/JSON schema or issuer-signed authorization. Without such an artifact, randomly inventing `HistoricAuthorizationRef` names or values has essentially no diagnostic power.

**B. Legitimate token/receipt.** A server-issued `reconciliation_token` or `receipt_id` from an authorized flow. Neither has been observed, so cross-document token-binding tests or random receipt ID guesses have no valid baseline.

**C. Concrete new parser affordance.** Evidence the target application actually invokes XInclude or controls an external DTD, rather than a local-only toy demonstration. ALT-004/006/007 give **negative evidence** for the attempted methods.

## Go / no-go decision rules

- **GO:** New official hint, actual server response body, published document, or known-good authorization sample reveals a unique field/path/reference. Write a *single* differential experiment with positive and negative controls and stop on 429.
- **GO:** The pending Stage29 result has an unexpected error transition or token. Analyze it first and make a targeted independent hypothesis; do not race the other team's workflow.
- **NO-GO:** Another list of guessed archive names, signed reference names, receipt IDs, path encodings, or unsigned XML containers without a new observation.
- **NO-GO:** A mock fixture / `RCPT-local`, `Pending validation`, or locally valid self-signature used as a claim of actual Meridian authorization.

## Research coordination

Only this independent branch/PR #2 is modified by ALT-013. The main team's history is left untouched. Sensitive original XML, response bodies, signatures and any found flag must stay out of public GitHub. See Issue #20.

**Bottom line:** The CTF remains unsolved; the evidence strongly isolates the missing historic authorization record/source, not another syntax defect in the already-tested client XML.
