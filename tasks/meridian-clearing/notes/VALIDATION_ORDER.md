# Meridian: inferred validation boundaries (5 Dec 2026)

## Facts grounded in server traces

| Input to `POST /api/imports/reconcile` | HTTP response |
|---|---|
| Fresh original signed XML | `422 Historic authorization reference missing` |
| Signature container deleted | `422 Invalid signature container` |
| Signed reference deleted | `422 Unsupported reference count` |
| Reference points to absent ID | `422 Signature reference is ambiguous` |
| SignedInfo DigestValue corrupted | `422 Reference digest mismatch` |
| SignatureValue corrupted | `422 Signature verification failed` |
| Archived original signed node + alternate active node | `422 Historic authorization reference missing` |

The presence of distinct cryptographic errors strongly supports that the original XML satisfies the signature checks reached by the verifier. **It does not prove that the posting action is authorized.** The source code and exact ordering of all checks are not known.

## Why not repeat structural guessing

- Teammate Stage 3: 21 archive/wrapping variants without success.
- Teammate Stage 4: 17 authorization-name/attribute variants without success.
- Stage 10: XMLDSig archive containers and position; no change.
- Stage 11: Origin/Destination and version; no change.
- Stage 12: KeyInfo/KeyName/RetrievalMethod; no change.

## Targeted new question for Stage 13

Does `Historic authorization reference missing` occur **before** the server checks the unsigned header's package binding and the current active `Instruction/Batch`?

Compare only the five cases in `scripts/stage13_record_binding.py`, preserving the signed `INST-071-A` bytes/canonicalized SHA-256. A changed error can reveal an additional validation boundary; identical errors would mean we should stop probing package headers and seek an authorized historic record/API specification.

**Status:** Stage 13 tested offline only. The five generated payloads retained the exact signed-instruction digest `yx5cba6hpweVUq2T0JnHBPW8RB7c5B8EoL65fz352AQ=` in a local `lxml` c14n check. No remote Stage 13 result yet.

## Data handling

Capture only status and concise diagnostic messages. Do not upload raw signed XML, active session tokens, receipt identifiers, or sensitive XXE output to a public repository. Script never calls `commit`. Use only the organizer-authorized CTF target.
