# Stage 26 — local XMLDSig KeyInfo trust hypothesis (5 December 2026)

Previous stages have established that `ds:SignatureValue` and `DigestValue` are checked before `Historic authorization reference missing`. Stage 25 checked plausible historic-reference fields in **original** XML and in **archive-wrapped** XML: 13/13 live responses were HTTP 422 with the same historic-reference error. This excludes the theory that moving the signed instruction to an archive alone caused the error.

New research direction: does the server pin the issuer RSA public key, or could an XML-provided `ds:KeyInfo/ds:KeyValue/ds:RSAKeyValue` replace it? If it is issuer-pinned, self-signed XML with an arbitrary key must be rejected; if it is trusted from the document, that is a serious XMLDSig trust flaw.

**Only local cryptographic self-checking has been done.** A Python/lxml/cryptography fixture created a temporary 2048-bit RSA key and generated 4 test XMLs with matching `ds:SignedInfo` signatures and canonical `ds:Reference` SHA-256 digests. All 4 independently verify against the corresponding temporary public key. The temporary private key is not exported or committed.

**No live conclusion** on whether the Meridian backend trusts or rejects `KeyInfo`; the attempted GitHub Actions live test was blocked before execution. Do not claim a key-substitution bypass, token, or flag.

The flag remains unconfirmed. Stop speculative URL enumeration, avoid posting private keys or real issuer signatures publicly, and obtain a grounded source of the historic authorization requirement.
