# Meridian signature provenance — finding from Stage 8 and Stage 10 dumps

Two actual downloaded original XML documents were compared offline:

| Snapshot | ZIP | SHA-256 prefix of SignatureValue |
|---|---|---|
| Stage 8 | `meridian_stage8_real_dump(1).zip`, `payloads/signature_original.xml` | `76ae3f66f93161d545d7` |
| Stage 10 | `meridian_stage10_dump.zip`, `payloads/reconcile_original_control.xml` | `a658195578d229ff7f6d` |

**The two 1607-byte documents are byte-for-byte identical after substituting the SignatureValue element contents**, including `SignedInfo`, `DigestValue`, `INST-071-A` and every unsigned field.

The method URI declares RSA-SHA256; conventional RSA PKCS#1 v1.5 signing is deterministic for the same key and SignedInfo. The changed signature *suggests* a different issuer key, changed signing mechanism, or server-instance behavior. It **does not alone prove key rotation**: no public key or issuer-key metadata was recovered.

# Stage 19 test

Obtain repeated fresh original signed XML responses, record only hashes of `SignedInfo`, `SignatureValue` and the unsigned-document body, and immediately run `reconcile` on each unmodified document. Optionally compare and replay a **previously obtained unmodified original XML** from an earlier ZIP.

Distinguishing results:
1. Different signatures + same SignedInfo: cryptographic signing/issuer behavior changes without underlying document changes.
2. Old signature rejected, new signature reaches historic-authorization check: key rotation or server key context becomes plausible.
3. Both signatures reach historic-authorization check: both recognized, and missing historical authorization is a separate issue.
4. Signatures stable during current sampling: earlier difference likely occurred across deployments or time, not per request.

No commit and no mutation of booking/release instructions. This is diagnostic work in the organizer-authorized CTF environment.
