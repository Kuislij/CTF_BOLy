# Stage 30–31: evidence audit and next focused tests (2026-12-05)

## Stage 30 offline audit

The complete local audit of recorded HTTP traces and associated synthetic XML Signature Wrapping model was performed **without hitting the CTF server**. It counted **203 previously recorded `POST /api/imports/reconcile` calls**, all returning HTTP 422 (83 from earlier ZIP traces and 120 from Stage 13–20 summaries). This count includes repeated controls, so it is **not** 203 independent exploit ideas. A **local educational model** yielded **13 differences in accept/reject behavior across 28 scenarios** when comparing permissive signature lookup against strict binding of signed and executed instruction; this does **not** prove the Meridian backend behaves like the permissive model.

## Stage 31 bounded experiments

A complete tested Python script and Windows BAT launcher are in the conversation artifact `meridian_stage31_targeted_bundle.zip` (Python 3 + lxml + cryptography). **No server results yet.** The script checks **29** distinct inputs: **2 controls**, **14 archive-reference bindings** tied to observed IDs, **5 self-signed KeyInfo trust checks**, and **8 unsigned posting selector controls**. It uses a fresh source XML, independently verifies canonicalized digest preservation for every case and RSA-SHA256 of the locally generated test signatures. It sends `GET /api/documents/CLR-2610-071.xml` and rate-limited `POST /api/imports/reconcile` only, never `commit`. Automatic stop on rate limit, success, flag, or an unexpected error. Sanitized JSON is saved after every request, with `--resume` support. A simulated HTTP 429 + resume roundtrip was tested locally.

Run from the downloaded bundle:
```powershell
py -m pip install --user lxml cryptography
py meridian_stage31_targeted_suite.py 89.108.127.99 8097
# If previous partial JSON exists and cooldown has passed:
py meridian_stage31_targeted_suite.py 89.108.127.99 8097 --resume
```

### Why this direction

Extensive XML-tag guesses, alternative signatures, route discovery and Katana produced no verified server authorization mechanism. The pristine issuer-signed XML itself yields `Historic authorization reference missing`, proving the visible sample is insufficient for posting. KeyInfo trust and archive record linkage have discriminative responses to test; no claims about success until actual Stage31 server logs. If all 29 reach the same historic barrier, the correct next step is obtaining the original challenge clue or legitimate server-side authorization contract, not expanding generic probing.

**Privacy:** do not commit raw signed XML, private keys, authentic tokens or flags. `CTF365{LOCAL_TEST_ONLY}` from any test mock is never a real flag.
