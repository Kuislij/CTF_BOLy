# Stage 32 — ID attribute alias ambiguity (offline verified)

**Goal:** test whether the XMLDSig reference resolver and historical/current authorization logic differ in treatment of XML ID-typed attributes. This is separate from changing known `Batch`, `Currency`, `Account` values and from path guessing.

Offline experiment builds 12 cases (1 control + 11 alias variants): `xml:id`, lower-case `id`, upper-case `ID`, namespaced `m:Id`, regular `ref` or `AuthorizationRef` on active `Operations/Instruction` or an unsigned historical container. All cases retain the exact original signed instruction with exclusive-C14N digest `yx5cba6hpweVUq2T0JnHBPW8RB7c5B8EoL65fz352AQ=`; all 12 parse locally with strict no-network parser, resolving no external entities.

Python script and Windows launcher are in the user-facing **meridian_stage32_id_alias_bundle.zip** artifact in the conversation. Requires only `lxml`. Remote run: `py meridian_stage32_id_aliases.py 89.108.127.99 8097`; `--resume` recovers from interrupted/rate-limited run and `--delay 25` increases pause. Max 1 GET + 12 POST `reconcile`; never `commit`. JSON summary contains only names, status, short errors, bool token/flag. No raw XML or secrets. Actual server result **not yet available**.

**Expected interpretation**: `Signature reference is ambiguous` under `xml:id` collision would establish ID resolution interaction; `Historic authorization reference missing` on all cases would make the alias path unlikely. Local XML acceptance alone is not evidence that the remote resolver trusts a second ID.

[Offline result](../results/stage32_offline_summary.json) · [Stage 30–31 notes](STAGES30_31_RESEARCH.md)
