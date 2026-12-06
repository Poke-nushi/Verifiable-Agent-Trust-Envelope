# Audit a saved revocation notice

An auditor can ask whether the exact signed notice already existed by a deadline, which authority signed it, and how a receiver handled it. Run the reader on saved files. Supply the receiver selection and the audit trust snapshot from your own records.

```sh
python3 -E -s -B sample/audit_notice.py \
  --notice fixtures/archive-audit/warehouse/notice.jws \
  --selection fixtures/archive-audit/warehouse/selection.json \
  --packet fixtures/archive-audit/warehouse/packet.json \
  --trust fixtures/archive-audit/warehouse/trust.json \
  --case IR-B-warehouse-calibration-20261206 \
  --deadline 2026-12-06T14:01:15Z --as-of 2026-12-06T14:06:26Z
```

The deadline and the audit time are inclusive UTC instants specified to the second. Choose a deadline at or before the audit time. This optional reader uses the original profile's ES256 revocation notices. The everyday provider and its admission decisions run independently.

## Read the warehouse example

The local test authority signed a timestamp at 14:01:13 UTC with two seconds of stated uncertainty. The command returns `established` for 14:01:15. Set the deadline to 14:01:14 and it returns `unproven` with the same upper bound. A different test authority timestamped both the notice and the first signed token by 14:04:26. Both authorities use the fixture host's clock. Their separate keys and control labels model two trust decisions.

Change only `--as-of` to read the case's administrative history. At 14:04:26 the archive has no completion record. At 14:05:26 the two-year rule gives a last retention date of 2028-12-06. At 14:06:26 a signed extension changes that date to 2030-12-06. The receipt times of the administrative decisions are simulated. The original's existence bound stays at 14:01:15. The warehouse packet includes no native receiver export.

An exit code of 0 means the audit produced its report. Read each finding. A missing timestamp can leave the signing and case findings intact. `existence` concerns the exact input bytes. Use `selected_notice` to identify them as a revocation in the selected authority, target, epoch and sequence. `signing` separately joins a witnessed signing operation to a grant. Its exclusive-key attribution also requires the full signing interval to precede each known retirement or possible compromise. `receiver_decisions` reports matching attempts only after verifying the custodian's statement and replaying the export with the existing reader. A verified notification is listed separately from attempts that pulled the same notice. A migration export records adoption. An original-profile export records authenticated pulls. Neither establishes when an external operation actually stopped.

`retain_through` includes the whole stated UTC date. Calendar years start on the recorded completion date, with February 29 adjusted to February 28 when needed. An extension can lengthen the period. A missing required administrative record leaves the date unproven. The date is a policy calculation. The reader neither measures continued storage nor authorizes or performs deletion.

## Timestamp evidence

OpenSSL checks each saved RFC 3161 request, its nonce, the imprint of the selected bytes, the CMS signature, the pinned timestamp signer and its certificate path. A renewal covers the DER CMS token extracted from its parent response. The audit uses the upper end of the signed accuracy interval. A timestamp without a numeric accuracy can connect another timestamp to the notice. The implementation accepts SHA-256, SHA-384 and SHA-512 for both the message imprint and the CMS signer digest. Timestamp signatures in this sample use ECDSA or RSA PKCS#1 v1.5 with that digest. OpenSSL verifies a directly pinned leaf/root path at authentication level 2. Certificates, CRLs and receiver trust stay local. Full RFC 4998 EvidenceRecord containers, hash-tree renewals and arbitrary PKI paths require their corresponding archival validator. [RFC 3161 §§2.4.2 and 4](https://www.rfc-editor.org/rfc/rfc3161.html#section-2.4.2) · [RFC 4998 §5](https://www.rfc-editor.org/rfc/rfc4998.html#section-5)

A clean retirement preserves an earlier time when the full issuance interval precedes retirement. A disclosed compromise also requires independent proof covering that exact signed token before the earliest unsafe instant. If the instant is unknown, or the checkpoint's upper bound reaches it, the old clock is discounted. A later timestamp that still verifies can establish a later bound for the bytes. A timestamp covering only the notice cannot restore the old clock. Key-history entries and certificate validation inputs are the auditor's selected view. When the auditor requires a CRL, the selected list must cover the certificate checks at the relevant times. A historical collection of successive CRLs requires a separate archival validator. A pin-only result does not establish separate CA revocation evidence. The sample assumes the selected digest and signature algorithms remain usable throughout the audit interval.

## Inputs

`packet.json` is a JSON object with `profile: "vate-archive-packet-v1"` and `objects`, a map from the lowercase SHA-256 of each exact file to its standard padded base64 bytes. The packet supplies data. The auditor chooses the trust snapshot, verifies its provenance out of band and selects the original and case to investigate.

`trust.json` has the following members. Dates in this file are nonnegative integral Unix seconds unless specified otherwise. A reference is an object with `sha256` (lowercase hex) and `known_at` (when the auditor's archive had that exact file). Only material available by the audit time is eligible. The trust snapshot is a complete, independently maintained inventory for its stated interval, including disclosures and retention decisions. A new audit uses the applicable snapshot. Keep earlier snapshots to reproduce earlier reports.

| Member | Contents |
| --- | --- |
| `profile`, `id` | `vate-archive-trust-v1` and an auditor-chosen snapshot identifier |
| `selection_sha256`, `sequence` | Digest of the exact receiver selection and the positive revocation sequence under investigation |
| `from`, `through` | Inclusive audit-time coverage of this snapshot |
| `authorities` | Map of TSA identifiers to the selections below |
| `stamps` | Ordered list of timestamp records. Each has a unique `id`, `parent` (null for the notice, otherwise the ID of an earlier record whose exact DER CMS token is covered), `tsa`, `query` and `response` (object digests of DER RFC 3161 request and response), and `known_at` for the pair |
| `issuer_history` | Effective key history for the original signing key, in disclosure order |
| `keys` | Map of selected record roles to base64 PEM P-256 public keys. Roles are `grant`, `sign`, `case`, and `custody`. The case manager also signs retention decisions |
| `records` | Map of the same role names to references for signed statements. Omit a role if its records are unavailable |
| `native` | Null or an object with an `export` reference and base64 `anchor` and `policy` for the existing status-migration reader. Use a null `policy` with an original-profile export and anchor |
| `retention` | Null or an object with a selected rule `id`, positive calendar `years` and an ordered list of signed administrative record references in `events` |

Each TSA selection contains `leaf`, `root`, and optional CRL bytes in `crl` (base64 PEM, null for no CRL), a boolean `require_crl`, `oid` (the timestamp policy), `control` (the auditor's independent control-domain label), `from`, `until` (exclusive signing-authority interval), and `history`. Use different control labels only for independently controlled authorities. The snapshot pins the exact certificates. Its policy must specify whether a separate revocation list is required. A key history is a list of objects with `known_at`, `reason` (`retired` or `compromised`) and `effective_at` (null only for an unknown compromise onset). Disclosures become visible at their recorded second.

Each signed statement is a JSON object containing `body` and `signature`. Sign the sample's canonical JSON encoding of the body with ECDSA P-256/SHA-256 and encode the DER signature in standard base64. The bodies below use hexadecimal notice and export digests and the existing selection's SPKI identifiers.

| Role | Signed body members |
| --- | --- |
| Grant registrar | `kind: "grant"`, `purpose: "runtime-status"`, `scope` (the selection's authority, authority_spki_sha256, epoch, runtime, runtime_spki_sha256), `from`, `until` (exclusive) |
| Signing witness | `kind: "sign"` (or `"seen"` for file observation alone), `notice`, `key` (issuer SPKI), `earliest`, `latest` |
| Case manager | `kind: "case"`, `case_id`, `notice` |
| Export custodian | `kind: "export"`, `export`, `receiver`, `provider`, `store_id` |
| Case manager for retention | `kind: "complete"` or `"extend"`, `rule` (retention rule ID), `case_id`, `notice`, `date` (UTC calendar date, YYYY-MM-DD). Completion records all required follow-up as finished. An extension specifies the last date through which to retain the record. |
