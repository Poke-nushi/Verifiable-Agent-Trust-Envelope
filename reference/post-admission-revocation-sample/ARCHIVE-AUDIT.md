# Audit a saved revocation notice

An auditor can ask whether the exact signed notice already existed by a deadline, which authority signed it, and how a receiver handled it. Run the reader on saved files. Supply the receiver selection and the audit trust snapshot from your own records.

Follow [Prepare an environment](README.md#prepare-an-environment), then run this command from the distribution folder in the same terminal.

```sh
"$sample_python" -E -s -B sample/audit_notice.py \
  --notice fixtures/archive-audit/warehouse/notice.jws \
  --selection fixtures/archive-audit/warehouse/selection.json \
  --packet fixtures/archive-audit/warehouse/packet.json \
  --trust fixtures/archive-audit/warehouse/trust.json \
  --case IR-B-warehouse-calibration-20261206 \
  --deadline 2026-12-06T14:01:15Z --as-of 2026-12-06T14:06:26Z
```

The deadline and the audit time are inclusive UTC instants specified to the second. Choose a deadline at or before the audit time. This optional reader uses the original profile's ES256 revocation notices. The everyday provider and its admission decisions run independently.

Use an OpenSSL CLI with RFC 3161, CMS and certificate verification at a selected historical time. The `existence.verifier` field records the CLI version and whether its commands offer the required options. If it reports `required_options_missing`, rerun the same files with a capable CLI. A stamp marked `verifier_unavailable` received no verification verdict. The other audit findings can still be read.

## Read the warehouse example

The local test authority signed a timestamp at 14:01:13 UTC with two seconds of stated uncertainty. The command returns `established` for 14:01:15. Set the deadline to 14:01:14 and it returns `unproven` with the same upper bound. A different test authority timestamped both the notice and the first signed token by 14:04:26. Both authorities use the fixture host's clock. Their separate keys and control labels model two trust decisions.

Change only `--as-of` to read the case's administrative history. At 14:04:26 the archive has no completion record. At 14:05:26 the two-year rule gives a last retention date of 2028-12-06. At 14:06:26 a signed extension changes that date to 2030-12-06. The receipt times of the administrative decisions are simulated. The original's existence bound stays at 14:01:15.

An exit code of 0 means the audit produced its report. `existence` reports whether the exact input bytes existed by the deadline. A missing timestamp can leave the signing and case findings intact. `selected_notice` checks the signature, authority, target, epoch and sequence of the revocation.

`selected_issuer_key` gives the key fingerprint from the auditor's selection. Its `history` lists the retirements and compromises disclosed by the audit time, even when the notice or its signing witness cannot be verified. An empty list means the selected snapshot has no disclosures visible at that time. `signing` joins a witnessed signing operation to a grant. Its exclusive-key attribution also requires the full signing interval to precede each known retirement or possible compromise.

`receiver_decisions` verifies the custodian's statement, replays the export, and selects notifications and attempts that match the exact signed notice. An original-profile export records authenticated pulls. In a migration attempt, `use` is `adopted` or `held` when the receiver reached a decision about the notice. It is `verification_unavailable` when a required check prevented that decision. `unavailable_checks` lists the checks that kept the receiver from deciding whether the operation could proceed on that attempt, with the recorded error for each. If only the operation proof could not be checked, the attempt's `reason` is `verification_unavailable` and `use` still reports the notice decision. When an external operation actually stopped is a separate question.

Each event time comes from the provider's local clock. The auditor supplies `export_known_at`, the time by which the archive had the export. If the local time is later, the event carries `clock_note: "provider_time_after_export_known_at"` alongside its recorded decision. Establishing the event's actual UTC time requires separate evidence.

The warehouse packet has no receiver export, so its `receiver_decisions` reports `export_missing`. To include a history in an archive audit, supply its export, anchor, applicable policy and signed custody record as described under [Inputs](#inputs). The complete packet, including base64 and JSON framing, can be at most 2 MiB. An export of 1.5 MiB or more cannot fit. To read the native history directly, follow [Inspect an existing run](README.md#inspect-an-existing-run-without-repeating-its-effects).

`retain_through` includes the whole stated UTC date. Calendar years start on the recorded completion date, with February 29 adjusted to February 28 when needed. An extension can lengthen the period. A missing required administrative record leaves the date unproven. The date is a policy calculation. The reader neither measures continued storage nor authorizes or performs deletion.

## Timestamp evidence

OpenSSL checks each saved RFC 3161 request, its nonce, the imprint of the selected bytes, the CMS signature, the pinned signer and its certificate path at authentication level 2. The reader allows SHA-256, SHA-384 or SHA-512 for the imprint and the CMS signer digest, with ECDSA or RSA PKCS#1 v1.5 signatures. The warehouse fixture exercises ECDSA P-256 with a SHA-256 signer digest and SHA-256 and SHA-512 imprints. Full RFC 4998 EvidenceRecord containers, hash-tree renewals and arbitrary PKI paths require their corresponding archival validator. [RFC 3161 §§2.4.2 and 4](https://www.rfc-editor.org/rfc/rfc3161.html#section-2.4.2) · [RFC 4998 §5](https://www.rfc-editor.org/rfc/rfc4998.html#section-5)

A renewal covers the exact DER CMS token extracted from its parent response. That link establishes which token came first, even when the clocks' accuracy intervals overlap or touch. The audit uses the upper end of each supported interval. The report's `path` lists token links and `relied_on_clocks` names the clocks that support the reported bound.

If a renewal's entire interval precedes an ancestor's interval and both clocks would otherwise qualify, each stamp identifies the other in `conflicts_with` and reports `inconsistent_timestamp_order`. For this audit, the reader excludes both control domains as time sources, including for checkpoints. Any other stamp that loses its bound because it belongs to either domain reports `disputed_clock_control`. The `control` field identifies the domain. A stamp from an independent control can still date the bytes through a disputed token. If no eligible clock remains, the deadline is unproven.

A clean retirement preserves an earlier time when the full issuance interval precedes retirement and the certificate checks pass. If the signer certificate has since expired, the reader requires a checkpoint from an independent control domain while the certificate still validated. After a compromise disclosure, the independent checkpoint must cover the exact signed token strictly before the earliest unsafe instant. An unknown onset or a checkpoint at the cutoff leaves the old clock unsupported. A timestamp covering the notice itself can still establish its own bound.

The auditor selects key-history entries and certificate validation inputs. The reader identifies a TSA key by the SHA-256 digest of its DER SubjectPublicKeyInfo. If two TSA names share that identity, the reader skips tokens from both names, even if one name's CRL is unreadable. An independent TSA's renewal that depends on a skipped parent also loses its path to the notice. Its direct timestamp on the notice remains eligible. If any selected TSA key cannot be identified, the reader lists the affected selections in `unidentified_authorities` and leaves the deadline unproven.

A required CRL must cover certificate checks at the relevant times. Successive historical CRLs require a separate archival validator. A pin-only result does not establish separate CA revocation evidence. The sample assumes the selected digest and signature algorithms remain usable throughout the audit interval.

## Inputs

`packet.json` is a JSON object with `profile: "vate-archive-packet-v1"` and `objects`, a map from the lowercase SHA-256 of each exact file to its standard padded base64 bytes. The packet supplies data. The auditor chooses the trust snapshot, verifies its provenance out of band and selects the original and case to investigate.

`trust.json` has the following members. Dates in this file are nonnegative integral Unix seconds unless specified otherwise. A reference contains `sha256` (lowercase hex) and `known_at`, an instant by which the archive had that exact file. If receipt was recorded only to the minute as 14:01 UTC, use 14:02:00 as the first defensible whole-second upper bound when the clock truncated to minutes. References and disclosures become eligible at `known_at`. Certificates, CRLs and role-key pins belong to the auditor-selected snapshot. The auditor is responsible for selecting a complete snapshot appropriate to the audit time. Keep earlier snapshots to reproduce earlier reports.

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

Each signed statement is a JSON object containing `body` and `signature`. Sign the sample's canonical JSON encoding of the body with ECDSA P-256/SHA-256 and encode the DER signature in standard base64. A role signature in the raw JOSE format gives `invalid_or_mismatched_evidence` for the affected finding. If a correctly encoded signature gives `verifier_unavailable`, check the selected role key and retry with a supported CLI. Some tools return an inconclusive error for a key mismatch. The bodies below use hexadecimal notice and export digests and the existing selection's SPKI identifiers.

| Role | Signed body members |
| --- | --- |
| Grant registrar | `kind: "grant"`, `purpose: "runtime-status"`, `scope` (the selection's authority, authority_spki_sha256, epoch, runtime, runtime_spki_sha256), `from`, `until` (exclusive) |
| Signing witness | `kind: "sign"` (or `"seen"` for file observation alone), `notice`, `key` (issuer SPKI), `earliest`, `latest` |
| Case manager | `kind: "case"`, `case_id`, `notice` |
| Export custodian | `kind: "export"`, `export`, `receiver`, `provider`, `store_id` |
| Case manager for retention | `kind: "complete"` or `"extend"`, `rule` (retention rule ID), `case_id`, `notice`, `date` (UTC calendar date, YYYY-MM-DD). Completion records all required follow-up as finished. An extension specifies the last date through which to retain the record. |
