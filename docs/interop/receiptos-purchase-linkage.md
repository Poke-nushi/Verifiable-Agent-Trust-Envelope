# ReceiptOS Verify #5: Purchase Request-Linkage Comparison

## Result

On 15–16 December 2026 UTC (15–17 December JST), Pavlo Tvardovskyi
([`pipavlo82/receiptos-verify`](https://github.com/pipavlo82/receiptos-verify))
and the VATE maintainer compared three USD 24.50 post-execution reports against
one attenuated VATE `v0.7.0` purchase admission (`USD 120.00` requested limit
narrowed to `USD 25.00`) in
[ReceiptOS Verify issue #5](https://github.com/pipavlo82/receiptos-verify/issues/5).
Both contributors published SHA-256 commitments for their output archives before
exchanging detailed results, then verified and signed off on a
[joint comparison summary](https://github.com/pipavlo82/receiptos-verify/issues/5#issuecomment-7738755995)
([VATE maintainer sign-off](https://github.com/pipavlo82/receiptos-verify/issues/5#issuecomment-7740013234),
[issue closed as completed](https://github.com/pipavlo82/receiptos-verify/issues/5#issuecomment-7782338001)).

All three post-execution reports name the same USD 25.00 admission receipt
(including its digest), transaction ID, and USD 24.50 amount—an amount that fits
numerically under both the requested USD 120.00 cap and the approved USD 25.00
cap. Varying only `execution.effective_request_hash` separated the three cases
in the agreed comparison table:

| Report | Post-execution schema | Direct hash comparison ran? | Hashes equal? | VATE recipient CLI (exit) | ReceiptOS-side reader | Review action |
| --- | --- | --- | --- | --- | --- | --- |
| Baseline | Valid | Yes | Yes | `matched` (`0`) | `MATCHING` | Record agreement on the approved USD 25.00 request. |
| Missing link | Required field absent | No | — | `not_assessed` (`2`) | `ABSENT` | Request a complete report. |
| Conflicting link | Valid | Yes | No | `mismatch` (`1`) | `CONFLICTING` | Investigate why the report names the USD 120.00 original request. |

## Pinned Sources And Commitments

- **VATE source**: [`v0.7.0`](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/releases/tag/v0.7.0)
  ([`d96d31a2ecadca90a5c79cb8d3668e5390ee0177`](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/tree/d96d31a2ecadca90a5c79cb8d3668e5390ee0177/reference/recipient-assessment))
- **ReceiptOS Verify source**:
  [`6271cbc93fcc2f639f0e6d9b53e55ea6804b4ba1`](https://github.com/pipavlo82/receiptos-verify/tree/6271cbc93fcc2f639f0e6d9b53e55ea6804b4ba1)
- **Shared input archive**
  ([posted in `#5`](https://github.com/pipavlo82/receiptos-verify/issues/5#issuecomment-7722202975),
  [case expectations agreed in advance](https://github.com/pipavlo82/receiptos-verify/issues/5#issuecomment-7722558939)):
  `vate-purchase-cap-v0.7.0-inputs.zip` (eight shared JSON input files—five
  common purchase-cap artifacts plus three post-execution reports—packaged with
  `README.md`, `SHA256SUMS`, and `LICENSE`; 11 files total), SHA-256
  `83cf27a00b8f4ceb03b414171f7056a89e030d12850e42857f90331ccb363f55`
- **VATE replay archive**
  ([prior digest commitment](https://github.com/pipavlo82/receiptos-verify/issues/5#issuecomment-7723985946),
  [published archive](https://github.com/pipavlo82/receiptos-verify/issues/5#issuecomment-7733910104)):
  `vate-purchase-cap-v0.7.0-replay.zip`, SHA-256
  `6a498873e9369a701abb68e088c4ecfda680d020702013489389cf18fee8001a`
- **ReceiptOS replay archive**
  ([prior digest commitment](https://github.com/pipavlo82/receiptos-verify/issues/5#issuecomment-7722800758),
  [published archive](https://github.com/pipavlo82/receiptos-verify/issues/5#issuecomment-7733691293)):
  `VATE_RECEIPTOS_ISSUE5_LOCAL_REPLAY_20261214.zip`, SHA-256
  `86de3fc133be094a423d4f9f5f4515ab4ffa79b3d897efa27fc3531e9ffb1472`

## What Each Side Checked

- **VATE `v0.7.0` recipient CLI and core diagnostic**:
  the [`v0.7.0` recipient CLI](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/tree/d96d31a2ecadca90a5c79cb8d3668e5390ee0177/reference/recipient-assessment)
  stopped the missing-link report at schema validation (`not_assessed`, exit
  `2`) and compared `attenuation.effective_request_hash` (`702626db…d1e4`)
  against `execution.effective_request_hash` on the two schema-valid reports
  (`matched` vs. `mismatch`). Calling the lower-level
  [`validate_post_execution_linkage`](../../reference/vate-verifier-core/LINKAGE.md#failure-handling-and-result-meaning)
  function directly returned `POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH` for
  both negative inputs even though only the conflicting-link report reached the
  equality check (separately on VATE `main`, recipient diagnostic checks
  document this boundary in
  [investigate a purchase report](../../reference/recipient-assessment/README.md#investigate-a-purchase-report)).
  While the receipt pair alone shows that `c1a39c78…027b` equals
  `attenuation.original_request_hash`, identifying the USD 120.00 request
  preimage itself requires recomputing the operation bytes through
  [purchase request binding](../../reference/request-binding/README.md).
- **ReceiptOS-side reader, stock CLI, Verify v2 adapter, and PRF**:
  - **Standalone JavaScript reader (`ReceiptOS-side reader`)**: read the
    supplied JSON records directly and returned `MATCHING`, `ABSENT`, and
    `CONFLICTING`.
  - **Stock ReceiptOS CLI**: rejected all three raw VATE `admission-request.json`
    and `post-execution.json` pairs (supplied to ReceiptOS's native
    request-and-receipt CLI inputs) at input validation (`SCHEMA_MISMATCH`,
    exit `3`).
  - **Experimental Verify v2 adapter**: mapped synthetic artifact bundles into
    the unchanged Verify v2 API, where all three admission-digest checks
    returned `VERIFIED` and direct effective-request checks returned `VERIFIED`
    (baseline), skipped (missing link), and `CONTRADICTED` (conflicting link;
    RVR returned `VERIFIED`, skipped, and `REFUTED`).
  - **PRF relation evaluator**: a separate Python evaluation in the ReceiptOS
    archive returned `PRESERVED` (baseline), `UNVERIFIABLE` (missing link), and
    `VIOLATED` (conflicting link).

## Verification Scope And Limits

- The VATE maintainer verified both archive digests, byte-for-byte identity of
  all eight shared JSON input files, and the published JSON outputs, and
  reproduced all seven VATE output files byte-for-byte on macOS
  ([comment](https://github.com/pipavlo82/receiptos-verify/issues/5#issuecomment-7737757823))
  without executing ReceiptOS's JavaScript code locally.
- ReceiptOS's maintainer reported reproducing all seven VATE output files
  byte-for-byte on Ubuntu (and matching parsed JSON values with CRLF CLI line
  endings on Windows) alongside a byte-identical Windows replay of ReceiptOS
  `results.json`
  ([draft report comment](https://github.com/pipavlo82/receiptos-verify/issues/5#issuecomment-7735144768),
  [joint summary](https://github.com/pipavlo82/receiptos-verify/issues/5#issuecomment-7738755995)).
- The ReceiptOS replay package also used VATE code for auxiliary diagnostics,
  and its adapter checks share inputs and projections across the Verify v2,
  RVR, PRF, and TSEI views.
- All three core inputs (original request, effective request, and admission
  receipt) were already formatted in VATE's canonical JSON encoding, so the
  experiment held whitespace and key order fixed and did not test alternate
  serializations.
- The inputs are synthetic and unsigned. This comparison establishes how each
  reader classifies the three direct-reference states on those fixed bytes; it
  does not establish standard CLI wire compatibility between VATE and ReceiptOS,
  conformance-corpus evaluation via `compare`, issuer authenticity, live
  execution authority, or payment settlement.
