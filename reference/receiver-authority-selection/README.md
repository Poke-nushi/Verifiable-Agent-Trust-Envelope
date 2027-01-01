# Who could issue the records the receiver expected?

A receiver expects admission and post-execution receipts for two orders.
All submitted signatures verify, but the sender supplied only order A.
[The missing-order example](examples/omitted-operation-missing-block.json)
shows which two records for B are overdue. A second review can account for
a later delivery and still reproduce the first report with its original
policy, cutoff, delivery log prefix and evaluator.

The [Python reader](receiver_selection.py) and
[TypeScript reader](../../packages/vate-core-ts/src/receiver-authority-selection.ts)
implement [`vate-receiver-authority-selection-v1`](CONTRACT.md).
Each requirement has separate results for coverage, arrival timing,
detached JCS/ES256 signature, authority to issue that kind of record,
and linkage to the selected operation. Even if the receiver waives
collection of an admission, the reader must verify its signature and
issuer authority before using it to check a post-execution receipt.
A report grants no permission to execute.

Use the offline readers below for compact review inputs. For your own
VATE v0.3 receipt pairs, pass the original files to the
[Recipient Assessment CLI](../recipient-assessment/README.md#requirements-and-cli).
The [SQLite example](#review-stored-s3-receipts-in-an-application) shows how
to retain those bytes and review later deliveries.

## Run the offline examples

From the repository root, use Python 3.10 or later. The portable reader
and fixture generators use the standard library.

```sh
python3 -I -B -S reference/receiver-authority-selection/run_examples.py --check
python3 -I -B -S reference/receiver-authority-selection/selection_comparison.py --check
```

The first command regenerates the six bundles in memory and checks their
exact bytes. Each file contains one `input` and its `assessment`.
Pass just the input object or its UTF-8 JSON bytes to
`assess_receiver_authority_selection` in Python or
[`assessReceiverAuthoritySelection`](../../packages/vate-core-ts/README.md#review-receiver-selected-records)
in TypeScript. The second command checks the [16-case comparison](COMPARISON.md).

| Example | What to inspect |
| --- | --- |
| [Both orders](examples/complete-two-operation-satisfied.json) | Four on-time records with scoped grants |
| [Missing B](examples/omitted-operation-missing-block.json) | No submitted record identifies the omission. The receiver's list does. |
| [Wrong role](examples/wrong-role-valid-signature-denied.json) | A runtime signed an admission. Its signature verifies and its authority is denied. |
| [Later delivery](examples/late-arrival-preserves-revision-one.json) | B's post arrives after the first cutoff and exactly at the due time. |
| [Key rotation](examples/key-rotation-policy-change-preserves-prior.json) | Both reporting keys stay registered. The second policy ends A's grant at 15:00 UTC and assigns the other key to B. |
| [Evaluator change](examples/evaluator-v2-upgrade-catches-cap-preserves-v1.json) | The same reported amount of 101 exceeds a cap of 100 under the second evaluator. |

The fixtures use synthetic receipts and **public test keys**. Each plan
sets `included_delivery_count` before applying its cutoff. Append a dated
event for the same entry to resolve an unknown arrival in a later review.
Keep the original event and the earlier report for [replay](CONTRACT.md#history-and-report-bytes).

## Review stored S3 receipts in an application

[ReceivingApplication](inbox_application.py) calls the
[Recipient Assessment API](../recipient-assessment/README.md) on the original
bytes and records each delivery through the SQLite [Inbox API](../recipient-inbox/README.md#use-the-api-or-cli).
It selects A and B from the receiver's [review set](../required-records/examples/operation-B-missing/review-set.json)
before intake. The application uses the existing
[raw-byte detached P-256 trial](../recipient-signature-authority/CONTRACT.md)
and replays both exports through the [required-record reviewer](../required-records/README.md).
This path uses a saved S3 pair and a synthetic second transaction. It makes no
storage service calls.

Run the [integration tests](test_inbox_application.py) with the repository's
[Python environment](../receipt-linkage-example/README.md#run-the-examples)
and an installed OpenSSL 3 or 4. To pin a
specific executable, set `VATE_TRIAL_OPENSSL` and `VATE_TRIAL_OPENSSL_SHA256`.
Automatic discovery tries `PATH` and common Homebrew locations. A failed
probe advances to the next candidate. An explicit executable must pass
the version check and match any configured digest. It has no fallback.

```sh
python3 -bb -E -s -B scripts/run_ci_tests.py receiver-authority-selection
```

The first review finds B pending. Here B arrives **after its deadline**.
The next review finds B present and late. The new policy authorizes B's
report and withdraws A's reporting grant. Both signatures still verify.
The original report bytes, references and evaluator identity remain in
the database and export. When the Inbox prepares a review job, it records
the evaluator source hashes, Python runtime identity and OpenSSL path
and digest, or nulls when OpenSSL is disabled. A change to that
configuration requires a new job.

Both implementations and the application live in this repository.
Receivers supply their own trusted keys, grants, inventory and time
observations. [Open questions](../../docs/known-gaps.md) include independent
collection and protection against replacement of an entire local archive.
