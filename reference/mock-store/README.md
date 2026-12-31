# Reconcile an agent checkout with the merchant's order

A buyer sends an approved order. The connection closes before the buyer receives a response. Did the store create the order? Run this example to see the difference between a committed order, a merchant refusal and an attempt with no recorded order. Then check whether the agent's result describes the purchase the recipient selected before checkout.

## Run the example

Use the full repository checkout or unpacked source on Linux or macOS. The example uses Python 3.10 or later, Node.js 22 or later on PATH, and the repository's existing Python validation environment. For a fresh checkout, follow the [environment setup](../recipient-inbox/purchase-late-result/README.md#run-both-histories). From the repository root, run the following in one shell.

```sh
work=$(mktemp -d)
example=reference/mock-store
.venv/bin/python -IB "$example/run_example.py" --output "$work/run"
```

On success the command exits with status 0 and prints the final assessment for each of eight histories. The table shows binding to the selected request, the decision recorded at admission, receipt linkage, differences in the report or purchase terms, and clock conflicts. Open `$work/run/SUMMARY.json` for the report paths, tool versions, Python executable and SHA-256 hashes of the mock-store Python files checked before and after the run. All report paths below are relative to `$work/run`. Each run needs a fresh output directory. The order counts and assessment statuses repeat. Fresh signing keys can change the artifact digests.

The purchase job runs this example and its tests on Ubuntu with Python 3.12.
Release runs use Python 3.10 and 3.14 and check relocated reports on macOS.
[Focused checks](../../CONTRIBUTING.md#which-checks-run) cover changes confined to handoff, lookup or reauthorization.

## Find out whether to submit again

| What happened | What the buyer or recipient can check |
| --- | --- |
| The session is signed in but the order has no approval | The form and API return 403. The store queues the offered terms for review and creates no order. |
| Two buyers use the same listener | Only the buyer with its own grant can place an order. After B receives a separate grant, the store records one order for each buyer. B cannot read A's order. |
| The buyer submits the same approved order again, even after the catalog changes | The first successful submission creates one row. A retry from the owner returns the original item and price. A different buyer cannot retrieve the row. |
| The store changes the price or the item | The old approval cannot commit the new terms. The purchase check detects the price change. The store's own check also catches a different SKU at the same price. |
| The fixture authorized the purchase for the buyer and the merchant declined it | Both listeners return the merchant's refusal. The ledger has no order. |
| The store committed the order, then lost the response | A read-only session finds the order through the other listener. The request log shows one POST and one GET. |
| VATE marked the authorized attempt as used, then checkout stopped before the store inserted an order | A second submission with that approval creates no order. A read-only lookup still finds no order at the time of the check. The buyer leaves the outcome open for reconciliation. |
| The item changes at the same price after the attempt is marked used, just before the store writes the order | The store creates no order. Both the first response and the retry request reconciliation (HTTP 202). The read-only lookup finds no row. |

`checkout/SUMMARY.json` records the four original checkout cases. Its late-result control constructs a receipt from the store's own ledger. `merchant/SUMMARY.json` records the two-buyer trial and the HTTP outcomes. The store checks its current terms inside the SQLite transaction that writes the order. Its own order records and VATE's durable attempt records are separate. In `consumed_without_row`, the store has neither an order nor a refusal, so it returns 202. In `concurrent_merchant_decline`, the attempt was also consumed and the store recorded a refusal before insertion. Both submissions return 403. When dispatch rejects an unused admission with `DISPATCH_OUTSIDE_WINDOW`, the store returns 503 before the order callback runs.

The fixture's purchase limit is JPY 5,000. The JPY 6,000 price-change case ends with the old approval refused. Purchasing on new terms would require an authorization and a policy that permit those terms. [Compare a new purchase approval with one that resolves an earlier hold](../request-binding/PURCHASE-REAUTHORIZATION.md).

If a new agent takes over after a lost reply, [check which order it can confirm](ORDER-HANDOFF.md) while comparing a later delivery offer at the same price. If the store charges for a copy of the reservation, [check whether the next agent can request it](LOOKUP-HANDOFF.md).

To follow one purchase from a change of product through checkout and a paid lookup, [trace the delivery the buyer approved](APPROVED-ORDER.md).

If the buyer changes printers, [check whether the first printer can still take the order](SUPPLIER-CHANGE.md) before sending it to the second.

## Check the result against the purchase the recipient selected

The harness acts for buyer A and saves the request reference, offer, approval and chosen readback source in the buyer's own file, `buyer/selection.json`, before checkout. The fixture supplies the approved terms. The agent-side fixture builds its unsigned result from the checkout response. A separate read-only session retrieves A's recorded order from the merchant. The receiver keeps its original selection when a result or an observation arrives later.

Try the case in which A's result names B's output hash and the supplied store record also belongs to B. Those two pieces agree. The recipient selected A, so B's row cannot confirm the purchase. A different control keeps A's identifiers while changing the recorded purchase terms. That distinguishes agreement about a row from agreement with the approved purchase.

The receiver saves three assessments for each history. At the first cutoff it has the admission. At the second it also has the result receipt. At the third it has the merchant observation. In `receiver/SUMMARY.json`, the final assessment is the third object in each history's array. For example, under `other-hash-and-record`, its `report_readback.output_hash` is `matched`, while `selected_terms.order_id` and `selected_terms.operation_id` are both `mismatch`.

| Evidence delivered for A | Admission and result receipt | Reported output hash and merchant row | Merchant row and selected terms |
| --- | --- | --- | --- |
| A's report and A's row | Match | Match | Match |
| B's report and A's row | Mismatch | Mismatch | Match |
| A's report names B's hash, A's row arrives | Match | Mismatch | Match |
| A's report names B's hash, B's row arrives | Match | Match | Order and operation IDs differ |
| A's identifiers, matching report and row for JPY 4,000 | Match | Match | Amount differs |
| A's identifiers and price, matching report and row for a different SKU and revision | Match | Match | SKU and revision differ |
| A's report and row agree on a row dated after its arrival | Match | Match | Match |
| Readback in an unknown format | Match | Unassessed | Unassessed |

The controls change copies of the reported evidence. The ledger retains the original purchases. The store's own receipt checks use `success` and `failed`. The receiver reports the relationship between the same two receipts as `matched` or `mismatch` in `receipt_linkage`. Its `report_readback` compares the reported outcome, hash, effects and violations with the observed row, and `selected_terms` checks the order and operation IDs, tool, amount, SKU and revision. The [purchase receipt example](../recipient-inbox/purchase-late-result/README.md) covers the request, admission and later result using fixed inputs.

`admission_binding` reports whether the admission binds to the selected inputs. `decision_allows_immediate_execution` records whether the original receipt's decision permitted execution without a new permit. A correctly bound denial gives `matched` and `false`. An unverified binding gives `null` for the decision. An allow decision can still read `true` after the admission expires or the attempt has been used. The store checks validity and prior use when a buyer submits an order. Each assessment lists the SHA-256 of the admission, result receipt and merchant readback used at that cutoff. A missing digest means the receiver used no original for that role.

### Check the store's clock against the arrival of its record

In `future-store-time`, the store row says 09:02:45 UTC. The receiver logged that row at 09:02:30. By the 09:03 assessment, the hash and purchase terms match, but `order_timing.status` is `conflict`. The timestamps in `order_timing` show the 15-second difference. In `correct`, the row arrives after the offer expires and its recorded time precedes arrival. That gives `no_conflict`. The actual instant of commitment remains a separate question.

The receiver saves `max_store_clock_lead_seconds` in its selection before checkout. This fixture uses zero because its clocks follow one synthetic timeline. A store timestamp may lead the receiver's arrival time by up to the selected allowance, inclusive. A missing allowance or the absence of a usable row by the cutoff gives `not_assessed`. Replay uses the saved allowance and the arrival recorded for that same row.

To re-evaluate the substituted order, keep the buyer's selection file and copy the final export. Use the same checkout and the same Python executable path used for capture. An alternate executable name in the same virtual environment can change the stored runtime identity.

```sh
cp -R "$work/run/receiver/other-hash-and-record/export" "$work/saved-export"
.venv/bin/python -IB "$example/order_review.py" replay \
  "$work/saved-export" "$work/run/buyer/selection.json" "$work/replay"
```

Open `$work/replay/decisions.json`. Replay reads the saved evidence and compares it with the separately supplied selection. The merchant server and its database can be offline. The manifest detects changes to the exported files under the saved manifest. The receiver must establish the source of its selection and the authority of merchant observations in its own deployment.

## Who reported the order?

The merchant signs a post-execution receipt after it commits an order. An observer reads the order row and the store's dispatch and commit times through a read-only session. The delivered admission supplies the observer's admission reference, runtime and purchase binding. The observer signs the row hash and execution times in its own receipt, with the lookup time as its issue time. Both signers use the [local ES256 contract](../recipient-jcs-signature-authority/CONTRACT.md#signed-content) with named-curve P-256 keys.

Before checkout, the buyer saves the approved purchase, the two public keys and the claims each issuer may make about that purchase. For this repeatable trial, the buyer also fixes the later evaluation time in that file. After checkout it reads the order back from the store to assess both reports.

Use the Python environment above and Node.js 22 or later. Capture uses the absolute path in `VATE_TRIAL_OPENSSL` when set, or the `openssl` on PATH. It accepts `VATE_TRIAL_OPENSSL_SHA256` to check the selected executable. The macOS system LibreSSL can generate and sign these order reports. From the repository root, build the TypeScript signature verifier and run the trial in a fresh directory.

```sh
npm ci --ignore-scripts
npm run ts:check
work=$(mktemp -d)
.venv/bin/python -IB reference/mock-store/run_issuer_trial.py capture "$work/order" > "$work/result.json"
.venv/bin/python -IB reference/mock-store/run_issuer_trial.py replay "$work/order/buyer" "$work/order/delivery" > "$work/replay.json"
cmp "$work/result.json" "$work/replay.json"
```

In `result.json`, the buyer concludes `merchant_reported_acceptance` from the merchant's report and `observer_reported_readback` from the observer's report. The `merchant_without_grant` case reuses the merchant's signed bytes. The verified key still matches the buyer's registration for the merchant (`issuer_key: matched`). With the reporting grant omitted, the receipts still link, while the buyer's conclusion is `withheld`.

The buyer can accept a later observation of an order committed during the original execution window. The [reporting grant](../recipient-jcs-signature-authority/CONTRACT.md#application-grants-for-post-execution-reports) must cover issuance and the saved `receiver_evaluation_time`. Choosing a new evaluation time changes the policy and its `receiver_policy_sha256`. `order_commit_window` compares the ledger commit time with the admission's validity window. `readback_sha256` identifies the exact bytes of the buyer's saved `readback.json`.

`selected_admission` checks the exact admission file the buyer chose. The receipts link by the v0.3 digest of the admission's content, which survives changes in JSON whitespace.

The buyer compares purchase and readback times as instants, including timestamps with a numeric UTC offset. Readback must fall between selection and evaluation, inclusive. The store clock allowance compares only the store's commit time with the buyer's readback time. The report must separately place dispatch, finish and issuance in that order between selection and evaluation. An observer whose clock places issuance before the reported finish gets `report_timing: mismatch`, even within the store allowance. Omitting the allowance leaves otherwise consistent timing `not_assessed`. The buyer withholds its conclusion in both cases.

For offline replay, keep buyer files and delivered reports in separate, non-nested directories of regular files. Capture and replay require paths without `..` or symlinks, including parent directories. On macOS the standard `/tmp` and `/var` system aliases are accepted. A missing delivered file or buyer readback appears in `missing_evidence`. The buyer withholds its conclusion and still reports the checks it could perform. A missing or invalid buyer selection is an input error.

A silent `cmp` with exit status 0 means the saved results are byte-identical. The `verifier` entry includes the Node executable hash and the listed reader and signature-verification source hashes. For another machine, select the trusted checkout and runtime there before comparing the results. One local operator runs the signers and the store. The recorded effect is an entry in the mock order ledger.

Once the store has accepted an order, which payment belongs to it? [Reconcile a JPY 3,000 partial capture against a JPY 5,000 order](partial-capture/README.md). The merchant’s journal links the buyer’s order to the authorisation reference in the processor’s notice.

## What the fixture trusts

Both listeners bind to loopback. The route-switch trial sends the same buyer session to each listener. A checkout submission carries the session cookie, a CSRF token and a cart ID. The store checks cart ownership and supplies the agent proof it retained for that cart to the verifier at dispatch. The HTTP client presents no agent proof of its own.

One local fixture provisions the buyer's delegation to the agent, signs the caller and runtime evidence, and configures the verifier's trust. In the automated trial, the fixture supplies an approval statement labeled `agent`. In the manual trial, entering `yes` records a statement labeled `mock-store-operator` and provisions a grant for that buyer, agent and order. The [caller](../caller-authority/README.md) and [runtime](../runtime-jwt/README.md) adapters verify those synthetic proofs. The checkout response and the separate readback both originate at the same merchant. The readback describes the order recorded in its ledger. Live payments, fulfillment and obtaining evidence from an independently operated issuer are outside the example.

The [purchase profile](../request-binding/CONTRACT.md) binds the purchase amount and order ID. This store additionally commits to its full offer and approval statement through a store-defined request identifier. A recipient checking the SKU and revision needs those originals and the same store rule.

## Try the checkout form

The optional local page is in Japanese. To start it, run the following from a terminal.

```sh
.venv/bin/python -IB "$example/run_trial.py" serve --output "$work/shop"
```

Open either printed loopback URL. Submit the unapproved cart. In the terminal, enter `pending`, review the quoted terms, and enter `yes` to authorize that fixture revision. Submit the form again to see the order. This demo gives the browser a synthetic buyer session. The operator action supplies a local approval statement to the fixture. Stop the server with Ctrl+C.
