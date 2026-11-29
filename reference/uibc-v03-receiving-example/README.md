# UIBC v0.3 evidence receiving example

Check a UIBC package's evidence and seal, then see separately whether its key
matches the key selected by the receiver. The fixed examples show why a valid
signature alone cannot distinguish the expected signer from someone who changed
the package and signed it again with another key.

Use the independent reader to check a package against a public key you trust.
The native replay runs the 22 archived comparison cases with the Ed25519
correction from [UIBC #585](https://github.com/zhaoxinghua09-cell/uibc-core/pull/585).
Copy this whole folder to use either tool outside the VATE checkout. If your
copy of `SOURCE.json` pins every file to `dc9eba3`, replace that folder
before running the native replay again.

## Set up

Run these commands from this folder with CPython **3.11 or 3.14** on macOS
arm64 or Linux x86_64.

```bash
python3 -B verify_package.py
python3 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: --require-hashes -r requirements.lock
```

The lock contains official wheel hashes for cryptography 50.0.1, cffi 2.0.0 and
pycparser 2.23. Installation uses a local virtual environment and does not build
source packages. After installation, the commands run offline. Other platforms
and Python versions are outside this package's pinned setup.

## Check a received package

Pass the package directory and the public key you obtained through your own
trusted channel. This command demonstrates both arguments with the bundled sample.

```bash
.venv/bin/python -B reader/receive_v03.py --package inputs/published --pubkey inputs/published.pub
```

For this sample, the signature and the expected key both match, and
`receiver_checks_status` is `matched`. Read that field in the JSON output
even when the command exits successfully. The included public key is a test
key from the same upstream repository as the sample.

## Try the key-substitution case

The `resealed` package changes evidence, updates its hashes and root, and signs
the new identity/manifest payload with a different disposable key. Compare the
package's own key with a receiver-selected expected key:

```bash
.venv/bin/python -B reader/receive_v03.py --package inputs/resealed
```

```bash
.venv/bin/python -B reader/receive_v03.py --package inputs/resealed --pubkey inputs/published.pub
```

The first report has `checks_status: matched` and
`receiver_checks_status: not_assessed`. The second has a valid signature but
`selected_key_binding.status: mismatched` and
`receiver_checks_status: mismatched`.

`--pubkey` takes a regular, non-symlink file outside the received package,
containing the 32-byte public key as 64 hexadecimal characters, with an optional
final LF. PEM, OpenSSH and raw binary key files are not accepted. The alternative
`--key` option uses the same file format for a 32-byte HMAC shared key; select
only one key mode.

## Read the result

| Field | What it answers |
| --- | --- |
| `checks.evidence_files` | Do listed file bytes and types match the supported index entries? (S4) |
| `checks.evidence_root` | Does the sorted collection of file hashes match the manifest root? (S5) |
| `checks.seal.signature` | Does the supported seal signature verify? |
| `checks.seal.selected_key_binding` | Does the seal use the receiver-selected key? |
| `checks.seal.status` | Combined seal result for the selected key mode (S6). |
| `checks_status` | Aggregate of the selected S4/S5/S6 checks. |
| `receiver_checks_status` | Aggregate that also requires a selected key match. |

Both aggregates use `mismatched` before `not_assessed` before `matched`.
An assessed mismatch therefore remains visible even when another check cannot
be evaluated. With no selected key, valid Ed25519 evidence and a valid seal
can match the selected checks while the receiver aggregate remains unassessed.
HMAC without a shared key cannot verify the seal at all.

The CLI returns exit **0 when it produces an assessment**, including a mismatch
or an unassessed result. For example, an unsupported seal profile produces
`checks.seal.status: not_assessed` with the reason `unsupported_seal_profile`.
Read the JSON status fields to decide how to handle the package.
If input validation prevents an assessment, such as when the package schema is
unsupported, the CLI returns `checks_status: invalid_input` and exits 64.
See [key input policy](KEY-INPUT-POLICY.md) for the additional Ed25519 restrictions.

The reader covers selected evidence/seal checks, not UIBC's complete S1–S6
verdict. The root binds the sorted collection of file content hashes, not paths,
types or all index metadata. Payload encoding follows the pinned UIBC Python
sorted compact UTF-8 encoding; it is not RFC 8785. The reader accepts the
0.2.2 and 0.3.0 proposal package schemas used in these fixtures.

This is an experimental receiving example, not production-ready. It does not
establish signer identity, authority, key revocation status, behavioral truth
or permission to execute an operation. It neither issues VATE admission
receipts nor writes to Recipient Inbox. The fixed comparison is evidence for
this source snapshot and these inputs, not general UIBC compatibility.

## Sources and reproduction

- The original UIBC source and sample come from [UIBC #24](https://github.com/zhaoxinghua09-cell/uibc-core/pull/24) at [commit dc9eba3](https://github.com/zhaoxinghua09-cell/uibc-core/tree/dc9eba3146e4e32bb1356f24ce8d72249a64702a).
  For new runs, the bundled native verifier takes only its Ed25519 module
  from [commit 0e437ee](https://github.com/zhaoxinghua09-cell/uibc-core/blob/0e437ee0416cc73ce36f5f200477fb0c5e70ddac/uibc_core/ed25519.py).
  [SOURCE.json](SOURCE.json) gives the base revision, the module's revision,
  and the Git blob and SHA-256 of each file. The VATE reader verifies signatures
  with cryptography and its own [input policy](KEY-INPUT-POLICY.md).
- The [original capture](validation/native.json) records the 22 native reports
  and input hashes at `dc9eba3`. Every bundled key and signing seed is public
  test material. The [earlier UIBC 0.2 example](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/tree/main/reference/uibc-receiving-example)
  covers HMAC.
- `reader/` contains the v0.3 reader, its input helper and tests. Its nested
  README describes the legacy helper. The v0.3 output profile keeps the
  experimental identifier
  `uibc-0.3.0-evidence-receiving-candidate-v1`.
- `PACKAGE-MANIFEST.json` covers distributed files with raw SHA-256, excluding
  itself. `verify_package.py` checks those bytes; establish the manifest's
  origin through the repository snapshot you choose. This is an integrity
  check, not a signature or approval.
- `DEPENDENCIES.json` records the official [PyPI](https://pypi.org/) wheel URLs
  and hashes used by `requirements.lock`.

## Run the comparison

The native Ed25519 regression tests use the standard library.

```bash
python3 -I -S -B test_native_signatures.py -v
```

Four checks come directly from [UIBC #585](https://github.com/zhaoxinghua09-cell/uibc-core/pull/585).
Two additional tests check how the native module classifies points and how its
verifier handles a rejection for either the key or the signature point.
The latter test uses a genuine RFC 8032 signature and varies the classifier's
answer. Run this suite with Python assertions enabled.

The following commands test the independent reader and compare both tools on the archived packages.

```bash
.venv/bin/python -B -m unittest discover -s reader -p 'test_*.py' -v
results_dir=$(mktemp -d)
.venv/bin/python -B compare_fixed.py --engine native --output "$results_dir/native.json"
.venv/bin/python -B compare_fixed.py --engine vate --output "$results_dir/receiver.json"
```

The independent reader suite runs **76 tests**. The native replay compares **22 complete reports**
with the original capture. The independent reader compares **66 selected S4/S5/S6
statuses** with that capture and checks the expected receiver status for each
case. Both commands write to new files.

To regenerate the inputs and capture a fresh set of native reports, choose a
new output directory.

```bash
work_dir=$(mktemp -d)
.venv/bin/python -B generate_native.py --output "$work_dir/generated"
```

The generated input files and the `cases` and `inputs` fields should match the
original capture. Fresh native reports identify both source revisions and the
SHA-256 of `SOURCE.json` under `native_source`. The archive records its
original revision under `source_commit`.
