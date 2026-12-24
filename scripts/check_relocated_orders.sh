#!/usr/bin/env bash
# Run from the repository root after building the TypeScript verifier.
set -euo pipefail

cli="$PWD/reference/mock-store/run_issuer_trial.py"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
if [ "$(uname -s)" = Darwin ]; then
  export VATE_TRIAL_OPENSSL=/usr/bin/openssl
  VATE_TRIAL_OPENSSL_SHA256="$(shasum -a 256 "$VATE_TRIAL_OPENSSL" | awk '{print $1}')"
  export VATE_TRIAL_OPENSSL_SHA256
fi
python -IB "$cli" capture "$work/capture" > "$work/expected.json"
mkdir "$work/recipient" "$work/transport"
mv "$work/capture/buyer" "$work/recipient/saved"
mv "$work/capture/delivery" "$work/transport/reports"
rmdir "$work/capture"
cd "$work"
python -IB "$cli" replay recipient/saved transport/reports > replay.json
cmp expected.json replay.json
jq -e 'map_values(.conclusion) == {
  merchant: "merchant_reported_acceptance",
  observer: "observer_reported_readback",
  merchant_without_grant: "withheld"
}' replay.json
