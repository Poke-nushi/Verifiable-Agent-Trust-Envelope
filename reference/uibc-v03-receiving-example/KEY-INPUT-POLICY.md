# Ed25519 input policy

The independent reader screens the receiver-selected public key, the public key
in the seal and the encoded point R in the first half of the signature. All
three use the same encoding restrictions. HMAC shared keys use a separate path.

`reader/ed25519_key_policy.py` rejects:

- y coordinates at or above `2^255 - 19`, after masking the sign bit for this
  range check only;
- five canonical y encodings from the fixed small-order table, with either
  sign bit. The table's p and p+1 aliases are already excluded by the range check.

The reader passes the original key, signature and signed payload to cryptography
for signature verification after screening. The encoding checks cover the
stated exclusions. They do not establish subgroup membership or key ownership.

## Observable behavior

A receiver-selected excluded key raises `InputError` before opening the
package. The CLI reports `invalid_input` and exits 64. An excluded recorded
key instead leaves `signature` as `not_assessed`, with a specific reason, and
does not invoke the backend. A known mismatch in the selected key or recorded
key identifier remains a mismatch.

Once the recorded key and its identifier pass their checks, an excluded
signature point yields `signature.status: mismatched` without calling the
backend. The key comparison still reports its own result.
The native replay uses the upstream Ed25519 correction from
[UIBC #585](https://github.com/zhaoxinghua09-cell/uibc-core/pull/585).
The archived 22 conditions compare specific S4/S5/S6 results across the two tools.

The regression suite covers a fixed identity-key counterexample without
changing its signature, 48 excluded encodings in recorded and selected key
positions, and 12 normally generated keys with both sign-bit values. It also
checks that missing seals, incompatible key modes and unsupported profiles
retain specific diagnostic reasons.

## Provenance and license

- [RFC 8032 §5.1.3](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.3)
  defines the y-coordinate range and sign bit.
- The small-order constants derive from `ge25519_has_small_order` in
  [libsodium commit 45b09a6, line 1022](https://github.com/jedisct1/libsodium/blob/45b09a607d596e40adbff9ab812e47d85175c053/src/libsodium/crypto_core/ed25519/ref10/ed25519_ref10.c#L1022).
  Its license is retained as `reader/LIBSODIUM-LICENSE.txt`; libsodium is not
  installed or executed by this example.
- `reader/key-input-vectors.json` was derived from that fixed table and the RFC
  range, independently of the reader's constants. It contains 10 encodings
  associated with the five canonical y values (including two invalid negative-zero
  encodings) and 38 encodings for the 19 out-of-range y values with both signs.
