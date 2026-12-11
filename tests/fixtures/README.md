# Test fixtures

Checked-in `KMS KEY` PEMs for the offline tests, one key per family, plus each
key's public key (`<key>.pub.pem`). They contain public keys and AWS's
documentation-example ARN only: no private keys, no real account or key ID.

Do not regenerate these files. `pkey -out` must re-encode each one
byte-for-byte, which is what freezes the on-disk format. If the format version
changes, add new fixtures and keep these.

| File | Public key source |
|---|---|
| `rsa_2048` | RFC 9500 §2.1 `testRSA2048` |
| `ec_p256` | RFC 9500 §2.3 `testECCP256` |
| `ed25519` | RFC 8032 §7.1 TEST 1 |
| `mldsa_65` | RFC 9881 §C.2 ML-DSA-65 example public key (from seed `00`–`1f`, §C.1.2.1) |

Every fixture uses
`arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab`.

The `KMS KEY` bodies were built without the crate's encoder: DER
`SEQUENCE { INTEGER 1, UTF8String arn, SubjectPublicKeyInfo }` (see
`src/asn1.rs`), base64 with 64-character lines between
`-----BEGIN KMS KEY-----` and `-----END KMS KEY-----`.
