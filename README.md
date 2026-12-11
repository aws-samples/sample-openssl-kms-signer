# OpenSSL Provider for CLI Signing with AWS KMS

A sample OpenSSL provider that signs with asymmetric KMS keys through the standard OpenSSL CLI commands such as `dgst`, `pkeyutl`, `req`, and `x509`.

> [!IMPORTANT]
> This is sample code, for non-production usage. You should work with your security and legal teams to meet your organizational security, regulatory and compliance requirements before deployment.


## Scope of this sample
- CLI-focused signing — the standard OpenSSL CLI such as dgst, pkeyutl, req, and x509.
  - Programmatic (non-CLI) use, including TLS offloading, is out of scope.
  - For TLS termination, we recommend an AWS managed load balancer such as Application Load Balancer or Network Load Balancer with a TLS listener.
- Uses only three KMS operations: `kms:Sign`, `kms:DescribeKey`, `kms:GetPublicKey`
  - no encryption, decryption, key generation, key derivation, or verification.

## Referencing a key: ARN or `KMS KEY` PEM

A KMS key is referenced in one of two ways:

- **ARN**: The key is resolved every run via `DescribeKey`. `GetPublicKey` is used for certificate, certificate signing request (CSR), and public-key export.
- **`KMS KEY` PEM**: It embeds the key ARN and the public key, so key resolution and public-key operations are done offline and later signing only needs `kms:Sign`. See [Minting a `KMS KEY` PEM](#minting-a-kms-key-pem) to generate the PEM file.

## Supported Key Types and Signing Algorithms

| Key Type | KMS Signing Algorithm | KMS `MessageType` (provider-selected) |
|---|---|---|
| RSA_{2048, 3072, 4096} | RSASSA_PKCS1_V1_5_SHA_{256,384,512} | `DIGEST` |
| RSA_{2048, 3072, 4096} | RSASSA_PSS_SHA_{256,384,512} | `DIGEST` |
| ECC_NIST_P256 (secp256r1) | ECDSA_SHA_256 | `DIGEST` |
| ECC_NIST_P384 (secp384r1) | ECDSA_SHA_384 | `DIGEST` |
| ECC_NIST_P521 (secp521r1) | ECDSA_SHA_512 | `DIGEST` |
| ECC_SECG_P256K1 (secp256k1) | ECDSA_SHA_256 | `DIGEST` |
| ECC_NIST_EDWARDS25519 | ED25519_SHA_512 | `RAW` |
| ML_DSA_{44, 65, 87} | ML_DSA_SHAKE_256 | `RAW` / `EXTERNAL_MU` |

### Message size limits

| `MessageType` | Key types | Message size limit |
|---|---|---|
| `DIGEST` | RSA, ECDSA | none (only the 32/48/64-byte digest crosses `kms:Sign`) |
| `RAW` | Ed25519; ML-DSA | 4 KB (the whole message crosses `kms:Sign`) |
| `EXTERNAL_MU` | ML-DSA | none (a fixed 64-byte mu crosses `kms:Sign`) |

**ML-DSA** message type:

| OpenSSL | `dgst` / `pkeyutl` | `req` / `x509` |
|---|---|---|
| 3.5+ | `RAW` (`EXTERNAL_MU` with `mu:1`) | `RAW` |
| 4.0 | PEM: `EXTERNAL_MU`; ARN: `RAW` (`EXTERNAL_MU` with `mu:1`) | `EXTERNAL_MU` |

### Supported signing parameters

| Key type | CLI signature param | Accepted value(s) | Notes |
|---|---|---|---|
| RSA | `rsa_padding_mode:<m>` | `pkcs1`<br>`pss` | default `pkcs1` |
| RSA (PSS) | `rsa_pss_saltlen:<n>` | `digest` / `-1`<br>`auto-digestmax` / `-4`<br>`32` (SHA-256)<br>`48` (SHA-384)<br>`64` (SHA-512) | must equal the digest length |
| RSA (PSS) | `rsa_mgf1_md:<md>` | `sha256`<br>`sha384`<br>`sha512` | must equal the signing digest |
| RSA / ECDSA | `digest:<md>` | `sha256`<br>`sha384`<br>`sha512` | hyphen optional, case-insensitive; or the `-sha256`/`-sha384`/`-sha512` shorthand; ECDSA digest must match the curve |
| Ed25519 | `instance:<name>` | `ed25519` | any other instance rejected; no explicit digest |
| ML-DSA | `mu:<n>` | any non-zero integer (e.g. `1`) | enables external-mu mode; input must then be exactly a 64-byte mu; no explicit digest |

## Tested platforms

- **Linux (glibc)** (Amazon Linux 2023/Debian 13) on x86_64 and aarch64 (EC2)
- **macOS 26.7.1 (arm64)** (local laptop) with Homebrew `openssl@3`, `openssl@4`, or a source-built OpenSSL

## Requirements

- OpenSSL 3.5 to 4.0 (newer versions untested) — both the `openssl` CLI and its `libcrypto` are required (the provider module links against `libcrypto`)
  - to build, install OpenSSL (with its `libcrypto.so` link symlink) and a C
    toolchain for the linker:
    - RPM: `dnf install openssl-devel openssl gcc`
    - Debian: `apt-get install libssl-dev openssl gcc`
    - macOS (Homebrew): `brew install openssl@3` (or `openssl@4`)
- Rust 1.94.1+ (MSRV of the AWS SDK for Rust)
  - Installing or updating Rust via rustup may be needed. Refer to [Cargo installation](https://doc.rust-lang.org/cargo/getting-started/installation.html) and [Keeping Rust up to date](https://rust-lang.github.io/rustup/basics.html#keeping-rust-up-to-date) for more details.
- Asymmetric KMS keys with `KeyUsage = SIGN_VERIFY`
- AWS credentials with access to the keys
  - the credentials are fetched via default credential chain of the AWS SDK for Rust

## IAM permissions

| Flow | Command | Required IAM actions |
|---|---|---|
| Generate a `KMS KEY` PEM | `pkey -in <ARN> -out <PEM>` | `kms:DescribeKey`, `kms:GetPublicKey` |
| Sign with a PEM (fewest IAM actions) | `dgst`, `pkeyutl`, `req`, `x509` | `kms:Sign` |
| Validate a PEM | `pkey -in <PEM> -check` | `kms:GetPublicKey` |
| Export public key from a PEM | `pkey -in <PEM> -pubout` | - |
| Sign with an ARN (digest/raw) | `dgst`, `pkeyutl` | `kms:Sign`, `kms:DescribeKey` |
| Sign with an ARN (cert ops) | `req`, `x509` | `kms:Sign`, `kms:DescribeKey`, `kms:GetPublicKey` |
| Export public key from an ARN | `pkey -in <ARN> -pubout` | `kms:DescribeKey`, `kms:GetPublicKey` |

## Build

- for OpenSSL installed via a package manager (Linux distro packages or macOS Homebrew)

```sh
./build.sh
```

- for manually installed OpenSSL built from the source

```sh
OPENSSL_PREFIX=/path/to/openssl ./build.sh
```

`OPENSSL_PREFIX` is the root of an OpenSSL install where `<prefix>/bin/openssl` and `<prefix>/lib64|lib` (containing libcrypto) coexist. `build.sh` derives OPENSSL_LIB_DIR from it; `install.sh` also derives OPENSSL_BIN and the loader path. If the binary and libs don't share one prefix, set `OPENSSL_LIB_DIR`/`OPENSSL_BIN` directly instead.

## Install

```sh
./install.sh
```

This copies the shared library `kmssigner.so` (or `.dylib`) into the `ossl-modules` dir found via `openssl version -m`.

It's possible to install it to custom path.

```sh
./install.sh <custom path>
```


To use the manually installed OpenSSL binary, you may use it with LD_LIBRARY_PATH unless runtime search path is set during the build.

```sh
OPENSSL='env LD_LIBRARY_PATH=/path/to/openssl/lib64 /path/to/openssl/bin/openssl'
```

Please replace `openssl` command with `${OPENSSL}` in the later usage section.

## Usage Examples

### Check whether the provider is installed (loading the provider)

You should see the output similar to the following that contains at least `kmssigner` as a provider.

```sh
$ openssl list -providers -provider kmssigner
Providers:
  kmssigner
    name: OpenSSL Provider for CLI Signing with AWS KMS
    version: 0.1.0
    status: active
```

If the shared library is installed into some custom path, you may use `-provider-path` flag or `OPENSSL_MODULES` env var.

```sh
$ openssl list -providers -provider-path <custom path> -provider kmssigner
$ OPENSSL_MODULES=<custom path> openssl list -providers -provider kmssigner
```

It is also possible to use custom openssl config to load providers. The below `openssl-kms.cnf` loads and activates `default` and `kmssigner` providers.

```cnf
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
kmssigner = kmssigner_sect

[default_sect]
activate = 1

[kmssigner_sect]
activate = 1
```

```sh
$ OPENSSL_CONF=./openssl-kms.cnf OPENSSL_MODULES=<custom path> openssl list -providers

Providers:
  default
    name: OpenSSL Default Provider
    version: 3.5.0
    status: active
  kmssigner
    name: OpenSSL Provider for CLI Signing with AWS KMS
    version: 0.1.0
    status: active
```

The commands below are with `-provider` flag.

### Which providers to load

Load both `kmssigner` and `default` for most commands below.
Minting a `KMS KEY` PEM and the ML-DSA/Ed25519 `RAW` sign using an
ARN work with `kmssigner` alone; verification does not need `kmssigner` and
works with `default` alone.

### Minting a `KMS KEY` PEM

A KMS key is referenced either by **ARN** (resolved online on every run) or by
a self-contained **`KMS KEY`** PEM. The PEM needs the fewest KMS permissions for repeated signing: exported once with `DescribeKey` + `GetPublicKey`, after which every operation is **exactly one `kms:Sign`** with no load-time API call. Mint one with:

```sh
ARN=<KEY ARN>
PEM=/tmp/kms_key.pem
```

```sh
openssl pkey -in ${ARN} -out ${PEM} -provider kmssigner
```

### Extract public key from the KMS key PEM

```sh
PUB=/tmp/pub.pem
openssl pkey -in ${PEM} -pubout -out ${PUB} -provider kmssigner -provider default
```

### Generate a CSR
```sh
CSR=/tmp/csr.pem
openssl req -new -key ${PEM} -subj "/CN=csr kms example" -out ${CSR} -provider kmssigner -provider default
```

- RSA PSS
```sh
openssl req -new -key ${PEM} -sha512 \
  -sigopt rsa_padding_mode:pss \
  -sigopt rsa_pss_saltlen:digest \
  -sigopt rsa_mgf1_md:sha512 \
  -subj "/CN=rsa-pss sample" \
  -out ${CSR} \
  -provider kmssigner -provider default
```

- Verify the CSR's self-signature (`default` provider only — no `kmssigner` needed):
```sh
openssl req -verify -in ${CSR} -noout -provider default
```
Prints `Certificate request self-signature verify OK` on success.

### Generate a self-signed certificate
```sh
ROOT_CERT=/tmp/root.crt
openssl req -x509 -new -key ${PEM} -subj "/CN=Self-signed test" -days 365 -out ${ROOT_CERT} -provider kmssigner -provider default
```
- RSA PSS

```sh
openssl req -x509 -new -key ${PEM} \
  -subj "/CN=RSA PSS CA" \
  -days 365 \
  -sha512 \
  -sigopt rsa_padding_mode:pss \
  -sigopt rsa_pss_saltlen:digest \
  -sigopt rsa_mgf1_md:sha512 \
  -out /tmp/ca_rsa_pss.crt \
  -provider kmssigner -provider default
```

- Verify the self-signed certificate (`default` provider only — no `kmssigner` needed; trust the cert as its own CA):
```sh
openssl verify -check_ss_sig -provider default -CAfile ${ROOT_CERT} ${ROOT_CERT}
```
Prints `${ROOT_CERT}: OK` on success.

### Generate a certificate from a CSR

```sh
CERT=/tmp/cert.crt
openssl x509 -req -in ${CSR} -CA ${ROOT_CERT} -CAkey ${PEM} -days 365 -out ${CERT} -provider kmssigner -provider default
```

- Verify the issued certificate against the signing CA (`default` provider only; no `kmssigner` needed):
```sh
openssl verify -provider default -CAfile ${ROOT_CERT} ${CERT}
```
Prints `${CERT}: OK` on success.

### Signing
```sh
MSG=/tmp/msg.txt
MSG_L=/tmp/msg_large.txt
openssl rand 4096 > ${MSG}
openssl rand 4097 > ${MSG_L}
```

#### RSA-PKCS and ECDSA with ECC_NIST_P521 (explicit digest with sha512)

- Sign
```sh
openssl dgst -sha512 -sign ${PEM} -out /tmp/signature -provider kmssigner -provider default ${MSG_L}
```

- Verify
```sh
openssl dgst -sha512 -verify ${PUB} -signature /tmp/signature -provider default ${MSG_L}
```

#### RSA-PSS
- Sign
```sh
openssl dgst -sha512 -sign ${PEM} \
  -sigopt rsa_padding_mode:pss \
  -sigopt rsa_pss_saltlen:digest \
  -sigopt rsa_mgf1_md:sha512 \
  -provider kmssigner -provider default \
  -out /tmp/signature.bin ${MSG_L}
```
- Verify
```sh
openssl dgst -sha512 \
  -verify ${PUB} \
  -sigopt rsa_padding_mode:pss \
  -sigopt rsa_pss_saltlen:digest \
  -sigopt rsa_mgf1_md:sha512 \
  -provider default \
  -signature /tmp/signature.bin ${MSG_L}
```

#### ML-DSA/ED25519
- Sign
```sh
openssl dgst -sign ${PEM} -out /tmp/signature -provider kmssigner -provider default ${MSG}
```

- Verify
```sh
openssl pkeyutl -verify -pubin -inkey ${PUB} -in ${MSG} -sigfile /tmp/signature -provider default
```

#### ML-DSA external-mu signing with user-supplied mu

- Sign

```sh
{
  openssl asn1parse -inform PEM -in ${PUB} -strparse 17 -noout -out - 2>/dev/null |
  openssl dgst -provider default -shake256 -xoflen 64 -binary;
  printf '\x00\x00';
  cat ${MSG_L}
} | openssl dgst -provider default -shake256 -xoflen 64 -binary > /tmp/mu.bin

openssl pkeyutl -sign -inkey ${PEM} -in /tmp/mu.bin -pkeyopt mu:1 -out /tmp/signature -provider kmssigner -provider default
```

- Verify
```sh
openssl pkeyutl -verify -pubin -inkey ${PUB} -in ${MSG_L} -sigfile /tmp/signature -provider default
```

## Environment Variable

- `KMS_SIGNER_LOG` — `OFF|ERROR|DEBUG` (case-insensitive; default:
  off / silent). Single logging knob. At `ERROR` and `DEBUG`, it installs
  a `tracing` subscriber and renders **both** the provider's own logs and AWS
  SDK diagnostic tracing to stderr.
- `KMS_SIGNER_ATTEMPT_TIMEOUT_SECS` — per-attempt timeout for each KMS API
  call, in whole seconds (default `10`)
- `KMS_SIGNER_OPERATION_TIMEOUT_SECS` — overall timeout for each KMS API call
  across retries, in whole seconds (default `30`)

Standard AWS SDK environment variables and shared config/credentials files
(for example region, profile, credentials, and retry settings) also apply; see
the [AWS SDKs and Tools settings reference](https://docs.aws.amazon.com/sdkref/latest/guide/settings-reference.html).

**Timeouts.** Each KMS API call (`DescribeKey`, `GetPublicKey`, `Sign`) is
bounded by a **per-attempt** timeout (default 10 s) and an **overall** timeout
across retries (default 30 s), in addition to the AWS SDK's [default 3.1 s
connect timeout](https://docs.aws.amazon.com/sdk-for-rust/latest/dg/timeouts.html).
Override with `KMS_SIGNER_ATTEMPT_TIMEOUT_SECS` / `KMS_SIGNER_OPERATION_TIMEOUT_SECS`
(integers `1`–`3600`).

**Error reporting.** Failures are reported on OpenSSL's error stack (the CLI
prints these to stderr). Setting `KMS_SIGNER_LOG=error` also gives AWS SDK and provider-side errors. Setting
`KMS_SIGNER_LOG=debug` additionally shows the provider's own operation logs and traces each KMS API call
through the AWS SDK — such as credential-chain resolution, endpoint, and the response `request_id`, etc.

## Security

- **Protect `KMS KEY` PEM files:** they choose which KMS key signs. Keep them
  read-only. When distributing one, share its SHA-256 so recipients can check
  it; `openssl pkey -in ${PEM} -check` (needs `kms:GetPublicKey`) is an
  alternative that confirms the embedded public key matches KMS.
- **Aliases:** a `KMS KEY` PEM embeds the public key at the time it was minted.
  If you mint it from an alias and later re-point the alias (for example, to
  rotate the key), re-mint the PEM before using it with `req`, `x509`, or
  `pkey -pubout`; or sign with the alias ARN directly, which always follows the
  alias.
- **Logs:** `KMS_SIGNER_LOG=debug` output includes key ARNs, the AWS account
  ID, and the access key ID (secret keys are redacted). Redact these before
  posting logs publicly, for example in a GitHub issue.
- **Install** the module into a directory only administrators can write.

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more information.

## License

This library is licensed under the MIT-0 License. See the LICENSE file.