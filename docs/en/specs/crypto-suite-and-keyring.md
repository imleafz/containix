# CryptoSuite, Private Assembly and Keyring Specification (Draft)

[简体中文](../../zh-CN/specs/crypto-suite-and-keyring.md)

> Status: **Draft, pending review** (issue #37; #41 has implemented the standard crypto suite, v1 envelope, keyring loading and re-encryption engine per this document with tests, while this specification and ADR remain pending owner review/confirmation). Decisions and alternatives are in [ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md).
>
> Relationships: schema and `*_encrypted` columns are in the [Data Model](../data-model.md); security rules are in the [Authentication, Authorization and Security Baseline](./security-baseline.md); configuration, keyring backup and image constraints are in the [Deployment, Observability and External Tooling Baseline](./deployment-observability-baseline.md) (ADR 0023/0024); audit anchors are in [ADR 0013](../adr/0013-audit-hash-chain.md); product scope is in the [Product Specification](../spec.md).
>
> What is implemented now: #37 contract constants/errors/check gates (`tools/cryptocheck`, `mise run crypto-check`, `mise run build`/Dockerfile and CI integration) remain; #41 landed the standard provider (AES-256-GCM, HMAC-SHA256, SHA-256, HKDF-SHA256 via Go 1.27 standard library `crypto/hkdf`, no new external dependency), strict v1 envelope parsing/encryption/decryption/AAD/context/limits and error semantics, `SignMAC/VerifyMAC`, strict keyring loading/validation and pure state-transition helpers (`FileKeyringLoader`, `ValidateKeyring`, `GenerateKeyringKey`/`ActivateKeyringKey`/`RetireKeyringKey`, never writing files), `NewCryptoSuite`/`NewDefaultSuite`, the re-encryption engine `EnvelopeRotator` (`RotationBackend`) and the dual-dialect `internal/store` adapter (`NewRotator`/`StoreRotationBackend`), plus reuse of the same keyring loader in `internal/config` and standard-suite construction/summary logging in `internal/app`. #49 landed Argon2id password hashing (the standard provider registers the `argon2id` capability using `argon2/IDKey` from pinned `golang.org/x/crypto v0.62.0` with Security Baseline parameters; `PasswordHasher("argon2id")` is available with strict PHC parsing/rehash/fail-closed errors); `ed25519` stays reserved/unimplemented; the private provider/private build pipeline, business `*_encrypted` service integration (#51/#66/#76/#77/#107/#118/#125/#126/#132/#133/#136/#137), no-resign of audit anchors and the operational rotation entry point (#133/#155) are not yet landed. Do not claim acceptance before those complete.

## 1. Scope and Terminology

- **CryptoSuite**: the assembled cryptographic facade used by application code, responsible for v1 envelope encryption/decryption, keyring MACs (audit anchors/cursors), the random source and on-demand hash/HMAC/KDF/password-hash/signature capabilities.
- **Provider**: an algorithm-primitive provider that only constructs and runs primitives; the public standard build provides `standard`, while private builds supply a ShangMi/private algorithm provider through a private overlay (which may compose standard algorithms for compatibility with historical data).
- **Standard build (public build)**: the public repository's default `go build ./...`, `mise run build` and public release image builds; it uses standard cryptography (AES-256-GCM, HMAC-SHA256, SHA-256, HKDF-SHA256, Argon2id, etc.) and **must not contain ShangMi or any private cryptographic implementation**.
- **Private build**: a build that overlays private code/private module dependencies on top of a public release commit via the `containix_private_crypto` build tag; it is never produced from the public repository and never enters public images/SBOMs.
- **Envelope**: the strict JSON string stored in `*_encrypted` columns (and the legacy read-only `stacks.git_auth` column); its fields and AAD are fixed in §3.2.
- **Keyring**: the read-only JSON v1 file pointed to by `CONTAINIX_KEYRING_FILE`, containing multiple `key_id` entries (primary/secondary/retired) with purpose/algorithm/material, see §3.3.
- **Context binding**: a stable record/field identifier supplied by the caller and mixed into AEAD associated data (AAD) to prevent swapping envelopes across rows/columns, see §3.2.
- No schema change: no new tables/columns; `*_encrypted` columns remain `TEXT` storing v1 envelope JSON.

## 2. Capability Boundaries

CryptoSuite capabilities use explicit algorithm identifiers; every persisted consumer must choose a fixed algorithm or resolve it from self-describing metadata (envelope `alg`, keyring entry `alg`, PHC hash prefix). **Persistence formats or protocol-required algorithms must not silently change because a private provider is present**; format/algorithm changes require ADR/spec updates and, when needed, versioned migration or compatible reads.

| Capability | Standard profile algorithm | Interface/primitive | Usage boundary and persistence constraints |
| --- | --- | --- | --- |
| AEAD | `aes-256-gcm` (AES-256-GCM, 96-bit random nonce, 128-bit tag) | `Provider.NewAEAD`, `CryptoSuite.Encrypt/Decrypt` | Used only for v1 envelopes (`*_encrypted` columns); writes use only the `envelope` purpose primary key, reads select primary/secondary by envelope `key_id`; never used for password storage or protocol TLS. |
| Random | `crypto/rand` (standard library CSPRNG) | `Provider.RandomBytes`, `CryptoSuite.RandomBytes` | Tokens (`cnxs_`/`cnx_`/`cnxc_`/`cnxn_`/`cnxe_`/`cnxt_`/`cnxo_`), envelope nonces, salts, key material and one-time challenges. Failures must return errors (fail-closed); falling back to `math/rand`, time seeds or zeros is forbidden; nonces must never be reused/cached. |
| Hash | `sha256` | `CryptoSuite.Hash` | `token_hash`/`code_hash`/`state_hash`/`relay_state_hash` (64-char lowercase hex) and audit row hashes are fixed to SHA-256 in the v0.1 standard profile; a private profile changing persisted hash formats must first add an ADR and handle legacy compatibility—no silent switch. |
| HMAC | `hmac-sha256` | `Provider.NewHMAC`, `CryptoSuite.HMAC`, `CryptoSuite.SignMAC/VerifyMAC` | Audit anchors (`audit_anchor` purpose) and cursor signing (`cursor` purpose) use keyring entries and their `alg`; per-record HMACs (e.g., Webhook HMAC) use explicit algorithms and decrypted channel keys. Standard profile is HMAC-SHA256; verification compares in constant time. |
| KDF | `hkdf-sha256` | `CryptoSuite.DeriveKey` | Only derives purpose/length-bound subkeys or key material from master keys/secrets; never used for password hashing (passwords must use the password-hash capability). Output length 1..64 bytes; derived results must not be persisted or logged. |
| Password hash | `argon2id` (PHC string) | `PasswordHasher` (`CryptoSuite.PasswordHasher`) | Parameters locked by Security Baseline §3.1 (`m=65536` KiB, `t=3`, `p=4`, 16-byte salt, 32-byte output), wired by #49 via `argon2/IDKey` from `golang.org/x/crypto v0.62.0` with strict PHC generation/parsing; `password_hash` must carry algorithm and parameters in a PHC string, verification dispatches by PHC algorithm, parameters below policy are rehashed outside the transaction, and unknown algorithms/invalid PHC fail closed. A private profile registering extra PHC algorithms needs a separate ADR/spec and must not weaken current security parameters. |
| Signature | `ed25519` (reserved optional; standard profile currently unused for authentication) | `CryptoSuite.Sign/Verify` | Only for future explicitly signed artifacts (e.g., export manifests/provenance); v0.1 sessions/tokens/CSRF/TOTP/audit anchors do not use asymmetric signatures. Unimplemented or unregistered algorithms return `ErrCapabilityUnsupported`/`ErrUnsupportedAlgorithm` with no fallback; a private profile may register SM2. |

Protocol/platform-fixed algorithms are not replaced by CryptoSuite: TLS suites keep Go `crypto/tls` secure defaults (ADR 0023); TOTP stays HMAC-SHA1 (RFC 6238, Security Baseline §3.2); OIDC `id_token`/SAML signature verification follows protocol specifications; token and hash formats for sessions/API keys/node credentials stay fixed by the security baseline.

## 3. Contracts, Envelopes, Keyring and Error Semantics

The executable minimal skeleton lives in `internal/crypto` (`contract.go`, `errors.go`, `provider_standard.go`, `default_provider_wire.go`); interface/constant changes required by implementation must update this document and ADR 0025 together.

### 3.1 Go Interface Contract

```go
type Provider interface {
    ID() string
    Algorithms() []Algorithm
    RandomBytes(n int) ([]byte, error)
    NewAEAD(alg string, key []byte) (cipher.AEAD, error)
    NewHMAC(alg string, key []byte) (hash.Hash, error)
    Hash(alg string, data []byte) ([]byte, error)
    DeriveKey(alg string, secret, salt, info []byte, length int) ([]byte, error)
    PasswordHasher(alg string) (PasswordHasher, error)
    Sign(alg string, key, message []byte) ([]byte, error)
    Verify(alg string, publicKey, message, signature []byte) error
}

type CryptoSuite interface {
    ProviderID() string
    Encrypt(plaintext []byte, context string) (string, error) // returns v1 envelope JSON
    Decrypt(envelope, context string) ([]byte, error)
    SignMAC(purpose string, message []byte) (keyID string, mac []byte, err error)
    VerifyMAC(purpose, keyID string, message, mac []byte) error
    RandomBytes(n int) ([]byte, error)
    Hash(alg string, data []byte) ([]byte, error)
    HMAC(alg string, key, message []byte) ([]byte, error)
    DeriveKey(alg string, secret, salt, info []byte, length int) ([]byte, error)
    PasswordHasher(alg string) (PasswordHasher, error)
    Sign(alg string, key, message []byte) ([]byte, error)
    Verify(alg string, publicKey, message, signature []byte) error
}

type PasswordHasher interface {
    ID() string
    Hash(password []byte) (encoded string, err error)
    Verify(password []byte, encoded string) (ok bool, needsRehash bool, err error)
}

type KeyringLoader interface {
    LoadKeyring(path string) (*Keyring, error)
}

type Rotator interface {
    Rotate(ctx context.Context, opts RotateOptions) (RotateReport, error)
}
```

- `Encrypt` accepts no caller-supplied nonce, algorithm or key_id: it always uses the `envelope` purpose primary key, its registered `alg`, and a 12-byte random nonce generated via `Provider.RandomBytes` (standard GCM). Callers control only plaintext and context.
- `SignMAC(purpose, message)` uses the `purpose` primary key and returns `key_id` plus HMAC; the HMAC input must include `key_id` (per ADR 0013), with the standard canonical encoding `key_id || 0x00 || message` (`key_id` as ASCII bytes), and verifiers use the same encoding with primary/secondary keys; `VerifyMAC` fails on unknown, retired, purpose-mismatched keys or MAC mismatch.
- Context and envelope handling live in the shared CryptoSuite implementation; private providers only supply AEAD primitives, preventing private builds from diverging on v1 envelope/AAD/limits.
- `Rotate` batch size defaults to 100 and caps at 1000; `DryRun` only counts; `FailFast` stops at the first error, otherwise per-row failures are recorded and processing continues; `Failed>0` makes `Rotate` return an error; reports contain only counts and `key_id`.
- Implementation and extension seams (#41): `NewDefaultProvider`/`NewStandardProvider` provide the standard provider; `NewCryptoSuite(provider, keyring)` and `NewDefaultSuite(path)` assemble suites; `FileKeyringLoader` implements `KeyringLoader`; `GenerateKeyringKey`/`ActivateKeyringKey`/`RetireKeyringKey` only return modified keyring copies (never write/overwrite files; operators handle two-phase distribution and restarts); `EnvelopeRotator`/`NewEnvelopeRotator` implement `Rotator`, with `EncryptedColumns`/`WritableEncryptedColumns` fixing the §3.2 column map (skipping read-only `stacks.git_auth` by default); `internal/store.NewRotator` and `StoreRotationBackend` provide per-row transactional read + CAS update on `store.DB`. `Rotate` retries 3 times by default (up to 3 retries beyond the initial attempt); `RemainingByKey` counts rows still referencing a non-primary key_id (estimated in DryRun), successfully rotated rows may be explicitly zeroed, and unparseable envelopes do not invent key_ids; `Failed>0` returns `*RotationError` (`Failures` carries table/column/primary key/error class without plaintext/ciphertext/keys; `Unwrap() []error` supports `errors.Is`); fatal keyring errors (missing/retired/unsupported algorithm/expired etc.) return immediately. Audit anchors are not re-signed and cursors are not rewritten; those belong to #66/#133 and the operational entry point.

### 3.2 Envelope Format and Context Binding (v1)

`*_encrypted` columns (and legacy read-only `stacks.git_auth`) store the following strict JSON object:

```json
{
  "v": 1,
  "alg": "aes-256-gcm",
  "key_id": "env-2026-12-a1b2",
  "nonce": "<base64url-no-padding 12 bytes>",
  "ciphertext": "<base64url-no-padding ciphertext||tag>",
  "context": "containix:v1:user_totp.secret_encrypted:user-uuid"
}
```

| Field | Type/constraint | Notes |
| --- | --- | --- |
| `v` | Integer, must equal `1` | Envelope format version; missing, wrong type or unknown version (e.g., 2) is rejected (`ErrEnvelopeVersionUnsupported`) without downgrade parsing. |
| `alg` | ASCII identifier, 1..32 bytes, `^[a-z0-9][a-z0-9._-]{0,31}$` | Registered AEAD algorithm identifier; standard profile is `aes-256-gcm`. Unknown or key-entry mismatch is rejected. |
| `key_id` | ASCII identifier, 1..64 bytes, `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` | Keyring `envelope` purpose entry id; unknown/retired/algorithm-mismatched keys are rejected. |
| `nonce` | base64url without padding (`base64.RawURLEncoding`), exactly 12 bytes for standard GCM | Random per encryption; never all-zero or reused; wrong length rejected. |
| `ciphertext` | base64url without padding, non-empty; standard GCM is ciphertext followed by a 16-byte tag, at least 16 bytes | Standard GCM ciphertext length = plaintext length + 16; over-limit rejected. Decryption failures uniformly return `ErrDecryptFailed` without distinguishing tag/ciphertext errors. |
| `context` | UTF-8 ASCII, 1..256 bytes, canonical format below | Context binding label; must equal caller's expected context or return `ErrContextMismatch` before AEAD Open. |

**Canonical AAD encoding**: `AAD = "containix-envelope-v1" || 0x00 || "1" || 0x00 || alg || 0x00 || key_id || 0x00 || context` (all fields ASCII with no NUL; version is decimal text). AEAD uses the raw `nonce` bytes, raw plaintext bytes, and the AAD above. Tampering with envelope header fields (`v`/`alg`/`key_id`) must fail authentication; `context` mismatch with the expected context is rejected before Open.

**Canonical context format**: `containix:v1:<table>.<column>:<record-key>`, where `table`/`column` are lowercase snake_case identifiers and `<record-key>` is the stable primary key value (UUID/ID, charset `[A-Za-z0-9_.:@-]`, ≤128 bytes; total ≤256 bytes). Every encrypted column has a fixed mapping (never omitted or reused across rows):

| Table.column | Context `<record-key>` | Notes/owner |
| --- | --- | --- |
| `user_totp.secret_encrypted` | `user_id` | TOTP secret (20 random bytes); #51/#41 |
| `environments.kubeconfig_encrypted` | `env_id` | kubeconfig with inline `*-data` only; #71/#107 |
| `environment_enrollment.secret_encrypted` | `env_id` | Environment enrollment/join secret (`cnxe_`); #77 |
| `identity_providers.secret_encrypted` | `identity_providers.id` | OIDC/LDAP/SAML/SCIM secrets; #125/#126/#127/#128/#129 |
| `audit_forwarders.secret_encrypted` | `audit_forwarders.id` | Webhook HMAC keys, etc.; #132 |
| `notification_channels.secret_encrypted` | `notification_channels.id` | SMTP/Webhook/Resend credentials; #136/#137/#138 |
| `helm_repos.secret_encrypted` | `helm_repos.id` | Repository credentials; #118/#119 |
| `oidc_auth_states.code_verifier_encrypted` | `oidc_auth_states.id` | PKCE verifier; #126 |
| `stacks.git_auth` | `stacks.id` | **Legacy read-only column**: decrypt only existing envelopes; new writes are rejected per matrix (422 `GIT_SOURCE_DEFERRED`), no new plaintext or envelopes. |

- **Strict parsing**: a single UTF-8 JSON object; reject unknown fields, duplicate fields, missing fields, `null`, trailing bytes, or non-JSON content beyond whitespace; serialization emits compact canonical JSON (fixed field order `v,alg,key_id,nonce,ciphertext,context`, no extra spaces); parsers accept valid JSON whitespace but reject non-canonical input as above. `ErrEnvelopeInvalid` is for format errors, `ErrEnvelopeTooLarge` for exceeding limits.
- **Size limits**: plaintext ≤ 512 KiB (`MaxPlaintextBytes=524288`); serialized envelope ≤ 1 MiB (`MaxEnvelopeBytes=1048576`); context ≤ 256 bytes; key_id ≤ 64 bytes; alg ≤ 32 bytes; nonce/ciphertext validated per algorithm; over-limit is rejected without truncation.
- **Decryption order**: check envelope size/strict parse → validate version and field limits → compare context with expected context → resolve RNG/algorithm registry → look up keyring entry by `key_id` and verify purpose `envelope`, state primary/secondary and algorithm equals `alg` → construct AEAD with `Provider.NewAEAD(alg, key)` → `Open` and check plaintext limit → return plaintext. Any failure returns its error immediately without trying other keys/algorithms/plaintext fallbacks.
- **Encryption order**: validate plaintext/context and limits → fetch `envelope` primary key (missing/expired/not primary fails) → generate nonce and confirm RNG success → build AAD and Seal → assemble JSON → check envelope limit → return string. Failures never return partial ciphertext or plaintext.

### 3.3 Keyring Format and Loading

`CONTAINIX_KEYRING_FILE` points to a read-only JSON file (0400/0600 or K8s Secret 0444 recommended; #38 reads the path and invokes the loader):

```json
{
  "version": 1,
  "keys": [
    {
      "id": "env-2026-12-a1b2",
      "purpose": "envelope",
      "alg": "aes-256-gcm",
      "state": "primary",
      "material": "<base64url-no-padding 32 bytes>",
      "created_at": "2026-12-25T00:00:00Z"
    },
    {
      "id": "audit-2026-12-9c3d",
      "purpose": "audit_anchor",
      "alg": "hmac-sha256",
      "state": "primary",
      "material": "<base64url-no-padding 32 bytes>",
      "created_at": "2026-12-25T00:00:00Z"
    }
  ]
}
```

| Field | Constraint | Notes |
| --- | --- | --- |
| File | Regular readable file, ≤ 256 KiB (`MaxKeyringFileBytes`); at most 64 key entries (`MaxKeyringKeys`); strict JSON v1; errors never echo file contents/material | Only from `CONTAINIX_KEYRING_FILE`; no key-material environment variables, command-line arguments or runtime hot reload. |
| `version` | Integer, must be `1` | Future versions increment; unknown versions fail startup. |
| `keys` | Non-empty array; globally unique `id` | For every purpose that has entries, exactly one `state=primary` is required. |
| `id` | ASCII, 1..64 bytes, `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` | Globally unique across purposes; envelopes/anchors reference it. |
| `purpose` | Enum `envelope` / `audit_anchor` / `cursor` | Unknown purposes fail startup; `envelope` requires AEAD algorithm; `audit_anchor`/`cursor` require HMAC algorithm. |
| `alg` | Provider-registered algorithm matching the purpose; 1..32 bytes | Standard profile: `envelope` uses `aes-256-gcm`, `audit_anchor`/`cursor` use `hmac-sha256`. If the current provider does not support any key algorithm, **startup fails** (`ErrUnsupportedAlgorithm`) rather than ignoring the entry. |
| `state` | `primary` / `secondary` / `retired` | `primary`: sole writable (encrypt/new anchor/new MAC), bounded by `not_after`; `secondary`: decrypt/verify historical data only; `retired`: forbidden for all uses (encrypt/decrypt/verify fail) and must not carry `material`. |
| `material` | base64url raw bytes without padding; required for `primary`/`secondary`, forbidden for `retired` | Standard `aes-256-gcm` exactly 32 bytes; `hmac-sha256` exactly 32 bytes; private algorithm lengths are defined by the private provider spec (must be within 16..64 bytes). Material never appears in logs/errors/APIs. |
| `created_at` | Required RFC3339 UTC timestamp | Operational audit metadata; `not_after`, if present, must be later than `created_at`. |
| `not_after` | Optional RFC3339 UTC timestamp | After this time the key cannot be used for new writes/signatures (`ErrKeyExpired`); historical decrypt/verify remains allowed (if primary/secondary) until rotation completes. |

**Loading/startup validation**:

- Empty path (no keyring configured): allowed only in single-process mode with no HA/multi-process signal; envelope encryption/new HMAC writes return `ErrKeyringMissing` (never fall back to plaintext); audit anchors `enabled=false`; single-process cursor signing may use an in-process ephemeral key (old cursors return `400 INVALID_CURSOR` after restart).
- Non-empty path: missing/unreadable/oversized file, invalid JSON, duplicate/unknown fields, duplicate `id`, unknown purpose/state/algorithm, bad material length/encoding, multiple or missing `primary` for a purpose, `retired` carrying material, or provider lacking any algorithm **fails startup and binds no listener** (fail-closed); errors contain only variable name/path/rule or key_id (non-secret).
- Under any HA/multi-process signal (`CONTAINIX_HA_ENABLED=true`, non-empty `INTERNAL_URL`/`INTERNAL_TOKEN`, or `ROLE=api|worker`), the keyring is required and must contain a `cursor` purpose primary key (shared cursor signing key, Deployment Baseline §3.2.5); missing/invalid fails closed at startup.
- `audit_anchor` purpose is optional: absent means audit anchors `enabled=false`; present must be valid and supported by the provider. Missing `envelope` purpose does not block startup, but all envelope writes fail closed.
- No runtime hot reload; rotation uses two-phase rolling restarts (§6). Startup logs may emit only provider id/algorithm list/key status summary (key_id, purpose, state, no material).

### 3.4 Error Semantics, Constant Time and No Implicit Fallback

- Stable sentinel errors are defined in `internal/crypto/errors.go`: `ErrProviderUnavailable`, `ErrCapabilityUnsupported`, `ErrUnsupportedAlgorithm`, `ErrKeyringMissing`, `ErrKeyringInvalid`, `ErrKeyNotFound`, `ErrKeyRetired`, `ErrKeyNotPrimary`, `ErrKeyAlgorithmMismatch`, `ErrKeyExpired`, `ErrEnvelopeInvalid`, `ErrEnvelopeVersionUnsupported`, `ErrEnvelopeTooLarge`, `ErrPlaintextTooLarge`, `ErrContextInvalid`, `ErrContextMismatch`, `ErrDecryptFailed`, `ErrRandomFailed`, `ErrMACInvalid`, `ErrRetiredData`. Callers classify with `errors.Is`; error text **must not** include key material, plaintext, nonce, ciphertext, config values or full keyring contents.
- **Constant time**: MAC comparison uses `hmac.Equal`/`subtle.ConstantTimeCompare`, AEAD decryption uses authenticated decryption from standard/private AEAD, password verification uses the implementation's constant-time comparison, context/sensitive comparisons avoid early returns; authentication failures are uniformly `ErrDecryptFailed`/`ErrMACInvalid` with no padding/tag oracle.
- **No implicit fallback (fail-closed)**: unknown `alg` never tries another algorithm; unknown `key_id` never tries another key; `retired` keys are rejected; missing/expired `primary` rejects new writes; decryption failure never returns empty/plaintext; provider init failure never falls back to the standard provider (in private builds standard algorithms are explicit compositions, not a failure fallback); missing keyring never writes plaintext; unknown versions/fields are not best-effort parsed; no env var/HTTP parameter switches provider or algorithm. Write failures fail atomically (no partial envelope); read failures log internal error class/table/column/key_id without secrets.
- Business layers (#38/#41/#49/#51 etc.) must not import third-party crypto libraries directly to bypass CryptoSuite; the standard provider is the sole entry for standard algorithms, and private providers register only through the private overlay.

## 4. Default Build and Standard Crypto Profile

- Public repository default builds (`go build ./...`, `mise run build`, CI `go` job, public release image) depend only on the standard provider; registered standard algorithms: `aes-256-gcm` (AES-256-GCM via `crypto/aes.NewCipher(32 bytes)` + `crypto/cipher.NewGCM`, 12-byte random nonce, 16-byte tag, per NIST SP 800-38D); `hmac-sha256` (`crypto/hmac` + `crypto/sha256`, 32-byte key); `sha256`; `hkdf-sha256` (Go 1.27 standard library `crypto/hkdf`, verified by #41); `argon2id` (#49 wires `argon2/IDKey` from `golang.org/x/crypto v0.62.0`, parameters locked by security baseline); `ed25519` is reserved (unimplemented returns `ErrCapabilityUnsupported`).
- AES-256-GCM with random 96-bit nonces allows at most 2^32 encryptions per key over its lifetime (NIST SP 800-38D §8.3; OWASP Key Management likewise); operations must rotate by usage/time (`not_after`) and switch primary before reaching the limit. The application does not persist cross-replica usage counts, so conservative rotation periods (recommend default ≤ 90 days and earlier for high write volume; exact cryptoperiod to be confirmed by deployment/review) plus `not_after` and operational monitoring are required; nonces must never repeat.
- Envelope/keyring contracts, limits, errors and the check tool belong to the public repository; **the public repository must not contain SM2/SM3/SM4/SM9/ZUC implementations, ShangMi library dependencies, ShangMi assembly or private module paths**. `CGO_ENABLED=0` and the `unsafe` ban continue to apply.
- The standard implementation landed in #41 (Go 1.27 standard library, no new external dependency), and #49 adds `argon2id`: `NewDefaultProvider` returns the `standard` provider registering `aes-256-gcm`/`hmac-sha256`/`sha256`/`hkdf-sha256`/`argon2id`; `golang.org/x/crypto v0.62.0` is used only by the standard provider's password hasher, and `ed25519` remains reserved returning `ErrCapabilityUnsupported`.

## 5. Private Implementation Assembly

### 5.1 Mechanism (Public Contract + Private Overlay + Build Tag)

The chosen mechanism is a **private overlay on the same module path + private Go module dependencies + the `containix_private_crypto` build tag**; private code or private imports never enter the public repository, and Go `plugin` is not used:

1. **Public repository**:
   - `internal/crypto` defines the contract, envelope/keyring formats, errors, constants and shared envelope implementation (#41);
   - `internal/crypto/provider_standard.go` uses `//go:build !containix_private_crypto` to define the standard `NewDefaultProvider()` (implemented by #41, delegating to the shared `NewStandardProvider` so the private overlay can explicitly compose standard algorithms);
   - `internal/crypto/default_provider_wire.go` has no build tag and references `NewDefaultProvider`, so the public repository **fails to compile** when `containix_private_crypto` is passed because that function is absent;
   - public `go.mod`/`go.sum` contain no private modules or ShangMi libraries; the public repository contains no positive `containix_private_crypto` files.
2. **Private repository/private module** (separate private version control and release process, combined only in the internal pipeline):
   - holds a private overlay such as `overlay/internal/crypto/provider_private.go` (`//go:build containix_private_crypto`, defining the same `NewDefaultProvider()`) and `overlay/internal/crypto/private/...` (ShangMi provider, known-answer vector tests, license notices);
   - the private provider must be an explicit **composite provider**: at least the `standard` AES-256-GCM/HMAC-SHA256 implementations (to read legacy standard ciphertext/verify legacy anchors until rotation completes), plus registered private algorithms (e.g., SM4 authenticated encryption, HMAC-SM3, SM3, SM2; exact IDs/modes are fixed by the private spec and must not reuse public standard algorithm IDs); unknown/duplicate algorithm registration fails startup;
   - private dependencies use separate private modules pinned in private go.mod/go.sum; the internal pipeline checks out the public release's immutable commit into a temporary workspace, overlays private files and injects private dependencies (without modifying the public repository), builds private `containix`/`containix-agent` with `CGO_ENABLED=0`, `-trimpath -tags containix_private_crypto`, and private images/SBOMs/release notes include private modules, versions and third-party licenses, never pushed publicly.
3. **Private build verification and misuse protection (fail-closed)**:
   - build time: the private pipeline verifies `-tags=containix_private_crypto` is present in binary build info (`go version -m`/`debug/buildinfo`), private module dependencies exist, and no private files leaked into public sources; the public repository runs `mise run crypto-check` and binary checks to ensure no private/SM implementation.
   - startup: loading the keyring validates every key algorithm against the current provider; **a standard build encountering a keyring containing private/ShangMi algorithms must fail startup** (`ErrUnsupportedAlgorithm`), never falling back to using only standard keys; private deployment keyrings use private algorithms as primary envelope/anchor algorithms, preventing "standard binary misused for private deployment" by configuration.
   - runtime: no environment variable/parameter switches provider; no implicit fallback. Startup logs may record provider id and registered algorithm list (no key material) for deployment checks; `go version -m`/image provenance are release audit evidence.
   - compile time: building the public repository with `containix_private_crypto` fails in `internal/crypto`; a private overlay missing the tag fails startup when configured with private-algorithm keyrings; the private pipeline must assert tags and private dependencies to prevent a "missing-tag standard build" being released as private.

### 5.2 Dependency and License Boundaries

- Public repository: prefer the Go standard library; the only external crypto dependency is #49's pinned `golang.org/x/crypto v0.62.0` (`argon2/IDKey`; version/source recorded in ADR 0016 and `go.mod`/`go.sum`); any SM library, C binding (CGO disabled), Go `plugin`, or `unsafe` crypto implementation is forbidden.
- Private repository: licenses, versions, provenance, known-answer vectors and security review for private SM implementations/dependencies stay in the private process and are declared in the private SBOM/NOTICE; never bring private code, copyright headers, internal addresses or private module paths into public repositories, public doc examples, public images or public SBOMs.
- Public binaries must not link any private module; public release SBOMs contain only public modules and dependencies; private distributions must independently generate SBOMs and license notices including private dependencies (private side of #156/#157; the public repository covers only public build checks).

### 5.3 Alternatives (Rejected)

- Go `plugin` dynamic loading: requires CGO, limited platforms, exact toolchain/dependency matching, poor race detector support, hard for static releases and read-only images; rejected.
- Runtime environment-variable/config switch selecting ShangMi: the public binary would need to include ShangMi code to switch, violating the hard constraint that public binaries contain no ShangMi implementation; rejected.
- Build-tag placeholder files in the public repository importing private modules: `go mod tidy`/module graphs attempt to resolve private deps in public environments and leak paths, and public `go build` behavior becomes tag-sensitive; rejected.
- In-repo example SM implementations or copying private algorithms: violates constraints and license boundaries; rejected.
- Public stable library API plus a fully separate private `main`: expands public API maintenance and still needs a public composition root; kept as a future option, current decision is an internal contract with a same-module-path private overlay. Private builds still inject providers through the public composition root and cannot bypass the contract.

## 6. Key Rotation, Re-encryption and Data Integration

### 6.1 Two-Phase Rotation Flow (Dual Read, Single Write)

1. **Generate a new key**: in a controlled environment, use an approved CSPRNG/tool to generate 32-byte (standard algorithms) or private-algorithm-sized material, assign a globally unique `id` (prefix with purpose/date recommended, e.g., `env-2026-12-a1b2`), add it to the keyring as `state=secondary` (not yet primary), record `created_at` and optional `not_after`.
2. **Distribute (phase one)**: deliver the keyring containing the new `secondary` key via read-only mount/rolling restart to **all** replicas (single-process stop window or rolling restart); all replicas must be able to decrypt data encrypted by the new key before promotion. Hot reload is not supported, so skipping this phase is forbidden.
3. **Promote (phase two)**: change the new key to `primary` and the old primary to `secondary`, then rolling restart all replicas again; all new envelopes/HMAC anchors/cursor signatures use the new primary. Old data is still decrypted/verified by the old `secondary` (**dual read**), new writes use only the new primary (**single write**).
4. **Re-encrypt (optional/as needed)**: run `Rotator.Rotate` to re-encrypt existing `*_encrypted` rows to the new primary (§6.2); audit anchors are not re-signed; cursors need no rewrite (old cursors verify with old secondary until retirement or expiry).
5. **Confirm and retire**: after `Rotator` reports `RemainingByKey[oldID]==0` and old keys are no longer needed for audit anchors/cursor verification (retention/max validity elapsed), set the old key to `retired` (remove `material`) and rolling restart again; any data still referencing the old key fails decryption with `ErrKeyRetired` — restore the old key copy or resolve before destruction. Before destroying key material, finish rotating the encrypted offline keyring backup (Deployment Baseline §7.4).
- Single-process development may simplify restarts, but must still follow "new `secondary` readable first → new `primary` writes → old retired" to avoid undecryptable data.
- Audit anchors (ADR 0013): new anchors sign with the `audit_anchor` primary key and record `key_id`; old anchors keep original `key_id`/MAC and are not re-signed; retain old keys as `secondary` until related anchors/`prune` markers exceed retention and backups are handled or destroyed per audit retention; unknown/retired `key_id` fails verification and is never treated as valid.
- Cursor signing (Deployment Baseline §3.2.5): HA/multi-process requires a shared `cursor` primary key and the same two-phase rotation. Old cursors verify while the old key is `secondary`; after retirement old cursor signatures fail and return `400 INVALID_CURSOR` per deployment baseline (clients refresh snapshots); single-process ephemeral key restart invalidation is unchanged.
- Emergency rotation (key compromise): immediately add and distribute a new primary key (follow two-phase if possible; if compromise confirmed, prioritize cutover and accept a short window of old-replica unavailability/write stop), re-encrypt all envelopes, retire and destroy the compromised key; audit anchors signed with a compromised symmetric HMAC key can only be marked trust-compromised (symmetric anchors cannot distinguish forgery) and reconciled through incident procedures; old ciphertext in backups may still be decryptable—assess and re-encrypt/invalidate.

### 6.2 Re-encryption Semantics (Dual Read, Single Write, Concurrency and Rollback)

- **Unit**: process by table/column/row; rewrite only rows where `Envelope.KeyID != primary.ID || Envelope.Alg != primary.Alg`; rows already using the primary and matching algorithm are skipped and counted.
- **Per-row flow**: read `(pk, oldEnvelope)` → strict parse and validate the row's canonical context (table.column + primary key) → decrypt with old key primary/secondary (on failure record row failure, no modification) → encrypt same plaintext and same context with primary → conditional update `UPDATE <table> SET <column>=? WHERE <pk>=? AND <column>=?` (optimistic concurrency on the old envelope string) → 1 affected row succeeds; 0 rows means concurrent modification/already re-encrypted, retry bounded (default 3) then mark failed/skipped, never overwrite newer value with stale plaintext.
- **Transactions/batches**: each row completes read-conditional-update in one transaction (SQLite single-process lock; PostgreSQL conditional row update), no long transactions holding plaintext/keys; `BatchSize` bounds scan rows (default 100, max 1000), no global lock; `tasks` lease/leader (#15) may ensure single execution, while CAS conditional updates keep concurrent multiple instances safe and idempotent.
- **Failures and rollback**: row failures never delete/corrupt the old envelope (atomic conditional update misses keep original), report `Failed` and error class/table/column/primary key (no plaintext/ciphertext/keys); `FailFast` stops and rerun resumes; `DryRun` writes nothing. Data written with a new primary cannot become unreadable by reverting the keyring: rolling back the primary only promotes the old key to `primary` while keeping the new key `secondary` (never remove a key that may have written), re-encrypting again if desired; if the old key is compromised or retired, rollback is not allowed and the new-key flow must complete.
- **Metrics/audit**: re-encryption logs no plaintext; may record per table/column/key_id counts; re-encryption itself writes no business audit unless a configuration-change audit is owned by the operational entry point; key rotation/config changes are logged by deployment with timestamp, operator and authorization reference (OWASP Key Management guidance).
- **Interface and implementation (#41 landed)**: `Rotator.Rotate(ctx, opts)` (§3.1) runs over `WritableEncryptedColumns()` (8 writable `*_encrypted` columns, excluding read-only `stacks.git_auth`) or caller-provided targets, reporting `Scanned/Rotated/Skipped/Failed/RemainingByKey`; `RemainingByKey` maps key_id to row counts only. Keyset pagination (`pk > afterPK`) plus per-row transactional read and CAS conditional update, bounded retries (3 retries by default after the initial attempt) then failed/skipped, idempotent reruns and resume after interruption; `DryRun` writes nothing but counts `Rotated` (would-be rotated rows) and `RemainingByKey` (non-primary key_id rows still in the database); `Failed>0` returns `*RotationError` (`Failures` carries only table/column/primary key/error class; `Unwrap() []error` supports `errors.Is`); `ErrKeyringMissing`/`ErrKeyRetired`/`ErrUnsupportedAlgorithm` (and fatal errors such as expired primary) return immediately and are never silently skipped; audit anchors are not re-signed and cursors are not rewritten (handed to #66/#133 and the operational entry point).

### 6.3 Integration with Secret Fields and Credentials

- All `*_encrypted` columns use v1 envelopes and canonical contexts (§3.2 table): user_totp, environments, environment_enrollment, identity_providers, audit_forwarders, notification_channels, helm_repos, oidc_auth_states, plus legacy read-only `stacks.git_auth` (no new writes). Read/list APIs return only ciphertext envelopes or metadata; plaintext is returned once in authorized create/rotate responses (Security Baseline §8.3, API contract); decryption happens inside services, leaking no keys or envelope internals to templates/handlers.
- **Server/Agent credentials**:
  - Node credentials `cnxn_` are stored only as SHA-256 hash (`node_credentials.token_hash`) and prefix, not encrypted, never plaintext; node credential rotation keeps version/hash flow and does not depend on CryptoSuite encryption; random token generation uses the CryptoSuite random capability.
  - Environment enrollment/join secret `cnxe_` is stored in `environment_enrollment.secret_encrypted` (envelope), plaintext returned once on create/rotate; its `secret_version` rotation is independent of keyring rotation.
  - The Agent only stores `AGENT_CREDENTIAL_FILE` (0600, ADR 0022), does not use the server keyring or local envelope encryption; the default Agent build also contains no ShangMi/private implementation (`containix-agent` binary check covers it). If the Agent ever needs local encrypted storage, a separate ADR/spec must reuse the same provider seam; none is added now.
  - `notification_channels`/`identity_providers`/`audit_forwarders`/`helm_repos` secret fields are all envelopes; the `scan` domain has no credential columns requiring encryption in the v0.1 data model (the Trivy adapter passes no registry credentials to the scanner); any future secret column must use `*_encrypted` envelopes and register a context; plaintext secret columns are forbidden (`tools/schemacheck` rejects forbidden plaintext secret columns).
- **Audit anchors**: `audit_anchors.key_id` references `audit_anchor` purpose keys; `mac` is computed by the primary/HMAC capability (HMAC input includes key_id, ADR 0013); historical key_ids remain `secondary` for verification; unknown/retired fails. Signing key material never enters tables, logs, APIs or audit rows.
- **Cursors**: the `cursor` purpose HMAC key is used for shared cursor signing per Deployment Baseline; required for HA/multi-process, optional ephemeral key in single-process; rotation semantics in §6.1.

## 7. Default-Build No-SM Artifact Checks

### 7.1 Commands and Integration

| Command/location | Purpose |
| --- | --- |
| `mise run crypto-check` (equivalent to `go run ./tools/cryptocheck`) | Static scan of the public repository (module graph/source imports/build constraints/build config); included in `mise run verify` and CI `go` job. |
| `mise run build` | After building `dist/containix` and `dist/containix-agent`, runs `go run ./tools/cryptocheck -binary dist/containix -binary dist/containix-agent` (static + binary checks). |
| `mise run verify` | Includes `mise run crypto-check`; release workflow `release.yml` runs `mise run verify` before image build. |
| `Dockerfile` build stage | After compiling both binaries runs `go run ./tools/cryptocheck -binary-only -binary /out/containix -binary /out/containix-agent`; failure blocks image build. This stage only COPYs `go.mod`/`go.sum`/`cmd`/`internal`/`tools/cryptocheck` and static assets—no `mise.toml`/`Dockerfile`/`.github/workflows`—so it must use `-binary-only` to skip repository source/config checks; full static checks remain in `mise run crypto-check`/CI. |
| `go build ./...` (manual/other CI) | The public repository has no private module deps or positive private-tag files, so default builds naturally contain no private/SM code; covered by the static checks + binary checks above. |
| `go run ./tools/cryptocheck -binary-only -binary <path>` | Verify binary artifacts only (skips repository source/config checks); omitting `-binary` is a usage error (exit 2). |
| `-forbid-module <prefix>` / `-local-dev` | `-forbid-module` repeatably adds real private module/package forbidden prefixes (real private paths are never written into public repositories/docs); `-local-dev` allows skipping `crypto-gm/` only when Git confirms it is ignored by `.gitignore` and untracked (never skipped by default). |

### 7.2 Check Rules

- **R1 Module graph and go.mod/go.sum**: module path must be `github.com/imleafz/containix`; `require`/`go.sum` must not contain forbidden module prefixes (matched after reversing Go's `!x`→`X` case escaping, so both `github.com/!z!z!marquis/gm` and original case are detected); any `replace` directive is forbidden in public `go.mod`; root `go.work` and `vendor/` are forbidden (preventing local-path/private overlay dependency injection).
- **R2 Go source imports**: parse imports of all existing `.go` files in the repo (including tests/tools, `crypto-gm/`, `dist/`, `bin/`, `.tmp/` etc., without build-tag filtering) with `go/parser`; forbidden module/package prefixes fail; `import "C"` (CGO), `plugin` and `unsafe` are forbidden.
- **R3 Build constraints**: parse `//go:build` constraints; any file exactly referencing `containix_private_crypto` (1) must have each occurrence in the raw expression text as a negation `!containix_private_crypto` (parenthesized, nested-negated, disjunctive or positive occurrences are rejected), and (2) must evaluate false for every assignment of all other tags while the private tag is true; only `!containix_private_crypto` or top-level conjunction guards (e.g., `linux && !containix_private_crypto`) are allowed. Mixed conditions (e.g., `containix_private_crypto && amd64 && !arm64`), disjunctions (`!containix_private_crypto || linux`) and nested negations (`!(containix_private_crypto)`) are rejected; legacy `// +build` containing the tag also fails. Header scanning reads the full file (strips UTF-8 BOM first, splits lines by bytes without a line-length cap, checks/avoids silent truncation, correctly skips multi-line block comments and line comments, and recognizes only real `//go:build`/`// +build` line comments before the package clause; `package ` text or tag text inside block comments neither terminates nor triggers), preventing bypass via an overlong first line, BOM or a `package` text inside block comments.
- **R4 Build configs**: inspect only actual build-config instructions/command lines (`mise.toml` `run` lines/arrays and `GOFLAGS`, `Dockerfile` `RUN`/`ENV`/`ARG`/`COPY`/`ADD` logical instructions, workflow `run` blocks and `GOFLAGS` lines), ignoring full-line and inline comments; comments must not trigger rules and cannot satisfy required commands. `mise.toml` must set `CGO_ENABLED = "0"`; `Dockerfile` must set `ENV CGO_ENABLED=0` and actually `RUN` `tools/cryptocheck -binary-only`; `ci.yml` actual `run` commands must include `mise run crypto-check` and `mise run build`; config commands must not reference the private build tag, private module placeholder/configured prefixes, forbidden module prefixes or `-tags` build flags (including `=`-joined forms such as `GOFLAGS=-tags=...`).
- **R5 Binary build info**: read `debug/buildinfo` (no external tool): main module path must match; dependencies and replaced modules must not match forbidden modules (case-escaping supported); build setting `CGO_ENABLED` must be `0`; no `-tags` setting is allowed (public binaries must not use build tags; containing `containix_private_crypto` fails directly).
- **R6 Binary strings/symbols**: raw-byte scan for forbidden module paths (raw and `!` escaped forms) and `internal/crypto/private`; when symbols are not stripped, run `go tool nm` and scan symbol names for forbidden modules/private paths. Symbol scanning is skipped without failure only for no-symbol-table output (`no symbol section`/`no symbols`, e.g., Linux ELF stripped with `-ldflags "-s -w"`); any other execution/parse error must report a `binary-symbol-check` failure, never silently skip.
- **R7 Directory scanning and local-dev exception**: by default scan `.go` files in every repository directory, skipping only fixed `.git/` and `node_modules/`; therefore `.go` files present in `crypto-gm/`, `dist/`, `bin/` and `.tmp/` are checked by default and forbidden imports committed there must fail. `-local-dev` skips the hardcoded top-level `crypto-gm/` only when Git confirms (inside a work tree) that no files under `crypto-gm/` are tracked (`git ls-files` empty) and `git check-ignore` confirms it is ignored; otherwise (non-Git directory, not ignored, force-tracked) it is scanned. Presence of `vendor/` itself fails.

### 7.3 Denylist and Fixed Names

- Private build tag: `containix_private_crypto`.
- Reserved private-module placeholder prefix (RFC 2606 `.invalid` unroutable identifier, not a real private repository path): `private.containix.invalid/containix-private`. Real private module/package prefixes must not be written into public repositories, docs or examples; private pipelines configure them repeatably via `-forbid-module` for both static and binary checks.
- Forbidden ShangMi/multi-algorithm Go library module prefixes (extensible; changes must update the English mirror, ADR/spec and tool tests):
  `github.com/tjfoc/gmsm`, `github.com/emmansun/gmsm`, `github.com/deatil/go-cryptobin`, `github.com/ZZMarquis/gm`, `github.com/need-being/gmcrypto`, `github.com/GmSSL/GmSSL-Go`, `github.com/xlcetc/cryptogm`, `github.com/rongzer/gm`, `github.com/weiji-bilibili/SMGo`.
- Forbidden standard-library/special imports: `C` (cgo), `plugin`, `unsafe`.
- Forbidden raw binary markers: the module prefixes above (raw and case-escaped forms), `internal/crypto/private`, configured extra private prefixes.
- Go standard library `crypto/*` and `golang.org/x/crypto/argon2` (#49 pins v0.62.0) are not forbidden; the private module placeholder/configured prefixes only prevent accidental references from the public repository.

### 7.4 Pass/Fail Semantics

- Exit codes: `0` pass, printing `cryptocheck: OK: N Go files[, M binaries]; no SM/private implementation found` in normal mode or `cryptocheck: OK: N binaries (binary-only); no SM/private implementation found` with `-binary-only`; `1` violations, printing `<path>[:line]: <rule>: <detail>` per item and `cryptocheck: FAILED: ...` to stderr; `2` usage/IO/binary-read failure (including `-binary-only` without `-binary`).
- Any rule hit fails; there is no "warn only" mode and no in-code ignore marker (e.g., `//cryptocheck:ignore`); exceptions may only be changed through ADR/spec and tool-list review; checks must not be disabled or exit codes masked in CI. The checker performs no network access and modifies nothing (read-only scan and read-only `go tool nm`).
- `mise run crypto-check` static failure blocks `mise run verify` and CI `go`; `mise run build` binary check failure blocks binary upload/image build; Dockerfile build-stage `-binary-only` failure blocks image build.

### 7.5 Anti-False-Positive, Exceptions and Residual Risks

- Decisions only use Go AST imports, module directives, build constraints, actual build-config command lines and binary build info/explicit markers; **no** broad substring scans for `sm`/`SM`/`gmsm`, so comments, strings, identifiers (e.g., `small`/`sms`) and docs/ADRs/specs mentioning ShangMi standards or forbidden libraries do not false-positive; `docs/` is not scanned as source/config; full-line/inline comments in build configs do not trigger rules and cannot satisfy required commands (covered by counterexample tests).
- `tools/cryptocheck`'s own source/tests contain forbidden path/placeholder strings as data (not imports) and do not trigger; test fixtures live in `t.TempDir()` outside the repository.
- Negative build-tag guards allow only the raw negation `!containix_private_crypto` and expressions evaluating false for all assignments of other tags while the private tag is true; positive, mixed, disjunctive or nested-negation expressions are rejected.
- Binary string scans use only explicit module paths/private package paths (including `!` case escaping); no matching on generic `SM` bytes, algorithm names or legitimate standard-library strings; `go tool nm` skips only no-symbol-table output and reports other failures as `binary-symbol-check`.
- `crypto-gm/` is scanned by default; only explicit `-local-dev` with Git-confirmed ignored+untracked state skips it, and this is not a public-source exemption. `dist/`, `bin/` and `.tmp/` `.go` files are scanned by default; presence of `vendor/` itself fails. Docs/specs mentioning forbidden library names are explanatory placeholders; new real dependencies/real private prefixes require ADR/private pipeline configuration and must not be silently allowlisted in the checker.
- **Residual risks and manual review boundary**: this checker does not analyze `.s` assembly, `.syso` object files, compiler directives/linker injection, or a fully local hand-written SM implementation that does not hit forbidden import/module/string/symbol markers; `unsafe` is explicitly rejected as a forbidden import by R2, but indirect `unsafe` use, assembly, or self-written crypto implementations still need manual review. Public repository changes touching crypto, assembly (`.s`/`.syso`), build scripts/tags, `unsafe` or crypto dependencies must be reviewed through CODEOWNERS/designated security reviewers; the checker gate does not replace manual review and cannot prove "absolutely no ShangMi code". (The current repository contains no `.s`/`.syso` files; adding them is not a normal feature change.)

### 7.6 Current Test Status and Downstream

- Implemented: `internal/crypto/spec_test.go` checks envelope/keyring JSON fields, constant limits, algorithm/purpose/state and error sentinels; #41 adds `provider_standard_test.go`/`envelope_test.go`/`keyring_test.go`/`mac_test.go`/`rotation_test.go` covering standard provider capabilities and failure semantics, v1 envelope canonical format/AAD/strict parsing/tampering/context/limits/expiry and retirement/random failure/concurrent round trips, strict keyring validation/pure state transitions/redacted output, `SignMAC`/`VerifyMAC` dual-read verification, and rotation engine DryRun/FailFast/resume/CAS retry/concurrency/fatal errors; `internal/store/rotator_test.go` covers all writable encrypted columns, read-only `stacks.git_auth`, NULL skipping, idempotency/DryRun/FailFast/concurrent rotators and backend CAS/read-only safeguards on SQLite temporary-file DBs plus `CONTAINIX_TEST_POSTGRES_DSN` PostgreSQL; `internal/app/crypto_test.go` covers startup construction/log redaction/invalid-keyring fail-closed; `tools/cryptocheck/main_test.go` covers clean fixture, real repository pass, forbidden imports (`unsafe`/`plugin`/`C`)/modules/replace, go.sum and go.mod uppercase escaping (`!z!z!marquis`) and overlong go.sum lines, positive/mixed/disjunctive/nested build-constraint counterexamples plus BOM/overlong-first-line/block-comment-containing-`package`/tag-inside-block-comment counterexamples, build-config rules (including `GOFLAGS=-tags=`, comment counterexamples, comments cannot satisfy required commands, Dockerfile `-binary-only` requirement), `go.work`/`vendor`, default scanning of `crypto-gm/`/`dist/`/`bin/`/`.tmp/`, `-local-dev` Git ignored/untracked/force-tracked conditions, configurable `-forbid-module` prefixes, build-info rules, real-built binary raw-string and symbol checks, no-symbol-table skip vs `go tool nm` execution error reporting, minimal warm Docker build-stage equivalent simulation (COPY files only + `-binary-only`) and real Dockerfile assertion; `mise run crypto-check` and `mise run build` binary checks are wired into verify/CI/Dockerfile; trailing `/` normalization of `-forbid-module` is covered by tests.
- Implemented (#49): `internal/crypto/password_argon2.go` standard provider `argon2id` implementation (`golang.org/x/crypto v0.62.0` `argon2/IDKey`, PHC format `$argon2id$v=19$m=65536,t=3,p=4$<salt_b64>$<hash_b64>`, 16-byte salt/32-byte output, strict parsing and parameter caps, low-parameter `needsRehash`, oversized-passwords and random failures fail closed), with tests in `password_argon2_test.go`.
- #51 integrates `user_totp.secret_encrypted` (v1 envelope for the 20-byte random secret, context `containix:v1:user_totp.secret_encrypted:<user_id>`, setup returns secret/URI/QR once, missing/unavailable keyring fails closed 503, random-source failure fails closed). Not implemented (downstream): #66/#132/#133 audit anchor and cursor business integration; #76/#77/#81 Agent credentials/enrollment secret; #107/#118/#125/#126/#136/#137 remaining secret-field service integration; #153 image finalization (retain binary check); #156 release SBOM/signing (public SBOM has no private modules); #157 license/desensitization; private provider overlay and private build pipeline; re-encryption operational entry point/scheduling (#155). Do not treat all business fields or the private build as accepted before these land.

## 8. Configuration, Operations and Backup Integration

- Config variable: `CONTAINIX_KEYRING_FILE` (explicit read-only file path, not a `_FILE`-derived variable; empty only allowed in single-process mode with no HA/multi-process signal). No key-material environment variables or command-line arguments are added; external key services such as KMS/Vault are out of scope for v0.1 and require a new ADR (respecting no-external-dependency and offline deployment). External key agents may mount the decrypted keyring file read-only at this path; the app only reads the file.
- Startup: validated per §3.3; failure binds no port and echoes no contents; no hot reload; config/keyring changes take effect through two-phase rolling restarts.
- Backup: the keyring must be separately encrypted and backed up offline, including all historical `key_id`s and material (including secondary keys and keys needed for audit anchor verification), never mixed with database/storage backups; back up the new keyring immediately after rotation; restore keyring before startup and verify decrypt/verify (Deployment Baseline §7.4).
- Keyring loss is unrecoverable: encrypted columns become undecryptable and historical audit anchors unverifiable; document this in runbooks/exercises. Production should monitor key expiry (`not_after`), rotation remaining counts and startup provider/algorithm logs.

## 9. Downstream Acceptance Mapping

| Owner | Minimum required assertions/location |
| --- | --- |
| #38 config and composition root | Read `CONTAINIX_KEYRING_FILE` (empty/missing/unreadable/invalid/oversized fail-closed); HA/multi-process require keyring+cursor primary; errors echo no material; no hot reload/two-phase restart semantics; startup provider validation; `mise run crypto-check` still passes. |
| #41 standard implementation and rotation | **Landed**: standard provider registration/capability table; envelope fields/strict parsing/AAD/context/limits/tampering/cross-row swap/algorithm and key mismatch/unknown version; random non-reused nonces; keyring strict parsing/duplicates/unique primary/retired material/algorithm validation/unsupported algorithm startup failure; dual-read single-write, CAS re-encryption/concurrency/resume/rollback/failure reports; errors contain no secrets; dual-dialect SQLite temp-file and PG tests; all `*_encrypted` list and plaintext-returned-once rules remain for downstream services (#51/#107/#118/#125/#126/#132/#136/#137). |
| #49/#51 auth and TOTP | Argon2id PHC parameters/rehash/dummy verification via `PasswordHasher` (#49 landed the `internal/crypto` implementation plus dummy/semaphore wiring in `internal/identity`); TOTP secret stored via envelope+context `user_totp.secret_encrypted:<user_id>`, returned once on setup (#51); RNG failure fail-closed. |
| #54/#57/#64 tokens/sessions/API keys | Token formats match `crypto/rand`/random capability; SHA-256 hash formats are not silently changed by the provider; generation failures do not downgrade. |
| #66/#132/#133 audit | Anchor `SignMAC("audit_anchor", ...)` includes key_id; primary signs/secondary verifies/unknown/retired fail; anchor rotation keeps old key_id verifiable; `prune` markers; historical anchors not re-signed; key material never in DB/logs. |
| #76/#77/#81 Agent credentials and enrollment | `environment_enrollment.secret_encrypted` envelope and rotation; node credentials hash-only; Agent `AGENT_CREDENTIAL_FILE` 0600 independent of server keyring; Agent binary no-SM check; enrollment secret rotation independent of keyring rotation. |
| #107/#118/#125/#126/#136/#137 secret fields | Each `*_encrypted` column uses canonical context, create/update writes primary, read decrypts, list/detail never returns plaintext; missing/corrupt key fails without leaks; legacy read-only `stacks.git_auth` rejects new writes. |
| #153/#156/#157 image and release | Public image startup provider check/no ShangMi; Dockerfile binary check retained; public SBOM has no private/SM deps; private build separate pipeline and SBOM; license/desensitization; `mise run verify`/release pass. |
| #37 implemented checks | `internal/crypto` contract constants/JSON/error tests; `tools/cryptocheck` rule and anti-false-positive tests; `mise run crypto-check` in verify/CI; `mise run build`/Dockerfile binary checks. |

## 10. Open Questions, Risks and Review Points

- **Status**: this document and ADR 0025 are drafts (pending review); do not mark them adopted before review. Implementation progress is tracked in §7.6; incomplete downstream items must not be claimed accepted.
- **To confirm in review**:
  1. Keyring field details: whether `created_at`/`not_after` should be required/optional, state names `primary/secondary/retired`, forbidding material on `retired`, key-material lengths and keyring file limits (256 KiB/64 entries); whether to add integrity checksum/signature to the keyring file.
  2. Whether the private provider must include standard algorithms for zero-downtime mixed rotation (this document requires historical algorithms until retirement); private algorithm IDs/modes (e.g., SM4-GCM vs SM4-CTR+SM3) are fixed by the private spec; the public side fixes only registration/self-describing envelope semantics.
  3. Final alignment of cursor signing with the ADR 0010 opaque cursor encoding (how the `cursor` purpose HMAC value attaches to the opaque cursor); whether HA must also require an envelope primary key (this document requires cursor, envelope missing fails writes closed).
  4. Re-encryption trigger and entry point (background task/operational subcommand/admin endpoint) and default batch/schedule (#155; #41 provides the library API/`Rotator` and store adapter, but no CLI/background/admin entry point yet); whether lazy re-encryption on read is allowed (currently only explicit rotation jobs; no writes on read path).
  5. Key rotation period and usage monitoring (application cannot count across replicas for NIST SP 800-57 / SP 800-38D 2^32; whether conservative period/`not_after` + ops monitoring is acceptable); future KMS/HSM integration needs a new ADR.
  6. Whether private profiles may register additional PHC password-hash algorithms and their parameter/compliance review; compatibility evaluation for private HMAC algs in audit anchors (ADR 0013 default remains HMAC-SHA256).
  7. Governance for denylist and `tools/cryptocheck` rule evolution (new libraries/build config shapes update spec/tool/tests in the same PR).
- **Known risks**: no hot reload means rotation requires two rolling restarts and coordination; a bad keyring can fail-closed at restart; loss of primary keys/keyring is unrecoverable; exact 2^32 encryption-count limits cannot be enforced across replicas (relies on conservative rotation and monitoring); legacy read-only `stacks.git_auth` ciphertext still requires `envelope` decryption and cannot be newly written; private build supply chain/licenses/SBOM are governed privately and public checks do not replace private acceptance; #41 landed the standard provider/envelope/keyring loading/re-encryption engine and tests (see §7.6), and #49 landed Argon2id password hashing; the private provider/private build pipeline, business field and audit anchor/cursor integration and the operational rotation entry point (#155) remain downstream. Residual risks of the no-SM checker (it does not analyze `.s`/`.syso`/compiler or linker injection/locally hand-written SM implementations; forbidden-import scanning cannot replace semantic code review) must be covered by CODEOWNERS/manual security review; public repositories use only the `.invalid` placeholder private prefix while real private prefixes are configured via `-forbid-module` in private pipelines. `-local-dev` skipping of `crypto-gm/` depends on Git-verifiable ignored and untracked state, and never skips non-Git/force-tracked/not-ignored environments.

## 11. Sources

The following official docs/standards were consulted/verified on 2026-12-25; version/source upgrades must be re-verified and recorded (see also [Tooling and Official Sources](../dev/tooling.md)):

- Go 1.27.5 build constraints and `internal` import rules: https://go.dev/cmd/go (Build constraints, Internal packages) · https://go.dev/doc/modules/layout · verified locally with `go help buildconstraint`/`go doc`.
- Go `plugin` package and limitations (CGO, platform, exact matching): https://pkg.go.dev/plugin (Warnings and `plugin_dlopen.go` `cgo` build constraint).
- Go standard-library crypto APIs (verified with local Go 1.27.5 `go doc`): https://pkg.go.dev/crypto/cipher#AEAD · https://pkg.go.dev/crypto/cipher#NewGCM · https://pkg.go.dev/crypto/aes#NewCipher · https://pkg.go.dev/crypto/rand · https://pkg.go.dev/crypto/hmac · https://pkg.go.dev/crypto/sha256 · https://pkg.go.dev/crypto/subtle · https://pkg.go.dev/crypto/hkdf.
- AES-GCM random-IV uniqueness and 2^32 invocation limit: NIST SP 800-38D https://csrc.nist.gov/pubs/sp/800/38/d/final · https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38D.pdf (§8).
- Key management and cryptoperiod/rotation: NIST SP 800-57 Part 1 Rev. 5 https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final · OWASP Key Management Cheat Sheet https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html · OWASP Cryptographic Storage Cheat Sheet https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html · OWASP Secrets Management Cheat Sheet https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html.
- Public ShangMi standard references (standard numbers/scope only; no algorithm implementations): GM/T 0002-2012 SM4 block cipher, GM/T 0003-2012 SM2 elliptic-curve public-key cryptography (Parts 1–5), GM/T 0004-2012 SM3 hash, GM/T 0009-2012 SM2 usage specification; corresponding national standards GB/T 32907-2016, GB/T 32918.1–5 (2016/2017), GB/T 32905-2016, GB/T 35276-2017; OSCCA announcements No. 23/24 and GM/Y 5001-2021 Cryptography Standard Usage Guide (https://www.oscca.gov.cn · http://www.gmbz.org.cn · https://niccs.org.cn/niccs/Notice/pc/content/content_1937429502295019520.html, checked 2026-12-25). SM2 signatures are also listed in ISO/IEC 14888-3:2018 and SM3 in ISO/IEC 10118-3:2018.
- Project decisions: [ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md), [ADR 0013](../adr/0013-audit-hash-chain.md), [ADR 0023](../adr/0023-deployment-config-observability-baseline.md), [ADR 0024](../adr/0024-operations-tooling-image-baseline.md), [Data Model](../data-model.md), [Security Baseline](./security-baseline.md), [Deployment, Observability and External Tooling Baseline](./deployment-observability-baseline.md), [Non-Functional Capability Decision Table](./non-functional-decisions.md).
