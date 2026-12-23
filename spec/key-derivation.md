# ShieldFive Crypto — Key Derivation

This document specifies how application-level keys (envelope keys, ML-KEM
keypairs, header MAC keys, chunk keys) are derived from the user's master
secret. It is normative for the v1 release.

## Master secret

The library does not generate or manage the master secret directly. The
host application is responsible for producing 32 bytes of high-entropy
secret material — typically by stretching a user passphrase through
Argon2id, by reading a hardware token, or by combining the two.

This document assumes the master secret has been derived. From there:

```
master_secret  ∈ bytes[32]
```

Everything below is a deterministic function of this secret.

## Derivation tree

All derivations are HKDF-SHA-256. The `info` string is a printable
domain separator. When the salt is omitted in the definitions below,
its canonical form is `zeros(32)` per RFC 5869's "absent salt"
convention (a string of `HashLen` zero octets, where `HashLen = 32` for
SHA-256). Implementations MUST use this form; under HMAC-SHA-256 a
zero-length salt yields the same HKDF-Extract output because HMAC
zero-pads short keys to its 64-byte block size, but the canonical form
is required so that cross-implementation test vectors pin a single
shape. Keys are 32 bytes unless otherwise stated. Test vectors for the
nonce-prefix absent-salt derivation are at `tests/vectors/vectors.json`
(group `09_nonce_prefix_absent_salt`).

```
master_secret
├── envelope_key            = HKDF(master, info="shieldfive/v1/envelope-key")
│
├── metadata_key            = HKDF(master, info="shieldfive/v1/metadata-key")
│   (used to encrypt filenames, folder names — outside this library's scope)
│
└── ml_kem_seed             = HKDF(master, info="shieldfive/v1/pq-hybrid/ml-kem-1024-seed", L=64)
    └── (ml_kem_pk, ml_kem_sk) = ML-KEM-1024.KeyGen(ml_kem_seed)
```

The 64-byte `ml_kem_seed` is split into `d = ml_kem_seed[0..32]` and
`z = ml_kem_seed[32..64]`, with `d` consumed as ML-KEM-1024.KeyGen's
random-coins input (FIPS 203 § Algorithm 16, parameter `d`) and `z`
stored as the implicit-rejection seed (FIPS 203 § Algorithm 17,
parameter `z`). Implementers using a library whose API exposes a
combined-seed form `KeyGen(seed)` (e.g., @noble/post-quantum) typically
follow this same convention, but MUST verify against the deterministic
test vectors below. Implementers using a library that exposes
`KeyGen(d, z)` separately MUST split the seed exactly as specified
here.

The function `deriveMlKemKeypair(masterSecret)` exported from
`@shieldfive/crypto/pq-hybrid-v1` performs the seed derivation and the
ML-KEM keygen step in one call.

## Why deterministic ML-KEM keys?

ML-KEM-1024 secret keys are 3168 bytes. Asking the user to back up an
extra 3168 bytes alongside their master secret would create a new failure
mode: losing the PQ key while still holding the master secret would mean
losing access to PQ-hybrid files.

Instead, we derive the PQ keypair from the master secret. The user backs
up only the master secret (or, more typically, only their passphrase plus
the Argon2id parameters). Everything else regenerates deterministically.

The cost of this choice: a future cryptanalytic break in HKDF-SHA-256's
seed expansion would propagate to the PQ keypair. We accept this because
HKDF-SHA-256 is conservative, and the alternative (separate PQ key
backup) has a worse failure mode (data loss).

## Per-file key derivation (recap from format-v1.md)

Once the envelope key is in hand, per-file keys are derived as:

```
content_key      = randomBytes(32)         (default path: fresh per file)
file_id          = randomBytes(16)         (default path: fresh per file)

header_mac_key   = HKDF(content_key, salt=file_id,
                        info="shieldfive/v1/header-mac")

chunk_key        = HKDF(content_key, salt=file_id,
                        info="shieldfive/v1/<suite>/chunk-key")

nonce_prefix     = HKDF(file_id,
                        info="shieldfive/v1/<suite>/nonce-prefix",
                        L = 4 (aes-gcm-v1), 8 (aes-gcm-v2), or 16 (xchacha))

iv / nonce_i     = nonce_prefix || counter
                   (counter = uint32_be(chunk_index) for aes-gcm-v2's
                    8-byte prefix; uint64_be(chunk_index) otherwise)
```

Both `content_key` and `file_id` are generated fresh per file on the normal
path. The high-level and streaming encrypt APIs also accept them as explicit
overrides; when both are supplied the library cannot detect reuse, so
uniqueness of the `(content_key, file_id)` pair across distinct plaintexts
becomes the caller's responsibility. Reusing a pair reuses the AEAD key and
nonce and is catastrophic (see `threat-model.md`, known limitations).

For the PQ-hybrid suite, `content_key` is replaced by the combined key
`K = HKDF(classical_share || pq_share, salt=file_id,
info="shieldfive/v1/pq-hybrid/combine", L=32)`. The chunk-key and
nonce-prefix derivations are then identical to the XChaCha suite's,
with `K` in the role of `content_key` and the same info strings
(`shieldfive/v1/xchacha/chunk-key` and
`shieldfive/v1/xchacha/nonce-prefix`). Reuse of those info strings
across the two suites is safe because the IKM space is partitioned:
XChaCha uses a fresh random `content_key` per file, PQ-hybrid uses the
file-bound HKDF output `K`. Both are 32 bytes of uniformly random or
pseudorandom material per file; cross-suite output collision
probability is `2^-256`.

> **Planned hardening — suite-id binding (audit M5, future suite version).**
> The reuse above is safe but implicit: it relies on the `content_key` /`K`
> input spaces being disjoint rather than binding the suite id directly into
> the derivation. This is **not exploitable** in the current format — the
> header MAC authenticates the suite byte, so a `0x02` and a `0x03` file are
> never interchangeable. The `0x03` derivation is therefore left
> **unchanged**: production `cipher_version-3` files already depend on it,
> and changing the labels would make them undecryptable. A future suite
> version (a new suite id, not `0x03`) will fold the suite id into the
> chunk-key / nonce-prefix IKM and use dedicated `pq-hybrid` labels; this
> section will be updated when that suite is defined.

## Forbidden cross-context usage

These domain strings are consumed by the crypto layer. The host
application MUST NOT reuse any of them for unrelated purposes:

```
shieldfive/v7/vault-name
shieldfive/v1/header-mac
shieldfive/v1/aes-gcm/chunk-key
shieldfive/v1/aes-gcm/nonce-prefix
shieldfive/v1/aes-gcm-v2/nonce-prefix
shieldfive/v1/xchacha/chunk-key
shieldfive/v1/xchacha/nonce-prefix
shieldfive/v1/pq-hybrid/combine
shieldfive/v1/pq-hybrid/ml-kem-1024-seed
shieldfive/v1/share-transport
shieldfive/v1/inbound/x25519-static-seed
shieldfive/v1/inbound/envelope-key
shieldfive/v1/inbound/ed25519-signing-seed
shieldfive/v1/argon2id/salt-compression
shieldfive/v1/agent-grant/wrap
shieldfive/v1/agent-grant/secret
shieldfive/v1/folder-key-wrap/iv
```

The three `shieldfive/v1/inbound/*` labels drive the zero-knowledge
inbound-intake path (`src/identity/inbound.ts`). Two are derived directly
from the account master secret — `ed25519-signing-seed` yields the firm's
inbound signing seed and `x25519-static-seed` its static X25519 secret —
so a host that reuses either label against the master secret would
recompute identity-grade key material. They are forbidden for the same
reason as every other entry.

### Reserved for future use

These strings are reserved by this specification but are NOT yet
consumed by the reference implementation. They MUST NOT be reused by
host applications for unrelated purposes, since a future minor
revision of this spec may begin consuming them:

```
shieldfive/v1/envelope-key
shieldfive/v1/metadata-key
```

Interpretation note: the "Forbidden cross-context usage" list above is
kept in one-to-one correspondence with the consumed entries of
`HKDF_INFO` in `src/internal/types.ts` — every string the library derives
with today appears there (this is asserted by a unit test so the two
cannot drift). The two entries in this "Reserved for future use" block
are spec-only reservations that `HKDF_INFO` does NOT yet contain, kept
separate so the cross-check stays exact with no phantom entries in either
direction.

If the host application needs a new derived key, it MUST use a fresh
domain string of the form `<application>/<version>/<purpose>` to ensure
domain separation from this library's keys.

## Test vectors

Deterministic test vectors for each derivation step live in
`tests/vectors/key-derivation.json`. They are used by
`tests/integration/key-derivation.test.ts` to ensure cross-implementation
consistency.

A reference vector:

```
master_secret   = 0000…0000 (32 bytes of zero)
envelope_key    = (computed) — see tests/vectors/key-derivation.json
ml_kem_seed     = (computed)
ml_kem_pk[0..7] = (computed first 8 bytes)
```

These vectors are committed to the repository so that any reimplementation
of the v1 spec can self-check.
