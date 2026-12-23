# Vault key chain, name envelopes and agent grants

Implemented in `src/vault/index.ts` (`@shieldfive/crypto/vault`). The first
two formats already exist in the ShieldFive web app's database. This file
specifies them so that any client can interoperate. The third, agent grants,
is new.

## 1. Key chain

Each folder has a 32-byte folder key (FK). A top-level folder's FK is
wrapped under the vault root key (RK). Every other FK is wrapped under its
parent's FK. A file's content key is wrapped under the key of the folder that
contains it, or under RK for a file at the vault root.

```
wrapped = AES-256-GCM(key = parent key, iv = 12 random bytes, aad = none, pt = child key)
stored  = base64(ciphertext || 16-byte tag), base64(iv)
```

Columns: `folders.fk_wrapped/fk_iv`, `files.csk_wrapped/csk_iv`,
`files.pqk_fk_wrapped/pqk_fk_iv`.

For suite 0x03 (PQ-hybrid) files, `csk_wrapped` holds only the classical
envelope key. The key that decrypts the file is the combined key, which also
needs the owner's ML-KEM secret key. `pqk_fk_wrapped` is the combined key
wrapped under the parent FK. The owner's client writes it only when a share
or grant needs it.

### 1.1 Folder key wraps bound to their folder

A folder key wrap can carry its folder's id in the IV. The columns, sizes and
cipher do not change, so a reader that knows only section 1 opens it.

```
k      = HKDF-SHA-256(parent key, salt = none, info = "shieldfive/v1/folder-key-wrap/iv", 32 bytes)
marker = HMAC-SHA-256(k, 0x01 || FK)[0..4]
tag    = HMAC-SHA-256(k, 0x02 || UTF-8 of lowercase folder UUID || FK)[0..8]
iv     = marker || tag
```

After opening the wrap, a reader recomputes both parts:

| marker | tag | meaning |
|---|---|---|
| equal | equal | `bound`: made for this folder |
| equal | different | `misplaced`: made for another folder |
| different | any | `unbound`: a random-IV wrap, which says nothing either way |

A client must not encrypt under a `misplaced` key, share it or re-wrap it. It
should still use it to read, so that existing files stay reachable. A random
IV has a matching marker with probability 2^-32.

The IV depends on everything encrypted, so it can repeat under one parent key
for a different FK only by a 96-bit collision, the same bound as random IVs.
Wrapping the same FK for the same folder and parent gives the same bytes.

Existing wraps should not be re-wrapped in the background: desktop backups
compare the stored `fk_wrapped` and `fk_iv` of their folders exactly. Bind a
folder's wrap when it is created or moved.

## 2. Name envelopes

```json
{"v": 4 | 6, "ct": b64, "iv": b64(12), "tag": b64(16), "salt": b64(16), "kdf": "interactive" | "moderate"}
```

```
name key = Argon2id13(password = UTF-8 of base64(parent key), salt,
                      interactive: ops=2 mem=64 MiB | moderate: ops=3 mem=256 MiB, 32 bytes)
v4: AES-256-GCM(name key, iv, aad = none,               pt = UTF-8 name)
v6: AES-256-GCM(name key, iv, aad = UTF-8 of row UUID,  pt = UTF-8 name)
```

If `kdf` is missing, a reader tries interactive first and then moderate.
The stored `kdf` is server-writable data, so it may only narrow that search:
`"interactive"` means interactive alone, and any other value is read as
interactive then moderate. It never makes a reader start at the higher cost.
A field that is not valid base64, or an `iv`/`tag`/`salt` of the wrong length,
is `unsupported_envelope`.
Legacy writers emit v6 with `kdf: "interactive"`. The password already
carries 256 bits of entropy, so the cost level only exists for compatibility.

v3 (fragment-keyed) and the server-keyed `v2|…` shape are outside this
module.

### v7 name envelopes

Use the same JSON fields with `v: 7` and omit `kdf`. Generate a fresh
16-byte random salt and a fresh 12-byte random IV on every seal. The caller
supplies the canonical lowercase database row UUID, including its hyphens.

```
context = UTF-8("shieldfive/v7/vault-name:" || row UUID)
name key = HKDF-SHA-256(raw 32-byte parent key, salt, info = context, L = 32)
AAD = context || raw 16-byte salt
ct, tag = AES-256-GCM(name key, iv, AAD, UTF-8 name)
```

Folder and vault keys already have cryptographic entropy. Password
stretching cannot add useful protection here. HKDF separates this use
from other derivations and separates names by salt and row, even if a salt
repeats across rows. The caller's UUID and v7 domain in AAD prevent moving
or relabelling an envelope, including when a reader opens it with a
directly granted key. The salt in AAD authenticates it in that direct-key
path. A name key does not derive its parent key or other name keys.

Dispatch on the exact envelope version. Failed authentication of v7 is
terminal and never falls back to Argon2id. Readers continue to support v4
and v6. Whole-envelope rollback to a previously authentic envelope for the
same row remains possible without trusted freshness state.

A client can upgrade v6 only after authenticating the old envelope under
its row UUID. Persist with a compare-and-swap on the exact prior envelope.
An existing single-name grant holds the old envelope's key. Before dropping
the old envelope, atomically replace all its active name wraps, or preserve
access to the old envelope for those grants until they gain the new key.
Legacy v4 authenticates only the ciphertext under the parent key. It
requires independent binding evidence before it can enter this migration.
Keep fast writes gated until every affected reader understands v7 or the
server can serve a compatible representation.

#### Interoperability vectors

Parent key hex `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`.
Salt hex `00112233445566778899aabbccddeeff`, IV hex
`fedcba987654321001234567`, plaintext UTF-8 hex `636166c3a92e747874`.

| Row UUID | Name key hex | Ciphertext base64 | Tag base64 |
|---|---|---|---|
| `00000000-0000-4000-8000-000000000001` | `7fa63dc745299994a184603018899533d6776783b31212d36612de5f5cd945fb` | `BMPERj4plami` | `MOHe6zRJPoC9P0GDcKbS7Q==` |
| `00000000-0000-4000-8000-000000000002` | `5ffb18b1dae5969839ecdc24f3b5c7d9a103fcf9a33dcd7829182916b62c3d3e` | `4GNJZQk31iS5` | `L1/fkLx83UrKPJ2v7yuj5g==` |

## 3. Agent grants

A grant lets a local agent open a subtree of the vault without the root key.

```
connection string = "sf-grant-v1:" grant_id "." b64url(token) "." b64url(secret) "." hex(sha256(ml_kem_pk))
token   = 32 random bytes. It is the bearer credential, and the server stores hex(sha256(token)).
secret  = 32 random bytes. It never leaves a client.
GK      = HKDF-SHA-256(ikm = secret, salt = UTF-8(grant_id), info = "shieldfive/v1/agent-grant/wrap", L = 32)
wrap    = AES-256-GCM(GK, iv = 12 random bytes,
                      aad = UTF-8("sf-grant-v1|" grant_id "|" kind "|" object_id), pt = key)
kind    = "folder"  a folder key
        | "file"    the key csk_wrapped holds (the classical envelope key for suite 0x03)
        | "file_pq" the combined content key of a suite-0x03 file
        | "name"    the derived key of ONE name envelope
```

`file`, `file_pq` and `name` are issued only for objects whose parent key
the grant does not hold: the scope roots' own names, and files at the vault
root when the grant covers the whole vault. A `name` wrap opens one envelope.
It is useless for writing a new name under the same parent.

Issue `name` wraps only for v7 envelopes. A v4 or v6 name key is derived from
the parent key and salt alone, so its holder can seal a v4/v6 envelope for
any other row under the same parent that a parent-key reader accepts. Migrate
a legacy name to v7 before wrapping it. Existing v6 name wraps keep that
exposure until their envelopes are migrated and the wraps replaced.

The AAD stops a server from presenting one object's wrap as another's. The
public-key fingerprint lets a grant that writes files detect a substituted
ML-KEM public key.

The owner keeps a copy of the secret so their browser can extend the grant
later (new top-level folders, renamed roots, post-quantum aux wraps):

```
scope   = "sf-grant-scope-v1|" grant_id "|all=" 0|1 "|media=" 0|1 "|roots=" sorted,unique ids
          "|trash=" id or "-" "|excluded=" sorted,unique ids
          "|excludedKeys=" sorted,unique hex(sha256(key)) of the excluded folders' keys
SK      = HKDF-SHA-256(ikm = RK, salt = UTF-8(grant_id), info = "shieldfive/v1/agent-grant/secret", L = 32)
owner   = AES-256-GCM(SK, iv = 12 random bytes, aad = UTF-8(scope), pt = secret)
```

The scope is authenticated rather than trusted. A server that edits a grant's
scope makes the owner's copy stop opening, so the owner's browser never
extends a grant beyond what the owner chose. The separate label means no
other key wrapped under RK can stand in for the secret.

Security properties and limits:

- Leaking the secret without the token gives nothing. The server returns no
  wraps without the token.
- Leaking both gives the grant's subtree only. It never gives RK, the master
  secret or the ML-KEM secret key.
- Revocation is enforced by the server. It does not re-key, so wraps and
  ciphertext fetched before revocation stay decryptable by whoever holds
  the secret.

Vectors: `tests/vectors/vault-vectors.json`.
