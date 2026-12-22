/**
 * Public type definitions for the shieldfive-crypto library.
 */

export type Crypto = {
  subtle: SubtleCrypto
  getRandomValues<T extends ArrayBufferView>(array: T): T
}

export type SubtleCrypto = globalThis.SubtleCrypto

/**
 * Suite identifiers as written to the on-disk format byte.
 * See `spec/format-v1.md` for the canonical assignment.
 */
export const SUITE = {
  AES_256_GCM_V1: 0x01,
  XCHACHA20_POLY1305_V1: 0x02,
  PQ_HYBRID_XCHACHA_MLKEM1024_V1: 0x03,
  AES_256_GCM_V2: 0x04,
} as const

export type SuiteId = (typeof SUITE)[keyof typeof SUITE]

export type SuiteName =
  | 'aes-256-gcm-v1'
  | 'xchacha20-poly1305-v1'
  | 'pq-hybrid-xchacha-mlkem1024-v1'
  | 'aes-256-gcm-v2'

export const SUITE_NAMES: Record<SuiteId, SuiteName> = {
  [SUITE.AES_256_GCM_V1]: 'aes-256-gcm-v1',
  [SUITE.XCHACHA20_POLY1305_V1]: 'xchacha20-poly1305-v1',
  [SUITE.PQ_HYBRID_XCHACHA_MLKEM1024_V1]: 'pq-hybrid-xchacha-mlkem1024-v1',
  [SUITE.AES_256_GCM_V2]: 'aes-256-gcm-v2',
}

/**
 * Magic bytes prefixing every v1-format file: "SF5" + major(1) + minor(0).
 * Treat as immutable; do not mutate.
 */
export const FORMAT_MAGIC: Uint8Array = new Uint8Array([
  0x53, 0x46, 0x35, 0x01, 0x00,
])

export const FORMAT_MAGIC_LENGTH = 5

/** Header field sizes — see spec/format-v1.md */
export const HEADER_SIZES = Object.freeze({
  MAGIC: 5,
  SUITE: 1,
  FLAGS: 1,
  FILE_ID: 16,
  CHUNK_SIZE: 4,
  TOTAL_CHUNKS: 8,
  PLAINTEXT_SIZE: 8,
  SUITE_PAYLOAD_LEN: 2,
  HEADER_MAC: 32,
})

/** Fixed bytes preceding the variable-length suite_payload */
export const HEADER_FIXED_PREFIX_LENGTH =
  HEADER_SIZES.MAGIC +
  HEADER_SIZES.SUITE +
  HEADER_SIZES.FLAGS +
  HEADER_SIZES.FILE_ID +
  HEADER_SIZES.CHUNK_SIZE +
  HEADER_SIZES.TOTAL_CHUNKS +
  HEADER_SIZES.PLAINTEXT_SIZE +
  HEADER_SIZES.SUITE_PAYLOAD_LEN

/** Default plaintext bytes per chunk for new uploads (4 MiB) */
export const DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024

/** Maximum permitted chunk_size in the format (uint32 max) */
export const MAX_CHUNK_SIZE = 0xffff_ffff

/** Maximum permitted total_chunks (sane upper bound, well below uint64 max) */
export const MAX_TOTAL_CHUNKS = 1_000_000_000

/** Domain separators for HKDF — never reuse a string here in another context */
export const HKDF_INFO = Object.freeze({
  VAULT_NAME_V7: 'shieldfive/v7/vault-name',
  HEADER_MAC: 'shieldfive/v1/header-mac',
  AES_GCM_CHUNK_KEY: 'shieldfive/v1/aes-gcm/chunk-key',
  AES_GCM_NONCE_PREFIX: 'shieldfive/v1/aes-gcm/nonce-prefix',
  AES_GCM_V2_NONCE_PREFIX: 'shieldfive/v1/aes-gcm-v2/nonce-prefix',
  XCHACHA_CHUNK_KEY: 'shieldfive/v1/xchacha/chunk-key',
  XCHACHA_NONCE_PREFIX: 'shieldfive/v1/xchacha/nonce-prefix',
  PQ_HYBRID_COMBINE: 'shieldfive/v1/pq-hybrid/combine',
  ML_KEM_1024_SEED: 'shieldfive/v1/pq-hybrid/ml-kem-1024-seed',
  // Re-encrypting a file's combined key to a share recipient wraps it under a
  // transport key derived with THIS label, distinct from the file-combiner
  // label above, so a share transport key is never equal to a file's
  // combined key for the same (recipient, envelope, file_id).
  SHARE_TRANSPORT: 'shieldfive/v1/share-transport',
  // Zero-knowledge inbound intake. An account-less sender derives the classical
  // envelope key (the 32-byte input suite 0x03 already expects) from an
  // ephemeral↔static X25519 ECDH against the recipient's published static key,
  // so the classical share stays confidential under X25519 while the PQ share
  // stays confidential under ML-KEM — a genuine break-both hybrid with no change
  // to the frozen suite. These two labels are dedicated to that path and reused
  // nowhere else.
  INBOUND_X25519_STATIC_SEED: 'shieldfive/v1/inbound/x25519-static-seed',
  INBOUND_ENVELOPE: 'shieldfive/v1/inbound/envelope-key',
  // Ed25519 identity signing key for inbound intake. The firm signs its
  // published (ml_kem || x25519) bundle so a guest can detect a key swap.
  INBOUND_SIGNING_SEED: 'shieldfive/v1/inbound/ed25519-signing-seed',
  ARGON2ID_SALT_COMPRESSION: 'shieldfive/v1/argon2id/salt-compression',
  // Agent grants (src/vault): the grant secret, generated in the owner's client
  // and never sent to the server, is expanded into the key that wraps the
  // grant's scope-root folder keys. Salt = the grant id.
  AGENT_GRANT_WRAP: 'shieldfive/v1/agent-grant/wrap',
  // The owner's copy of a grant secret is wrapped under a key derived from the
  // vault root key with this label, authenticated against the grant's scope,
  // so no other key wrapped under RK can stand in for it and a server that
  // edits the grant's scope makes the secret stop opening.
  AGENT_GRANT_SECRET: 'shieldfive/v1/agent-grant/secret',
  // Folder key wraps (src/vault): the parent key is expanded into the MAC key
  // that computes the wrap's IV from the folder id and the folder key.
  FOLDER_KEY_WRAP_IV: 'shieldfive/v1/folder-key-wrap/iv',
})

/** AAD domain string mixed into every chunk's authenticator */
export const CHUNK_AAD_DOMAIN = 'shieldfive/v1/chunk'
export const CHUNK_AAD_LENGTH = CHUNK_AAD_DOMAIN.length + 8 + 8 + 1

/**
 * Header values reflecting how a particular file was encrypted.
 * Returned by header parsers; consumed by chunk encrypt/decrypt loops.
 */
export interface ParsedHeader {
  suite: SuiteId
  flags: number
  fileId: Uint8Array
  chunkSize: number
  totalChunks: number
  plaintextSize: number
  suitePayload: Uint8Array
  /** Bytes consumed from the input — chunks start at this offset */
  headerLength: number
}

/**
 * Result of encrypting a file. The blob is the on-disk form (header +
 * concatenated chunks). Application metadata (file id, suite, chunk size)
 * is also returned so callers can stash it in their own database if they
 * want to look files up by id.
 */
export interface EncryptedFile {
  blob: Blob
  suite: SuiteId
  fileId: Uint8Array
  chunkSize: number
  totalChunks: number
  plaintextSize: number
}

/**
 * Progress callback shape, called after each chunk is processed. Progress
 * is reported as a float in [0, 1] inclusive. The final call is always
 * exactly 1.0.
 */
export type ProgressCallback = (progress: number) => void
