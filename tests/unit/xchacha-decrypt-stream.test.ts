import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  decryptBlob,
  decryptToStream,
  encryptBytes,
} from '../../src/suites/xchacha-v1/api.js'

import { parseHeader, HeaderError } from '../../src/format/header.js'
import { SUITE } from '../../src/internal/types.js'
import { encryptBytes as encryptAes } from '../../src/suites/aes-gcm-v1/api.js'
import { buildSignatureBlock, deriveEd25519PublicKey, SenderSigTranscript, signSenderTranscript } from '../../src/identity/sign.js'
import type { DecryptOptions } from '../../src/suites/xchacha-v1/api.js'
import type { VerifiedSignature } from '../../src/format/signature-tail.js'

const CHUNK = 64 * 1024
const bytes = (n: number) => Uint8Array.from({ length: n }, (_, i) => (i * 31) % 251)

async function drain(stream: ReadableStream<Uint8Array>) {
  const parts: Uint8Array[] = []
  const reader = stream.getReader()
  try {
    for (;;) {
      const next = await reader.read()
      if (next.done) return { parts, error: null }
      parts.push(next.value)
    }
  } catch (error) {
    return { parts, error: error as Error }
  }
}
const join = (parts: Uint8Array[]) => new Uint8Array(Buffer.concat(parts))

describe('xchachaV1.decryptToStream', () => {
  for (const size of [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 5]) {
    it(`gives the same bytes as decryptBlob (${size})`, async () => {
      const plain = bytes(size)
      const { blob, contentKey } = await encryptBytes(plain, { chunkSize: CHUNK })
      const { parts, error } = await drain(decryptToStream({ blob, contentKey }))
      assert.equal(error, null)
      assert.deepEqual(join(parts), plain)
      assert.equal(parts.length, Math.ceil(size / CHUNK))
      const whole = await decryptBlob({ blob, contentKey })
      assert.deepEqual(new Uint8Array(await whole.arrayBuffer()), plain)
    })
  }

  it('reads one chunk at a time and nothing before the first read', async () => {
    const { blob, contentKey } = await encryptBytes(bytes(4 * CHUNK), { chunkSize: CHUNK })
    const progress: number[] = []
    const reader = decryptToStream({
      blob,
      contentKey,
      onProgress: (p) => progress.push(p),
    }).getReader()
    await new Promise((resolve) => setTimeout(resolve, 20))
    assert.deepEqual(progress, [])
    await reader.read()
    await new Promise((resolve) => setTimeout(resolve, 20))
    assert.deepEqual(progress, [0.25])
    await reader.cancel()
    await new Promise((resolve) => setTimeout(resolve, 20))
    assert.deepEqual(progress, [0.25])
  })

  it('never delivers a changed chunk and errors instead of closing', async () => {
    const plain = bytes(3 * CHUNK)
    const { blob, contentKey } = await encryptBytes(plain, { chunkSize: CHUNK })
    const raw = new Uint8Array(await blob.arrayBuffer())
    const at = raw.length - CHUNK - 40 // inside the second chunk
    raw[at] = raw[at]! ^ 1
    const { parts, error } = await drain(
      decryptToStream({ blob: new Blob([raw]), contentKey }),
    )
    assert.ok(error)
    assert.deepEqual(join(parts), plain.slice(0, CHUNK))
  })

  it('errors on a file cut at a chunk border, in a chunk, and on extra bytes', async () => {
    const { blob, contentKey } = await encryptBytes(bytes(3 * CHUNK), { chunkSize: CHUNK })
    const frame = 4 + CHUNK + 16
    for (const end of [blob.size - frame, blob.size - 1]) {
      const { error } = await drain(
        decryptToStream({ blob: blob.slice(0, end), contentKey }),
      )
      assert.ok(error, `cut at ${end}`)
    }
    const { error } = await drain(
      decryptToStream({ blob: new Blob([blob, new Uint8Array(3)]), contentKey }),
    )
    assert.ok(error)
  })

  it('errors before any plaintext with the wrong key', async () => {
    const { blob } = await encryptBytes(bytes(CHUNK), { chunkSize: CHUNK })
    const { parts, error } = await drain(
      decryptToStream({ blob, contentKey: new Uint8Array(32) }),
    )
    assert.ok(error)
    assert.equal(parts.length, 0)
  })
})

// Compare public error contracts, and ensure the stream stays errored on every read.
async function rejectsAlike(options: DecryptOptions, code?: string) {
  let failure: Error | undefined
  await assert.rejects(decryptBlob(options), (error: Error) => {
    failure = error
    if (code) assert.equal((error as HeaderError).code, code)
    return true
  })
  const reader = decryptToStream(options).getReader()
  let streamError: unknown
  try {
    for (;;) {
      const next = await reader.read()
      assert.equal(next.done, false, 'must reject rather than close')
    }
  } catch (error) {
    streamError = error
  }
  assert.ok(streamError instanceof Error)
  assert.equal(streamError.constructor, failure!.constructor)
  assert.equal(streamError.message, failure!.message)
  assert.equal((streamError as HeaderError).code, (failure as HeaderError).code)
  for (let i = 0; i < 3; i += 1) {
    await assert.rejects(reader.read(), (error) => error === streamError)
  }
}

describe('shared decryption regressions', () => {
  for (const count of [0, 1, 4]) {
    it(`preserves legacy progress and callback order for ${count} chunks`, async () => {
      const encrypted = await encryptBytes(bytes(count * CHUNK), { chunkSize: CHUNK })
      const histories: Array<Array<number | null>> = []
      for (const stream of [false, true]) {
        const events: Array<number | null> = []
        const options = { ...encrypted, onProgress: (p: number) => events.push(p),
          onSignature: (signature: VerifiedSignature | null) => {
            assert.equal(signature, null)
            events.push(null)
          } }
        if (stream) assert.equal((await drain(decryptToStream(options))).error, null)
        else await decryptBlob(options)
        histories.push(events)
      }
      const expected = count === 0 ? [null, 1] :
        [...Array.from({ length: count }, (_, i) => (i + 1) / count), null]
      assert.deepEqual(histories, [expected, expected])
    })
  }

  it('surfaces identical signed metadata exactly once, with and without verification', async () => {
    const encrypted = await encryptBytes(bytes(4 * CHUNK), { chunkSize: CHUNK })
    const raw = new Uint8Array(await encrypted.blob.arrayBuffer())
    const header = parseHeader(raw)
    const transcript = new SenderSigTranscript()
    transcript.absorbHeader(header.unauthenticatedBytes, header.totalChunks)
    let cursor = header.headerLength
    for (let i = 0; i < header.totalChunks; i += 1) {
      const length = new DataView(raw.buffer).getUint32(cursor)
      cursor += 4
      transcript.absorbChunk(i, raw.subarray(cursor, cursor + length))
      cursor += length
    }
    const secret = bytes(32)
    const publicKey = deriveEd25519PublicKey(secret)
    const signature = signSenderTranscript({ ed25519SecretKey: secret, transcriptDigest: transcript.digest() })
    const block = { algorithm: 1, publicKey, signature }
    const blob = new Blob([encrypted.blob, Buffer.from(buildSignatureBlock(block))])
    const wrongKey = deriveEd25519PublicKey(new Uint8Array(32).fill(7))
    for (const expectedSignerPublicKey of [undefined, publicKey, wrongKey]) {
      const results: Array<Array<VerifiedSignature | null>> = []
      for (const stream of [false, true]) {
        const calls: Array<VerifiedSignature | null> = []
        const options = { blob, contentKey: encrypted.contentKey, expectedSignerPublicKey,
          signatureRequired: expectedSignerPublicKey === publicKey,
          onSignature: (value: VerifiedSignature | null) => calls.push(value) }
        const plain = stream ? join((await drain(decryptToStream(options))).parts) :
          new Uint8Array(await (await decryptBlob(options)).arrayBuffer())
        assert.deepEqual(plain, bytes(4 * CHUNK))
        results.push(calls)
      }
      const verified = expectedSignerPublicKey === undefined ? null : expectedSignerPublicKey === publicKey
      assert.deepEqual(results, [[{ ...block, verified }], [{ ...block, verified }]])
    }
    for (const [file, key, code] of [
      [encrypted.blob, publicKey, 'signature_required_missing'],
      [blob, wrongKey, 'signature_required_invalid'],
    ] as const) {
      await rejectsAlike({ blob: file, contentKey: encrypted.contentKey,
        expectedSignerPublicKey: key, signatureRequired: true,
        onSignature: () => assert.fail('failed signatures must not call onSignature') }, code)
    }
  })

  it('preserves suite policy errors before checking the header MAC', async () => {
    const encrypted = await encryptBytes(bytes(1), { chunkSize: CHUNK })
    await rejectsAlike({ ...encrypted, allowedSuites: [] }, 'suite_not_allowed')
    const other = await encryptAes(bytes(1), { chunkSize: CHUNK })
    await rejectsAlike({ ...other, allowedSuites: [SUITE.XCHACHA20_POLY1305_V1] }, 'suite_not_allowed')
    await rejectsAlike({ ...other, allowedSuites: [other.suite] },
      `decryptBlob: this entry point only supports xchacha20-poly1305-v1; got suite 0x${other.suite.toString(16)}`)
  })

  for (const [name, order] of [
    ['reordered', [1, 0, 2, 3]],
    ['omitted', [0, 2, 3]],
    ['repeated', [0, 1, 1, 2, 3]],
  ] as const) {
    it(`rejects ${name} chunk frames and remains errored`, async () => {
      const encrypted = await encryptBytes(bytes(4 * CHUNK), { chunkSize: CHUNK })
      const raw = new Uint8Array(await encrypted.blob.arrayBuffer())
      const { headerLength } = parseHeader(raw)
      const frame = 4 + CHUNK + 16
      const blob = new Blob([encrypted.blob.slice(0, headerLength),
        ...order.map((i) => encrypted.blob.slice(headerLength + i * frame, headerLength + (i + 1) * frame))])
      await rejectsAlike({ blob, contentKey: encrypted.contentKey })
    })
  }

  it('keeps its own copy of the options and the key', async () => {
    const plain = bytes(2 * CHUNK)
    const { blob, contentKey } = await encryptBytes(plain, { chunkSize: CHUNK })
    const normal = decryptToStream({ blob, contentKey })
    contentKey.fill(0)
    const read = await drain(normal)
    assert.equal(read.error, null)
    assert.deepEqual(join(read.parts), plain)

    const unsigned = await encryptBytes(plain, { chunkSize: CHUNK })
    const options: Parameters<typeof decryptToStream>[0] = {
      blob: unsigned.blob,
      contentKey: unsigned.contentKey,
      expectedSignerPublicKey: new Uint8Array(32).fill(1),
      signatureRequired: true,
    }
    const strict = decryptToStream(options)
    options.signatureRequired = false
    delete options.expectedSignerPublicKey
    assert.ok((await drain(strict)).error)
  })
})
