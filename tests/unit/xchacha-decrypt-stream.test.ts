import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  decryptBlob,
  decryptToStream,
  encryptBytes,
} from '../../src/suites/xchacha-v1/api.js'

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
