import { strict as assert } from 'node:assert'
import test from 'node:test'

import {
  buildAuthenticatedHeader,
  HeaderError,
  parseHeader,
  verifyHeaderMac,
} from '../../src/format/header.js'
import { SUITE } from '../../src/internal/types.js'

// Fixed all-zero combined key, file ID and suite payload. These are header
// vectors only. The zero payload is a placeholder for the real KEM payload.
const vectors = [
  [1 << 20, 'cd319c61db0794013dde08051271b0a371feed07c8b0624b6645e3d3d698660e'],
  [5 << 20, '31cf405fdc6e9883a45336f2b5ebe43e2b438b3c1d1101fd5f6cf98dc04068f9'],
] as const

for (const [chunkSize, mac] of vectors) {
  test(`suite 0x03 authenticates the ${chunkSize}-byte chunk size`, async () => {
    const key = new Uint8Array(32)
    const header = await buildAuthenticatedHeader({
      suite: SUITE.PQ_HYBRID_XCHACHA_MLKEM1024_V1,
      fileId: new Uint8Array(16),
      chunkSize,
      totalChunks: 2,
      plaintextSize: chunkSize + 1,
      suitePayload: new Uint8Array(1664),
    }, key)
    const parsed = parseHeader(header)
    assert.equal(parsed.chunkSize, chunkSize)
    assert.equal(parsed.totalChunks, 2)
    assert.equal(parsed.plaintextSize, chunkSize + 1)
    assert.equal(Buffer.from(parsed.mac).toString('hex'), mac)
    await verifyHeaderMac(parsed, key)

    // Exercise every bit in chunk_size. Mutations either violate the
    // dimension checks or produce a different authenticated header.
    for (let bit = 0; bit < 32; bit += 1) {
      const mutated = header.slice()
      mutated[23 + (bit >> 3)] ^= 1 << (bit & 7)
      await assert.rejects(async () => verifyHeaderMac(parseHeader(mutated), key), HeaderError)
    }
  })
}
