import { strict as assert } from "node:assert";
import test from "node:test";
import { createCipheriv } from "node:crypto";

import {
  decryptName,
  decryptNameWithKey,
  deriveGrantWrapKey,
  deriveNameKey,
  deriveNameKeyForEnvelope,
  encryptNameV6,
  encryptNameV7,
  migrateNameV6ToV7,
  parseNameEnvelope,
  unwrapKeyForGrant,
  wrapKeyForGrant,
} from "../../src/vault/index.js";

const folderKey = Uint8Array.from({ length: 32 }, (_, i) => i);
const firstRow = "00000000-0000-4000-8000-000000000001";
const secondRow = "00000000-0000-4000-8000-000000000002";
const name = "café.txt";
const salt = "ABEiM0RVZneImaq7zN3u/w==";
const iv = "/ty6mHZUMhABI0Vn";
const vectors = [
  {
    rowId: firstRow,
    key: "7fa63dc745299994a184603018899533d6776783b31212d36612de5f5cd945fb",
    ct: "BMPERj4plami",
    tag: "MOHe6zRJPoC9P0GDcKbS7Q==",
  },
  {
    rowId: secondRow,
    key: "5ffb18b1dae5969839ecdc24f3b5c7d9a103fcf9a33dcd7829182916b62c3d3e",
    ct: "4GNJZQk31iS5",
    tag: "L1/fkLx83UrKPJ2v7yuj5g==",
  },
];
const failed = { code: "name_decrypt_failed" };

test("v7 vectors use different keys across rows even with the same salt", async () => {
  for (const { rowId, key, ct, tag } of vectors) {
    const envelope = parseNameEnvelope(JSON.stringify({ v: 7, ct, tag, salt, iv }));
    assert.ok(envelope);
    assert.equal(await decryptName({ envelope, folderKey, rowId }), name);
    const nameKey = await deriveNameKeyForEnvelope({ envelope, parentKey: folderKey, rowId });
    assert.equal(Buffer.from(nameKey).toString("hex"), key);
    assert.equal(await decryptNameWithKey({ envelope, nameKey, rowId }), name);
    const other = vectors.find((candidate) => candidate.rowId !== rowId)!;
    await assert.rejects(decryptNameWithKey({
      envelope: { ...envelope, ct: other.ct, tag: other.tag },
      nameKey,
      rowId: other.rowId,
    }), failed);
  }
});

test("v7 round trips and rejects substitution, relabelling and detached fields", async () => {
  const params = { rowId: firstRow, folderKey, name };
  const envelope = await encryptNameV7(params);
  const sibling = await encryptNameV7(params);
  assert.notEqual(envelope.salt, sibling.salt);
  assert.equal(await decryptName({ ...params, envelope }), name);
  const nameKey = await deriveNameKeyForEnvelope({ envelope, parentKey: folderKey, rowId: firstRow });
  await assert.rejects(decryptName({ ...params, envelope, rowId: secondRow }), failed);
  await assert.rejects(decryptName({ ...params, envelope, folderKey: new Uint8Array(32) }), failed);
  await assert.rejects(decryptName({ envelope, folderKey }), { code: "invalid_input" });
  await assert.rejects(decryptName({ ...params, envelope: { ...envelope, v: 9 } as typeof envelope }),
    { code: "unsupported_envelope" });
  const marked = { ...envelope, kdf: "interactive" } as const;
  assert.equal(parseNameEnvelope(JSON.stringify(marked)), null);
  await assert.rejects(decryptName({ ...params, envelope: marked }), { code: "unsupported_envelope" });
  for (const mixed of [
    sibling,
    { ...envelope, salt: sibling.salt },
    { ...envelope, iv: sibling.iv },
    { ...envelope, tag: sibling.tag },
    { ...envelope, v: 6 as const, kdf: "interactive" as const },
    { ...envelope, v: 4 as const, kdf: "interactive" as const },
  ]) {
    await assert.rejects(decryptNameWithKey({ envelope: mixed, nameKey, rowId: firstRow }), failed);
  }
  for (const v of [4, 6] as const) {
    await assert.rejects(decryptName({
      ...params, envelope: { ...envelope, v, kdf: "interactive" },
    }), failed);
  }
});

test("v6 remains readable and migration requires its original row and authentic ciphertext", async () => {
  const params = { rowId: firstRow, folderKey, name };
  const envelope = await encryptNameV6(params);
  const { kdf: _legacyHint, ...hintless } = envelope;
  assert.equal(await decryptName({ ...params, envelope: hintless }), name);
  await assert.rejects(decryptName({ ...params, envelope: { ...hintless, v: 7 } }), failed);
  await assert.rejects(migrateNameV6ToV7({ ...params, envelope, rowId: secondRow }), failed);
  await assert.rejects(migrateNameV6ToV7({ ...params, envelope: { ...envelope, tag: "AAAAAAAAAAAAAAAAAAAAAA==" } }), failed);
  await assert.rejects(migrateNameV6ToV7({ ...params, envelope: { ...envelope, v: 4 } }), { code: "invalid_input" });
  const migrated = await migrateNameV6ToV7({ ...params, envelope: hintless });
  assert.equal(migrated.name, name);
  assert.equal(migrated.replacement.v, 7);
  assert.equal(await decryptName({ ...params, envelope: migrated.replacement }), name);
  const oldNameKey = await deriveNameKeyForEnvelope({ envelope, parentKey: folderKey, rowId: firstRow, allowLegacy: true });
  await assert.rejects(decryptNameWithKey({ envelope: migrated.replacement, nameKey: oldNameKey, rowId: firstRow }), failed);
});


test("v4 moderate names without a KDF hint still open and retain their grant key", async () => {
  const nameKey = await deriveNameKey(folderKey, Buffer.from(salt, "base64"), "moderate");
  const cipher = createCipheriv("aes-256-gcm", nameKey, Buffer.from(iv, "base64"));
  const ct = Buffer.concat([cipher.update(name, "utf8"), cipher.final()]);
  const envelope = parseNameEnvelope(JSON.stringify({
    v: 4, iv, salt, ct: ct.toString("base64"), tag: cipher.getAuthTag().toString("base64"),
  }));
  assert.ok(envelope);
  assert.equal(await decryptName({ envelope, folderKey }), name);
  assert.deepEqual(await deriveNameKeyForEnvelope({ envelope, parentKey: folderKey, allowLegacy: true }), nameKey);
  await assert.rejects(migrateNameV6ToV7({ envelope, folderKey, rowId: firstRow }),
    { code: "invalid_input" });
});

test("v7 name wraps authenticate the grant scope and only reveal one name", async () => {
  const envelope = await encryptNameV7({ rowId: firstRow, folderKey, name });
  const nameKey = await deriveNameKeyForEnvelope({ envelope, parentKey: folderKey, rowId: firstRow });
  const grantId = "00000000-0000-4000-8000-000000000003";
  const grantWrapKey = await deriveGrantWrapKey(new Uint8Array(32).fill(42), grantId);
  const scope = { grantWrapKey, grantId, kind: "name", objectId: firstRow } as const;
  const wrapped = await wrapKeyForGrant({ ...scope, key: nameKey });
  const grantedKey = await unwrapKeyForGrant({ ...scope, wrapped });
  assert.equal(await decryptNameWithKey({ envelope, nameKey: grantedKey, rowId: firstRow }), name);
  await assert.rejects(unwrapKeyForGrant({ ...scope, wrapped, objectId: secondRow }),
    { code: "unwrap_failed" });
});

// A v6 name key is Argon2id(parent, salt): it does not depend on the row. Its
// holder can seal a v6 envelope for another row that the parent-key holder
// accepts. v7 binds the row into the key, and v6 name grants are refused.
async function sealV6WithKey(nameKey: Uint8Array, saltB64: string, rowId: string, text: string) {
  const ivBytes = Buffer.alloc(12, 7);
  const cipher = createCipheriv("aes-256-gcm", nameKey, ivBytes);
  cipher.setAAD(Buffer.from(rowId, "utf8"));
  const ct = Buffer.concat([cipher.update(text, "utf8"), cipher.final()]);
  return parseNameEnvelope(JSON.stringify({
    v: 6, kdf: "interactive", salt: saltB64, iv: ivBytes.toString("base64"),
    ct: ct.toString("base64"), tag: cipher.getAuthTag().toString("base64"),
  }))!;
}

test("a v6 name grant key forges another row's name; v7 keys do not", async () => {
  const v6 = await encryptNameV6({ rowId: firstRow, folderKey, name });
  const v6Key = await deriveNameKeyForEnvelope({ envelope: v6, parentKey: folderKey, rowId: firstRow, allowLegacy: true });
  const forged = await sealV6WithKey(v6Key, v6.salt, secondRow, "forged.pdf");
  assert.equal(await decryptName({ envelope: forged, folderKey, rowId: secondRow }), "forged.pdf");

  const v7 = await encryptNameV7({ rowId: firstRow, folderKey, name });
  const v7Key = await deriveNameKeyForEnvelope({ envelope: v7, parentKey: folderKey, rowId: firstRow });
  const forgedFromV7 = await sealV6WithKey(v7Key, v7.salt, secondRow, "forged.pdf");
  await assert.rejects(decryptName({ envelope: forgedFromV7, folderKey, rowId: secondRow }), failed);
  await assert.rejects(decryptName({
    envelope: { ...forgedFromV7, v: 7, kdf: undefined } as never, folderKey, rowId: secondRow,
  }));
});

test("name grants are refused for v4/v6 envelopes unless allowLegacy", async () => {
  const v6 = await encryptNameV6({ rowId: firstRow, folderKey, name });
  await assert.rejects(deriveNameKeyForEnvelope({ envelope: v6, parentKey: folderKey, rowId: firstRow }),
    { code: "invalid_input" });
});
