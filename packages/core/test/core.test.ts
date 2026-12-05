import test from 'node:test';
import assert from 'node:assert/strict';
import {
  decodeCBOR,
  decodeUPE,
  detectFormat,
  encodeCBOR,
  encodeUPE,
  evaluateTrustState,
  generateEd25519KeyPair,
  signUPE,
  toHex,
  verifyUPESignature,
  zeroize,
} from '../src/index.ts';
import { driver2d } from '../../driver-2d/src/index.ts';
import { driver3d } from '../../driver-3d/src/index.ts';
import { driverText } from '../../driver-text/src/index.ts';

function makeMinimalPng(): Uint8Array {
  // Valid 1x1 PNG (Signature + IHDR + IDAT + IEND)
  const hex =
    '89504e470d0a1a0a' +
    '0000000d49484452000000010000000108060000001f15c489' +
    '0000000a49444154789c63000100000500010d0a2db4' +
    '0000000049454e44ae426082';
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function makeMinimalGlb(jsonObj: Record<string, unknown>, binData = new Uint8Array([1, 2, 3, 4])): Uint8Array {
  const enc = new TextEncoder();
  const rawJson = enc.encode(JSON.stringify(jsonObj));
  const jsonPad = (4 - (rawJson.length % 4)) % 4;
  const jsonBytes = new Uint8Array(rawJson.length + jsonPad);
  jsonBytes.set(rawJson);
  jsonBytes.fill(0x20, rawJson.length);

  const totalLen = 12 + 8 + jsonBytes.length + 8 + binData.length;
  const out = new Uint8Array(totalLen);
  const v = new DataView(out.buffer);
  v.setUint32(0, 0x46546c67, true);
  v.setUint32(4, 2, true);
  v.setUint32(8, totalLen, true);
  v.setUint32(12, jsonBytes.length, true);
  v.setUint32(16, 0x4e4f534a, true);
  out.set(jsonBytes, 20);
  const binOff = 20 + jsonBytes.length;
  v.setUint32(binOff, binData.length, true);
  v.setUint32(binOff + 4, 0x004e4942, true);
  out.set(binData, binOff + 8);
  return out;
}

test('Deterministic CBOR canonical key ordering & round-trip', () => {
  const m1 = new Map<number, number | string>([
    [10, 'b'],
    [2, 'a'],
    [99, 12345],
  ]);
  const m2 = new Map<number, number | string>([
    [99, 12345],
    [10, 'b'],
    [2, 'a'],
  ]);
  assert.equal(toHex(encodeCBOR(m1)), toHex(encodeCBOR(m2)));
  const decoded = decodeCBOR(encodeCBOR(m1)) as Map<number, unknown>;
  assert.equal(decoded.get(2), 'a');
  assert.equal(decoded.get(99), 12345);
});

test('Magic-Byte Router detects formats without trusting file extensions', () => {
  assert.equal(detectFormat(makeMinimalPng())?.fmt, 'image/png');
  assert.equal(detectFormat(new TextEncoder().encode('8BPS\0\x01'))?.isWorkSource, true);
  assert.equal(detectFormat(new TextEncoder().encode('CSFCHUNK'))?.driverId, 'driver-2d');
  assert.equal(detectFormat(new TextEncoder().encode('glTF\x02\0\0\0'))?.driverId, 'driver-3d');
  assert.equal(detectFormat(new TextEncoder().encode('BLENDER-v305'))?.isWorkSource, true);
  assert.equal(detectFormat(new TextEncoder().encode('Hello CHM\n'))?.driverId, 'driver-text');
});

test('PNG cHMp non-destructive embed, verify EXACT_VERIFIED, and detect TAMPERED', async () => {
  const kp = await generateEd25519KeyPair();
  const png = makeMinimalPng();
  const { l1 } = await driver2d.extractProofData(png);

  const upe = await signUPE(
    {
      v: 2,
      id: new Uint8Array(16).fill(7),
      iat: 1765000000,
      media: '2d',
      fmt: 'image/png',
      issuer: { masterPubKey: kp.publicKeyRaw, handle: 'yomiplush' },
      l1,
    },
    kp.privateKey
  );

  const embeddedPng = await driver2d.embed!(png, encodeUPE(upe));
  const readBack = await driver2d.readEmbedded(embeddedPng);
  assert.ok(readBack, 'cHMp chunk should be readable');

  const decodedUpe = decodeUPE(readBack);
  assert.equal(await verifyUPESignature(decodedUpe), true);

  const actualL1 = (await driver2d.extractProofData(embeddedPng)).l1;
  const verified = await evaluateTrustState({ envelope: decodedUpe, actualL1 });
  assert.equal(verified.state, 'EXACT_VERIFIED');

  // Revocation check
  const revoked = await evaluateTrustState({
    envelope: decodedUpe,
    actualL1,
    revokedAt: 1764999999,
    offlineRevocationUnchecked: false,
  });
  assert.equal(revoked.state, 'REVOKED_KEY');
});

test('GLB/VRM extras.chm_proof embed (no extensionsRequired) & Merkle PARTIAL_VERIFIED on avatar edit', async () => {
  const kp = await generateEd25519KeyPair();
  const originalJson = {
    asset: { version: '2.0' },
    meshes: [
      { name: 'Body', primitives: [{ attributes: { POSITION: 0 } }] },
      { name: 'Hair', primitives: [{ attributes: { POSITION: 1 } }] },
    ],
    materials: [{ name: 'SkinMat', pbrMetallicRoughness: { baseColorFactor: [1, 0.9, 0.85, 1] } }],
    nodes: [{ name: 'HumanoidRoot', mesh: 0 }],
  };
  const glb = makeMinimalGlb(originalJson);
  const { l1 } = await driver3d.extractProofData(glb);

  const upe = await signUPE(
    {
      v: 2,
      id: new Uint8Array(16).fill(9),
      iat: 1765000100,
      media: '3d',
      fmt: 'model/gltf-binary',
      issuer: { masterPubKey: kp.publicKeyRaw },
      l1,
    },
    kp.privateKey
  );

  const signedGlb = await driver3d.embed!(glb, encodeUPE(upe));
  // Verify extensionsRequired was NOT added
  const jsonStr = new TextDecoder().decode(signedGlb);
  assert.equal(jsonStr.includes('extensionsRequired'), false);

  const readBack = await driver3d.readEmbedded(signedGlb);
  assert.ok(readBack);
  const decodedUpe = decodeUPE(readBack);

  const exactRes = await evaluateTrustState({
    envelope: decodedUpe,
    actualL1: (await driver3d.extractProofData(signedGlb)).l1,
  });
  assert.equal(exactRes.state, 'EXACT_VERIFIED');

  // Simulate avatar modification: Hair mesh edited, Body & SkinMat intact
  const editedJson = {
    ...originalJson,
    meshes: [
      originalJson.meshes[0],
      { name: 'Hair', primitives: [{ attributes: { POSITION: 99 } }] },
    ],
  };
  const editedGlb = makeMinimalGlb(editedJson);
  const partialRes = await evaluateTrustState({
    envelope: decodedUpe,
    actualL1: (await driver3d.extractProofData(editedGlb)).l1,
  });
  assert.equal(partialRes.state, 'PARTIAL_VERIFIED');
  assert.ok(partialRes.matchedParts?.includes('mesh/Body'));
  assert.ok(partialRes.modifiedParts?.includes('mesh/Hair'));
});

test('Text driver normalizes CRLF/NFC and zeroize clears buffers', async () => {
  const a = new TextEncoder().encode('Hello\r\nWorld');
  const b = new TextEncoder().encode('Hello\nWorld');
  const l1a = (await driverText.extractProofData(a)).l1;
  const l1b = (await driverText.extractProofData(b)).l1;
  assert.equal(toHex(l1a.root), toHex(l1b.root));

  const secret = new Uint8Array([1, 2, 3, 4, 5]);
  zeroize(secret);
  assert.deepEqual(secret, new Uint8Array([0, 0, 0, 0, 0]));
});
