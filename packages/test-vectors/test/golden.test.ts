import test from 'node:test';
import assert from 'node:assert/strict';
import {
  decodeCBOR,
  decodeUPE,
  encodeCBOR,
  encodeUPE,
  evaluateTrustState,
  generateEd25519KeyPair,
  signUPE,
  toHex,
  verifyUPESignature,
} from '../../core/src/index.ts';
import { driver2d } from '../../driver-2d/src/index.ts';
import { driverText } from '../../driver-text/src/index.ts';
import {
  CANONICAL_CBOR_VECTORS,
  MINIMAL_PNG_HEX,
  TEXT_CANONICAL_VECTORS,
  fromHex,
} from '../src/index.ts';

test('Golden vector: Deterministic CBOR byte-for-byte stability', () => {
  for (const vec of CANONICAL_CBOR_VECTORS) {
    const map = new Map<number, number | string>(vec.inputEntries);
    const encoded = encodeCBOR(map);
    assert.equal(toHex(encoded), vec.expectedHex, `CBOR mismatch for ${vec.name}`);
    const decoded = decodeCBOR(encoded) as Map<number, number | string>;
    assert.equal(decoded.get(2), 'a');
    assert.equal(decoded.get(10), 'b');
    assert.equal(decoded.get(99), 12345);
  }
});

test('Golden vector: PNG cHMp embed, verify EXACT_VERIFIED, and detect tamper', async () => {
  const png = fromHex(MINIMAL_PNG_HEX);
  const kp = await generateEd25519KeyPair();
  const { l1 } = await driver2d.extractProofData(png);

  const upe = await signUPE(
    {
      v: 2,
      id: new Uint8Array(16).fill(0x2a),
      iat: 1735689600,
      media: '2d',
      fmt: 'image/png',
      issuer: { masterPubKey: kp.publicKeyRaw },
      l1,
    },
    kp.privateKey,
  );

  const embedded = await driver2d.embed!(png, encodeUPE(upe));
  const rawProof = await driver2d.readEmbedded(embedded);
  assert.ok(rawProof, 'Embedded cHMp proof must be extractable');

  const decoded = decodeUPE(rawProof);
  assert.equal(await verifyUPESignature(decoded), true);

  const actualL1 = (await driver2d.extractProofData(embedded)).l1;
  const verified = await evaluateTrustState({ envelope: decoded, actualL1 });
  assert.equal(verified.state, 'EXACT_VERIFIED');

  // Tamper 1 byte in PNG IDAT payload (offset 42) and verify trust state degrades to TAMPERED
  const tampered = new Uint8Array(embedded);
  tampered[42] ^= 0x01;
  const tamperedL1 = (await driver2d.extractProofData(tampered)).l1;
  const tamperedResult = await evaluateTrustState({ envelope: decoded, actualL1: tamperedL1 });
  assert.equal(tamperedResult.state, 'TAMPERED');
});

test('Golden vector: Text driver CRLF/NFC canonicalization stability', async () => {
  const enc = new TextEncoder();
  for (const vec of TEXT_CANONICAL_VECTORS) {
    const rawL1 = (await driverText.extractProofData(enc.encode(vec.raw))).l1;
    const normL1 = (await driverText.extractProofData(enc.encode(vec.expectedNormalized))).l1;
    assert.equal(
      toHex(rawL1.root),
      toHex(normL1.root),
      `Text canonicalization mismatch for ${vec.name}`,
    );
  }
});
