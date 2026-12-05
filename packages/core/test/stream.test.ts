import test from 'node:test';
import assert from 'node:assert/strict';
import { MemoryChunkReader, streamChunksWithZeroize } from '../src/index.ts';
import { extractPsdProcessEvidence } from '../../driver-2d/src/index.ts';
import { extractBlendProcessEvidence } from '../../driver-3d/src/index.ts';

test('streamChunksWithZeroize processes chunks and guarantees zeroize-on-drop', async () => {
  const data = new Uint8Array([10, 20, 30, 40, 50, 60, 70, 80]);
  const reader = new MemoryChunkReader(data);
  const seenChunks: Uint8Array[] = [];
  let sum = 0;

  await streamChunksWithZeroize(
    reader,
    (chunk) => {
      seenChunks.push(chunk);
      for (const b of chunk) sum += b;
    },
    { chunkSize: 3 }
  );

  assert.equal(sum, 360);
  assert.equal(seenChunks.length, 3);
  // Every chunk buffer must be zeroed immediately after callback returns
  for (const c of seenChunks) {
    assert.ok(c.every((b) => b === 0));
  }
});

test('extractPsdProcessEvidence reads PSD header & layer count without decoding pixels', async () => {
  // Minimal PSD v1: 26B header + 4B colorMode(0) + 4B imageRes(0) + 4B lmLen(10) + 4B layerInfoLen(2) + 2B layerCount(-12)
  const buf = new Uint8Array(44);
  const view = new DataView(buf.buffer);
  buf.set([0x38, 0x42, 0x50, 0x53], 0); // 8BPS
  view.setUint16(4, 1, false); // version 1 (PSD)
  view.setUint16(12, 4, false); // 4 channels (RGBA)
  view.setUint32(14, 2048, false); // height
  view.setUint32(18, 1536, false); // width
  view.setUint32(26, 0, false); // color mode len
  view.setUint32(30, 0, false); // image resources len
  view.setUint32(34, 10, false); // layer & mask len
  view.setUint32(38, 2, false); // layer info len
  view.setInt16(42, -12, false); // 12 layers (negative = merged alpha)

  const l3 = await extractPsdProcessEvidence(new MemoryChunkReader(buf));
  assert.equal(l3.sourceFmt, 'psd');
  assert.equal(l3.metrics.kind, '2d');
  if (l3.metrics.kind === '2d') {
    assert.equal(l3.metrics.layerCount, 12);
    assert.deepEqual(l3.metrics.canvasPx, [1536, 2048]);
  }
});

test('extractBlendProcessEvidence scans BLEND BHead blocks (ME/MA/AR/KE/ENDB)', async () => {
  const enc = new TextEncoder();
  const makeBHead = (code: string, payloadLen: number): Uint8Array => {
    const b = new Uint8Array(24 + payloadLen); // 64-bit BHead = 24 bytes
    b.set(enc.encode(code.padEnd(4, '\0')), 0);
    new DataView(b.buffer).setUint32(4, payloadLen, true);
    return b;
  };
  const header = enc.encode('BLENDER-v305'); // 64-bit little-endian
  const blocks = [
    header,
    makeBHead('ME', 8),
    makeBHead('MA', 4),
    makeBHead('AR', 4),
    makeBHead('KE', 4),
    makeBHead('ENDB', 0),
  ];
  const total = blocks.reduce((acc, b) => acc + b.length, 0);
  const blend = new Uint8Array(total);
  let off = 0;
  for (const b of blocks) {
    blend.set(b, off);
    off += b.length;
  }

  const l3 = await extractBlendProcessEvidence(new MemoryChunkReader(blend));
  assert.equal(l3.sourceFmt, 'blend');
  assert.equal(l3.metrics.kind, '3d');
  if (l3.metrics.kind === '3d') {
    assert.equal(l3.metrics.boneCount, 1);
    assert.equal(l3.metrics.blendShapeCount, 1);
    assert.equal(l3.metrics.materialCount, 1);
  }
});
