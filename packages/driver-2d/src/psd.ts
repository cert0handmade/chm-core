import {
  sha256,
  zeroize,
  type ByteChunkReader,
  type Layer3ProcessEvidence,
  type ProcessMetrics2D,
} from '../../core/src/index.ts';

/**
 * Lightweight PSD/PSB header & layer-section metadata extractor (Layer 3 Process Evidence).
 * Reads only structural headers without decoding full pixel buffers, then zeroizes temp slices.
 */
export async function extractPsdProcessEvidence(
  reader: ByteChunkReader
): Promise<Layer3ProcessEvidence> {
  const head = await reader.readSlice(0, Math.min(reader.byteLength, 26));
  try {
    if (
      head.length < 26 ||
      head[0] !== 0x38 ||
      head[1] !== 0x42 ||
      head[2] !== 0x50 ||
      head[3] !== 0x53
    ) {
      throw new Error('Invalid PSD/PSB signature (expected 8BPS)');
    }
    const view = new DataView(head.buffer, head.byteOffset, head.byteLength);
    const version = view.getUint16(4, false); // 1 = PSD, 2 = PSB
    const channels = view.getUint16(12, false);
    const height = view.getUint32(14, false);
    const width = view.getUint32(18, false);

    // Skip Color Mode Data section (offset 26)
    let offset = 26;
    const cmLenBuf = await reader.readSlice(offset, 4);
    const cmLen = new DataView(cmLenBuf.buffer, cmLenBuf.byteOffset, 4).getUint32(0, false);
    zeroize(cmLenBuf);
    offset += 4 + cmLen;

    // Skip Image Resources section
    const irLenBuf = await reader.readSlice(offset, 4);
    const irLen = new DataView(irLenBuf.buffer, irLenBuf.byteOffset, 4).getUint32(0, false);
    zeroize(irLenBuf);
    offset += 4 + irLen;

    // Layer and Mask Information section
    let layerCount = 0;
    const lmHeaderSize = version === 2 ? 8 : 4;
    if (offset + lmHeaderSize + lmHeaderSize + 2 <= reader.byteLength) {
      const lmBuf = await reader.readSlice(offset, lmHeaderSize * 2 + 2);
      const lmView = new DataView(lmBuf.buffer, lmBuf.byteOffset, lmBuf.byteLength);
      const lmLen = version === 2 ? Number(lmView.getBigUint64(0, false)) : lmView.getUint32(0, false);
      if (lmLen > 0) {
        const rawCount = lmView.getInt16(lmHeaderSize * 2, false);
        layerCount = Math.abs(rawCount);
      }
      zeroize(lmBuf);
    }

    // Source hash over header + size fingerprint (full file hash handled by streaming caller when needed)
    const sourceHash = await sha256(head);
    const metrics: ProcessMetrics2D = {
      kind: '2d',
      layerCount,
      blendModeDiversity: Math.min(channels, 4),
      hasVectorOrMask: layerCount > 1,
      canvasPx: [width, height],
    };

    return {
      sourceFmt: version === 2 ? 'psb' : 'psd',
      sourceHash,
      metrics,
    };
  } finally {
    zeroize(head);
  }
}
