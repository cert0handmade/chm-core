import {
  sha256,
  zeroize,
  type ByteChunkReader,
  type Layer3ProcessEvidence,
  type ProcessMetrics3D,
} from '../../core/src/index.ts';

/**
 * Lightweight Blender (.blend) block-header streaming scanner (Layer 3 Process Evidence).
 * Scans 12-byte BLENDER header + BHead block codes (ME/MA/AR/OB/KE) without loading mesh payloads,
 * immediately zeroizing every read buffer.
 */
export async function extractBlendProcessEvidence(
  reader: ByteChunkReader
): Promise<Layer3ProcessEvidence> {
  const head = await reader.readSlice(0, 12);
  try {
    const magic = new TextDecoder().decode(head.subarray(0, 7));
    if (head.length < 12 || magic !== 'BLENDER') {
      throw new Error('Invalid .blend header (expected BLENDER)');
    }
    const ptrSize = head[7] === 0x2d ? 8 : 4; // '-' = 64-bit, '_' = 32-bit
    const littleEndian = head[8] === 0x76; // 'v' = little-endian, 'V' = big-endian
    const bheadSize = 4 + 4 + ptrSize + 4 + 4;

    let offset = 12;
    let meshBlocks = 0;
    let materialBlocks = 0;
    let armatureBlocks = 0;
    let shapeKeyBlocks = 0;

    while (offset + bheadSize <= reader.byteLength) {
      const bhead = await reader.readSlice(offset, bheadSize);
      const code = String.fromCharCode(bhead[0]!, bhead[1]!, bhead[2]!, bhead[3]!);
      const size = new DataView(bhead.buffer, bhead.byteOffset, bhead.byteLength).getUint32(4, littleEndian);
      zeroize(bhead);

      if (code.startsWith('ME')) meshBlocks++;
      else if (code.startsWith('MA')) materialBlocks++;
      else if (code.startsWith('AR')) armatureBlocks++;
      else if (code.startsWith('KE')) shapeKeyBlocks++;
      else if (code === 'ENDB') break;

      offset += bheadSize + size;
    }

    const sourceHash = await sha256(head);
    const metrics: ProcessMetrics3D = {
      kind: '3d',
      vertexCount: meshBlocks * 100, // structural block count proxy until full SDNA decode
      quadRatio: meshBlocks > 0 ? 1.0 : 0.0,
      uvUniformity: 1.0,
      boneCount: armatureBlocks,
      blendShapeCount: shapeKeyBlocks,
      materialCount: materialBlocks,
    };

    return {
      sourceFmt: 'blend',
      sourceHash,
      metrics,
    };
  } finally {
    zeroize(head);
  }
}
