import type { DetectedFormat } from './types.ts';

function startsWith(buf: Uint8Array, sig: readonly number[], offset = 0): boolean {
  if (buf.length < offset + sig.length) return false;
  for (let i = 0; i < sig.length; i++) {
    if (buf[offset + i] !== sig[i]) return false;
  }
  return true;
}

/**
 * Magic-Byte Auto-Router: never trusts file extensions.
 * Inspects the leading bytes (up to 64 bytes) to route to the exact driver.
 */
export function detectFormat(headerBytes: Uint8Array): DetectedFormat | null {
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (startsWith(headerBytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) {
    return { media: '2d', fmt: 'image/png', driverId: 'driver-2d', isWorkSource: false };
  }
  // WebP: RIFF....WEBP
  if (startsWith(headerBytes, [0x52, 0x49, 0x46, 0x46]) && startsWith(headerBytes, [0x57, 0x45, 0x42, 0x50], 8)) {
    return { media: '2d', fmt: 'image/webp', driverId: 'driver-2d', isWorkSource: false };
  }
  // JPEG: FF D8 FF
  if (startsWith(headerBytes, [0xff, 0xd8, 0xff])) {
    return { media: '2d', fmt: 'image/jpeg', driverId: 'driver-2d', isWorkSource: false };
  }
  // PSD/PSB: 8BPS
  if (startsWith(headerBytes, [0x38, 0x42, 0x50, 0x53])) {
    return { media: '2d', fmt: 'image/vnd.adobe.photoshop', driverId: 'driver-2d', isWorkSource: true };
  }
  // CLIP STUDIO: CSFCHUNK
  if (startsWith(headerBytes, [0x43, 0x53, 0x46, 0x43, 0x48, 0x55, 0x4e, 0x4b])) {
    return { media: '2d', fmt: 'application/x-clip-studio', driverId: 'driver-2d', isWorkSource: true };
  }
  // GLB / VRM: glTF (67 6C 54 46)
  if (startsWith(headerBytes, [0x67, 0x6c, 0x54, 0x46])) {
    return { media: '3d', fmt: 'model/gltf-binary', driverId: 'driver-3d', isWorkSource: false };
  }
  // Blender: BLENDER
  if (startsWith(headerBytes, [0x42, 0x4c, 0x45, 0x4e, 0x44, 0x45, 0x52])) {
    return { media: '3d', fmt: 'application/x-blender', driverId: 'driver-3d', isWorkSource: true };
  }
  // FBX Binary: "Kaydara FBX Binary  \0"
  if (startsWith(headerBytes, [0x4b, 0x61, 0x79, 0x64, 0x61, 0x72, 0x61, 0x20, 0x46, 0x42, 0x58])) {
    return { media: '3d', fmt: 'application/x-fbx', driverId: 'driver-3d', isWorkSource: false };
  }
  // PDF: %PDF-
  if (startsWith(headerBytes, [0x25, 0x50, 0x44, 0x46, 0x2d])) {
    return { media: '2d', fmt: 'application/pdf', driverId: 'driver-2d', isWorkSource: false };
  }
  // FLAC: fLaC
  if (startsWith(headerBytes, [0x66, 0x4c, 0x61, 0x43])) {
    return { media: 'audio', fmt: 'audio/flac', driverId: 'driver-av', isWorkSource: false };
  }
  // WAV: RIFF....WAVE
  if (startsWith(headerBytes, [0x52, 0x49, 0x46, 0x46]) && startsWith(headerBytes, [0x57, 0x41, 0x56, 0x45], 8)) {
    return { media: 'audio', fmt: 'audio/wav', driverId: 'driver-av', isWorkSource: false };
  }
  // MP4: ....ftyp
  if (startsWith(headerBytes, [0x66, 0x74, 0x79, 0x70], 4)) {
    return { media: 'video', fmt: 'video/mp4', driverId: 'driver-av', isWorkSource: false };
  }
  // WebM: 1A 45 DF A3
  if (startsWith(headerBytes, [0x1a, 0x45, 0xdf, 0xa3])) {
    return { media: 'video', fmt: 'video/webm', driverId: 'driver-av', isWorkSource: false };
  }
  // Plain UTF-8 text heuristic (no NUL bytes in header)
  if (headerBytes.length > 0 && !headerBytes.includes(0x00)) {
    return { media: 'text', fmt: 'text/plain', driverId: 'driver-text', isWorkSource: false };
  }
  return null;
}
