import {
  fromBase64Url,
  sha256,
  toBase64Url,
  type CHMDriver,
  type Layer1Exact,
} from '../../core/src/index.ts';

const PROOF_LINE_PREFIX = '# CHM-PROOF: ';
const enc = new TextEncoder();
const dec = new TextDecoder('utf-8');

function stripProofLines(text: string): string {
  return text
    .replace(/\r\n?/g, '\n')
    .split('\n')
    .filter((line) => !line.startsWith(PROOF_LINE_PREFIX))
    .join('\n');
}

/**
 * Wavefront OBJ driver: embeds CHM-UPE as a leading `# CHM-PROOF: <base64url>` comment.
 * 100% compatible with Blender, Maya, Unity, Unreal, and all OBJ parsers.
 */
export const driverObj: CHMDriver = {
  id: 'driver-3d',
  supportedFormats: ['model/obj'],

  canHandle(headerBytes: Uint8Array): boolean {
    if (headerBytes.length === 0 || headerBytes.includes(0x00)) return false;
    const head = dec.decode(headerBytes);
    return /(^|\n)(v |vn |vt |f |o |g |mtllib |# CHM-PROOF: )/.test(head);
  },

  async extractProofData(bytes: Uint8Array): Promise<{ l1: Layer1Exact }> {
    const canonical = stripProofLines(dec.decode(bytes));
    const root = await sha256(enc.encode(canonical));
    return { l1: { alg: 'sha256', root } };
  },

  async embed(target: Uint8Array, envelopeBinary: Uint8Array): Promise<Uint8Array> {
    const canonical = stripProofLines(dec.decode(target));
    const header = `${PROOF_LINE_PREFIX}${toBase64Url(envelopeBinary)}\n`;
    return enc.encode(header + canonical);
  },

  async readEmbedded(source: Uint8Array): Promise<Uint8Array | null> {
    const lines = dec.decode(source).replace(/\r\n?/g, '\n').split('\n');
    const line = lines.find((l) => l.startsWith(PROOF_LINE_PREFIX));
    if (!line) return null;
    return fromBase64Url(line.slice(PROOF_LINE_PREFIX.length).trim());
  },
};
