import { sha256, type CHMDriver, type Layer1Exact } from '../../core/src/index.ts';

const textDecoder = new TextDecoder('utf-8', { fatal: true });
const textEncoder = new TextEncoder();

export function canonicalizeText(input: string): string {
  return input.normalize('NFC').replace(/\r\n?/g, '\n');
}

export const driverText: CHMDriver = {
  id: 'driver-text',
  supportedFormats: ['text/plain', 'text/markdown'],

  canHandle(headerBytes: Uint8Array): boolean {
    return headerBytes.length > 0 && !headerBytes.includes(0x00);
  },

  async extractProofData(bytes: Uint8Array): Promise<{ l1: Layer1Exact }> {
    const canonical = canonicalizeText(textDecoder.decode(bytes));
    const root = await sha256(textEncoder.encode(canonical));
    return { l1: { alg: 'sha256', root } };
  },

  async readEmbedded(): Promise<Uint8Array | null> {
    return null;
  },
};
