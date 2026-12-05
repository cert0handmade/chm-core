/**
 * Minimal zero-dependency RFC 8949 Core Deterministic CBOR encoder/decoder.
 * Supports: unsigned/negative integers, byte strings, UTF-8 text strings,
 * arrays, maps (with canonical key ordering), booleans, null, and float64.
 */

export type CBORValue =
  | number
  | boolean
  | null
  | string
  | Uint8Array
  | CBORValue[]
  | Map<number | string, CBORValue>;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

function writeHead(out: number[], major: number, val: number): void {
  const m = major << 5;
  if (val < 24) {
    out.push(m | val);
  } else if (val <= 0xff) {
    out.push(m | 24, val);
  } else if (val <= 0xffff) {
    out.push(m | 25, (val >>> 8) & 0xff, val & 0xff);
  } else if (val <= 0xffffffff) {
    out.push(
      m | 26,
      (val >>> 24) & 0xff,
      (val >>> 16) & 0xff,
      (val >>> 8) & 0xff,
      val & 0xff
    );
  } else {
    const hi = Math.floor(val / 0x100000000);
    const lo = val >>> 0;
    out.push(
      m | 27,
      (hi >>> 24) & 0xff,
      (hi >>> 16) & 0xff,
      (hi >>> 8) & 0xff,
      hi & 0xff,
      (lo >>> 24) & 0xff,
      (lo >>> 16) & 0xff,
      (lo >>> 8) & 0xff,
      lo & 0xff
    );
  }
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const diff = a[i]! - b[i]!;
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}

function encodeValue(val: CBORValue, out: number[]): void {
  if (val === null) {
    out.push(0xf6);
    return;
  }
  if (typeof val === 'boolean') {
    out.push(val ? 0xf5 : 0xf4);
    return;
  }
  if (typeof val === 'number') {
    if (Number.isInteger(val) && Number.isSafeInteger(val)) {
      if (val >= 0) {
        writeHead(out, 0, val);
      } else {
        writeHead(out, 1, -1 - val);
      }
      return;
    }
    // Float64
    out.push(0xfb);
    const buf = new ArrayBuffer(8);
    new DataView(buf).setFloat64(0, val, false);
    const bytes = new Uint8Array(buf);
    for (let i = 0; i < 8; i++) out.push(bytes[i]!);
    return;
  }
  if (val instanceof Uint8Array) {
    writeHead(out, 2, val.length);
    for (let i = 0; i < val.length; i++) out.push(val[i]!);
    return;
  }
  if (typeof val === 'string') {
    const bytes = textEncoder.encode(val);
    writeHead(out, 3, bytes.length);
    for (let i = 0; i < bytes.length; i++) out.push(bytes[i]!);
    return;
  }
  if (Array.isArray(val)) {
    writeHead(out, 4, val.length);
    for (const item of val) encodeValue(item, out);
    return;
  }
  if (val instanceof Map) {
    // RFC 8949 Section 4.2.1: sort map keys by encoded byte order
    const entries: Array<{ keyBytes: Uint8Array; value: CBORValue }> = [];
    for (const [k, v] of val.entries()) {
      const kOut: number[] = [];
      encodeValue(k, kOut);
      entries.push({ keyBytes: new Uint8Array(kOut), value: v });
    }
    entries.sort((a, b) => compareBytes(a.keyBytes, b.keyBytes));
    writeHead(out, 5, entries.length);
    for (const e of entries) {
      for (let i = 0; i < e.keyBytes.length; i++) out.push(e.keyBytes[i]!);
      encodeValue(e.value, out);
    }
    return;
  }
  throw new TypeError(`Unsupported CBOR value: ${typeof val}`);
}

export function encodeCBOR(value: CBORValue): Uint8Array {
  const out: number[] = [];
  encodeValue(value, out);
  return new Uint8Array(out);
}

export function decodeCBOR(data: Uint8Array): CBORValue {
  let offset = 0;

  function readUint(ai: number): number {
    if (ai < 24) return ai;
    if (ai === 24) {
      if (offset + 1 > data.length) throw new RangeError('CBOR truncated');
      return data[offset++]!;
    }
    if (ai === 25) {
      if (offset + 2 > data.length) throw new RangeError('CBOR truncated');
      const v = (data[offset]! << 8) | data[offset + 1]!;
      offset += 2;
      return v;
    }
    if (ai === 26) {
      if (offset + 4 > data.length) throw new RangeError('CBOR truncated');
      const v =
        ((data[offset]! << 24) |
          (data[offset + 1]! << 16) |
          (data[offset + 2]! << 8) |
          data[offset + 3]!) >>>
        0;
      offset += 4;
      return v;
    }
    if (ai === 27) {
      if (offset + 8 > data.length) throw new RangeError('CBOR truncated');
      const view = new DataView(data.buffer, data.byteOffset + offset, 8);
      const hi = view.getUint32(0, false);
      const lo = view.getUint32(4, false);
      offset += 8;
      return hi * 0x100000000 + lo;
    }
    throw new RangeError(`Unsupported CBOR additional info: ${ai}`);
  }

  function decodeItem(): CBORValue {
    if (offset >= data.length) throw new RangeError('CBOR unexpected EOF');
    const initial = data[offset++]!;
    const major = initial >>> 5;
    const ai = initial & 0x1f;

    switch (major) {
      case 0:
        return readUint(ai);
      case 1:
        return -1 - readUint(ai);
      case 2: {
        const len = readUint(ai);
        if (offset + len > data.length) throw new RangeError('CBOR bytes truncated');
        const slice = data.slice(offset, offset + len);
        offset += len;
        return slice;
      }
      case 3: {
        const len = readUint(ai);
        if (offset + len > data.length) throw new RangeError('CBOR text truncated');
        const slice = data.subarray(offset, offset + len);
        offset += len;
        return textDecoder.decode(slice);
      }
      case 4: {
        const len = readUint(ai);
        const arr: CBORValue[] = [];
        for (let i = 0; i < len; i++) arr.push(decodeItem());
        return arr;
      }
      case 5: {
        const len = readUint(ai);
        const map = new Map<number | string, CBORValue>();
        for (let i = 0; i < len; i++) {
          const k = decodeItem();
          if (typeof k !== 'number' && typeof k !== 'string') {
            throw new TypeError('CBOR map key must be number or string');
          }
          map.set(k, decodeItem());
        }
        return map;
      }
      case 7: {
        if (ai === 20) return false;
        if (ai === 21) return true;
        if (ai === 22) return null;
        if (ai === 27) {
          if (offset + 8 > data.length) throw new RangeError('CBOR float64 truncated');
          const v = new DataView(data.buffer, data.byteOffset + offset, 8).getFloat64(0, false);
          offset += 8;
          return v;
        }
        throw new RangeError(`Unsupported CBOR simple/float: ${ai}`);
      }
      default:
        throw new RangeError(`Unsupported CBOR major type: ${major}`);
    }
  }

  const result = decodeItem();
  if (offset !== data.length) {
    throw new RangeError(`CBOR trailing bytes: ${data.length - offset}`);
  }
  return result;
}
