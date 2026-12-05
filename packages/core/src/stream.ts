import { zeroize } from './crypto.ts';

export interface ByteChunkReader {
  readonly byteLength: number;
  readSlice(offset: number, length: number): Promise<Uint8Array>;
  close?(): Promise<void>;
}

/** In-memory adapter (Node/Browser tests & small files) */
export class MemoryChunkReader implements ByteChunkReader {
  readonly byteLength: number;
  private readonly buf: Uint8Array;

  constructor(buf: Uint8Array) {
    this.buf = buf;
    this.byteLength = buf.byteLength;
  }

  async readSlice(offset: number, length: number): Promise<Uint8Array> {
    const end = Math.min(offset + length, this.byteLength);
    // Copy into a dedicated chunk buffer so caller can safely zeroize it
    return this.buf.slice(offset, end);
  }
}

/** Browser Blob / File adapter (zero-copy slice, never loads full GB file into RAM) */
export class BlobChunkReader implements ByteChunkReader {
  readonly byteLength: number;
  private readonly blob: Blob;

  constructor(blob: Blob) {
    this.blob = blob;
    this.byteLength = blob.size;
  }

  async readSlice(offset: number, length: number): Promise<Uint8Array> {
    const end = Math.min(offset + length, this.byteLength);
    const ab = await this.blob.slice(offset, end).arrayBuffer();
    return new Uint8Array(ab);
  }
}

export interface StreamOptions {
  /** Default 4 MiB chunks */
  chunkSize?: number;
  signal?: AbortSignal;
  onProgress?: (processedBytes: number, totalBytes: number) => void;
}

/**
 * Chunked streaming processor with guaranteed Zeroize-on-Drop:
 * Every chunk buffer is deterministically zero-filled immediately after the consumer finishes,
 * even if an exception or AbortSignal occurs.
 */
export async function streamChunksWithZeroize(
  reader: ByteChunkReader,
  onChunk: (chunk: Uint8Array, offset: number) => Promise<void> | void,
  options: StreamOptions = {}
): Promise<void> {
  const chunkSize = options.chunkSize ?? 4 * 1024 * 1024;
  let offset = 0;
  try {
    while (offset < reader.byteLength) {
      if (options.signal?.aborted) {
        throw new Error('CHM stream aborted');
      }
      const chunk = await reader.readSlice(offset, chunkSize);
      try {
        await onChunk(chunk, offset);
      } finally {
        zeroize(chunk);
      }
      offset += chunk.byteLength;
      options.onProgress?.(offset, reader.byteLength);
      if (chunk.byteLength === 0) break;
    }
  } finally {
    await reader.close?.();
  }
}
