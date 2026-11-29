// File block format (9.2) and opening a run of blocks (9.4).
import { secretboxOpen, secretboxSeal } from './crypto.js';
import { concat, u64be, wipe } from './encoding.js';
import { BLOCK_SIZE } from './envelope.js';

export const BLOCK_OVERHEAD = 17;
export const PREFIX_BYTES = 16;

export function blockNonce(prefix: Uint8Array, index: number): Uint8Array {
  return concat(prefix, u64be(index));
}

/** Wire length of `n` plain bytes: n + max(1, ceil(n / block_size)) * 17. */
export function wireLength(n: number, blockSize = BLOCK_SIZE): number {
  return n + Math.max(1, Math.ceil(n / blockSize)) * BLOCK_OVERHEAD;
}

/** Seals one block: secretbox(flag || data, prefix || u64be(index), file_key). */
export function sealBlock(fileKeyBytes: Uint8Array, prefix: Uint8Array, index: number, data: Uint8Array, last: boolean): Uint8Array {
  const plain = new Uint8Array(data.length + 1);
  plain[0] = last ? 1 : 0;
  plain.set(data, 1);
  const out = secretboxSeal(plain, blockNonce(prefix, index), fileKeyBytes);
  wipe(plain);
  return out;
}

/**
 * Seals `data` as a run of blocks starting at absolute index `firstBlock`.
 * With `final`, the last block carries flag 0x01 (an empty input yields one empty final block).
 */
export function sealBlocks(
  fileKeyBytes: Uint8Array,
  prefix: Uint8Array,
  data: Uint8Array,
  options: { firstBlock?: number; blockSize?: number; final?: boolean } = {}
): Uint8Array {
  const blockSize = options.blockSize ?? BLOCK_SIZE;
  const final = options.final ?? true;
  const blocks: Uint8Array[] = [];
  let offset = 0;
  let index = options.firstBlock ?? 0;
  do {
    const chunk = data.subarray(offset, Math.min(offset + blockSize, data.length));
    offset += chunk.length;
    blocks.push(sealBlock(fileKeyBytes, prefix, index++, chunk, final && offset >= data.length));
  } while (offset < data.length);
  return concat(...blocks);
}

export class FileInvalidError extends Error {
  readonly code = 'file_invalid';
  constructor(reason: string) {
    super(`file_invalid: ${reason}`);
    this.name = 'FileInvalidError';
  }
}

export interface BlockOpenOptions {
  fileKey: Uint8Array;
  prefix: Uint8Array;
  firstBlock: number;
  blockSize?: number;
  /** Whether this run must end the file. */
  final: boolean;
  /** Expected plain length of the run, when known. */
  expectedSize?: number | null;
}

/**
 * Incremental opener of 9.4: push wire bytes in any chunking, receive plaintext, then call finish().
 * Every violation throws FileInvalidError.
 */
export class BlockStreamOpener {
  private readonly step: number;
  private readonly blockSize: number;
  private index: number;
  private ended = false;
  private count = 0;
  private total = 0;
  private pending: Uint8Array = new Uint8Array(0);

  constructor(private readonly options: BlockOpenOptions) {
    this.blockSize = options.blockSize ?? BLOCK_SIZE;
    this.step = this.blockSize + BLOCK_OVERHEAD;
    this.index = options.firstBlock;
  }

  get produced(): number {
    return this.total;
  }

  get blocks(): number {
    return this.count;
  }

  push(chunk: Uint8Array): Uint8Array[] {
    const out: Uint8Array[] = [];
    let buf = this.pending.length ? concat(this.pending, chunk) : chunk;
    let offset = 0;
    while (buf.length - offset >= this.step) {
      out.push(this.openOne(buf.subarray(offset, offset + this.step)));
      offset += this.step;
    }
    this.pending = buf.slice(offset);
    buf = new Uint8Array(0);
    return out;
  }

  finish(): Uint8Array[] {
    const out: Uint8Array[] = [];
    if (this.pending.length > 0) {
      out.push(this.openOne(this.pending));
      this.pending = new Uint8Array(0);
    }
    const { final, expectedSize } = this.options;
    if (this.count === 0) throw new FileInvalidError('no blocks');
    if (final && !this.ended) throw new FileInvalidError('missing last block');
    if (expectedSize !== undefined && expectedSize !== null && this.total !== expectedSize) {
      throw new FileInvalidError('size mismatch');
    }
    return out;
  }

  private openOne(chunk: Uint8Array): Uint8Array {
    if (this.ended) throw new FileInvalidError('data after the last block');
    const plain = secretboxOpen(chunk, blockNonce(this.options.prefix, this.index++), this.options.fileKey);
    if (!plain || plain.length === 0) throw new FileInvalidError('block does not open');
    const flag = plain[0];
    if (flag !== 0 && flag !== 1) throw new FileInvalidError('bad flag');
    const data = plain.slice(1);
    wipe(plain);
    if (data.length > this.blockSize) throw new FileInvalidError('block too large');
    if (flag === 0 && chunk.length !== this.step) throw new FileInvalidError('short block before the end');
    if (flag === 1 && !this.options.final) throw new FileInvalidError('final flag in a non-final run');
    this.ended = flag === 1;
    this.count++;
    this.total += data.length;
    return data;
  }
}

/** Opens a complete run of blocks (9.4). Throws FileInvalidError. */
export function openBlocks(wire: Uint8Array, options: BlockOpenOptions): Uint8Array {
  const opener = new BlockStreamOpener(options);
  const parts = opener.push(wire);
  parts.push(...opener.finish());
  return concat(...parts);
}
