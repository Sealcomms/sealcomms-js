// Server-side checks of 7.2.1, 9.3 and 9.5, for JavaScript servers and tests.
import { fromBase64, isPlainObject } from './encoding.js';
import { BLOCK_SIZE } from './envelope.js';

export type SegmentBounds =
  | { segments: number; offset: number; length: number; first_block: number; final: boolean }
  | { error: 'segment_out_of_range' };

/** Segment of a download (9.5). A missing `segment` means 0; a non-integer one is out of range. */
export function segmentBounds(size: number, segmentSize: number, blockSize: number, segment?: unknown): SegmentBounds {
  const n = segment === undefined ? 0 : segment;
  const segments = Math.max(1, Math.ceil(size / segmentSize));
  if (typeof n !== 'number' || !Number.isInteger(n) || n < 0 || n >= segments) return { error: 'segment_out_of_range' };
  const offset = n * segmentSize;
  return { segments, offset, length: Math.min(segmentSize, size - offset), first_block: offset / blockSize, final: n === segments - 1 };
}

export type Carrier = 'json_body' | 'json_body_handshake' | 'proof' | 'proof_with_body' | 'multipart';

const isSize = (v: unknown) => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const isPrefix = (v: unknown) => fromBase64(v)?.length === 16;

/** Consistency of envelope `files` / `body` with the carrier and the file parts (7.2.1, 9.3). */
export function checkManifest(carrier: Carrier, parts: readonly string[], envelope: Record<string, unknown>): { ok: true } | { ok: false; error: 'file_manifest' | 'plain_body' } {
  const files = envelope['files'];
  if (carrier !== 'multipart' && files !== undefined) return { ok: false, error: 'file_manifest' };
  if (carrier === 'multipart') {
    if (files !== undefined && !isPlainObject(files)) return { ok: false, error: 'file_manifest' };
    const manifest = (files ?? {}) as Record<string, unknown>;
    const keys = Object.keys(manifest).sort();
    const got = [...parts].sort();
    if (keys.length !== got.length || keys.some((k, i) => k !== got[i])) return { ok: false, error: 'file_manifest' };
    for (const e of Object.values(manifest)) {
      if (!isPlainObject(e) || typeof e['field'] !== 'string' || e['field'] === '' || !isPrefix(e['prefix']) || e['block_size'] !== BLOCK_SIZE || !isSize(e['size'])) {
        return { ok: false, error: 'file_manifest' };
      }
    }
    return { ok: true };
  }
  const body = envelope['body'];
  if (carrier === 'proof_with_body') {
    if (body === undefined) return { ok: false, error: 'plain_body' };
    if (
      !isPlainObject(body) ||
      !isPrefix(body['prefix']) ||
      body['block_size'] !== BLOCK_SIZE ||
      !isSize(body['size']) ||
      typeof body['type'] !== 'string' ||
      body['type'] === ''
    ) {
      return { ok: false, error: 'file_manifest' };
    }
    return { ok: true };
  }
  if (body !== undefined) return { ok: false, error: 'file_manifest' };
  return { ok: true };
}
