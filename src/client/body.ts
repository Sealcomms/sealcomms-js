// Turns a fetch body into envelope input (5.5, 9.3).
import { BLOCK_SIZE, type FileManifestEntry } from '../core/envelope.js';
import { fileKey } from '../core/crypto.js';
import { sealBlock, PREFIX_BYTES } from '../core/blocks.js';
import { toBase64, wipe } from '../core/encoding.js';
import { SealcommsError } from '../core/errors.js';
import { parseStrictJson } from '../core/json.js';
import { queryNameValid } from '../core/query.js';

export interface FileInput {
  field: string;
  blob: Blob;
  name: string;
  type: string;
}

export type PreparedBody =
  | { kind: 'none'; data: unknown }
  | { kind: 'json'; data: unknown }
  | { kind: 'multipart'; data: unknown; files: FileInput[] }
  | { kind: 'raw'; data: unknown; raw: Blob; type: string };

const BODYLESS = new Set(['GET', 'HEAD']);
const JSON_TYPE = /^application\/(?:[a-z0-9!#$&^_.-]+\+)?json(?:\s*;|$)/;
const FORM_TYPE = /^application\/x-www-form-urlencoded(?:\s*;|$)/;

function invalidBody(message: string): SealcommsError {
  return new SealcommsError('invalid_body', { message: `sealcomms: ${message}`, messageKey: 'sealcomms.generic' });
}

/** Form-encoded fields through the bracket grammar of 7.3; a name outside it is refused. */
function formData(params: URLSearchParams): Record<string, unknown> {
  const enc = new TextEncoder();
  const entries: Array<[string, string]> = [];
  for (const [k, v] of params) {
    if (!queryNameValid(enc.encode(k))) throw invalidBody(`form field name ${JSON.stringify(k)} is outside the grammar`);
    entries.push([k, v]);
  }
  return formToObject(entries);
}

const FORBIDDEN_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);

type Node = Record<string, unknown> | unknown[];

function blank(): Record<string, unknown> {
  return Object.create(null) as Record<string, unknown>;
}

/**
 * Sets `value` at a bracket-notation path: `a[b][]` builds nested objects and a trailing `[]` appends.
 * Nested objects have a null prototype; the segments `__proto__`, `constructor` and `prototype` are
 * rejected with a SealcommsError `forbidden_field` (no prototype pollution).
 */
export function setBracketField(target: Record<string, unknown>, name: string, value: unknown): void {
  const m = /^([^[\]]+)((?:\[[^[\]]*\])*)$/.exec(name);
  const keys = m ? [m[1]!, ...Array.from(m[2]!.matchAll(/\[([^[\]]*)\]/g), (x) => x[1]!)] : [name];
  for (const k of keys) {
    if (FORBIDDEN_SEGMENTS.has(k)) {
      throw new SealcommsError('forbidden_field', { message: `sealcomms: form field name segment ${JSON.stringify(k)} is not allowed`, messageKey: 'sealcomms.generic' });
    }
  }
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let node: any = target;
  for (let i = 0; i < keys.length; i++) {
    const key = keys[i]!;
    const last = i === keys.length - 1;
    const fresh = (): Node => (keys[i + 1] === '' ? [] : blank());
    if (key === '' && Array.isArray(node)) {
      if (last) node.push(value);
      else {
        const child = fresh();
        node.push(child);
        node = child;
      }
      continue;
    }
    const k = key === '' ? String(Object.keys(node).length) : key;
    const own = Object.prototype.hasOwnProperty.call(node, k);
    if (last) {
      Object.defineProperty(node, k, { value, enumerable: true, writable: true, configurable: true });
      return;
    }
    const existing = own ? node[k] : undefined;
    const wantArray = keys[i + 1] === '';
    if (typeof existing !== 'object' || existing === null || Array.isArray(existing) !== wantArray) {
      Object.defineProperty(node, k, { value: fresh(), enumerable: true, writable: true, configurable: true });
    }
    node = node[k];
  }
}

/** Deep copy into plain objects (only own data properties are kept). */
function toPlain(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(toPlain);
  if (typeof v === 'object' && v !== null && !(typeof Blob !== 'undefined' && v instanceof Blob)) {
    return Object.fromEntries(Object.keys(v).map((k) => [k, toPlain((v as Record<string, unknown>)[k])]));
  }
  return v;
}

export function formToObject(entries: Iterable<[string, unknown]>): Record<string, unknown> {
  const out = blank();
  for (const [k, v] of entries) setBracketField(out, k, v);
  return toPlain(out) as Record<string, unknown>;
}

function isBlob(v: unknown): v is Blob {
  return typeof Blob !== 'undefined' && v instanceof Blob;
}

function contentTypeOf(headers: Headers): string {
  return (headers.get('content-type') ?? '').toLowerCase();
}

async function readStream(stream: ReadableStream<Uint8Array>): Promise<Blob> {
  const parts: Uint8Array[] = [];
  const reader = stream.getReader();
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    if (value) parts.push(value);
  }
  return new Blob(parts as BlobPart[]);
}

/** Classifies a fetch body. `body` may also be a plain object or array (serialized as JSON data). */
export async function prepareBody(method: string, body: unknown, headers: Headers): Promise<PreparedBody> {
  const m = method.toUpperCase();
  if (BODYLESS.has(m)) return { kind: 'none', data: null };
  const isDelete = m === 'DELETE';
  if (body === undefined || body === null) return { kind: isDelete ? 'none' : 'json', data: null };
  const ct = contentTypeOf(headers);
  const isJson = JSON_TYPE.test(ct);
  const isForm = FORM_TYPE.test(ct);
  const raw = (blob: Blob, type: string): PreparedBody => {
    if (isDelete) throw new TypeError('raw bodies cannot be sent with DELETE');
    return { kind: 'raw', data: null, raw: blob, type };
  };
  const asData = (data: unknown): PreparedBody => ({ kind: isDelete ? 'none' : 'json', data });
  // 8.5 (R1): JSON and form bodies go into `data`; only explicit other types are raw sealed bodies.
  if (typeof body === 'string') {
    if (isForm) return asData(formData(new URLSearchParams(body)));
    if (isJson || ct === '') {
      try {
        return asData(parseStrictJson(body).value);
      } catch {
        throw invalidBody(isJson ? 'the JSON body is not valid strict JSON' : 'a body without content type must be strict JSON');
      }
    }
    return raw(new Blob([body]), ct);
  }
  if (body instanceof URLSearchParams) {
    if (ct !== '' && !isForm) throw invalidBody(`URLSearchParams cannot be sent as ${ct}`);
    return asData(formData(body));
  }
  if (typeof FormData !== 'undefined' && body instanceof FormData) {
    const fields: Array<[string, unknown]> = [];
    const files: FileInput[] = [];
    for (const [k, v] of body.entries()) {
      if (typeof v === 'string') fields.push([k, v]);
      else {
        const f = v as File;
        files.push({ field: k, blob: f, name: f.name || 'blob', type: f.type || 'application/octet-stream' });
      }
    }
    const data = formToObject(fields);
    if (files.length === 0) return { kind: isDelete ? 'none' : 'json', data };
    if (isDelete) throw new TypeError('files cannot be sent with DELETE');
    return { kind: 'multipart', data, files };
  }
  if (isBlob(body)) {
    if (isDelete) throw new TypeError('raw bodies cannot be sent with DELETE');
    return { kind: 'raw', data: null, raw: body, type: body.type || ct || 'application/octet-stream' };
  }
  if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) {
    if (isDelete) throw new TypeError('raw bodies cannot be sent with DELETE');
    const view = body instanceof ArrayBuffer ? new Uint8Array(body) : new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
    return { kind: 'raw', data: null, raw: new Blob([view.slice() as BlobPart]), type: ct || 'application/octet-stream' };
  }
  if (typeof ReadableStream !== 'undefined' && body instanceof ReadableStream) {
    if (isDelete) throw new TypeError('raw bodies cannot be sent with DELETE');
    return { kind: 'raw', data: null, raw: await readStream(body as ReadableStream<Uint8Array>), type: ct || 'application/octet-stream' };
  }
  if (typeof body === 'object') {
    if (ct !== '' && !isJson) throw new TypeError(`an object body needs a JSON content type, not ${ct}`);
    return { kind: isDelete ? 'none' : 'json', data: body };
  }
  throw new TypeError('unsupported body type');
}

const READ_CHUNK = BLOCK_SIZE * 16;

/** Seals a whole file (index from 0, final) as a Blob of blocks. */
export async function sealFile(blob: Blob, minuteKeyBytes: Uint8Array, prefix: Uint8Array): Promise<Blob> {
  const key = fileKey(minuteKeyBytes, prefix);
  const parts: Uint8Array[] = [];
  try {
    const size = blob.size;
    let index = 0;
    if (size === 0) {
      parts.push(sealBlock(key, prefix, 0, new Uint8Array(0), true));
    }
    for (let offset = 0; offset < size; offset += READ_CHUNK) {
      const chunk = new Uint8Array(await blob.slice(offset, Math.min(size, offset + READ_CHUNK)).arrayBuffer());
      for (let o = 0; o < chunk.length; o += BLOCK_SIZE) {
        const data = chunk.subarray(o, Math.min(chunk.length, o + BLOCK_SIZE));
        const last = offset + o + data.length >= size;
        parts.push(sealBlock(key, prefix, index++, data, last));
      }
      wipe(chunk);
    }
  } finally {
    wipe(key);
  }
  return new Blob(parts as BlobPart[], { type: 'application/octet-stream' });
}

export function newPrefix(random: (n: number) => Uint8Array): Uint8Array {
  return random(PREFIX_BYTES);
}

export function manifestEntry(f: FileInput, prefix: Uint8Array): FileManifestEntry {
  return { field: f.field, name: f.name, type: f.type, size: f.blob.size, prefix: toBase64(prefix), block_size: BLOCK_SIZE };
}
