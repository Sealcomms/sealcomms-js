// Request and response envelopes (6.8, 6.9), server opening (7.2.2), route binding (7.3)
// and the client response check (7.5).
import {
  NONCE_BYTES,
  constantTimeEqual,
  minuteKey,
  randomBytes,
  routeSignature,
  routeString,
  sealPayload,
  secretboxOpen,
  splitPayload
} from './crypto.js';
import { VERSION, fromUtf8, isPlainObject, minuteId, toBase64, utf8, wipe } from './encoding.js';
import { normalizePath, queriesEqual } from './query.js';

export const BLOCK_SIZE = 65536;

export interface FileManifestEntry {
  field: string;
  name: string;
  type: string;
  size: number;
  prefix: string;
  block_size: number;
}

export interface RawBodyDescriptor {
  prefix: string;
  block_size: number;
  size: number;
}

export interface DownloadDescriptor {
  name: string | null;
  type: string;
  size: number;
  segment: number;
  segments: number;
  segment_size: number;
  first_block: number;
  block_size: number;
  prefix: string;
  etag: string;
}

export interface RequestEnvelopeFields {
  method: string;
  path: string;
  query: string;
  minute: string;
  segment?: number | undefined;
  files?: Record<string, FileManifestEntry> | undefined;
  body?: RawBodyDescriptor | undefined;
  data?: unknown;
}

export interface ResponseEnvelopeFields {
  rid: string;
  method: string;
  path: string;
  minute: string;
  status: number;
  file?: DownloadDescriptor | undefined;
  data?: unknown;
}

const J = (v: unknown): string => JSON.stringify(v === undefined ? null : v);

function dataJson(fields: { data?: unknown; dataJson?: string }): string {
  return fields.dataJson ?? J(fields.data);
}

function filesJson(files: Record<string, FileManifestEntry>): string {
  return (
    '{' +
    Object.entries(files)
      .map(
        ([part, f]) =>
          J(part) +
          ':{"field":' + J(f.field) +
          ',"name":' + J(f.name) +
          ',"type":' + J(f.type) +
          ',"size":' + J(f.size) +
          ',"prefix":' + J(f.prefix) +
          ',"block_size":' + J(f.block_size) +
          '}'
      )
      .join(',') +
    '}'
  );
}

function bodyJson(b: RawBodyDescriptor): string {
  return '{"prefix":' + J(b.prefix) + ',"block_size":' + J(b.block_size) + ',"size":' + J(b.size) + '}';
}

export function descriptorJson(d: DownloadDescriptor): string {
  return (
    '{"name":' + J(d.name) +
    ',"type":' + J(d.type) +
    ',"size":' + J(d.size) +
    ',"segment":' + J(d.segment) +
    ',"segments":' + J(d.segments) +
    ',"segment_size":' + J(d.segment_size) +
    ',"first_block":' + J(d.first_block) +
    ',"block_size":' + J(d.block_size) +
    ',"prefix":' + J(d.prefix) +
    ',"etag":' + J(d.etag) +
    '}'
  );
}

/** Serializes a request envelope with the field order of 6.8. `dataJson` overrides `data` verbatim. */
export function serializeRequestEnvelope(e: RequestEnvelopeFields & { dataJson?: string }): string {
  return (
    '{"v":' + J(VERSION) +
    ',"method":' + J(e.method) +
    ',"path":' + J(e.path) +
    ',"query":' + J(e.query) +
    ',"minute":' + J(e.minute) +
    (e.segment !== undefined ? ',"segment":' + J(e.segment) : '') +
    (e.files !== undefined ? ',"files":' + filesJson(e.files) : '') +
    (e.body !== undefined ? ',"body":' + bodyJson(e.body) : '') +
    ',"data":' + dataJson(e) +
    '}'
  );
}

/** Serializes a response envelope with the field order of 6.9. */
export function serializeResponseEnvelope(e: ResponseEnvelopeFields & { dataJson?: string }): string {
  return (
    '{"v":' + J(VERSION) +
    ',"rid":' + J(e.rid) +
    ',"method":' + J(e.method) +
    ',"path":' + J(e.path) +
    ',"minute":' + J(e.minute) +
    ',"status":' + J(e.status) +
    (e.file !== undefined ? ',"file":' + descriptorJson(e.file) : '') +
    ',"data":' + dataJson(e) +
    '}'
  );
}

export interface SealedRequest {
  payload: string;
  nonce: Uint8Array;
  nonceB64: string;
  minute: string;
  /** Minute key of the envelope; needed to seal file blocks. Wipe it when done. */
  minuteKey: Uint8Array;
  plaintext: string;
}

/**
 * Seals a request envelope under the minute key of `now` (corrected clock, Unix seconds).
 * `path` is normalized (6.8); method upper-cased.
 */
export function sealRequest(
  binding: Uint8Array,
  now: number,
  fields: Omit<RequestEnvelopeFields, 'minute'> & { dataJson?: string },
  nonce: Uint8Array = randomBytes(NONCE_BYTES)
): SealedRequest {
  const minute = minuteId(now);
  const key = minuteKey(binding, minute);
  const plaintext = serializeRequestEnvelope({
    ...fields,
    method: fields.method.toUpperCase(),
    path: normalizePath(fields.path),
    minute
  });
  const payload = sealPayload(utf8(plaintext), key, nonce);
  return { payload, nonce, nonceB64: toBase64(nonce), minute, minuteKey: key, plaintext };
}

export interface SealedResponse {
  payload: string;
  minute: string;
  minuteKey: Uint8Array;
  plaintext: string;
}

/** Seals a response envelope (server side; used by JavaScript servers and tests). */
export function sealResponse(
  binding: Uint8Array,
  now: number,
  fields: Omit<ResponseEnvelopeFields, 'minute'> & { dataJson?: string },
  nonce: Uint8Array = randomBytes(NONCE_BYTES)
): SealedResponse {
  const minute = minuteId(now);
  const key = minuteKey(binding, minute);
  const plaintext = serializeResponseEnvelope({ ...fields, minute });
  return { payload: sealPayload(utf8(plaintext), key, nonce), minute, minuteKey: key, plaintext };
}

export type OpenRequestResult =
  | { ok: true; envelope: Record<string, unknown>; nonce: Uint8Array; minute: string; minuteKey: Uint8Array }
  | { ok: false; error: 'invalid_payload' | 'window_expired' };

function parseJsonObject(bytes: Uint8Array): Record<string, unknown> | null {
  try {
    const v: unknown = JSON.parse(fromUtf8(bytes));
    return isPlainObject(v) ? v : null;
  } catch {
    return null;
  }
}

/**
 * Server opening of 7.2.2 with the diagnostic skew probe.
 * `skewProbeMinutes` defaults to 10; values 0 and 1 disable the probe.
 */
export function openRequestPayload(
  binding: Uint8Array,
  payload: unknown,
  now: number,
  options: { skewProbeMinutes?: number } = {}
): OpenRequestResult {
  const parts = splitPayload(payload);
  if (!parts) return { ok: false, error: 'invalid_payload' };
  const { nonce, box } = parts;
  for (const delta of [0, -60, 60]) {
    const m = minuteId(now + delta);
    const k = minuteKey(binding, m);
    const plain = secretboxOpen(box, nonce, k);
    if (plain) {
      const env = parseJsonObject(plain);
      wipe(plain);
      if (!env || env['v'] !== VERSION) return fail(k, 'invalid_payload');
      if (env['minute'] !== m) return fail(k, 'window_expired');
      if (typeof env['method'] !== 'string' || typeof env['path'] !== 'string' || typeof env['query'] !== 'string') {
        return fail(k, 'invalid_payload');
      }
      return { ok: true, envelope: env, nonce: nonce.slice(), minute: m, minuteKey: k };
    }
    wipe(k);
  }
  const w = options.skewProbeMinutes ?? 10;
  for (let offset = -w; offset <= w; offset++) {
    if (Math.abs(offset) <= 1) continue;
    const k = minuteKey(binding, minuteId(now + 60 * offset));
    const opened = secretboxOpen(box, nonce, k);
    wipe(k);
    if (opened) {
      wipe(opened);
      return { ok: false, error: 'window_expired' };
    }
  }
  return { ok: false, error: 'invalid_payload' };
}

function fail(k: Uint8Array, error: 'invalid_payload' | 'window_expired'): OpenRequestResult {
  wipe(k);
  return { ok: false, error };
}

export type HeaderBag = Headers | Record<string, string | undefined> | undefined;

export function headerValue(headers: HeaderBag, name: string): string | undefined {
  if (!headers) return undefined;
  if (typeof (headers as Headers).get === 'function') return (headers as Headers).get(name) ?? undefined;
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers as Record<string, string | undefined>)) {
    if (k.toLowerCase() === lower) return v;
  }
  return undefined;
}

export interface RouteCheckInput {
  envelope: Record<string, unknown>;
  nonce: Uint8Array;
  /** The request as received by the API: method, path and raw query string. */
  method: string;
  path: string;
  query: string;
  headers?: HeaderBag;
  bffSecrets?: Record<string, string>;
  requireRouteSignature?: boolean;
  now: number;
}

export type RouteCheckResult = { ok: true } | { ok: false; error: 'route_signature' | 'route_signature_required' | 'route_mismatch' };

/** Route binding of 7.3 including the BFF route signature (6.10). */
export function checkRoute(input: RouteCheckInput): RouteCheckResult {
  let method = input.method.toUpperCase();
  let path = normalizePath(input.path);
  const route = headerValue(input.headers, 'x-sealcomms-route');
  if (route === undefined) {
    if (input.requireRouteSignature) return { ok: false, error: 'route_signature_required' };
  } else {
    const client = headerValue(input.headers, 'x-sealcomms-client');
    const signature = headerValue(input.headers, 'x-sealcomms-route-signature');
    const secrets = input.bffSecrets ?? {};
    const secret = client !== undefined && Object.prototype.hasOwnProperty.call(secrets, client) ? secrets[client] : undefined;
    if (client === undefined || secret === undefined || signature === undefined) return { ok: false, error: 'route_signature' };
    const nonceB64 = toBase64(input.nonce);
    let valid = false;
    for (const delta of [0, -60, 60]) {
      const expected = routeSignature(secret, routeString(client, route, method, path, minuteId(input.now + delta), nonceB64));
      if (constantTimeEqual(expected, signature)) valid = true;
    }
    if (!valid) return { ok: false, error: 'route_signature' };
    const space = route.indexOf(' ');
    if (space === -1) return { ok: false, error: 'route_mismatch' };
    method = route.slice(0, space).toUpperCase();
    path = normalizePath(route.slice(space + 1));
  }
  const env = input.envelope;
  if (
    String(env['method']).toUpperCase() !== method ||
    normalizePath(String(env['path'])) !== path ||
    !queriesEqual(String(env['query']), input.query)
  ) {
    return { ok: false, error: 'route_mismatch' };
  }
  return { ok: true };
}

export interface ResponseRequestContext {
  nonce: Uint8Array;
  method: string;
  path: string;
}

export type OpenResponseResult =
  | { ok: true; envelope: Record<string, unknown>; status: number; data: unknown; minute: string; minuteKey: Uint8Array }
  | { ok: false; error: 'response_invalid' | 'response_window' | 'rid_mismatch' };

/**
 * Client check of a sealed response (7.5). `now` is the corrected client clock; `httpStatus` is the wire
 * status, which MUST be 200. The authoritative host status is the envelope `status` (returned as `status`).
 * The minute key of the accepted envelope is returned for download descriptors; wipe it after use.
 */
export function openResponsePayload(
  binding: Uint8Array,
  payload: unknown,
  now: number,
  httpStatus: number,
  request: ResponseRequestContext
): OpenResponseResult {
  const parts = splitPayload(payload);
  if (!parts) return { ok: false, error: 'response_invalid' };
  const { nonce, box } = parts;
  for (const delta of [0, -60, 60]) {
    const m = minuteId(now + delta);
    const k = minuteKey(binding, m);
    const plain = secretboxOpen(box, nonce, k);
    if (!plain) {
      wipe(k);
      continue;
    }
    const env = parseJsonObject(plain);
    wipe(plain);
    let error: 'response_invalid' | 'response_window' | 'rid_mismatch' | null = null;
    if (!env || env['v'] !== VERSION) error = 'response_invalid';
    else if (env['minute'] !== m) error = 'response_window';
    else if (env['rid'] !== toBase64(request.nonce)) error = 'rid_mismatch';
    else if (
      env['method'] !== request.method.toUpperCase() ||
      env['path'] !== normalizePath(request.path) ||
      httpStatus !== 200 ||
      typeof env['status'] !== 'number' ||
      !Number.isInteger(env['status']) ||
      env['status'] < 100 ||
      env['status'] > 599
    ) {
      error = 'response_invalid';
    }
    if (error || !env) {
      wipe(k);
      return { ok: false, error: error ?? 'response_invalid' };
    }
    return { ok: true, envelope: env, status: env['status'] as number, data: env['data'] ?? null, minute: m, minuteKey: k };
  }
  return { ok: false, error: 'response_invalid' };
}
