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
import { normalizePath, queriesEqual, queryNamesValid } from './query.js';
import { parseStrictJson, isWellFormedValue, type StrictJson } from './json.js';
import { compilePattern, matchPattern, withinLimits, type CompiledPattern } from './patterns.js';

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
  /** Media type of the plaintext (non-empty), e.g. `text/plain;charset=utf-8` (9.3). */
  type: string;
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
  /** Sealed host response headers: lowercase names, string values (sorted when serialized). */
  headers?: Record<string, string> | undefined;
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
  return '{"prefix":' + J(b.prefix) + ',"block_size":' + J(b.block_size) + ',"size":' + J(b.size) + ',"type":' + J(b.type) + '}';
}

function byteCompare(a: string, b: string): number {
  const x = new TextEncoder().encode(a);
  const y = new TextEncoder().encode(b);
  const n = Math.min(x.length, y.length);
  for (let i = 0; i < n; i++) if (x[i] !== y[i]) return x[i]! - y[i]!;
  return x.length - y.length;
}

function headersJson(h: Record<string, string> | undefined): string {
  const keys = Object.keys(h ?? {}).sort(byteCompare);
  return '{' + keys.map((k) => J(k) + ':' + J(h![k])).join(',') + '}';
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
    ',"headers":' + headersJson(e.headers) +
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
  if (!isWellFormedValue(fields.data) || !isWellFormedValue(fields.files) || !isWellFormedValue(fields.body)) {
    throw new TypeError('sealcomms: refusing to seal strings with lone surrogates');
  }
  const key = minuteKey(binding, minute, 'req');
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
  if (!isWellFormedValue(fields.data) || !isWellFormedValue(fields.headers)) {
    throw new TypeError('sealcomms: refusing to seal strings with lone surrogates');
  }
  const key = minuteKey(binding, minute, 'res');
  const plaintext = serializeResponseEnvelope({ ...fields, minute });
  return { payload: sealPayload(utf8(plaintext), key, nonce), minute, minuteKey: key, plaintext };
}

export type OpenRequestResult =
  | { ok: true; envelope: Record<string, unknown>; nonce: Uint8Array; minute: string; minuteKey: Uint8Array }
  | { ok: false; error: 'invalid_payload' | 'window_expired' };

function parseJsonObject(bytes: Uint8Array): StrictJson | null {
  try {
    const j = parseStrictJson(bytes);
    return isPlainObject(j.value) ? j : null;
  } catch {
    return null;
  }
}

/** A transport integer: present as a number written as an integer literal. */
function intAt(j: StrictJson, path: string, v: unknown): boolean {
  return typeof v === 'number' && !j.nonIntegers.has(path);
}

const TRANSPORT_INT_KEYS = ['size', 'segment', 'segments', 'segment_size', 'first_block', 'block_size'];

function nestedIntsOk(j: StrictJson, base: string, obj: unknown): boolean {
  if (!isPlainObject(obj)) return true;
  for (const k of TRANSPORT_INT_KEYS) if (k in obj && !intAt(j, `${base}/${k}`, obj[k])) return false;
  return true;
}

function requestTransportOk(j: StrictJson): boolean {
  const env = j.value as Record<string, unknown>;
  if ('segment' in env && !intAt(j, '/segment', env['segment'])) return false;
  if (!nestedIntsOk(j, '/body', env['body'])) return false;
  if (isPlainObject(env['files'])) {
    for (const [k, f] of Object.entries(env['files'])) if (!nestedIntsOk(j, `/files/${k}`, f)) return false;
  }
  return true;
}

const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9a-z-]+$/;

function responseTransportOk(j: StrictJson): boolean {
  const env = j.value as Record<string, unknown>;
  if (!intAt(j, '/status', env['status'])) return false;
  const h = env['headers'];
  if (!isPlainObject(h)) return false;
  for (const [k, v] of Object.entries(h)) if (!HEADER_NAME.test(k) || typeof v !== 'string') return false;
  return nestedIntsOk(j, '/file', env['file']);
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
    const k = minuteKey(binding, m, 'req');
    const plain = secretboxOpen(box, nonce, k);
    if (plain) {
      const parsed = parseJsonObject(plain);
      const env = parsed && requestTransportOk(parsed) ? (parsed.value as Record<string, unknown>) : null;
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
    const k = minuteKey(binding, minuteId(now + 60 * offset), 'req');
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
  /**
   * Per-client route allowlist (7.3.1). When given, a client without an entry (or with an empty list) is
   * allowed nothing. When omitted, every route is allowed (non-production only).
   */
  bffRoutes?: Record<string, readonly BffRouteMapping[]>;
  /** For session requests: the BFF client bound to the session (`null` = direct). Omit for handshake routes. */
  sessionBffClient?: string | null;
  now: number;
}

export interface BffRouteMapping {
  /** `<METHOD or *> <path pattern>` */
  browser: string;
  api: string;
}

export type RouteCheckResult =
  | { ok: true; bffClient: string | null }
  | {
      ok: false;
      error: 'route_signature' | 'route_signature_required' | 'route_mismatch' | 'route_not_allowed' | 'client_mismatch' | 'route_too_long' | 'invalid_query';
    };

interface CompiledMapping {
  method: string;
  pattern: CompiledPattern;
}

function compileMapping(spec: string): CompiledMapping {
  const space = spec.indexOf(' ');
  if (space === -1) throw new TypeError(`invalid bff route ${JSON.stringify(spec)}`);
  const method = spec.slice(0, space).trim();
  if (method !== '*' && !/^[A-Z]+$/.test(method)) throw new TypeError(`invalid bff route method ${JSON.stringify(method)}`);
  const pattern = compilePattern(spec.slice(space + 1).trim());
  if (pattern.kind !== 'path') throw new TypeError(`bff routes use path patterns: ${JSON.stringify(spec)}`);
  return { method, pattern };
}

/** Allowlist check of 7.3.1 with correlated `{name}` placeholders. Throws TypeError on invalid mappings. */
export function bffRouteAllowed(
  mappings: readonly BffRouteMapping[],
  browser: { method: string; path: string },
  api: { method: string; path: string }
): boolean {
  for (const m of mappings) {
    const b = compileMapping(m.browser);
    const a = compileMapping(m.api);
    for (const ph of a.pattern.placeholders) {
      if (!b.pattern.placeholders.includes(ph)) throw new TypeError(`placeholder {${ph}} of ${m.api} missing in ${m.browser}`);
    }
    if (b.method !== '*' && b.method !== browser.method.toUpperCase()) continue;
    if (a.method !== '*' && a.method !== api.method.toUpperCase()) continue;
    const bc = matchPattern(b.pattern, 'path', normalizePath(browser.path));
    const ac = matchPattern(a.pattern, 'path', normalizePath(api.path));
    if (!bc || !ac) continue;
    if (a.pattern.placeholders.every((ph) => bc[ph] === ac[ph])) return true;
  }
  return false;
}

/** Route binding of 7.3 including the BFF route signature (6.10). */
export function checkRoute(input: RouteCheckInput): RouteCheckResult {
  let method = input.method.toUpperCase();
  let path = normalizePath(input.path);
  let bffClient: string | null = null;
  const route = headerValue(input.headers, 'x-sealcomms-route');
  if (!withinLimits('path', path)) return { ok: false, error: 'route_too_long' };
  if (route !== undefined) {
    const sp = route.indexOf(' ');
    if (sp !== -1 && !withinLimits('path', normalizePath(route.slice(sp + 1)))) return { ok: false, error: 'route_too_long' };
  }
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
    const browserMethod = route.slice(0, space).toUpperCase();
    const browserPath = normalizePath(route.slice(space + 1));
    if (input.bffRoutes) {
      const list = Object.prototype.hasOwnProperty.call(input.bffRoutes, client) ? input.bffRoutes[client] : undefined;
      if (!list || !bffRouteAllowed(list, { method: browserMethod, path: browserPath }, { method, path })) {
        return { ok: false, error: 'route_not_allowed' };
      }
    }
    method = browserMethod;
    path = browserPath;
    bffClient = client;
  }
  if (input.sessionBffClient !== undefined && input.sessionBffClient !== bffClient) return { ok: false, error: 'client_mismatch' };
  if (!queryNamesValid(input.query)) return { ok: false, error: 'invalid_query' };
  const env = input.envelope;
  if (
    String(env['method']).toUpperCase() !== method ||
    normalizePath(String(env['path'])) !== path ||
    !queriesEqual(String(env['query']), input.query)
  ) {
    return { ok: false, error: 'route_mismatch' };
  }
  return { ok: true, bffClient };
}

export interface ResponseRequestContext {
  nonce: Uint8Array;
  method: string;
  path: string;
}

export type OpenResponseResult =
  | { ok: true; envelope: Record<string, unknown>; status: number; headers: Record<string, string>; data: unknown; minute: string; minuteKey: Uint8Array }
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
    const k = minuteKey(binding, m, 'res');
    const plain = secretboxOpen(box, nonce, k);
    if (!plain) {
      wipe(k);
      continue;
    }
    const parsed = parseJsonObject(plain);
    wipe(plain);
    const env = parsed ? (parsed.value as Record<string, unknown>) : null;
    let error: 'response_invalid' | 'response_window' | 'rid_mismatch' | null = null;
    if (!parsed || !env || env['v'] !== VERSION) error = 'response_invalid';
    else if (env['minute'] !== m) error = 'response_window';
    else if (env['rid'] !== toBase64(request.nonce)) error = 'rid_mismatch';
    else if (
      env['method'] !== request.method.toUpperCase() ||
      env['path'] !== normalizePath(request.path) ||
      httpStatus !== 200 ||
      typeof env['status'] !== 'number' ||
      !Number.isInteger(env['status']) ||
      env['status'] < 100 ||
      env['status'] > 599 ||
      !responseTransportOk(parsed!)
    ) {
      error = 'response_invalid';
    }
    if (error || !env) {
      wipe(k);
      return { ok: false, error: error ?? 'response_invalid' };
    }
    return {
      ok: true,
      envelope: env,
      status: env['status'] as number,
      headers: { ...(env['headers'] as Record<string, string>) },
      data: env['data'] ?? null,
      minute: m,
      minuteKey: k
    };
  }
  return { ok: false, error: 'response_invalid' };
}
