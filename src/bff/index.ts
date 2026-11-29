// `@santosalan/sealcomms/bff`: framework-agnostic helpers for a BFF (section 10) over standard
// Request / Headers / Response. Sealed bodies are forwarded byte for byte and never opened or logged.
import { routeSignature, routeString, splitPayload, NONCE_BYTES } from '../core/crypto.js';
import { formatTime, fromBase64, isPlainObject, minuteId, toBase64 } from '../core/encoding.js';
import { mechanismErrorBody, SERVER_ERROR_STATUS } from '../core/errors.js';
import { normalizePath } from '../core/query.js';
import { withinLimits } from '../core/patterns.js';
import { formatIp, isTrusted, parseIp, parseTrustedProxies } from '../core/clientip.js';

export const CLIENT_ID_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
export const ROUTE_HEADERS = ['x-sealcomms-client', 'x-sealcomms-route', 'x-sealcomms-route-signature'] as const;
/** Incoming forwarding headers are never passed through; they are rebuilt by `forwardedFrom`. */
const FORWARDING = ['x-forwarded-host', 'x-forwarded-proto', 'x-forwarded-for', 'x-forwarded-port', 'forwarded', 'x-real-ip'];
const HOP_BY_HOP = ['connection', 'keep-alive', 'proxy-connection', 'transfer-encoding', 'upgrade', 'te', 'trailer', 'host', 'content-length'];
const BODYLESS = new Set(['GET', 'HEAD']);

export interface BffConfig {
  /** SEALCOMMS_BFF_CLIENT_ID */
  clientId: string | undefined;
  /** SEALCOMMS_BFF_SECRET (at least 32 bytes) */
  secret: string | undefined;
  /** Clock in milliseconds; default Date.now. */
  now?: () => number;
}

export interface RouteHeaders {
  'x-sealcomms-client': string;
  'x-sealcomms-route': string;
  'x-sealcomms-route-signature': string;
}

export interface BffSigner {
  /** False when the client id or secret is invalid: sealed requests must then be refused with 503. */
  readonly configured: boolean;
  /** Why the signer is not configured (never contains the secret). */
  readonly problem: string | null;
  readonly clientId: string | null;
  /**
   * Signs a route (6.10). `route` is `UPPER(browser method) + " " + browser path` (see `routeOf`);
   * `apiMethod`/`apiPath` describe the request actually sent to the API.
   */
  sign(input: { route: string; apiMethod: string; apiPath: string; nonceB64: string; now?: number }): RouteHeaders;
}

/** Reads SEALCOMMS_BFF_CLIENT_ID and SEALCOMMS_BFF_SECRET from an environment object. */
export function bffConfigFromEnv(env: Record<string, string | undefined> = (globalThis as { process?: { env: Record<string, string | undefined> } }).process?.env ?? {}): BffConfig {
  return { clientId: env['SEALCOMMS_BFF_CLIENT_ID'], secret: env['SEALCOMMS_BFF_SECRET'] };
}

export function createBffSigner(config: BffConfig): BffSigner {
  const now = config.now ?? (() => Date.now());
  let problem: string | null = null;
  const id = config.clientId?.trim() ?? '';
  const secret = config.secret ?? '';
  if (!CLIENT_ID_RE.test(id)) problem = 'SEALCOMMS_BFF_CLIENT_ID is missing or invalid';
  else if (new TextEncoder().encode(secret).length < 32) problem = 'SEALCOMMS_BFF_SECRET is missing or shorter than 32 bytes';
  const configured = problem === null;
  return {
    configured,
    problem,
    clientId: configured ? id : null,
    sign({ route, apiMethod, apiPath, nonceB64, now: t }) {
      if (!configured) throw new Error(`sealcomms bff: not configured (${problem})`);
      const minute = minuteId(t ?? now() / 1000);
      const str = routeString(id, route, apiMethod, normalizePath(apiPath), minute, nonceB64);
      return {
        'x-sealcomms-client': id,
        'x-sealcomms-route': route,
        'x-sealcomms-route-signature': routeSignature(secret, str)
      };
    }
  };
}

/** `UPPER(method) + " " + path`, the path normalized as in 6.8 (query removed). */
export function routeOf(method: string, pathOrUrl: string | URL): string {
  const path = pathOrUrl instanceof URL ? pathOrUrl.pathname : pathOrUrl.split('?')[0]!;
  return `${method.toUpperCase()} ${normalizePath(path)}`;
}

/** Removes route headers a browser may have supplied (13.2); the BFF sets its own. */
export function stripRouteHeaders(headers: Headers): Headers {
  for (const h of ROUTE_HEADERS) headers.delete(h);
  return headers;
}

export type NonceResult = { kind: 'none' } | { kind: 'nonce'; nonceB64: string } | { kind: 'invalid'; carrier: 'proof' | 'json' | 'multipart' };

function nonceOfPayload(p: unknown): string | null {
  const parts = splitPayload(p);
  return parts ? toBase64(parts.nonce) : null;
}

/**
 * Obtains the nonce of a sealed request without opening anything (10.2): first 24 bytes of
 * `x-sealcomms-proof`, or of the JSON body's `request`, or the multipart `x-sealcomms-nonce` header.
 * `body` is the raw JSON body text or bytes (only needed for JSON carriers).
 */
export function extractNonce(headers: Headers, body?: string | Uint8Array | ArrayBuffer | null): NonceResult {
  // Note: a multipart request without `x-sealcomms-nonce` is an undecodable sealed carrier (10.2);
  // excluded multipart routes must be marked `excluded` in prepareApiHeaders / forwardRequest.
  const proof = headers.get('x-sealcomms-proof');
  if (proof !== null) {
    const n = nonceOfPayload(proof.trim());
    return n ? { kind: 'nonce', nonceB64: n } : { kind: 'invalid', carrier: 'proof' };
  }
  const ct = (headers.get('content-type') ?? '').toLowerCase();
  if (ct.startsWith('multipart/form-data')) {
    const h = headers.get('x-sealcomms-nonce');
    if (h === null) return { kind: 'invalid', carrier: 'multipart' };
    const raw = fromBase64(h.trim());
    return raw && raw.length === NONCE_BYTES ? { kind: 'nonce', nonceB64: toBase64(raw) } : { kind: 'invalid', carrier: 'multipart' };
  }
  if (ct.includes('json') && body !== undefined && body !== null) {
    let parsed: unknown;
    try {
      const text = typeof body === 'string' ? body : new TextDecoder().decode(body instanceof ArrayBuffer ? new Uint8Array(body) : body);
      parsed = JSON.parse(text);
    } catch {
      return { kind: 'none' };
    }
    if (!isPlainObject(parsed) || !('request' in parsed)) return { kind: 'none' };
    const n = nonceOfPayload(parsed['request']);
    return n ? { kind: 'nonce', nonceB64: n } : { kind: 'invalid', carrier: 'json' };
  }
  return { kind: 'none' };
}

/** A clear mechanism error body (5.6) answered by the BFF itself. */
export function mechanismErrorResponse(code: 'misconfigured' | 'invalid_payload' | 'route_too_long', now: number = Date.now()): Response {
  return new Response(mechanismErrorBody(code, formatTime(now / 1000)), {
    status: SERVER_ERROR_STATUS[code],
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-sealcomms-error': code }
  });
}

/** `503 misconfigured`: what a BFF without a valid secret answers to sealed requests (4.2). */
export function misconfiguredResponse(now?: number): Response {
  return mechanismErrorResponse('misconfigured', now);
}

export interface ForwardedInfo {
  /** Public host[:port] the browser used. */
  host?: string;
  /** Browser scheme (`https`). */
  proto?: string;
  /** Client IP as established by the front proxy. */
  for?: string;
}

export interface ForwardedTrust {
  /** Read incoming `x-forwarded-*` at all (default false). Requires `peer` and `trustedProxies`. */
  trustForwardedHeaders?: boolean;
  /** IPs/CIDRs of this BFF's own front proxies. */
  trustedProxies?: readonly string[] | string;
  /** Socket address of the peer that sent the request to this BFF. */
  peer?: string;
}

/**
 * Forwarded values (10.5). Explicit ones win. Incoming `x-forwarded-*` are read only when
 * `trustForwardedHeaders` is set and the socket peer is one of `trustedProxies`; otherwise the BFF's own
 * view is used (URL host and scheme). `for` is the trusted incoming chain (or nothing) with the peer
 * appended; an untrusted chain is never copied.
 */
export function forwardedFrom(request: Request, explicit: ForwardedInfo = {}, trust: ForwardedTrust = {}): ForwardedInfo {
  const url = new URL(request.url);
  const trusted =
    trust.trustForwardedHeaders === true && typeof trust.peer === 'string' && isTrusted(trust.peer, parseTrustedProxies(trust.trustedProxies));
  const fh = trusted ? firstEntry(request.headers.get('x-forwarded-host')) : null;
  const fp = trusted ? firstEntry(request.headers.get('x-forwarded-proto')) : null;
  const out: ForwardedInfo = {
    host: firstEntry(explicit.host) ?? fh ?? url.host,
    proto: firstEntry(explicit.proto) ?? fp ?? url.protocol.replace(/:$/, '')
  };
  if (explicit.for !== undefined) out.for = explicit.for;
  else {
    const chain = trusted ? (request.headers.get('x-forwarded-for') ?? '').trim() : '';
    const peer = trust.peer ? formatPeer(trust.peer) : '';
    const f = [chain, peer].filter((x) => x !== '').join(', ');
    if (f) out.for = f;
  }
  return out;
}

/**
 * The `x-forwarded-for` value a server-side client sends for the user behind `request` (F4, 10): the
 * trusted incoming chain with the socket peer appended, or the socket peer alone when it is not trusted.
 */
export function forwardedFor(request: Request, trust: ForwardedTrust): string | null {
  return forwardedFrom(request, {}, trust).for ?? null;
}

let warnedNoPeer = false;

/** Without a known socket peer the BFF cannot send `x-forwarded-for` (M4); warn once. */
function warnNoPeer(trust: ForwardedTrust | undefined, explicit: ForwardedInfo | undefined): void {
  if (warnedNoPeer || trust?.peer || explicit?.for) return;
  warnedNoPeer = true;
  try {
    console.warn('sealcomms bff: no socket peer given (trust.peer); x-forwarded-for cannot be sent and the API will key all users on the BFF');
  } catch {
    /* ignore */
  }
}

function formatPeer(peer: string): string {
  const b = parseIp(peer);
  return b ? formatIp(b) : peer.trim();
}

/** First entry of a comma-separated forwarded list (13.3), or null when empty. */
export function firstEntry(value: string | null | undefined): string | null {
  if (value === null || value === undefined) return null;
  const first = value.split(',')[0]!.trim();
  return first === '' ? null : first;
}

export function applyForwarded(headers: Headers, f: ForwardedInfo): Headers {
  const host = firstEntry(f.host);
  const proto = firstEntry(f.proto);
  if (host) headers.set('x-forwarded-host', host);
  if (proto) headers.set('x-forwarded-proto', proto);
  if (f.for) headers.set('x-forwarded-for', f.for);
  else headers.delete('x-forwarded-for');
  return headers;
}

export interface PrepareInput {
  signer: BffSigner;
  browserMethod: string;
  /** URL or path the browser called (its path goes into `x-sealcomms-route`). */
  browserUrl: string | URL;
  apiMethod?: string;
  /** URL or path of the API request (its path is signed). */
  apiUrl: string | URL;
  /** Incoming headers; copied, never mutated. */
  headers: Headers;
  /** Raw body text/bytes, needed only for the JSON carrier. */
  body?: string | Uint8Array | ArrayBuffer | null;
  forwarded?: ForwardedInfo;
  now?: number;
  /** The route is excluded from the mechanism: no nonce is looked for and no route headers are added. */
  excluded?: boolean;
}

export type PrepareResult = { ok: true; headers: Headers; signed: boolean } | { ok: false; response: Response };

/**
 * Builds the API request headers (10.2, 10.3, 10.5, 10.7): strips browser route headers and hop-by-hop
 * headers, signs when a sealed payload is present, and sets the forwarded host/proto/IP.
 */
export function prepareApiHeaders(input: PrepareInput): PrepareResult {
  const headers = new Headers(input.headers);
  stripRouteHeaders(headers);
  for (const h of [...HOP_BY_HOP, ...FORWARDING]) headers.delete(h);
  if (input.forwarded) applyForwarded(headers, input.forwarded);
  const pathOf = (u: string | URL) => normalizePath(typeof u === 'string' && !/^[a-z][a-z0-9+.-]*:/i.test(u) ? u.split('?')[0]! : new URL(u).pathname);
  // Limits first (4.6): an oversized path is refused before anything else, in constant time per byte.
  if (!withinLimits('path', pathOf(input.browserUrl)) || !withinLimits('path', pathOf(input.apiUrl))) {
    return { ok: false, response: mechanismErrorResponse('route_too_long') };
  }
  if (input.excluded) return { ok: true, headers, signed: false };
  const nonce = extractNonce(input.headers, input.body);
  if (nonce.kind === 'invalid') return { ok: false, response: mechanismErrorResponse('invalid_payload') };
  if (nonce.kind === 'none') return { ok: true, headers, signed: false };
  if (!input.signer.configured) return { ok: false, response: misconfiguredResponse() };
  const apiPath = typeof input.apiUrl === 'string' && !/^[a-z][a-z0-9+.-]*:/i.test(input.apiUrl) ? input.apiUrl.split('?')[0]! : new URL(input.apiUrl).pathname;
  const browserPath =
    typeof input.browserUrl === 'string' && !/^[a-z][a-z0-9+.-]*:/i.test(input.browserUrl) ? input.browserUrl : new URL(input.browserUrl).pathname;
  const signed = input.signer.sign({
    route: routeOf(input.browserMethod, browserPath),
    apiMethod: input.apiMethod ?? input.browserMethod,
    apiPath,
    nonceB64: nonce.nonceB64,
    now: input.now
  });
  for (const [k, v] of Object.entries(signed)) headers.set(k, v);
  return { ok: true, headers, signed: true };
}

/** Passes an API response through unchanged (status, body bytes, x-sealcomms-* headers). */
export function forwardResponse(res: Response, options: { noStore?: boolean } = {}): Response {
  const headers = new Headers(res.headers);
  // fetch implementations decode content-encoding; the decoded bytes are the sealed bytes.
  for (const h of ['content-encoding', 'content-length', 'transfer-encoding', 'connection', 'keep-alive']) headers.delete(h);
  if (options.noStore) headers.set('cache-control', 'no-store');
  const nullBody = [101, 103, 204, 205, 304].includes(res.status);
  return new Response(nullBody ? null : res.body, { status: res.status, statusText: res.statusText, headers });
}

export interface ForwardOptions {
  signer: BffSigner;
  /** Maps the browser request to the API request. The browser query string is always kept (10.4). */
  target: (browserUrl: URL, method: string) => { url: string | URL; method?: string };
  fetch?: typeof fetch;
  /** Explicit forwarded host/proto/IP; otherwise derived by `forwardedFrom` with `trust`. */
  forwarded?: ForwardedInfo;
  /** Which incoming forwarded headers to trust (default: none) and the socket peer to append. */
  trust?: ForwardedTrust;
  /** Path the browser used, when the framework rewrote `request.url`. */
  browserPath?: string;
  /** Last chance to adjust API headers (e.g. turn a session cookie into a bearer token). */
  transformHeaders?: (headers: Headers, request: Request) => void | Promise<void>;
  /** Set `cache-control: no-store` on the answer (always on for `proxyMechanismEndpoint`). */
  noStore?: boolean;
  /** Routes outside the mechanism (forwarded without nonce lookup or route headers). */
  excluded?: boolean | ((browserUrl: URL, method: string) => boolean);
}

/** Forwards a browser request to the API following section 10. */
export async function forwardRequest(request: Request, options: ForwardOptions): Promise<Response> {
  const browserUrl = new URL(request.url);
  const method = request.method.toUpperCase();
  const t = options.target(browserUrl, method);
  const apiUrl = new URL(t.url);
  apiUrl.search = browserUrl.search;
  const apiMethod = (t.method ?? method).toUpperCase();
  const ct = (request.headers.get('content-type') ?? '').toLowerCase();
  let body: ArrayBuffer | ReadableStream<Uint8Array> | null = null;
  let jsonBody: ArrayBuffer | null = null;
  if (!BODYLESS.has(method) && request.body) {
    if (ct.includes('json') && !request.headers.has('x-sealcomms-proof')) {
      jsonBody = await request.arrayBuffer();
      body = jsonBody;
    } else {
      body = request.body;
    }
  }
  const prepared = prepareApiHeaders({
    signer: options.signer,
    browserMethod: method,
    browserUrl: options.browserPath ?? browserUrl.pathname,
    apiMethod,
    apiUrl,
    headers: request.headers,
    body: jsonBody,
    forwarded: (warnNoPeer(options.trust, options.forwarded), forwardedFrom(request, options.forwarded, options.trust)),
    excluded: typeof options.excluded === 'function' ? options.excluded(browserUrl, method) : options.excluded === true
  });
  if (!prepared.ok) {
    if (body instanceof ReadableStream) await body.cancel().catch(() => undefined);
    return prepared.response;
  }
  await options.transformHeaders?.(prepared.headers, request);
  const f = options.fetch ?? globalThis.fetch;
  const init: RequestInit & { duplex?: 'half' } = { method: apiMethod, headers: prepared.headers, redirect: 'manual' };
  if (body !== null && !BODYLESS.has(apiMethod)) {
    init.body = body;
    if (body instanceof ReadableStream) init.duplex = 'half';
  }
  const res = await f(apiUrl.href, init);
  return forwardResponse(res, { noStore: options.noStore });
}

/**
 * Proxies the details or handshake endpoint (10.6): forwarded public host so the API signs the right
 * audience, and `cache-control: no-store` on the answer. No route headers are involved.
 */
export async function proxyMechanismEndpoint(
  request: Request,
  options: { apiUrl: string | URL; fetch?: typeof fetch; forwarded?: ForwardedInfo; trust?: ForwardedTrust }
): Promise<Response> {
  const headers = stripRouteHeaders(new Headers(request.headers));
  for (const h of [...HOP_BY_HOP, ...FORWARDING]) headers.delete(h);
  warnNoPeer(options.trust, options.forwarded);
  applyForwarded(headers, forwardedFrom(request, options.forwarded, options.trust));
  headers.set('cache-control', 'no-store');
  const method = request.method.toUpperCase();
  const f = options.fetch ?? globalThis.fetch;
  const init: RequestInit = { method, headers, cache: 'no-store', redirect: 'manual' };
  if (!BODYLESS.has(method) && request.body) init.body = await request.arrayBuffer();
  const res = await f(new URL(options.apiUrl).href, init);
  return forwardResponse(res, { noStore: true });
}
