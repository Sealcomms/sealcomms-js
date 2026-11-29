// A small in-memory Sealcomms API used to exercise the client end to end. It follows section 7
// with the core helpers; it is test code, not a server implementation.
import nacl from 'tweetnacl';
import {
  BLOCK_SIZE,
  checkRoute,
  deriveBinding,
  detailsMessage,
  fileKey,
  formatTime,
  fromBase64,
  handshakeMessage,
  keyId,
  minuteId,
  normalizePath,
  openBlocks,
  openRequestPayload,
  publicKeyFromSecret,
  paramsString,
  exclusionsDigest,
  randomBytes,
  sealBlocks,
  sealResponse,
  signDetached,
  toBase64,
  toBase64Url,
  toHex,
  mechanismErrorBody,
  SERVER_ERROR_STATUS,
  type ServerErrorCode,
  type DownloadDescriptor
} from '../../src/core/index.js';
import { loadVector } from './vectors.js';

const keys = loadVector('key-ids.json').cases as Array<{ name: string; secret_key_b64: string; public_key_b64: string; key_id: string }>;
const byName = (n: string) => keys.find((k) => k.name === n)!;

export const SIGNING_CURRENT = byName('signing_current');
export const SIGNING_NEXT = byName('signing_next');
export const SIGNING_ROGUE = byName('signing_rogue_not_pinned');
export const TRANSPORT = byName('transport_key');
export const AUDIENCE = 'app.example.test';
export const ORIGIN = `https://${AUDIENCE}`;
export const PINNED = `${SIGNING_CURRENT.public_key_b64},${SIGNING_NEXT.public_key_b64}`;

export interface RouteContext {
  data: unknown;
  query: string;
  files: Record<string, { field: string; name: string; type: string; bytes: Uint8Array }>;
  raw: Uint8Array | null;
  rawType: string | null;
  sessionId: string | null;
  envelope: Record<string, unknown>;
}

export type RouteResult =
  | { status?: number; json?: unknown; headers?: Record<string, string>; wireHeaders?: Record<string, string> }
  | { file: { name: string | null; type: string; bytes: Uint8Array; etag?: string } };

export interface ServerLogEntry {
  method: string;
  url: string;
  headers: Record<string, string>;
  bodyText: string | null;
}

export class FakeServer {
  state: 'secure' | 'plain' | 'misconfigured' = 'secure';
  signingSecret: Uint8Array | null = fromBase64(SIGNING_CURRENT.secret_key_b64);
  transportSecret = fromBase64(TRANSPORT.secret_key_b64)!;
  /** Server clock offset relative to the shared clock, in seconds. */
  skew = 0;
  segmentSize = BLOCK_SIZE * 2;
  parallel = 2;
  omitStatement = false;
  handshakeTtl = 120;
  base = `${ORIGIN}/api`;
  bffSecrets: Record<string, string> = {};
  routes = new Map<string, (ctx: RouteContext) => RouteResult | Promise<RouteResult>>();
  handshakeRoutes = new Set<string>(['/api/v1/auth/login']);
  loginRoutes = new Set<string>(['/api/v1/auth/login']);
  excluded = new Set<string>(['/api/public/ping', '/api/public/secret']);
  /** Published exclusions (browser-facing path patterns). */
  published: string[] = ['/api/public/ping'];
  sessions = new Map<string, Uint8Array>();
  handshakes = new Map<string, { secret: Uint8Array; expires: number }>();
  nonces = new Set<string>();
  incidents: Array<{ code: string; path?: string; via: 'prelogin' | 'session' }> = [];
  log: ServerLogEntry[] = [];
  /** Intercepts a request before normal processing. */
  intercept: ((req: Request) => Response | Promise<Response> | undefined) | null = null;
  /** Error codes to answer (once each) on the next protected requests. */
  failNext: ServerErrorCode[] = [];
  detailsFailures = 0;
  handshakeStatus: number | null = null;
  handshakeSigner: Uint8Array | null = null;
  tokenCounter = 0;

  constructor(private readonly nowMs: () => number) {
    this.routes.set('POST /api/v1/auth/login', () => {
      const token = `t${++this.tokenCounter}`;
      return { status: 200, json: { token, server_time: formatTime(this.now()) } };
    });
    this.routes.set('POST /api/sealcomms/incidents', (ctx) => {
      const d = ctx.data as { code: string; path?: string };
      this.incidents.push({ code: d.code, ...(d.path ? { path: d.path } : {}), via: 'session' });
      return { status: 200, json: null };
    });
  }

  now(): number {
    return Math.floor(this.nowMs() / 1000 + this.skew);
  }

  route(method: string, path: string, fn: (ctx: RouteContext) => RouteResult | Promise<RouteResult>): void {
    this.routes.set(`${method.toUpperCase()} ${path}`, fn);
  }

  readonly fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const req = new Request(input, init);
    const clone = req.clone();
    const headers: Record<string, string> = {};
    req.headers.forEach((v, k) => (headers[k] = v));
    const ct = req.headers.get('content-type') ?? '';
    const bodyText = req.body && !ct.startsWith('multipart/') && ct !== 'application/octet-stream' ? await clone.text() : null;
    this.log.push({ method: req.method, url: req.url, headers, bodyText });
    if (this.intercept) {
      const r = await this.intercept(req);
      if (r) return r;
    }
    return this.handle(req);
  };

  private json(status: number, body: unknown, extra: Record<string, string> = {}): Response {
    return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...extra } });
  }

  error(code: ServerErrorCode): Response {
    return new Response(mechanismErrorBody(code, formatTime(this.now())), {
      status: SERVER_ERROR_STATUS[code],
      headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-sealcomms-error': code }
    });
  }

  details(audience = AUDIENCE, signedAt = this.now(), signer: Uint8Array | null = this.signingSecret): unknown {
    const d: Record<string, unknown> = { version: 'sealcomms-v1', state: this.state, server_time: formatTime(this.now()) };
    const tpub = publicKeyFromSecret(this.transportSecret);
    const kid = this.state === 'secure' ? keyId(tpub) : '';
    const pub = this.state === 'secure' ? toBase64(tpub) : '';
    if (this.state === 'secure') {
      d['key_id'] = kid;
      d['public_key'] = pub;
      d['signing_key_id'] = signer ? keyId(signer.subarray(32)) : '';
      d['signing_keys'] = signer ? [SIGNING_CURRENT.public_key_b64, SIGNING_NEXT.public_key_b64] : [];
      d['params'] = { block_size: BLOCK_SIZE, segment_size: this.segmentSize, parallel_segments: this.parallel, window_minutes: 1, nonce_bytes: 24, replay_ttl: 240 };
      d['excluded_routes'] = [...this.published];
    }
    const ps = this.state === 'secure' ? paramsString(d['params'] as never) : '';
    const ex = this.state === 'secure' ? exclusionsDigest(this.published) : '';
    if (signer && !this.omitStatement) {
      const at = formatTime(signedAt);
      d['statement'] = {
        state: this.state,
        key_id: kid,
        public_key: pub,
        signed_at: at,
        audience,
        params: ps,
        exclusions: ex,
        signing_key_id: keyId(signer.subarray(32)),
        signature: signDetached(detailsMessage(this.state, kid, pub, at, audience, ps, ex), signer)
      };
    }
    return { sealcomms: d };
  }

  private async handle(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const path = normalizePath(url.pathname);
    if (path === '/api/sealcomms/details') {
      if (this.detailsFailures > 0) {
        this.detailsFailures--;
        return new Response('down', { status: 502 });
      }
      return this.json(200, this.details());
    }
    if (path === '/api/sealcomms/handshake') return this.issueHandshake();
    if (path === '/api/sealcomms/client-incidents') {
      const b = (await req.json()) as { code: string; path?: string };
      this.incidents.push({ ...b, via: 'prelogin' });
      return this.json(202, {});
    }
    if (this.excluded.has(path) || this.state === 'plain') {
      return this.json(200, { plain: true, path, method: req.method, body: req.body ? await req.text() : null });
    }
    if (this.state === 'misconfigured') return this.error('misconfigured');
    if (req.method === 'HEAD') return this.error('unsupported_method');
    const forced = this.failNext.shift();
    if (forced) return this.error(forced);
    return this.protectedRoute(req, url, path);
  }

  private issueHandshake(): Response {
    if (this.state === 'plain') return this.error('not_enabled');
    if (this.state === 'misconfigured') return this.error('misconfigured');
    if (this.handshakeStatus) return this.json(this.handshakeStatus, {});
    const kp = nacl.box.keyPair();
    const id = toBase64Url(randomBytes(32));
    const expires = formatTime(this.now() + this.handshakeTtl);
    this.handshakes.set(id, { secret: kp.secretKey, expires: this.now() + this.handshakeTtl });
    const signer = this.handshakeSigner ?? this.signingSecret;
    const pub = toBase64(kp.publicKey);
    return this.json(200, {
      handshake: {
        id,
        public_key: pub,
        expires_at: expires,
        signing_key_id: signer ? keyId(signer.subarray(32)) : null,
        signature: signer ? signDetached(handshakeMessage(id, pub, expires, AUDIENCE), signer) : null
      }
    });
  }

  private async protectedRoute(req: Request, url: URL, path: string): Promise<Response> {
    const method = req.method.toUpperCase();
    const ct = (req.headers.get('content-type') ?? '').toLowerCase();
    const proof = req.headers.get('x-sealcomms-proof');
    let payload: unknown;
    let handshake: Record<string, unknown> | null = null;
    let form: FormData | null = null;
    let raw: Uint8Array | null = null;
    if (ct.includes('application/json') && !proof) {
      let body: unknown;
      try {
        body = await req.json();
      } catch {
        return this.error('plain_body');
      }
      if (typeof body !== 'object' || body === null || typeof (body as { request?: unknown }).request !== 'string') return this.error('plain_body');
      payload = (body as { request: string }).request;
      handshake = ((body as { handshake?: Record<string, unknown> }).handshake as Record<string, unknown>) ?? null;
    } else if (ct.startsWith('multipart/form-data')) {
      form = await req.formData();
      payload = form.get('request');
      if (typeof payload !== 'string') return this.error('plain_body');
    } else if (proof !== null) {
      payload = proof;
      const buf = new Uint8Array(await req.arrayBuffer());
      raw = buf.length > 0 ? buf : null;
    } else {
      return this.error(req.body ? 'plain_body' : 'missing_proof');
    }

    let binding: Uint8Array;
    let scope: string;
    let sessionId: string | null = null;
    if (this.handshakeRoutes.has(path)) {
      const id = handshake?.['id'];
      if (typeof id !== 'string' || id === '') return this.error('handshake_required');
      const entry = this.handshakes.get(id);
      this.handshakes.delete(id);
      if (!entry || entry.expires < this.now()) return this.error('handshake_expired');
      const cpk = fromBase64(handshake?.['public_key']);
      if (!handshake?.['public_key']) return this.error('handshake_required');
      if (!cpk || cpk.length !== 32) return this.error('handshake_invalid');
      try {
        binding = deriveBinding(entry.secret, cpk, cpk, publicKeyFromSecret(entry.secret));
      } catch {
        return this.error('handshake_invalid');
      }
      scope = `h:${id}`;
    } else {
      const auth = req.headers.get('authorization') ?? '';
      sessionId = auth.startsWith('Bearer ') ? auth.slice(7) : null;
      const b = sessionId ? this.sessions.get(sessionId) : undefined;
      if (!b) return this.error('missing_key');
      binding = b;
      scope = `s:${sessionId}`;
    }
    const now = this.now();
    const opened = openRequestPayload(binding, payload, now);
    if (!opened.ok) return this.error(opened.error);
    const env = opened.envelope;
    const route = checkRoute({ envelope: env, nonce: opened.nonce, method, path: url.pathname, query: url.search.replace(/^\?/, ''), headers: req.headers, bffSecrets: this.bffSecrets, now });
    if (!route.ok) return this.error(route.error);
    const nkey = `${scope}:${opened.minute}:${toHex(opened.nonce)}`;
    if (this.nonces.has(nkey)) return this.error('replayed');
    this.nonces.add(nkey);

    const files: RouteContext['files'] = {};
    if (form) {
      const manifest = (env['files'] ?? {}) as Record<string, { field: string; name: string; type: string; size: number; prefix: string; block_size: number }>;
      const parts = [...form.keys()].filter((k) => k !== 'request');
      if (parts.sort().join(',') !== Object.keys(manifest).sort().join(',')) return this.error('file_manifest');
      for (const [part, entry] of Object.entries(manifest)) {
        const prefix = fromBase64(entry.prefix);
        if (!prefix || prefix.length !== 16 || entry.block_size !== BLOCK_SIZE || typeof entry.field !== 'string' || entry.field === '') return this.error('file_manifest');
        const blob = form.get(part) as Blob;
        try {
          const bytes = openBlocks(new Uint8Array(await blob.arrayBuffer()), { fileKey: fileKey(opened.minuteKey, prefix), prefix, firstBlock: 0, final: true, expectedSize: entry.size });
          files[part] = { field: entry.field, name: entry.name, type: entry.type, bytes };
        } catch {
          return this.error('file_invalid');
        }
      }
    }
    let rawPlain: Uint8Array | null = null;
    let rawType: string | null = null;
    if (raw) {
      const desc = env['body'] as { prefix: string; block_size: number; size: number; type: string } | undefined;
      if (desc && (typeof desc.type !== 'string' || desc.type === '')) return this.error('file_manifest');
      rawType = desc?.type ?? null;
      if (!desc || method === 'GET' || method === 'HEAD' || method === 'DELETE') return this.error('plain_body');
      const prefix = fromBase64(desc.prefix)!;
      try {
        rawPlain = openBlocks(raw, { fileKey: fileKey(opened.minuteKey, prefix), prefix, firstBlock: 0, final: true, expectedSize: desc.size });
      } catch {
        return this.error('file_invalid');
      }
    }

    const handler = this.routes.get(`${String(env['method']).toUpperCase()} ${normalizePath(String(env['path']))}`) ?? this.routes.get(`${method} ${path}`);
    const result: RouteResult = handler
      ? await handler({ data: env['data'], query: String(env['query']), files, raw: rawPlain, rawType, sessionId, envelope: env })
      : { status: 404, json: { message: 'Not found' } };
    const rid = toBase64(opened.nonce);
    const sealNow = this.now();
    if ('file' in result) {
      const f = result.file;
      const size = f.bytes.length;
      const segments = Math.max(1, Math.ceil(size / this.segmentSize));
      const n = typeof env['segment'] === 'number' ? env['segment'] : 0;
      if (n < 0 || n >= segments) return this.error('segment_out_of_range');
      const offset = n * this.segmentSize;
      const length = Math.min(this.segmentSize, size - offset);
      const prefix = randomBytes(16);
      const descriptor: DownloadDescriptor = {
        name: f.name,
        type: f.type,
        size,
        segment: n,
        segments,
        segment_size: this.segmentSize,
        first_block: offset / BLOCK_SIZE,
        block_size: BLOCK_SIZE,
        prefix: toBase64(prefix),
        etag: f.etag ?? 'etag-1'
      };
      const sealed = sealResponse(binding, sealNow, { rid, method: String(env['method']), path: String(env['path']), status: 200, file: descriptor, data: null });
      const wire = sealBlocks(fileKey(sealed.minuteKey, prefix), prefix, f.bytes.subarray(offset, offset + length), {
        firstBlock: offset / BLOCK_SIZE,
        final: n === segments - 1
      });
      return new Response(wire as BlobPart, {
        status: 200,
        headers: { 'content-type': 'application/octet-stream', 'content-length': String(wire.length), 'cache-control': 'no-store', 'x-sealcomms-envelope': sealed.payload }
      });
    }
    const status = result.status ?? 200;
    if (status === 200 && this.loginRoutes.has(path) && sessionId === null && result.json && typeof result.json === 'object') {
      const token = (result.json as { token?: string }).token;
      if (token) this.sessions.set(token, binding);
    }
    // Allowlisted host headers are sealed into the envelope; `wireHeaders` stay on the wire (unauthenticated).
    const sealed = sealResponse(binding, sealNow, {
      rid,
      method: String(env['method']),
      path: String(env['path']),
      status,
      headers: result.headers ?? {},
      data: result.json ?? null
    });
    // Sealed JSON always travels as HTTP 200; the host status is inside the envelope (5.5).
    return this.json(200, { response: sealed.payload }, result.wireHeaders ?? {});
  }
}

export function fakeClock(startMs = Date.UTC(2026, 10, 29, 12, 34, 56)): { now: () => number; advance: (ms: number) => void; set: (ms: number) => void } {
  let t = startMs;
  return { now: () => t, advance: (ms) => void (t += ms), set: (ms) => void (t = ms) };
}

export const minute = minuteId;
