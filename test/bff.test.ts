import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  bffConfigFromEnv,
  createBffSigner,
  extractNonce,
  forwardRequest,
  forwardResponse,
  forwardedFrom,
  forwardedFor,
  misconfiguredResponse,
  prepareApiHeaders,
  proxyMechanismEndpoint,
  routeOf
} from '../src/bff/index.js';
import { SealcommsClient, memoryStorage } from '../src/index.js';
import { bffRouteAllowed } from '../src/core/index.js';
import { toBase64 } from '../src/core/index.js';
import { AUDIENCE, FakeServer, PINNED } from './helpers/fake-server.js';
import { loadVector } from './helpers/vectors.js';
import { useClock } from './helpers/setup.js';

const SECRET = 'web-bff-secret-0123456789abcdef-0123456789';
const NONCE = new Uint8Array(24).map((_, i) => i);
const PAYLOAD = toBase64(new Uint8Array(64).map((_, i) => (i < 24 ? i : 200)));

describe('BFF signer (4.2, 6.10)', () => {
  it('reproduces every bff-route.json signature', () => {
    const v = loadVector('bff-route.json');
    for (const c of v.cases) {
      const signer = createBffSigner({ clientId: c.client, secret: c.secret });
      const h = signer.sign({ route: c.route, apiMethod: c.api_method, apiPath: c.api_path, nonceB64: c.nonce_b64, now: c.timestamp });
      expect(h).toEqual({ 'x-sealcomms-client': c.client, 'x-sealcomms-route': c.route, 'x-sealcomms-route-signature': c.signature });
    }
  });

  it('uses its own clock for the minute', () => {
    const v = loadVector('bff-route.json').cases[0];
    const signer = createBffSigner({ clientId: v.client, secret: v.secret, now: () => v.timestamp * 1000 - 5000 });
    expect(signer.sign({ route: v.route, apiMethod: v.api_method, apiPath: v.api_path, nonceB64: v.nonce_b64 })['x-sealcomms-route-signature']).toBe(v.signature);
  });

  it.each([
    [undefined, SECRET],
    ['Web', SECRET],
    ['-web', SECRET],
    ['a'.repeat(33), SECRET],
    ['web', undefined],
    ['web', 'short-secret']
  ])('is not configured for id %s', (clientId, secret) => {
    const s = createBffSigner({ clientId, secret });
    expect(s.configured).toBe(false);
    expect(s.problem).not.toContain(SECRET);
    expect(() => s.sign({ route: 'GET /', apiMethod: 'GET', apiPath: '/', nonceB64: toBase64(NONCE) })).toThrow();
  });

  it('reads SEALCOMMS_BFF_CLIENT_ID and SEALCOMMS_BFF_SECRET', () => {
    expect(bffConfigFromEnv({ SEALCOMMS_BFF_CLIENT_ID: 'web', SEALCOMMS_BFF_SECRET: SECRET })).toEqual({ clientId: 'web', secret: SECRET });
  });

  it('builds normalized route strings', () => {
    expect(routeOf('post', '/bff/notes/7/?x=1')).toBe('POST /bff/notes/7');
    expect(routeOf('get', new URL('https://h/')) ).toBe('GET /');
  });
});

describe('nonce extraction (10.2)', () => {
  it('reads the proof header, the JSON request and the multipart nonce header', () => {
    expect(extractNonce(new Headers({ 'x-sealcomms-proof': PAYLOAD }))).toEqual({ kind: 'nonce', nonceB64: toBase64(NONCE) });
    expect(extractNonce(new Headers({ 'content-type': 'application/json' }), JSON.stringify({ handshake: {}, request: PAYLOAD }))).toEqual({ kind: 'nonce', nonceB64: toBase64(NONCE) });
    expect(extractNonce(new Headers({ 'content-type': 'application/json' }), new TextEncoder().encode(JSON.stringify({ request: PAYLOAD })))).toMatchObject({ kind: 'nonce' });
    expect(extractNonce(new Headers({ 'content-type': 'multipart/form-data; boundary=x', 'x-sealcomms-nonce': toBase64(NONCE) }))).toEqual({ kind: 'nonce', nonceB64: toBase64(NONCE) });
  });

  it('finds no nonce on plain or excluded requests', () => {
    expect(extractNonce(new Headers())).toEqual({ kind: 'none' });
    expect(extractNonce(new Headers({ 'content-type': 'application/json' }), '{"code":"x"}')).toEqual({ kind: 'none' });
    expect(extractNonce(new Headers({ 'content-type': 'application/json' }), 'not json')).toEqual({ kind: 'none' });
  });

  it('flags undecodable carriers', () => {
    expect(extractNonce(new Headers({ 'x-sealcomms-proof': '***' }))).toEqual({ kind: 'invalid', carrier: 'proof' });
    expect(extractNonce(new Headers({ 'x-sealcomms-proof': toBase64(new Uint8Array(30)) }))).toEqual({ kind: 'invalid', carrier: 'proof' });
    expect(extractNonce(new Headers({ 'content-type': 'application/json' }), '{"request":"AAAA"}')).toEqual({ kind: 'invalid', carrier: 'json' });
    expect(extractNonce(new Headers({ 'content-type': 'multipart/form-data', 'x-sealcomms-nonce': toBase64(new Uint8Array(23)) }))).toEqual({ kind: 'invalid', carrier: 'multipart' });
    expect(extractNonce(new Headers({ 'content-type': 'multipart/form-data; boundary=x' }))).toEqual({ kind: 'invalid', carrier: 'multipart' });
  });
});

describe('API header preparation (10.3, 10.5, 10.7)', () => {
  const signer = createBffSigner({ clientId: 'web', secret: SECRET, now: () => 1795955696000 });

  it('strips browser-supplied route headers and signs with the final API method and path', () => {
    const headers = new Headers({
      'x-sealcomms-proof': PAYLOAD,
      'x-sealcomms-client': 'admin',
      'x-sealcomms-route': 'GET /evil',
      'x-sealcomms-route-signature': 'forged',
      host: 'bff.internal',
      authorization: 'Bearer t'
    });
    const r = prepareApiHeaders({
      signer,
      browserMethod: 'POST',
      browserUrl: 'https://app.example.test/bff/notes/7/?x=1',
      apiMethod: 'put',
      apiUrl: 'http://api.internal/api/v1/notes/7?x=1',
      headers,
      forwarded: { host: 'app.example.test:8443', proto: 'https', for: '203.0.113.9' }
    });
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const expected = signer.sign({ route: 'POST /bff/notes/7', apiMethod: 'PUT', apiPath: '/api/v1/notes/7', nonceB64: toBase64(NONCE) });
    expect(r.headers.get('x-sealcomms-client')).toBe('web');
    expect(r.headers.get('x-sealcomms-route')).toBe('POST /bff/notes/7');
    expect(r.headers.get('x-sealcomms-route-signature')).toBe(expected['x-sealcomms-route-signature']);
    expect(r.headers.get('x-sealcomms-proof')).toBe(PAYLOAD);
    expect(r.headers.get('host')).toBeNull();
    expect(r.headers.get('authorization')).toBe('Bearer t');
    expect(r.headers.get('x-forwarded-host')).toBe('app.example.test:8443');
    expect(r.headers.get('x-forwarded-proto')).toBe('https');
    expect(r.headers.get('x-forwarded-for')).toBe('203.0.113.9');
    expect(headers.get('x-sealcomms-client')).toBe('admin');
  });

  it('adds no route headers without a nonce, even when the browser sent some', () => {
    const r = prepareApiHeaders({
      signer,
      browserMethod: 'GET',
      browserUrl: '/bff/public',
      apiUrl: 'http://api.internal/api/public',
      headers: new Headers({ 'x-sealcomms-route': 'GET /x' })
    });
    expect(r.ok && [...r.headers.keys()].filter((k) => k.startsWith('x-sealcomms-'))).toEqual([]);
  });

  it('answers 503 misconfigured for sealed requests when the secret is invalid', async () => {
    const bad = createBffSigner({ clientId: 'web', secret: 'short' });
    const r = prepareApiHeaders({ signer: bad, browserMethod: 'GET', browserUrl: '/bff/x', apiUrl: 'http://api/x', headers: new Headers({ 'x-sealcomms-proof': PAYLOAD }) });
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.response.status).toBe(503);
    expect(r.response.headers.get('x-sealcomms-error')).toBe('misconfigured');
    expect(r.response.headers.get('cache-control')).toBe('no-store');
    const body = (await r.response.json()) as { sealcomms_error: { code: string; server_time: string } };
    expect(body.sealcomms_error.code).toBe('misconfigured');
    expect(body.sealcomms_error.server_time).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
    // Plain/excluded requests still pass.
    expect(prepareApiHeaders({ signer: bad, browserMethod: 'GET', browserUrl: '/bff/x', apiUrl: 'http://api/x', headers: new Headers() }).ok).toBe(true);
  });

  it('forwards excluded routes without nonce lookup, even multipart without a nonce header', () => {
    const headers = new Headers({ 'content-type': 'multipart/form-data; boundary=x', 'x-sealcomms-route': 'GET /x' });
    expect(prepareApiHeaders({ signer, browserMethod: 'POST', browserUrl: '/bff/up', apiUrl: 'http://a/up', headers }).ok).toBe(false);
    const r = prepareApiHeaders({ signer, browserMethod: 'POST', browserUrl: '/bff/up', apiUrl: 'http://a/up', headers, excluded: true });
    expect(r.ok && r.signed).toBe(false);
    expect(r.ok && r.headers.get('x-sealcomms-route')).toBeNull();
  });

  it('does not trust incoming forwarded headers by default and appends the peer', () => {
    const req = new Request('https://bff.example.test/x', {
      headers: { 'x-forwarded-host': 'evil.example', 'x-forwarded-proto': 'http', 'x-forwarded-for': '1.2.3.4' }
    });
    expect(forwardedFrom(req)).toEqual({ host: 'bff.example.test', proto: 'https' });
    expect(forwardedFrom(req, {}, { peer: '203.0.113.9' })).toEqual({ host: 'bff.example.test', proto: 'https', for: '203.0.113.9' });
    // Trusted flag without a matching peer: still not trusted.
    expect(forwardedFrom(req, {}, { trustForwardedHeaders: true, trustedProxies: ['10.0.0.0/8'], peer: '203.0.113.9' })).toEqual({
      host: 'bff.example.test',
      proto: 'https',
      for: '203.0.113.9'
    });
    // A list without the flag: not trusted.
    expect(forwardedFrom(req, {}, { trustedProxies: ['10.0.0.0/8'], peer: '10.0.0.2' }).host).toBe('bff.example.test');
  });

  it('trusts forwarded headers from its own trusted proxies, first entry of lists, peer appended', () => {
    const req = new Request('http://bff.internal/x', {
      headers: { 'x-forwarded-host': 'app.example.test:8443, proxy.internal', 'x-forwarded-proto': 'https,http', 'x-forwarded-for': '198.51.100.1' }
    });
    expect(forwardedFrom(req, {}, { trustForwardedHeaders: true, trustedProxies: '10.0.0.0/8', peer: '10.0.0.2' })).toEqual({
      host: 'app.example.test:8443',
      proto: 'https',
      for: '198.51.100.1, 10.0.0.2'
    });
    const r = prepareApiHeaders({
      signer,
      browserMethod: 'GET',
      browserUrl: '/b',
      apiUrl: 'http://a/b',
      headers: new Headers({ 'x-forwarded-for': '6.6.6.6', 'x-real-ip': '6.6.6.6' }),
      forwarded: { host: 'a.test, b.test', proto: ' https , http' }
    });
    expect(r.ok && r.headers.get('x-forwarded-host')).toBe('a.test');
    expect(r.ok && r.headers.get('x-forwarded-proto')).toBe('https');
    expect(r.ok && r.headers.get('x-forwarded-for')).toBeNull();
    expect(r.ok && r.headers.get('x-real-ip')).toBeNull();
  });

  it('forwardRequest never copies an untrusted incoming chain', async () => {
    let seen: Headers | null = null;
    await forwardRequest(new Request('https://app.example.test/bff/x', { headers: { 'x-forwarded-for': '1.1.1.1', 'x-forwarded-host': 'evil' } }), {
      signer,
      target: () => ({ url: 'http://api.internal/api/x' }),
      trust: { peer: '203.0.113.9' },
      fetch: async (_i, init) => {
        seen = new Headers(init?.headers);
        return new Response('{}');
      }
    });
    expect(seen!.get('x-forwarded-for')).toBe('203.0.113.9');
    expect(seen!.get('x-forwarded-host')).toBe('app.example.test');
  });

  it('refuses oversized browser or API paths with 414 route_too_long', async () => {
    const long = `/bff/${'x'.repeat(2100)}`;
    const r = prepareApiHeaders({ signer, browserMethod: 'GET', browserUrl: long, apiUrl: 'http://a/b', headers: new Headers({ 'x-sealcomms-proof': PAYLOAD }) });
    expect(!r.ok && r.response.status).toBe(414);
    expect(!r.ok && r.response.headers.get('x-sealcomms-error')).toBe('route_too_long');
    const deep = prepareApiHeaders({ signer, browserMethod: 'GET', browserUrl: '/b', apiUrl: `http://a/${'s/'.repeat(70)}`, headers: new Headers() });
    expect(!deep.ok && deep.response.status).toBe(414);
  });

  it('does not block the event loop on pathological routes', async () => {
    const v = loadVector('route-patterns.json');
    const mappings = v.pathological.map((c: { pattern: string }) => ({ browser: `GET ${c.pattern}`, api: `GET ${c.pattern}` }));
    let ticks = 0;
    const timer = setInterval(() => ticks++, 1);
    const t0 = performance.now();
    for (let i = 0; i < 2000; i++) {
      for (const c of v.pathological) {
        bffRouteAllowed(mappings, { method: 'GET', path: c.subject }, { method: 'GET', path: c.subject });
        prepareApiHeaders({ signer, browserMethod: 'GET', browserUrl: c.subject, apiUrl: `http://a${c.subject}`, headers: new Headers({ 'x-sealcomms-proof': PAYLOAD }) });
      }
      if (i % 200 === 0) await new Promise((r) => setTimeout(r, 0));
    }
    const elapsed = performance.now() - t0;
    clearInterval(timer);
    expect(elapsed).toBeLessThan(2000);
    expect(ticks).toBeGreaterThan(0);
    // A 2049-byte path is refused without matching.
    const tooLong = `/a/${'a/'.repeat(1023)}b`;
    const t1 = performance.now();
    for (let i = 0; i < 1000; i++) prepareApiHeaders({ signer, browserMethod: 'GET', browserUrl: tooLong, apiUrl: 'http://a/b', headers: new Headers() });
    expect(performance.now() - t1).toBeLessThan(1000);
  });

  it('forwardedFor builds the SSR x-forwarded-for value (F4)', () => {
    const req = new Request('https://app.example.test/page', { headers: { 'x-forwarded-for': '198.51.100.1' } });
    expect(forwardedFor(req, { peer: '203.0.113.9' })).toBe('203.0.113.9');
    expect(forwardedFor(req, { trustForwardedHeaders: true, trustedProxies: ['10.0.0.0/8'], peer: '10.0.0.2' })).toBe('198.51.100.1, 10.0.0.2');
    expect(forwardedFor(req, {})).toBeNull();
  });

  it('sends the socket peer as x-forwarded-for when the peer is not trusted', () => {
    const req = new Request('https://bff.example.test/x', { headers: { 'x-forwarded-for': '1.1.1.1' } });
    const f = forwardedFrom(req, {}, { trustForwardedHeaders: true, trustedProxies: ['10.0.0.0/8'], peer: '::ffff:203.0.113.9' });
    expect(f.for).toBe('203.0.113.9');
  });

  it('answers 400 invalid_payload for an undecodable sealed carrier', () => {
    const r = prepareApiHeaders({ signer, browserMethod: 'GET', browserUrl: '/b', apiUrl: 'http://a/b', headers: new Headers({ 'x-sealcomms-proof': 'x' }) });
    expect(!r.ok && r.response.status).toBe(400);
  });

  it('misconfiguredResponse has the mechanism error shape', async () => {
    const res = misconfiguredResponse(Date.UTC(2026, 10, 29, 12, 34, 56));
    expect(await res.json()).toEqual({ sealcomms_error: { code: 'misconfigured', server_time: '2026-11-29T12:34:56Z' } });
  });
});

describe('response forwarding (10.1, 10.6)', () => {
  it('keeps status, body bytes and x-sealcomms headers', async () => {
    const api = new Response('{"response":"abc"}', { status: 422, headers: { 'x-sealcomms-error': 'x', 'x-sealcomms-envelope': 'E', 'content-encoding': 'gzip', 'content-type': 'application/json' } });
    const out = forwardResponse(api);
    expect(out.status).toBe(422);
    expect(out.headers.get('x-sealcomms-envelope')).toBe('E');
    expect(out.headers.get('x-sealcomms-error')).toBe('x');
    expect(out.headers.get('content-encoding')).toBeNull();
    expect(await out.text()).toBe('{"response":"abc"}');
  });

  it('proxies the details endpoint with no-store and the forwarded public host', async () => {
    let seen: Headers | null = null;
    const res = await proxyMechanismEndpoint(new Request('https://app.example.test/bff/sealcomms/details', { headers: { 'x-sealcomms-route': 'x' } }), {
      apiUrl: 'http://api.internal/api/sealcomms/details',
      fetch: async (_i, init) => {
        seen = new Headers(init?.headers);
        return new Response('{}', { status: 200, headers: { 'cache-control': 'max-age=60' } });
      }
    });
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(seen!.get('x-forwarded-host')).toBe('app.example.test');
    expect(seen!.get('x-forwarded-proto')).toBe('https');
    expect(seen!.get('x-sealcomms-route')).toBeNull();
  });
});

describe('end to end through a BFF', () => {
  beforeEach(() => useClock());
  afterEach(() => vi.useRealTimers());

  function setup(secret = SECRET) {
    const server = new FakeServer(() => Date.now());
    server.bffSecrets = { web: SECRET };
    const signer = createBffSigner({ clientId: 'web', secret });
    const apiFetches: Request[] = [];
    const apiFetch: typeof fetch = async (input, init) => {
      const r = new Request(input, init);
      apiFetches.push(r.clone());
      return server.fetch(r);
    };
    const bff = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const req = new Request(input, init);
      const url = new URL(req.url);
      const apiPath = url.pathname.replace(/^\/bff\//, '/api/');
      if (url.pathname.startsWith('/bff/sealcomms/')) return proxyMechanismEndpoint(req, { apiUrl: `http://api.internal${apiPath}`, fetch: apiFetch });
      // The BFF exposes PUT /api/v1/notes/:id as POST /bff/v1/notes/:id/update.
      const m = /^\/api\/v1\/notes\/(\d+)\/update$/.exec(apiPath);
      return forwardRequest(req, {
        signer,
        fetch: apiFetch,
        target: () => (m ? { url: `http://api.internal/api/v1/notes/${m[1]}`, method: 'PUT' } : { url: `http://api.internal${apiPath}` })
      });
    };
    const client = new SealcommsClient({
      apiBase: `https://${AUDIENCE}/bff`,
      audience: AUDIENCE,
      pinnedSigningKeys: PINNED,
      handshakeRoutes: ['/v1/auth/login'],
      fetch: bff,
      storage: memoryStorage(),
      bindingStorage: 'plain',
      wrapKeyStore: null,
      logger: { warn: () => undefined }
    });
    server.loginRoutes.add('/api/v1/auth/login');
    return { server, client, apiFetches };
  }

  it('logs in, maps routes and forwards sealed bodies untouched', async () => {
    const { server, client, apiFetches } = setup();
    await client.start();
    expect(client.state).toBe('SECURE');
    const login = await client.fetch('/v1/auth/login', { method: 'POST', body: { email: 'a', password: 'b' } });
    expect(login.status).toBe(200);
    const token = ((await login.json()) as { token: string }).token;
    server.route('PUT', '/api/v1/notes/7', (ctx) => ({ status: 200, json: { updated: ctx.data } }));
    const res = await client.fetch('/v1/notes/7/update?x=1', { method: 'POST', headers: { authorization: `Bearer ${token}` }, body: { title: 'n' } });
    expect(await res.json()).toEqual({ updated: { title: 'n' } });
    const last = apiFetches.at(-1)!;
    expect(last.method).toBe('PUT');
    expect(new URL(last.url).search).toBe('?x=1');
    expect(last.headers.get('x-sealcomms-route')).toBe('POST /bff/v1/notes/7/update');
    expect(last.headers.get('x-sealcomms-client')).toBe('web');
    const sent = server.log.at(-1)!;
    expect(sent.bodyText).toMatch(/^\{"request":"[A-Za-z0-9+/=]+"\}$/);
  });

  it('is refused by the API when the BFF signs with a wrong secret', async () => {
    const { client, server } = setup('another-secret-that-is-long-enough-0000');
    await client.start();
    await expect(client.fetch('/v1/auth/login', { method: 'POST', body: {} })).rejects.toMatchObject({ code: 'route_signature' });
    void server;
  });
});
