import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SealcommsError, createSecureFetch, memoryStorage, SealcommsClient } from '../src/index.js';
import { formatTime, fromBase64, toBase64 } from '../src/core/index.js';
import { AUDIENCE, FakeServer, PINNED, SIGNING_CURRENT, SIGNING_NEXT, SIGNING_ROGUE, TRANSPORT } from './helpers/fake-server.js';
import { START, harness, settle, useClock } from './helpers/setup.js';

beforeEach(() => useClock());
afterEach(() => {
  vi.useRealTimers();
});

const detailsCalls = (s: FakeServer) => s.log.filter((l) => l.url.endsWith('/sealcomms/details')).length;

describe('details decision and state machine (8.1-8.3)', () => {
  it('starts UNKNOWN and becomes SECURE after a verified answer', async () => {
    const h = harness();
    expect(h.client.state).toBe('UNKNOWN');
    await h.client.start();
    expect(h.client.state).toBe('SECURE');
    expect(h.client.decision?.verified).toBe(true);
    expect(h.client.decision?.signingKeyId).toBe(SIGNING_CURRENT.key_id);
    expect(h.client.decision?.keyId).toBe(TRANSPORT.key_id);
  });

  it('coalesces concurrent loads into one request', async () => {
    const h = harness();
    await Promise.all([h.client.start(), h.client.refreshDetails(), h.client.refreshDetails()]);
    expect(detailsCalls(h.server)).toBe(1);
  });

  it('caches a usable answer for 300 s and refreshes on a timer', async () => {
    const h = harness();
    await h.client.start();
    await vi.advanceTimersByTimeAsync(299_000);
    expect(detailsCalls(h.server)).toBe(1);
    await vi.advanceTimersByTimeAsync(1_500);
    expect(detailsCalls(h.server)).toBe(2);
  });

  it('retries an UNAVAILABLE result after 3 s', async () => {
    const server = new FakeServer(() => Date.now());
    server.detailsFailures = 2;
    const h = harness({}, server);
    await h.client.start();
    expect(h.client.state).toBe('UNAVAILABLE');
    await vi.advanceTimersByTimeAsync(3_000);
    expect(h.client.state).toBe('UNAVAILABLE');
    await vi.advanceTimersByTimeAsync(3_000);
    expect(h.client.state).toBe('SECURE');
    expect(detailsCalls(server)).toBe(3);
  });

  it('refuses requests locally while UNAVAILABLE and keeps the session', async () => {
    const h = harness();
    await h.client.start();
    await h.login();
    h.server.state = 'misconfigured';
    await h.client.refreshDetails();
    expect(h.client.state).toBe('UNAVAILABLE');
    expect(h.client.hasSession).toBe(true);
    const before = h.server.log.length;
    await expect(h.client.fetch('/v1/notes', { headers: h.auth() })).rejects.toMatchObject({ code: 'unavailable', messageKey: 'sealcomms.unavailable' });
    expect(h.server.log.length).toBe(before);
    expect(h.notices).toContain('sealcomms.unavailable');
  });

  it('keeps the previous SECURE answer when a refresh fails, retrying every 3 s', async () => {
    const h = harness();
    await h.client.start();
    h.server.detailsFailures = 1000;
    await vi.advanceTimersByTimeAsync(301_000);
    expect(h.client.state).toBe('SECURE');
    const calls = detailsCalls(h.server);
    await vi.advanceTimersByTimeAsync(3_000);
    expect(detailsCalls(h.server)).toBe(calls + 1);
    expect(h.client.state).toBe('SECURE');
  });

  it('never keeps a PLAIN answer longer than 300 s with pinned keys', async () => {
    const server = new FakeServer(() => Date.now());
    server.state = 'plain';
    const h = harness({}, server);
    await h.client.start();
    expect(h.client.state).toBe('PLAIN');
    server.detailsFailures = 1000;
    await vi.advanceTimersByTimeAsync(299_000);
    expect(h.client.state).toBe('PLAIN');
    await vi.advanceTimersByTimeAsync(5_000);
    expect(h.client.state).toBe('UNAVAILABLE');
  });

  it('treats a plain answer without statement as a downgrade attempt and reports it once per 60 s', async () => {
    const server = new FakeServer(() => Date.now());
    server.state = 'plain';
    server.omitStatement = true;
    const h = harness({}, server);
    await h.client.start();
    await settle();
    expect(h.client.state).toBe('UNAVAILABLE');
    expect(server.incidents).toEqual([{ code: 'downgrade_attempt', via: 'prelogin' }]);
    await vi.advanceTimersByTimeAsync(3_000);
    await settle();
    expect(server.incidents.length).toBe(1);
    await vi.advanceTimersByTimeAsync(60_000);
    await settle();
    expect(server.incidents.length).toBe(2);
  });

  it('reports details_signature for a statement signed by a rogue key', async () => {
    const server = new FakeServer(() => Date.now());
    server.signingSecret = fromBase64(SIGNING_ROGUE.secret_key_b64);
    const h = harness({}, server);
    await h.client.start();
    await settle();
    expect(h.client.state).toBe('UNAVAILABLE');
    expect(server.incidents[0]?.code).toBe('details_signature');
  });

  it('corrects the clock from signed_at, monotonically', async () => {
    const server = new FakeServer(() => Date.now());
    server.skew = 120;
    const h = harness({}, server);
    await h.client.start();
    expect(h.client.clockOffset).toBe(120);
    // An older (but still valid) secure statement must not move the clock back.
    server.intercept = (req) =>
      req.url.endsWith('/sealcomms/details')
        ? new Response(JSON.stringify(server.details(AUDIENCE, server.now() - 3600)), { status: 200, headers: { 'content-type': 'application/json' } })
        : undefined;
    await h.client.refreshDetails();
    expect(h.client.state).toBe('SECURE');
    expect(h.client.clockOffset).toBe(120);
  });

  it('moves the clock only from statements within 300 s of the local clock', async () => {
    const server = new FakeServer(() => Date.now());
    server.intercept = (req) =>
      req.url.endsWith('/sealcomms/details')
        ? new Response(JSON.stringify(server.details(AUDIENCE, server.now() - 1000)), { status: 200, headers: { 'content-type': 'application/json' } })
        : undefined;
    const h = harness({}, server);
    await h.client.start();
    expect(h.client.state).toBe('SECURE');
    expect(h.client.clockOffset).toBe(0);
    server.intercept = null;
    server.skew = 250;
    await h.client.refreshDetails();
    expect(h.client.clockOffset).toBe(250);
    server.skew = 400;
    await h.client.refreshDetails();
    expect(h.client.clockOffset).toBe(250);
  });

  it('reaches SECURE in dev mode against a server without a signing key', async () => {
    const server = new FakeServer(() => Date.now());
    server.signingSecret = null;
    const h = harness({ pinnedSigningKeys: undefined, dev: true }, server);
    await h.client.start();
    expect(h.client.state).toBe('SECURE');
    expect(h.client.decision?.verified).toBe(false);
    const pinned = harness({}, server);
    await pinned.client.start();
    expect(pinned.client.state).toBe('UNAVAILABLE');
  });

  it('uses the local clock for statement freshness', async () => {
    const server = new FakeServer(() => Date.now());
    server.state = 'plain';
    server.skew = 400; // server clock 400 s ahead: a plain statement is outside +-300 s of the local clock
    const h = harness({}, server);
    await h.client.start();
    expect(h.client.state).toBe('UNAVAILABLE');
  });

  it('uses run-time pins only with allowRuntimePins', async () => {
    const warn = vi.fn();
    const ignored = harness({ pinnedSigningKeys: undefined, runtimePinnedSigningKeys: PINNED, logger: { warn } });
    await ignored.client.start();
    expect(ignored.client.state).toBe('UNAVAILABLE');
    expect(warn.mock.calls.some((c) => String(c[0]).includes('ignored without allowRuntimePins'))).toBe(true);
    const used = harness({ pinnedSigningKeys: undefined, runtimePinnedSigningKeys: PINNED, allowRuntimePins: true, logger: { warn } });
    await used.client.start();
    expect(used.client.state).toBe('SECURE');
    expect(warn.mock.calls.some((c) => String(c[0]).includes('run-time configuration'))).toBe(true);
  });

  it('stays UNAVAILABLE without pinned keys outside dev mode', async () => {
    const h = harness({ pinnedSigningKeys: 'not-a-key,' });
    await h.client.start();
    expect(h.client.state).toBe('UNAVAILABLE');
  });

  it('accepts unsigned answers and handshakes only in explicit dev mode', async () => {
    const warn = vi.fn();
    const server = new FakeServer(() => Date.now());
    server.skew = 30;
    const h = harness({ pinnedSigningKeys: undefined, dev: true, logger: { warn } }, server);
    await h.client.start();
    expect(h.client.state).toBe('SECURE');
    expect(h.client.decision?.verified).toBe(false);
    expect(h.client.clockOffset).toBe(30);
    const res = await h.login();
    expect(res.status).toBe(200);
    expect(warn).toHaveBeenCalled();
    expect(warn.mock.calls.some((c) => String(c[0]).includes('unsigned handshake'))).toBe(true);
  });

  it('notifies state listeners', async () => {
    const states: string[] = [];
    const h = harness({ onStateChange: (s) => states.push(s) });
    await h.client.start();
    h.server.state = 'misconfigured';
    await h.client.refreshDetails();
    expect(states).toEqual(['SECURE', 'UNAVAILABLE']);
  });
});

describe('session and state changes (8.6)', () => {
  it('ends the session with state_changed when the transport key rotates', async () => {
    const h = harness();
    await h.client.start();
    await h.login();
    expect(h.client.snapshot).toEqual({ state: 'secure', key_id: TRANSPORT.key_id });
    h.server.transportSecret = new Uint8Array(32).fill(7);
    await h.client.refreshDetails();
    expect(h.ended).toEqual(['state_changed']);
    expect(h.notices).toContain('sealcomms.state_changed');
    expect(h.client.hasSession).toBe(false);
    expect(h.storage.dump()).toEqual({});
  });

  it('does not end the session when only the signing key changes', async () => {
    const h = harness();
    await h.client.start();
    await h.login();
    h.server.signingSecret = fromBase64(SIGNING_NEXT.secret_key_b64);
    await h.client.refreshDetails();
    expect(h.client.decision?.signingKeyId).toBe(SIGNING_NEXT.key_id);
    expect(h.ended).toEqual([]);
    const res = await h.client.fetch('/v1/notes', { headers: h.auth() });
    expect(res.status).toBe(404);
  });

  it('ends the session when secure becomes plain', async () => {
    const h = harness();
    await h.client.start();
    await h.login();
    h.server.state = 'plain';
    await h.client.refreshDetails();
    expect(h.ended).toEqual(['state_changed']);
    expect(h.client.state).toBe('PLAIN');
  });

  it('keeps the session on an unverifiable answer', async () => {
    const h = harness();
    await h.client.start();
    await h.login();
    h.server.signingSecret = fromBase64(SIGNING_ROGUE.secret_key_b64);
    h.server.transportSecret = new Uint8Array(32).fill(9);
    await h.client.refreshDetails();
    expect(h.ended).toEqual([]);
    expect(h.client.hasSession).toBe(true);
  });

  it('ends the session on 401 missing_key', async () => {
    const h = harness();
    await h.client.start();
    await h.login();
    h.server.sessions.clear();
    await expect(h.client.fetch('/v1/notes', { headers: h.auth() })).rejects.toMatchObject({ code: 'missing_key' });
    expect(h.ended).toEqual(['session_ended']);
    expect(h.notices).toContain('sealcomms.session_ended');
  });

  it('refuses a protected route without a stored binding', async () => {
    const h = harness();
    await h.client.start();
    const before = h.server.log.length;
    await expect(h.client.fetch('/v1/notes')).rejects.toMatchObject({ code: 'missing_key', messageKey: 'sealcomms.session_ended' });
    expect(h.server.log.length).toBe(before);
    expect(h.ended).toEqual(['session_ended']);
  });

  it('restores a stored session on start and ends it when the record is unknown', async () => {
    const h = harness();
    await h.client.start();
    await h.login();
    const h2 = harness({ storage: h.storage }, h.server);
    h2.token.value = h.token.value;
    await h2.client.start();
    expect(h2.client.hasSession).toBe(true);
    expect((await h2.client.fetch('/v1/notes', { headers: h2.auth() })).status).toBe(404);

    const bad = memoryStorage({ 'sealcomms.session': '{"v":"sealcomms-v0"}' });
    const h3 = harness({ storage: bad }, h.server);
    await h3.client.start();
    expect(h3.ended).toEqual(['session_ended']);
    expect(bad.dump()).toEqual({});
  });

  it('logout clears the stored record', async () => {
    const h = harness();
    await h.client.start();
    await h.login();
    expect(Object.keys(h.storage.dump())).toEqual(['sealcomms.session']);
    await h.client.logout();
    expect(h.storage.dump()).toEqual({});
    expect(h.ended).toEqual(['logout']);
    expect(h.notices).not.toContain('sealcomms.session_ended');
  });
});

describe('handshake and login (8.4)', () => {
  it('logs in with a verified handshake and seals the login', async () => {
    const h = harness();
    await h.client.start();
    const res = await h.login();
    expect(res.status).toBe(200);
    expect(h.client.hasSession).toBe(true);
    const loginReq = h.server.log.find((l) => l.url.endsWith('/v1/auth/login'))!;
    const body = JSON.parse(loginReq.bodyText!);
    expect(Object.keys(body)).toEqual(['handshake', 'request']);
    expect(fromBase64(body.handshake.public_key)!.length).toBe(32);
    expect(loginReq.bodyText).not.toContain('secret');
    expect(loginReq.bodyText).not.toContain('user@example.test');
    const stored = JSON.parse(h.storage.dump()['sealcomms.session']!);
    expect(stored.snapshot).toEqual({ state: 'secure', key_id: TRANSPORT.key_id });
    expect(fromBase64(stored.binding)!.length).toBe(32);
  });

  it('corrects the clock from server_time in the login response', async () => {
    const h = harness();
    await h.client.start();
    h.server.route('POST', '/api/v1/auth/login', () => ({ status: 200, json: { token: 'tk', server_time: formatTime(h.server.now() + 20) } }));
    await h.login();
    expect(h.client.clockOffset).toBe(20);
  });

  it('refuses a handshake signed by a key that is not pinned', async () => {
    const h = harness();
    await h.client.start();
    h.server.handshakeSigner = fromBase64(SIGNING_ROGUE.secret_key_b64);
    await expect(h.login()).rejects.toMatchObject({ code: 'handshake_signature', messageKey: 'sealcomms.generic' });
    await settle();
    expect(h.server.incidents).toEqual([{ code: 'handshake_signature', path: '/api/v1/auth/login', via: 'prelogin' }]);
    expect(h.server.log.some((l) => l.url.endsWith('/v1/auth/login'))).toBe(false);
  });

  it('refuses an unsigned handshake when keys are pinned', async () => {
    const h = harness();
    await h.client.start();
    h.server.intercept = (req) =>
      req.url.endsWith('/sealcomms/handshake')
        ? new Response(JSON.stringify({ handshake: { id: 'x', public_key: toBase64(new Uint8Array(32).fill(9)), expires_at: formatTime(h.server.now() + 60), signing_key_id: null, signature: null } }), { status: 200 })
        : undefined;
    await expect(h.login()).rejects.toMatchObject({ code: 'handshake_signature' });
  });

  it('maps a 429 from the handshake endpoint to throttled and other failures to unavailable', async () => {
    const h = harness();
    await h.client.start();
    h.server.handshakeStatus = 429;
    await expect(h.login()).rejects.toMatchObject({ code: 'rate_limited', messageKey: 'sealcomms.throttled' });
    h.server.handshakeStatus = 500;
    vi.advanceTimersByTime(3_000);
    await expect(h.login()).rejects.toMatchObject({ code: 'unavailable' });
    expect(h.notices).toEqual(['sealcomms.throttled', 'sealcomms.unavailable']);
  });

  it('refreshes details older than 300 s before a handshake route', async () => {
    const h = harness({ autoRefresh: false });
    await h.client.start();
    vi.advanceTimersByTime(301_000);
    await h.login();
    expect(detailsCalls(h.server)).toBe(2);
  });

  it('retries a handshake route once with a fresh handshake after window_expired', async () => {
    const h = harness();
    await h.client.start();
    h.server.failNext = ['window_expired'];
    const res = await h.login();
    expect(res.status).toBe(200);
    expect(h.server.log.filter((l) => l.url.endsWith('/sealcomms/handshake')).length).toBe(2);
  });

  it('allows a plain login only on a verified plain state and stores a plain snapshot', async () => {
    const server = new FakeServer(() => Date.now());
    server.state = 'plain';
    const h = harness({}, server);
    await h.client.start();
    const res = await h.client.fetch('/v1/auth/login', { method: 'POST', body: JSON.stringify({ a: 1 }), headers: { 'content-type': 'application/json' } });
    expect(((await res.json()) as { plain: boolean }).plain).toBe(true);
    expect(h.client.snapshot).toEqual({ state: 'plain', key_id: '' });
    expect(JSON.parse(h.storage.dump()['sealcomms.session']!).binding).toBeNull();
    expect(server.log.some((l) => l.url.endsWith('/sealcomms/handshake'))).toBe(false);
  });
});

describe('sealed requests and responses (8.5, 8.7)', () => {
  async function loggedIn(overrides = {}) {
    const h = harness(overrides);
    await h.client.start();
    await h.login();
    return h;
  }

  it('seals JSON bodies and opens sealed responses with the host status', async () => {
    const h = await loggedIn();
    h.server.route('POST', '/api/v1/notes', (ctx) => ({ status: 201, json: { id: 7, echo: ctx.data } }));
    const res = await h.client.fetch('/v1/notes', {
      method: 'POST',
      headers: { ...h.auth(), 'content-type': 'application/json' },
      body: JSON.stringify({ title: 'Café crème – naïve', tags: ['a/b'] })
    });
    expect(res.status).toBe(201);
    expect(res.headers.get('content-type')).toBe('application/json');
    expect(await res.json()).toEqual({ id: 7, echo: { title: 'Café crème – naïve', tags: ['a/b'] } });
    const wire = h.server.log.at(-1)!;
    expect(Object.keys(JSON.parse(wire.bodyText!))).toEqual(['request']);
    expect(wire.bodyText).not.toContain('Café');
  });

  it('accepts a plain object body', async () => {
    const h = await loggedIn();
    h.server.route('PUT', '/api/v1/notes/7', (ctx) => ({ status: 200, json: ctx.data }));
    const res = await h.client.fetch('/v1/notes/7', { method: 'PUT', headers: h.auth(), body: { a: [1, 2] } });
    expect(await res.json()).toEqual({ a: [1, 2] });
  });

  it('uses the proof header for GET with the bound query, including query given separately', async () => {
    const h = await loggedIn();
    h.server.route('GET', '/api/v1/notes', (ctx) => ({ status: 200, json: { query: ctx.query, data: ctx.data } }));
    const res = await h.client.fetch('/v1/notes?page=2', { headers: h.auth(), query: { 'filter[status]': 'open', tag: ['a', 'b'] } });
    expect(await res.json()).toEqual({ query: 'page=2&filter%5Bstatus%5D=open&tag=a&tag=b', data: null });
    const wire = h.server.log.at(-1)!;
    expect(wire.headers['x-sealcomms-proof']).toBeDefined();
    expect(wire.bodyText).toBeNull();
  });

  it('sends DELETE data in the proof envelope', async () => {
    const h = await loggedIn();
    h.server.route('DELETE', '/api/v1/notes/7', (ctx) => ({ status: 200, json: ctx.data }));
    const res = await h.client.fetch('/v1/notes/7', { method: 'DELETE', headers: { ...h.auth(), 'content-type': 'application/json' }, body: JSON.stringify({ reason: 'x' }) });
    expect(await res.json()).toEqual({ reason: 'x' });
    expect(h.server.log.at(-1)!.bodyText).toBeNull();
  });

  it('returns an empty host body as null data', async () => {
    const h = await loggedIn();
    h.server.route('POST', '/api/v1/empty', () => ({ status: 202 }));
    const res = await h.client.fetch('/v1/empty', { method: 'POST', headers: h.auth() });
    expect(res.status).toBe(202);
    expect(await res.json()).toBeNull();
  });

  it('exposes the envelope status: 403 under HTTP 200', async () => {
    const h = await loggedIn();
    h.server.route('GET', '/api/v1/notes', () => ({ status: 403, json: { denied: true } }));
    const res = await h.client.fetch('/v1/notes', { headers: h.auth() });
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ denied: true });
    expect(h.server.log.length).toBeGreaterThan(0);
  });

  it.each([204, 205, 304])('gives envelope status %i with an empty body', async (status) => {
    const h = await loggedIn();
    h.server.route('POST', '/api/v1/empty', () => ({ status }));
    const res = await h.client.fetch('/v1/empty', { method: 'POST', headers: h.auth() });
    expect(res.status).toBe(status);
    expect(res.body).toBeNull();
  });

  it('fails closed on an HTTP 204 on the wire', async () => {
    const h = await loggedIn();
    h.server.intercept = (req) => (req.url.endsWith('/v1/empty') ? new Response(null, { status: 204 }) : undefined);
    await expect(h.client.fetch('/v1/empty', { method: 'POST', headers: h.auth() })).rejects.toMatchObject({ code: 'response_invalid' });
  });

  it('accepts a Request object as input', async () => {
    const h = await loggedIn();
    h.server.route('POST', '/api/v1/notes', (ctx) => ({ status: 200, json: ctx.data }));
    const req = new Request('https://app.example.test/api/v1/notes', { method: 'POST', headers: { ...h.auth(), 'content-type': 'application/json' }, body: '{"x":1}' });
    expect(await (await h.client.fetch(req)).json()).toEqual({ x: 1 });
  });

  it('passes excluded routes and other origins through untouched', async () => {
    const h = await loggedIn({ publishedExclusions: ['/public/ping'] });
    const res = await h.client.fetch('/public/ping', { method: 'POST', body: 'hello' });
    expect(((await res.json()) as { body: string }).body).toBe('hello');
    expect(h.server.log.at(-1)!.headers['x-sealcomms-proof']).toBeUndefined();
  });

  it('retries once after window_expired with the server clock, without persisting it', async () => {
    const h = await loggedIn();
    h.server.route('GET', '/api/v1/notes', () => ({ status: 200, json: [] }));
    h.server.skew = 240;
    const res = await h.client.fetch('/v1/notes', { headers: h.auth() });
    expect(res.status).toBe(200);
    expect(h.client.clockOffset).toBe(0);
    const n = h.server.log.filter((l) => l.url.endsWith('/v1/notes')).length;
    expect(n).toBe(2);
  });

  it('shows the clock message after a second window_expired', async () => {
    const h = await loggedIn();
    h.server.failNext = ['window_expired', 'window_expired'];
    await expect(h.client.fetch('/v1/notes', { headers: h.auth() })).rejects.toMatchObject({ code: 'window_expired', messageKey: 'sealcomms.clock' });
    expect(h.notices).toContain('sealcomms.clock');
  });

  it.each([
    ['replayed', 'sealcomms.generic'],
    ['replay_store_unavailable', 'sealcomms.unavailable'],
    ['misconfigured', 'sealcomms.unavailable'],
    ['route_mismatch', 'sealcomms.generic'],
    ['file_manifest', 'sealcomms.file']
  ] as const)('never retries %s and shows %s', async (code, key) => {
    const h = await loggedIn();
    h.server.failNext = [code];
    const before = h.server.log.length;
    await expect(h.client.fetch('/v1/notes', { method: 'POST', headers: h.auth() })).rejects.toMatchObject({ code, messageKey: key });
    expect(h.server.log.slice(before).filter((l) => l.url.endsWith('/v1/notes')).length).toBe(1);
    expect(h.notices.at(-1)).toBe(key);
  });

  it('rejects a clear body that is not a mechanism error and reports response_invalid', async () => {
    const h = await loggedIn();
    h.server.intercept = (req) => (req.url.endsWith('/v1/notes') ? new Response('{"data":[1,2,3]}', { status: 200, headers: { 'content-type': 'application/json' } }) : undefined);
    await expect(h.client.fetch('/v1/notes', { headers: h.auth() })).rejects.toMatchObject({ code: 'response_invalid', messageKey: 'sealcomms.generic' });
    h.server.intercept = null;
    await settle();
    expect(h.server.incidents).toEqual([{ code: 'response_invalid', path: '/api/v1/notes', via: 'session' }]);
  });

  it('rejects a mechanism error with extra fields', async () => {
    const h = await loggedIn();
    h.server.intercept = (req) =>
      req.url.endsWith('/v1/notes')
        ? new Response(JSON.stringify({ sealcomms_error: { code: 'replayed', server_time: formatTime(h.server.now()), extra: 1 } }), { status: 409 })
        : undefined;
    await expect(h.client.fetch('/v1/notes', { headers: h.auth() })).rejects.toMatchObject({ code: 'response_invalid' });
  });

  it('detects a response swapped from another request (rid_mismatch)', async () => {
    const h = await loggedIn();
    h.server.route('GET', '/api/v1/notes', () => ({ status: 200, json: { n: 1 } }));
    let captured: string | null = null;
    // Capture a genuine response, then replay it for the next request.
    const orig = h.server.fetch;
    const replay = async (input: RequestInfo | URL, init?: RequestInit) => {
      const res = await orig(input, init);
      const url = input instanceof Request ? input.url : String(input);
      if (!url.endsWith('/v1/notes')) return res;
      const text = await res.text();
      if (captured === null) captured = text;
      return new Response(captured, { status: 200, headers: { 'content-type': 'application/json' } });
    };
    const c = new SealcommsClient({
      apiBase: h.server.base,
      audience: AUDIENCE,
      pinnedSigningKeys: PINNED,
      handshakeRoutes: ['/v1/auth/login'],
      fetch: replay,
      storage: h.storage,
      bindingStorage: 'plain',
      wrapKeyStore: null,
      logger: { warn: () => undefined }
    });
    await c.start();
    expect((await c.fetch('/v1/notes', { headers: h.auth() })).status).toBe(200);
    await expect(c.fetch('/v1/notes', { headers: h.auth() })).rejects.toMatchObject({ code: 'rid_mismatch' });
  });

  it('detects a tampered sealed response', async () => {
    const h = await loggedIn();
    h.server.route('GET', '/api/v1/notes', () => ({ status: 200, json: { n: 1 } }));
    const orig = h.server.fetch;
    h.server.intercept = null;
    const tamper = async (input: RequestInfo | URL, init?: RequestInit) => {
      const res = await orig(input, init);
      const url = input instanceof Request ? input.url : String(input);
      if (!url.endsWith('/v1/notes')) return res;
      const body = (await res.json()) as { response: string };
      const raw = fromBase64(body.response)!;
      raw[raw.length - 1]! ^= 1;
      return new Response(JSON.stringify({ response: toBase64(raw) }), { status: 200 });
    };
    (h.client as unknown as { fetchImpl: typeof fetch }).fetchImpl = tamper;
    await expect(h.client.fetch('/v1/notes', { headers: h.auth() })).rejects.toMatchObject({ code: 'response_invalid' });
  });

  it('requires HTTP 200 for a sealed body (the envelope status is authoritative)', async () => {
    const h = await loggedIn();
    h.server.route('GET', '/api/v1/notes', () => ({ status: 403, json: { denied: true } }));
    const orig = h.server.fetch;
    (h.client as unknown as { fetchImpl: typeof fetch }).fetchImpl = async (input, init) => {
      const res = await orig(input, init);
      const url = input instanceof Request ? input.url : String(input);
      if (!url.endsWith('/v1/notes')) return res;
      return new Response(await res.text(), { status: 403 });
    };
    await expect(h.client.fetch('/v1/notes', { headers: h.auth() })).rejects.toMatchObject({ code: 'response_invalid' });
  });

  it.each([
    ['nested', (r: unknown) => ({ entity: r })],
    ['extra key', (r: { response: string }) => ({ ...r, meta: 'x' })]
  ] as const)('rejects a sealed body that is not exactly {"response": R} (%s)', async (_n, wrap) => {
    const h = await loggedIn();
    h.server.route('GET', '/api/v1/notes', () => ({ status: 200, json: { n: 1 } }));
    const orig = h.server.fetch;
    (h.client as unknown as { fetchImpl: typeof fetch }).fetchImpl = async (input, init) => {
      const res = await orig(input, init);
      const url = input instanceof Request ? input.url : String(input);
      if (!url.endsWith('/v1/notes')) return res;
      return new Response(JSON.stringify(wrap((await res.json()) as never)), { status: 200 });
    };
    await expect(h.client.fetch('/v1/notes', { headers: h.auth() })).rejects.toMatchObject({ code: 'response_invalid' });
  });

  it('rejects a clear body with duplicate keys (strict JSON)', async () => {
    const h = await loggedIn();
    const t = formatTime(h.server.now());
    h.server.intercept = (req) =>
      req.url.endsWith('/v1/notes')
        ? new Response(`{"sealcomms_error":{"code":"replayed","server_time":"${t}","code":"missing_key"}}`, { status: 409 })
        : undefined;
    await expect(h.client.fetch('/v1/notes', { headers: h.auth() })).rejects.toMatchObject({ code: 'response_invalid' });
  });

  it('exposes only sealed response headers, never wire headers', async () => {
    const h = await loggedIn();
    h.server.route('POST', '/api/v1/notes', () => ({
      status: 201,
      json: { id: 7 },
      headers: { location: '/api/v1/notes/7', 'x-total-count': '1' },
      wireHeaders: { location: 'https://evil.example/', 'x-wire': 'yes' }
    }));
    const res = await h.client.fetch('/v1/notes', { method: 'POST', headers: h.auth(), body: {} });
    expect(res.status).toBe(201);
    expect(res.headers.get('location')).toBe('/api/v1/notes/7');
    expect(res.headers.get('x-total-count')).toBe('1');
    expect(res.headers.get('x-wire')).toBeNull();
    expect(res.headers.get('cache-control')).toBeNull();
  });

  it('server-side (N7): refuses plain sending without a build-time copy of the published exclusions', async () => {
    const quiet = { warn: () => undefined, error: () => undefined };
    const ssr = await loggedIn({ logger: quiet });
    const before = ssr.server.log.length;
    await expect(ssr.client.fetch('/public/ping', { method: 'POST', body: 'x' })).rejects.toMatchObject({ code: 'exclusion_not_published' });
    expect(ssr.server.log.length).toBe(before);
    // The build-time list must also cover the route.
    const narrow = await loggedIn({ publishedExclusions: ['/public/other'], logger: quiet });
    await expect(narrow.client.fetch('/public/ping', { method: 'POST', body: 'x' })).rejects.toMatchObject({ code: 'exclusion_not_published' });
    // Browser-like clients rely on the verified run-time list.
    const browser = await loggedIn({ serverSide: false, logger: quiet });
    expect((await browser.client.fetch('/public/ping', { method: 'POST', body: 'x' })).status).toBe(200);
  });

  it('matches route lists relative to the apiBase path; a path outside it is never plain (4.7)', async () => {
    const quiet = { warn: () => undefined, error: () => undefined };
    const h = await loggedIn({ excludedRoutes: ['/public/**'], publishedExclusions: ['/public/**'], logger: quiet });
    // Inside the base: relative /public/ping is excluded and published.
    expect((await h.client.fetch('/public/ping', { method: 'POST', body: 'x' })).status).toBe(200);
    // Outside the base (same origin): not excluded, so it is sealed and needs a session route.
    h.server.route('GET', '/public/ping', () => ({ status: 200, json: 'sealed' }));
    const before = h.server.log.length;
    await h.client.fetch('https://app.example.test/public/ping', { headers: h.auth() }).catch(() => undefined);
    const sent = h.server.log.slice(before).at(-1);
    expect(sent?.headers['x-sealcomms-proof']).toBeDefined();
  });

  it('server-side: sends the user address in x-forwarded-for on every request (F4)', async () => {
    const h = harness({ forwardedFor: () => '198.51.100.7, 10.0.0.2' });
    await h.client.start();
    await h.login();
    await h.client.fetch('/v1/notes', { headers: { ...h.auth(), 'x-forwarded-for': '6.6.6.6' } });
    for (const l of h.server.log) expect(l.headers['x-forwarded-for']).toBe('198.51.100.7, 10.0.0.2');
    const browser = harness({ serverSide: false, forwardedFor: '1.2.3.4' });
    await browser.client.start();
    expect(browser.server.log.at(-1)!.headers['x-forwarded-for']).toBeUndefined();
  });

  it('refuses an oversized path before exclusion matching (route_too_long)', async () => {
    const h = await loggedIn({ excludedRoutes: ['/public/**'], publishedExclusions: ['/public/**'] });
    const before = h.server.log.length;
    const long = `/public/${'x'.repeat(2100)}`;
    await expect(h.client.fetch(long, { method: 'POST', body: 'x' })).rejects.toMatchObject({ code: 'route_too_long' });
    await expect(h.client.fetch(`/public/${'a/'.repeat(70)}`, { method: 'POST', body: 'x' })).rejects.toMatchObject({ code: 'route_too_long' });
    expect(h.server.log.length).toBe(before);
  });

  it('refuses to seal query names outside the grammar (invalid_query)', async () => {
    const h = await loggedIn();
    const before = h.server.log.length;
    for (const q of ['a.b=1', 'a%20b=1', 'a[b=1', '=1']) {
      await expect(h.client.fetch(`/v1/notes?${q}`, { headers: h.auth() })).rejects.toMatchObject({ code: 'invalid_query' });
    }
    expect(h.server.log.length).toBe(before);
    h.server.route('GET', '/api/v1/notes', (ctx) => ({ status: 200, json: ctx.query }));
    expect(await (await h.client.fetch('/v1/notes?filter[status]=open&tags[]=a', { headers: h.auth() })).json()).toBe('filter[status]=open&tags[]=a');
  });

  it('refuses prototype-polluting form fields locally with forbidden_field and a notice', async () => {
    const h = await loggedIn();
    const before = h.server.log.length;
    const form = new FormData();
    form.append('__proto__[admin]', '1');
    await expect(h.client.fetch('/v1/notes', { method: 'POST', headers: h.auth(), body: form })).rejects.toMatchObject({
      code: 'forbidden_field',
      messageKey: 'sealcomms.generic'
    });
    expect(h.notices.at(-1)).toBe('sealcomms.generic');
    expect(h.server.log.length).toBe(before);
    expect(({} as Record<string, unknown>)['admin']).toBeUndefined();
  });

  it('sends form-encoded bodies as data and refuses untyped non-JSON strings (R1)', async () => {
    const h = await loggedIn();
    h.server.route('POST', '/api/v1/notes', (ctx) => ({ status: 200, json: { data: ctx.data, raw: ctx.raw !== null } }));
    const form = await h.client.fetch('/v1/notes', { method: 'POST', headers: { ...h.auth(), 'content-type': 'application/x-www-form-urlencoded' }, body: 'title=a+b&tags[]=x' });
    expect(await form.json()).toEqual({ data: { title: 'a b', tags: ['x'] }, raw: false });
    const usp = await h.client.fetch('/v1/notes', { method: 'POST', headers: h.auth(), body: new URLSearchParams('n=1') });
    expect(await usp.json()).toEqual({ data: { n: '1' }, raw: false });
    const before = h.server.log.length;
    await expect(h.client.fetch('/v1/notes', { method: 'POST', headers: h.auth(), body: 'hello' })).rejects.toMatchObject({ code: 'invalid_body' });
    expect(h.notices.at(-1)).toBe('sealcomms.generic');
    expect(h.server.log.length).toBe(before);
  });

  it('sends a text/plain body as a raw sealed body, never as JSON data (L9)', async () => {
    const h = await loggedIn();
    h.server.route('POST', '/api/v1/notes', (ctx) => ({ status: 200, json: { data: ctx.data, type: ctx.rawType, raw: ctx.raw ? new TextDecoder().decode(ctx.raw) : null } }));
    const res = await h.client.fetch('/v1/notes', { method: 'POST', headers: { ...h.auth(), 'content-type': 'text/plain' }, body: '{"admin":true}' });
    expect(await res.json()).toEqual({ data: null, type: 'text/plain', raw: '{"admin":true}' });
  });

  it('refuses HEAD on protected routes locally', async () => {
    const h = await loggedIn();
    const before = h.server.log.length;
    await expect(h.client.fetch('/v1/notes', { method: 'HEAD', headers: h.auth() })).rejects.toMatchObject({ code: 'unsupported_method' });
    expect(h.server.log.length).toBe(before);
  });

  it('sends plain only to routes excluded locally and published by the server', async () => {
    const h = await loggedIn({ excludedRoutes: ['/public/*'], publishedExclusions: ['/public/**'], logger: { warn: () => undefined, error: () => undefined } });
    expect((await h.client.fetch('/public/ping', { method: 'POST', body: 'x' })).status).toBe(200);
    const before = h.server.log.length;
    await expect(h.client.fetch('/public/secret', { method: 'POST', body: 'x' })).rejects.toMatchObject({
      code: 'exclusion_not_published',
      messageKey: 'sealcomms.generic'
    });
    expect(h.server.log.length).toBe(before);
  });

  it('throttles incident reports per code (60 s)', async () => {
    const h = await loggedIn();
    h.server.intercept = (req) => (req.url.endsWith('/v1/notes') ? new Response('nope', { status: 200 }) : undefined);
    await expect(h.client.fetch('/v1/notes', { headers: h.auth() })).rejects.toThrow(SealcommsError);
    await expect(h.client.fetch('/v1/notes', { headers: h.auth() })).rejects.toThrow(SealcommsError);
    h.server.intercept = null;
    await settle();
    expect(h.server.incidents.length).toBe(1);
  });
});

describe('uploads (9.3)', () => {
  it('seals multipart files with a manifest and bracket-notation fields', async () => {
    const h = harness();
    await h.client.start();
    await h.login();
    let got: unknown;
    h.server.route('POST', '/api/v1/notes/7/attachments', (ctx) => {
      got = { data: ctx.data, files: Object.fromEntries(Object.entries(ctx.files).map(([k, f]) => [k, { ...f, bytes: Array.from(f.bytes.slice(0, 4)), size: f.bytes.length }])) };
      return { status: 201, json: { ok: true } };
    });
    const big = new Uint8Array(65536 * 2 + 5).map((_, i) => (i * 7) & 255);
    const form = new FormData();
    form.append('description', 'Attachment');
    form.append('meta[tags][]', 'a');
    form.append('meta[tags][]', 'b');
    form.append('attachments[]', new File([big], 'résumé.pdf', { type: 'application/pdf' }));
    form.append('attachments[]', new File([], 'empty.bin'));
    const res = await h.client.fetch('/v1/notes/7/attachments', { method: 'POST', headers: h.auth(), body: form });
    expect(res.status).toBe(201);
    expect(got).toEqual({
      data: { description: 'Attachment', meta: { tags: ['a', 'b'] } },
      files: {
        f0: { field: 'attachments[]', name: 'résumé.pdf', type: 'application/pdf', bytes: [0, 7, 14, 21], size: big.length },
        f1: { field: 'attachments[]', name: 'empty.bin', type: 'application/octet-stream', bytes: [], size: 0 }
      }
    });
    const wire = h.server.log.find((l) => l.url.endsWith('/attachments'))!;
    expect(fromBase64(wire.headers['x-sealcomms-nonce'])!.length).toBe(24);
  });

  it('seals a raw body with a body descriptor', async () => {
    const h = harness();
    await h.client.start();
    await h.login();
    h.server.route('PUT', '/api/v1/notes/7/content', (ctx) => ({ status: 200, json: { size: ctx.raw?.length, first: ctx.raw?.[0], type: ctx.rawType } }));
    const res = await h.client.fetch('/v1/notes/7/content', { method: 'PUT', headers: { ...h.auth(), 'content-type': 'image/png' }, body: new Uint8Array(70000).fill(3) });
    expect(await res.json()).toEqual({ size: 70000, first: 3, type: 'image/png' });
    const txt = await h.client.fetch('/v1/notes/7/content', { method: 'PUT', headers: { ...h.auth(), 'content-type': 'text/csv' }, body: 'a,b' });
    expect(((await txt.json()) as { type: string }).type).toBe('text/csv');
    const wire = h.server.log.find((l) => l.url.endsWith('/content'))!;
    expect(wire.headers['content-type']).toBe('application/octet-stream');
    expect(wire.headers['x-sealcomms-proof']).toBeDefined();
  });
});

describe('downloads (9.5)', () => {
  const file = new Uint8Array(65536 * 5 + 1234).map((_, i) => (i * 31 + 7) & 255);

  async function ready() {
    const h = harness();
    await h.client.start();
    await h.login();
    h.server.route('GET', '/api/v1/files/1', () => ({ file: { name: 'report final.pdf', type: 'application/pdf', bytes: file } }));
    return h;
  }

  it('downloads every segment in memory, in parallel', async () => {
    const h = await ready();
    const r = await h.client.download('/v1/files/1', { headers: h.auth() });
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.via).toBe('memory');
    expect(r.name).toBe('report final.pdf');
    expect(r.size).toBe(file.length);
    expect(new Uint8Array(await r.blob!.arrayBuffer())).toEqual(file);
    expect(h.server.log.filter((l) => l.url.endsWith('/v1/files/1')).length).toBe(3);
  });

  it('assembles a download transparently through fetch', async () => {
    const h = await ready();
    const res = await createSecureFetch(h.client)('/v1/files/1', { headers: h.auth() });
    expect(res.headers.get('content-type')).toBe('application/pdf');
    expect(res.headers.get('content-disposition')).toBe("attachment; filename*=UTF-8''report%20final.pdf");
    expect(new Uint8Array(await res.arrayBuffer())).toEqual(file);
  });

  it('returns sealed non-file answers as responses', async () => {
    const h = await ready();
    h.server.route('GET', '/api/v1/files/2', () => ({ status: 404, json: { message: 'gone' } }));
    const r = await h.client.download('/v1/files/2', { headers: h.auth() });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.response.status).toBe(404);
  });

  it('fails with file_invalid when the etag changes between segments', async () => {
    const h = await ready();
    let calls = 0;
    h.server.route('GET', '/api/v1/files/1', () => ({ file: { name: 'a', type: 'text/plain', bytes: file, etag: calls++ === 0 ? 'one' : 'two' } }));
    await expect(h.client.download('/v1/files/1', { headers: h.auth() })).rejects.toMatchObject({ code: 'file_invalid', messageKey: 'sealcomms.file' });
    await settle();
    expect(h.server.incidents.some((i) => i.code === 'file_invalid')).toBe(true);
  });

  it('fails with file_invalid on a truncated segment body', async () => {
    const h = await ready();
    const orig = h.server.fetch;
    (h.client as unknown as { fetchImpl: typeof fetch }).fetchImpl = async (input, init) => {
      const res = await orig(input, init);
      if (!res.headers.get('x-sealcomms-envelope')) return res;
      const buf = new Uint8Array(await res.arrayBuffer());
      return new Response(buf.slice(0, buf.length - 1), { status: 200, headers: res.headers });
    };
    await expect(h.client.download('/v1/files/1', { headers: h.auth() })).rejects.toMatchObject({ code: 'file_invalid' });
  });

  it('retries a segment once after window_expired', async () => {
    const h = await ready();
    let n = 0;
    h.server.intercept = (req) => (req.url.endsWith('/v1/files/1') && n++ === 1 ? h.server.error('window_expired') : undefined);
    const r = await h.client.download('/v1/files/1', { headers: h.auth() });
    expect(r.ok && new Uint8Array(await r.blob!.arrayBuffer())).toEqual(file);
  });

  it('warns before assembling a large file in memory', async () => {
    const h = harness({ largeDownloadBytes: 65536 });
    await h.client.start();
    await h.login();
    h.server.route('GET', '/api/v1/files/1', () => ({ file: { name: 'x', type: 'text/plain', bytes: file } }));
    await h.client.download('/v1/files/1', { headers: h.auth() });
    expect(h.notices).toContain('sealcomms.download_unsupported');
  });
});

describe('messages (8.8)', () => {
  it('uses translate, then messages, then English defaults, at most once every 3 s', async () => {
    const seen: Array<[string, string]> = [];
    const h = harness({
      translate: (k) => (k === 'sealcomms.unavailable' ? 'Indisponível' : null),
      messages: { 'sealcomms.generic': 'Erro' },
      notify: (k, t) => seen.push([k, t])
    });
    expect(h.client.translate('sealcomms.unavailable')).toBe('Indisponível');
    expect(h.client.translate('sealcomms.generic')).toBe('Erro');
    expect(h.client.translate('sealcomms.close')).toBe('Close');
    h.client.notifier.notify('sealcomms.unavailable');
    h.client.notifier.notify('sealcomms.generic');
    vi.advanceTimersByTime(3_000);
    h.client.notifier.notify('sealcomms.generic');
    expect(seen).toEqual([
      ['sealcomms.unavailable', 'Indisponível'],
      ['sealcomms.generic', 'Erro']
    ]);
  });
});

describe('createSecureFetch', () => {
  it('can turn mechanism failures into clear responses', async () => {
    const h = harness();
    await h.client.start();
    await h.login();
    h.server.failNext = ['replayed'];
    const f = createSecureFetch(h.client, { errors: 'response' });
    const res = await f('/v1/notes', { headers: h.auth() });
    expect(res.status).toBe(409);
    expect(res.headers.get('x-sealcomms-error')).toBe('replayed');
    expect(await res.json()).toEqual({ sealcomms_error: { code: 'replayed', message_key: 'sealcomms.generic' } });
    await expect(createSecureFetch(h.client)('/v1/notes', { headers: h.auth(), method: 'POST' }).then((r) => r.status)).resolves.toBe(404);
  });

  it('resolves relative URLs against apiBase', async () => {
    const h = harness();
    expect(h.client.endpointUrl('/sealcomms/details')).toBe('https://app.example.test/api/sealcomms/details');
    void START;
  });
});
