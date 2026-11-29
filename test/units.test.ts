import { describe, expect, it } from 'vitest';
import {
  CLIENT_ERROR_CODES,
  DEFAULT_MESSAGES,
  MESSAGE_KEYS,
  SERVER_ERROR_CODES,
  SERVER_ERROR_STATUS,
  SealcommsError,
  formToObject,
  messageKeyFor,
  parseMechanismError,
  setBracketField
} from '../src/index.js';
import { prepareBody } from '../src/client/body.js';
import { RouteMatcher, audienceOf, joinUrl } from '../src/client/util.js';
import { contentDisposition } from '../src/core/index.js';

describe('error codes and message keys (8.8, 11)', () => {
  it('maps every code to the message key of 8.8', () => {
    const expected: Record<string, string> = {
      unavailable: 'sealcomms.unavailable',
      misconfigured: 'sealcomms.unavailable',
      replay_store_unavailable: 'sealcomms.unavailable',
      downgrade_attempt: 'sealcomms.unavailable',
      window_expired: 'sealcomms.clock',
      missing_key: 'sealcomms.session_ended',
      rate_limited: 'sealcomms.throttled',
      file_invalid: 'sealcomms.file',
      file_manifest: 'sealcomms.file',
      segment_out_of_range: 'sealcomms.file',
      handshake_signature: 'sealcomms.generic',
      response_invalid: 'sealcomms.generic',
      rid_mismatch: 'sealcomms.generic',
      replayed: 'sealcomms.generic',
      route_mismatch: 'sealcomms.generic',
      invalid_payload: 'sealcomms.generic',
      details_signature: 'sealcomms.generic',
      response_window: 'sealcomms.generic',
      something_new: 'sealcomms.generic'
    };
    for (const [code, key] of Object.entries(expected)) expect(messageKeyFor(code)).toBe(key);
    for (const c of [...SERVER_ERROR_CODES, ...CLIENT_ERROR_CODES]) expect(MESSAGE_KEYS).toContain(messageKeyFor(c));
  });

  it('lists the HTTP status of every server code (11.1)', () => {
    expect(Object.keys(SERVER_ERROR_STATUS).sort()).toEqual([...SERVER_ERROR_CODES].sort());
    expect(SERVER_ERROR_STATUS.route_signature_required).toBe(403);
    expect(SERVER_ERROR_STATUS.replayed).toBe(409);
    expect(SERVER_ERROR_STATUS.missing_key).toBe(401);
  });

  it('ships an English text for every message key', () => {
    for (const k of MESSAGE_KEYS) expect(DEFAULT_MESSAGES[k].length).toBeGreaterThan(0);
  });

  it('accepts only the exact mechanism error shape (5.6)', () => {
    expect(parseMechanismError({ sealcomms_error: { code: 'window_expired', server_time: '2026-11-29T12:34:56Z' } })).toEqual({ code: 'window_expired', serverTime: 1795955696 });
    for (const bad of [
      null,
      [],
      { sealcomms_error: { code: 'x' } },
      { sealcomms_error: { code: 'x', server_time: 'yesterday' } },
      { sealcomms_error: { code: 1, server_time: '2026-11-29T12:34:56Z' } },
      { sealcomms_error: { code: 'x', server_time: '2026-11-29T12:34:56Z' }, data: 1 }
    ]) {
      expect(parseMechanismError(bad)).toBeNull();
    }
  });
});

describe('form fields (9.3)', () => {
  it('builds nested objects and arrays from bracket notation', () => {
    expect(
      formToObject([
        ['a', '1'],
        ['b[c]', '2'],
        ['b[d][]', '3'],
        ['b[d][]', '4'],
        ['list[]', 'x'],
        ['list[]', 'y'],
        ['rows[][name]', 'r1'],
        ['weird]', 'w']
      ])
    ).toEqual({ a: '1', b: { c: '2', d: ['3', '4'] }, list: ['x', 'y'], rows: [{ name: 'r1' }], 'weird]': 'w' });
    const t: Record<string, unknown> = {};
    setBracketField(t, 'x', 1);
    setBracketField(t, 'x', 2);
    expect(t).toEqual({ x: 2 });
  });

  it('rejects prototype-polluting field names and builds null-prototype nodes (regression)', () => {
    for (const name of ['__proto__[polluted]', 'a[__proto__][polluted]', 'constructor[prototype][polluted]', 'a[constructor]', 'prototype']) {
      expect(() => formToObject([[name, 'yes']])).toThrow(SealcommsError);
      try {
        formToObject([[name, 'yes']]);
      } catch (e) {
        expect(e).toMatchObject({ code: 'forbidden_field', messageKey: 'sealcomms.generic' });
      }
    }
    expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
    expect((Object.prototype as Record<string, unknown>)['polluted']).toBeUndefined();
    const t = Object.create(null) as Record<string, unknown>;
    setBracketField(t, 'a[b][c]', 1);
    expect(Object.getPrototypeOf(t['a'])).toBeNull();
    expect(Object.getPrototypeOf((t['a'] as Record<string, unknown>)['b'])).toBeNull();
    const plain = formToObject([['a[b]', '1']]);
    expect(Object.getPrototypeOf(plain)).toBe(Object.prototype);
    expect(JSON.stringify(plain)).toBe('{"a":{"b":"1"}}');
  });

  it('classifies bodies into carriers', async () => {
    const json = new Headers({ 'content-type': 'application/json' });
    expect(await prepareBody('GET', 'ignored', json)).toEqual({ kind: 'none', data: null });
    expect(await prepareBody('POST', '{"a":1}', json)).toEqual({ kind: 'json', data: { a: 1 } });
    expect(await prepareBody('POST', null, json)).toEqual({ kind: 'json', data: null });
    expect(await prepareBody('DELETE', '{"a":1}', json)).toEqual({ kind: 'none', data: { a: 1 } });
    expect(await prepareBody('POST', '{"a":1}', new Headers({ 'content-type': 'application/problem+json; charset=utf-8' }))).toEqual({ kind: 'json', data: { a: 1 } });
    // L9: a non-JSON content type is always a raw sealed body with that type, never JSON data.
    expect(await prepareBody('POST', '{"a":1}', new Headers({ 'content-type': 'text/plain' }))).toMatchObject({ kind: 'raw', type: 'text/plain' });
    // R1: untyped strings are data only when strict JSON; form bodies are parsed into data.
    expect(await prepareBody('POST', '{"a":1}', new Headers())).toEqual({ kind: 'json', data: { a: 1 } });
    await expect(prepareBody('POST', 'hello', new Headers())).rejects.toMatchObject({ code: 'invalid_body' });
    expect(await prepareBody('POST', new URLSearchParams('a[]=1&a[]=2'), new Headers())).toEqual({ kind: 'json', data: { a: ['1', '2'] } });
    expect(await prepareBody('POST', 'a=1', new Headers({ 'content-type': 'application/x-www-form-urlencoded' }))).toEqual({ kind: 'json', data: { a: '1' } });
    expect(await prepareBody('DELETE', 'a=1', new Headers({ 'content-type': 'application/x-www-form-urlencoded' }))).toEqual({ kind: 'none', data: { a: '1' } });
    await expect(prepareBody('POST', new URLSearchParams('a.b=1'), new Headers())).rejects.toMatchObject({ code: 'invalid_body' });
    await expect(prepareBody('POST', new URLSearchParams('a=1'), new Headers({ 'content-type': 'text/plain' }))).rejects.toMatchObject({ code: 'invalid_body' });
    expect(await prepareBody('PUT', 'not json', new Headers({ 'content-type': 'text/csv' }))).toMatchObject({ kind: 'raw', type: 'text/csv' });
    expect(await prepareBody('PUT', new Blob(['x'], { type: 'image/png' }), new Headers())).toMatchObject({ kind: 'raw', type: 'image/png' });
    await expect(prepareBody('DELETE', 'text', new Headers({ 'content-type': 'text/plain' }))).rejects.toThrow(TypeError);
    await expect(prepareBody('POST', { a: 1 }, new Headers({ 'content-type': 'text/plain' }))).rejects.toThrow(TypeError);
    expect((await prepareBody('PUT', new Uint8Array([1, 2]), new Headers())).kind).toBe('raw');
    expect((await prepareBody('PUT', new ReadableStream({ start: (c) => (c.enqueue(new Uint8Array([1])), c.close()) }), new Headers())).kind).toBe('raw');
    const fd = new FormData();
    fd.append('a', '1');
    expect(await prepareBody('POST', fd, new Headers())).toEqual({ kind: 'json', data: { a: '1' } });
    fd.append('f', new Blob(['x']), 'x.txt');
    expect((await prepareBody('POST', fd, new Headers())).kind).toBe('multipart');
    await expect(prepareBody('DELETE', fd, new Headers())).rejects.toThrow(TypeError);
    await expect(prepareBody('POST', '{bad', json)).rejects.toMatchObject({ code: 'invalid_body' });
    await expect(prepareBody('POST', '{"a":1,"a":2}', json)).rejects.toMatchObject({ code: 'invalid_body' });
  });
});

describe('routing helpers', () => {
  it('matches path patterns only against the path relative to the API base (4.7)', () => {
    const m = new RouteMatcher(['/public/**', '/auth/callback', '/files/*/raw'], '/api');
    expect(m.matches('/api/public/x/y')).toBe(true);
    expect(m.matches('/public')).toBe(false); // outside the base: never matches
    expect(m.matches('/apiary/public/x')).toBe(false); // not a segment-boundary prefix
    expect(new RouteMatcher(['/'], '/api/').matches('/api')).toBe(true);
    expect(new RouteMatcher(['/api/public/**'], '/api').matches('/api/public/x')).toBe(false); // absolute patterns are not matched
    expect(m.matches('/api/auth/callback/')).toBe(true);
    expect(m.matches('/api/files/7/raw')).toBe(true);
    expect(m.matches('/api/files/7/8/raw')).toBe(false);
    expect(m.matches('/api/v1/notes')).toBe(false);
    expect(m.matches('/api/publicity')).toBe(false);
    expect(new RouteMatcher([], '/').empty).toBe(true);
  });

  it('rejects name patterns and invalid patterns in client lists', () => {
    expect(() => new RouteMatcher(['auth.login'], '/')).toThrow(/path patterns only/);
    expect(() => new RouteMatcher(['/api/v1/note*'], '/')).toThrow();
    expect(() => new RouteMatcher([''], '/')).toThrow();
  });

  it('joins URLs and derives the audience', () => {
    expect(joinUrl('https://h/api/', '/v1/x')).toBe('https://h/api/v1/x');
    expect(joinUrl('https://h/api', 'https://o/x')).toBe('https://o/x');
    expect(audienceOf(new URL('https://App.Example.test:443/x'))).toBe('app.example.test');
    expect(audienceOf(new URL('https://app.example.test:8443/x'))).toBe('app.example.test:8443');
    expect(audienceOf(new URL('http://[::1]:8080/'))).toBe('[::1]:8080');
  });

  it('encodes download file names (RFC 8187)', () => {
    expect(contentDisposition("a b'(c).pdf")).toBe("attachment; filename*=UTF-8''a%20b%27%28c%29.pdf");
    expect(contentDisposition(null)).toBe("attachment; filename*=UTF-8''download");
  });
});
