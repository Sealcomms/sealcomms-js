import { readdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import nacl from 'tweetnacl';
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  checkRoute,
  decideDetails,
  deriveBinding,
  detailsMessage,
  fileKey,
  fromBase64,
  handshakeMessage,
  isStateChange,
  keyId,
  minuteId,
  minuteKey,
  normalizeQuery,
  openBlocks,
  openRequestPayload,
  openResponsePayload,
  parsePinnedKeys,
  parseTime,
  publicKeyFromSecret,
  queriesEqual,
  routeSignature,
  routeString,
  sealBlocks,
  sealRequest,
  sealResponse,
  serializeRequestEnvelope,
  serializeResponseEnvelope,
  signDetached,
  verifyHandshake,
  formatTime,
  toBase64,
  BlockStreamOpener,
  splitPayload,
  blockNonce,
  normalizePath,
  segmentBounds,
  checkManifest,
  paramsString,
  exclusionsDigest,
  plainAllowed,
  compilePattern,
  matchPattern,
  clientIp,
  withinLimits,
  captureValid,
  queryNamesValid,
  exclusionsCovered,
  handshakeBuckets,
  handshakeBucketLimit
} from '../src/core/index.js';
import { prepareBody } from '../src/client/body.js';
import { VECTOR_FILES, b64, hex, loadVector, pattern, specRoot, unb64, unhex } from './helpers/vectors.js';

const sha = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');
const require = createRequire(import.meta.url);

describe('vector files', () => {
  it('covers every file shipped in sealcomms-spec/vectors', () => {
    const dir = join(specRoot, 'vectors');
    const files = readdirSync(dir).filter((f) => f.endsWith('.json')).sort();
    expect(files).toEqual([...VECTOR_FILES].sort());
    for (const f of VECTOR_FILES) {
      const v = loadVector(f);
      expect(v.spec).toBe('sealcomms-v1');
      expect(v.file).toBe(f);
    }
  });
});

describe('spec pin (N5)', () => {
  it('runs against the sealcomms-spec commit pinned in package.json', () => {
    const pinned = (require('../package.json') as { sealcomms: { specCommit: string } }).sealcomms.specCommit;
    expect(pinned).toMatch(/^[0-9a-f]{40}$/);
    if (process.env['SEALCOMMS_SPEC_DIR'] && process.env['SEALCOMMS_SPEC_UNPINNED'] === '1') return;
    let head: string;
    try {
      head = execFileSync('git', ['-C', specRoot, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    } catch {
      return; // not a git checkout (e.g. an installed package): nothing to compare
    }
    expect(head).toBe(pinned);
  });
});

describe('key-ids.json (6.3)', () => {
  const v = loadVector('key-ids.json');
  for (const c of v.cases) {
    it(c.name, () => {
      const pub = fromBase64(c.public_key_b64)!;
      expect(keyId(pub)).toBe(c.key_id);
      const sk = fromBase64(c.secret_key_b64)!;
      if (c.kind === 'x25519') {
        expect(b64(publicKeyFromSecret(sk))).toBe(c.public_key_b64);
      } else {
        const pair = nacl.sign.keyPair.fromSeed(unhex(c.seed_hex));
        expect(b64(pair.secretKey)).toBe(c.secret_key_b64);
        expect(b64(pair.publicKey)).toBe(c.public_key_b64);
        expect(b64(sk.subarray(32))).toBe(c.public_key_b64);
      }
    });
  }
});

describe('binding.json (6.6)', () => {
  const v = loadVector('binding.json');
  for (const c of v.cases) {
    it(c.name, () => {
      const cpk = unb64(c.client_public_b64);
      const spk = unb64(c.server_ephemeral_public_b64);
      expect(b64(publicKeyFromSecret(unhex(c.client_secret_hex)))).toBe(c.client_public_b64);
      expect(hex(nacl.scalarMult(unhex(c.client_secret_hex), spk))).toBe(c.shared_hex);
      expect(hex(deriveBinding(unhex(c.client_secret_hex), spk, cpk, spk))).toBe(c.binding_hex);
      expect(hex(deriveBinding(unhex(c.server_ephemeral_secret_hex), cpk, cpk, spk))).toBe(c.binding_hex);
    });
  }
});

describe('minute.json (6.7)', () => {
  const v = loadVector('minute.json');
  for (const c of v.cases) {
    it(`${c.time}`, () => {
      expect(minuteId(c.timestamp)).toBe(c.minute);
      expect(formatTime(c.timestamp)).toBe(c.time);
      expect(parseTime(c.time)).toBe(c.timestamp);
      expect(hex(minuteKey(unhex(v.binding_hex), c.minute, 'req'))).toBe(c.request_minute_key_hex);
      expect(hex(minuteKey(unhex(v.binding_hex), c.minute, 'res'))).toBe(c.response_minute_key_hex);
      expect(c.request_minute_key_hex).not.toBe(c.response_minute_key_hex);
    });
  }
});

describe('handshake.json (6.4)', () => {
  const v = loadVector('handshake.json');
  for (const c of v.cases) {
    it(c.name, () => {
      const h = c.handshake;
      const msg = handshakeMessage(h.id, h.public_key, h.expires_at, c.audience);
      expect(msg).toBe(c.message);
      expect(hex(new TextEncoder().encode(msg))).toBe(c.message_hex);
      const sk = unb64(c.signing_secret_key_b64);
      expect(signDetached(msg, sk)).toBe(h.signature);
      expect(keyId(sk.subarray(32))).toBe(h.signing_key_id);
      const res = verifyHandshake({
        handshake: h,
        pinnedKeys: [sk.subarray(32)],
        audience: c.audience,
        now: parseTime(v.issued_at)!
      });
      expect(res.result).toBe('ok');
    });
  }
});

describe('details.json (5.1, 6.5)', () => {
  const v = loadVector('details.json');
  for (const c of v.cases) {
    it(c.name, () => {
      const s = c.response.sealcomms.statement;
      const msg = detailsMessage(s.state, s.key_id, s.public_key, s.signed_at, s.audience, s.params, s.exclusions);
      const top = c.response.sealcomms;
      if (s.state === 'secure') {
        expect(paramsString(top.params)).toBe(s.params);
        expect(exclusionsDigest(top.excluded_routes)).toBe(s.exclusions);
      } else {
        expect([s.params, s.exclusions]).toEqual(['', '']);
      }
      expect(msg).toBe(c.message);
      expect(hex(new TextEncoder().encode(msg))).toBe(c.message_hex);
      const sk = unb64(c.signing_secret_key_b64);
      expect(signDetached(msg, sk)).toBe(s.signature);
      const decision = decideDetails({
        answer: c.response,
        pinnedKeys: [sk.subarray(32)],
        audience: c.audience,
        now: parseTime(s.signed_at)!
      });
      expect(decision.verified).toBe(true);
      expect(decision.outcome).toBe(s.state === 'misconfigured' ? 'unavailable' : s.state);
      expect(decision.signingKeyId).toBe(s.signing_key_id);
    });
  }
});

describe('request-envelope.json (6.8)', () => {
  const v = loadVector('request-envelope.json');
  for (const c of v.cases) {
    it(c.name, () => {
      const fields = {
        method: c.method,
        path: c.path,
        query: c.query,
        segment: c.segment,
        files: c.files,
        body: c.body,
        data: JSON.parse(c.data_json)
      };
      expect(serializeRequestEnvelope({ ...fields, minute: c.minute })).toBe(c.plaintext);
      const binding = unhex(c.binding_hex);
      const sealed = sealRequest(binding, c.timestamp, fields, unb64(c.nonce_b64));
      expect(sealed.plaintext).toBe(c.plaintext);
      expect(sealed.payload).toBe(c.payload);
      expect(sealed.minute).toBe(c.minute);
      expect(hex(sealed.minuteKey)).toBe(c.minute_key_hex);
      const opened = openRequestPayload(binding, c.payload, c.timestamp);
      expect(opened.ok).toBe(true);
      if (opened.ok) {
        expect(opened.envelope).toEqual(JSON.parse(c.plaintext));
        expect(b64(opened.nonce)).toBe(c.nonce_b64);
      }
      if (c.http_body) {
        expect(c.http_body.request).toBe(c.payload);
        expect(fromBase64(c.http_body.handshake.public_key)!.length).toBe(32);
      }
    });
  }
});

describe('response-envelope.json (6.9)', () => {
  const v = loadVector('response-envelope.json');
  for (const c of v.cases) {
    it(c.name, () => {
      const fields = {
        rid: c.request_nonce_b64,
        method: c.request_method,
        path: c.request_path,
        status: c.status,
        headers: c.headers,
        file: c.file,
        data: JSON.parse(c.data_json)
      };
      expect(serializeResponseEnvelope({ ...fields, minute: c.minute })).toBe(c.plaintext);
      const binding = unhex(c.binding_hex);
      const sealed = sealResponse(binding, c.timestamp, fields, unb64(c.nonce_b64));
      expect(sealed.plaintext).toBe(c.plaintext);
      expect(sealed.payload).toBe(c.payload);
      const opened = openResponsePayload(binding, c.payload, c.timestamp, 200, {
        nonce: unb64(c.request_nonce_b64),
        method: c.request_method,
        path: c.request_path
      });
      expect(opened.ok).toBe(true);
      if (opened.ok) {
        expect(opened.status).toBe(c.status);
        expect(opened.headers).toEqual(c.headers ?? {});
        expect(opened.data).toEqual(JSON.parse(c.data_json));
        expect(hex(opened.minuteKey)).toBe(c.minute_key_hex);
      }
    });
  }
});

describe('file-blocks.json (9)', () => {
  const v = loadVector('file-blocks.json');
  for (const c of v.cases) {
    it(c.name, () => {
      const prefix = unb64(c.prefix_b64);
      const fk = fileKey(unhex(c.minute_key_hex), prefix);
      expect(hex(fk)).toBe(c.file_key_hex);
      expect(hex(blockNonce(prefix, c.first_block))).toBe(c.first_block_nonce_hex);
      const full = c.plaintext.pattern === 'empty' ? new Uint8Array(0) : pattern(c.plaintext.length, c.plaintext.seed);
      const plain = c.plaintext.range ? full.subarray(c.plaintext.range[0], c.plaintext.range[1]) : full;
      expect(sha(plain)).toBe(c.plaintext_sha256);
      expect(plain.length).toBe(c.plain_length);
      const wire = sealBlocks(fk, prefix, plain, { firstBlock: c.first_block, blockSize: c.block_size, final: c.final });
      expect(wire.length).toBe(c.wire_length);
      expect(sha(wire)).toBe(c.wire_sha256);
      if (c.wire_hex !== undefined) expect(hex(wire)).toBe(c.wire_hex);
      const step = c.block_size + 17;
      if (c.first_wire_block_head_hex) {
        expect(hex(wire.subarray(0, c.first_wire_block_head_hex.length / 2))).toBe(c.first_wire_block_head_hex);
        expect(sha(wire.subarray(0, step))).toBe(c.first_wire_block_sha256);
        expect(sha(wire.subarray((c.block_count - 1) * step))).toBe(c.last_wire_block_sha256);
      }
      const opened = openBlocks(wire, {
        fileKey: fk,
        prefix,
        firstBlock: c.first_block,
        blockSize: c.block_size,
        final: c.final,
        expectedSize: c.plain_length
      });
      expect(sha(opened)).toBe(c.plaintext_sha256);
      // Same result with an arbitrary chunking of the stream.
      const opener = new BlockStreamOpener({ fileKey: fk, prefix, firstBlock: c.first_block, blockSize: c.block_size, final: c.final });
      const parts: Uint8Array[] = [];
      for (let o = 0; o < wire.length; o += 7777) parts.push(...opener.push(wire.subarray(o, o + 7777)));
      parts.push(...opener.finish());
      expect(sha(Buffer.concat(parts))).toBe(c.plaintext_sha256);
      expect(opener.blocks).toBe(c.block_count);
    });
  }
});

describe('bff-route.json (6.10)', () => {
  const v = loadVector('bff-route.json');
  for (const c of v.cases) {
    it(c.name, () => {
      expect(v.secrets[c.client]).toBe(c.secret);
      const s = routeString(c.client, c.route, c.api_method, c.api_path, minuteId(c.timestamp), c.nonce_b64);
      expect(s).toBe(c.string_to_sign);
      expect(c.minute).toBe(minuteId(c.timestamp));
      expect(routeSignature(c.secret, s)).toBe(c.signature);
    });
  }
});

describe('query.json (7.3)', () => {
  const v = loadVector('query.json');
  const dec = new TextDecoder();
  for (const c of v.cases) {
    it(c.name, () => {
      expect(normalizeQuery(c.query).map(([n, val]) => [dec.decode(n), dec.decode(val)])).toEqual(c.normalized);
    });
  }
  for (const c of v.names) {
    it(`names ${c.query}`, () => {
      expect(queryNamesValid(c.query)).toBe(c.valid);
    });
  }
  for (const c of v.paths) {
    it(`path ${c.path}`, () => {
      expect(normalizePath(c.path)).toBe(c.normalized);
    });
  }
  for (const c of v.equal) {
    it(`${c.a} vs ${c.b}`, () => {
      expect(queriesEqual(c.a, c.b)).toBe(c.equal);
      expect(queriesEqual(c.b, c.a)).toBe(c.equal);
    });
  }
});

describe('route-patterns.json (4.6)', () => {
  const v = loadVector('route-patterns.json');
  for (const c of v.cases) {
    it(`${c.pattern} ~ ${c.subject_type} ${c.subject}`, () => {
      expect(matchPattern(compilePattern(c.pattern), c.subject_type, c.subject) !== null).toBe(c.match);
    });
  }
  for (const p of v.invalid) {
    it(`invalid ${JSON.stringify(p).slice(0, 60)}`, () => {
      expect(() => compilePattern(p)).toThrow();
    });
  }
  for (const c of v.limits) {
    it(`limits ${c.name}`, () => {
      expect(withinLimits(c.subject_type, c.subject) ? 'ok' : 'route_too_long').toBe(c.expect);
    });
  }
  for (const c of v.pathological) {
    it(`pathological ${c.pattern}`, () => {
      const t0 = performance.now();
      for (let i = 0; i < 2000; i++) expect(matchPattern(compilePattern(c.pattern), c.subject_type, c.subject) !== null).toBe(c.match);
      expect(performance.now() - t0).toBeLessThan(1000);
    });
  }
  for (const c of v.captures) {
    it(`capture ${JSON.stringify(c.value)}`, () => {
      expect(captureValid(c.value)).toBe(c.valid);
    });
  }
});

describe('handshake-buckets.json (5.2)', () => {
  const v = loadVector('handshake-buckets.json');
  it('limits', () => {
    for (const fam of ['v4', 'v6'] as const) {
      for (const [bits, share] of Object.entries(v.shares[fam] as Record<string, number>)) {
        expect(handshakeBucketLimit(v.cap, share)).toBe(v.limits[fam][bits]);
      }
    }
  });
  for (const c of v.cases) {
    it(c.ip, () => {
      expect(handshakeBuckets(c.ip)).toEqual(c.buckets);
    });
  }
});

describe('client-ip.json (13.3)', () => {
  const v = loadVector('client-ip.json');
  for (const c of v.cases) {
    it(c.name, () => {
      const r = clientIp({ peer: c.peer, xForwardedFor: c.x_forwarded_for, trustedProxies: c.trusted_proxies });
      expect(r && { client_ip: r.clientIp, rate_key: r.rateKey }).toEqual(c.expect);
    });
  }
});

describe('negative.json', () => {
  const v = loadVector('negative.json');
  const byKind = (k: string) => v.cases.filter((c: { kind: string }) => c.kind === k);

  it('only contains known kinds', () => {
    const known = ['open_request', 'open_response', 'verify_handshake', 'binding', 'details_decision', 'open_blocks', 'state_change', 'segment_bounds', 'manifest_check', 'plain_allowed', 'exclusions_cover', 'body_carrier'];
    for (const c of v.cases) expect(known).toContain(c.kind);
    expect(Object.keys(v.kinds).sort()).toEqual([...known].sort());
  });

  describe('open_request (7.2, 7.3, 6.10)', () => {
    for (const c of byKind('open_request')) {
      it(c.name, () => {
        const binding = unhex(c.binding_hex);
        const opened = openRequestPayload(binding, c.payload, c.now, { skewProbeMinutes: c.skew_probe_minutes ?? 10 });
        let outcome: { ok: true; minute: string } | { error: string };
        if (!opened.ok) outcome = { error: opened.error };
        else {
          const route = checkRoute({
            envelope: opened.envelope,
            nonce: opened.nonce,
            method: c.request.method,
            path: c.request.path,
            query: c.request.query,
            headers: c.request.headers,
            bffSecrets: c.bff_secrets,
            bffRoutes: c.bff_routes,
            sessionBffClient: c.session_bff_client,
            requireRouteSignature: c.require_route_signature === true,
            now: c.now
          });
          outcome = route.ok ? { ok: true, minute: opened.minute } : { error: route.error };
        }
        expect(outcome).toEqual(c.expect);
      });
    }
  });

  describe('open_response (7.5)', () => {
    for (const c of byKind('open_response')) {
      it(c.name, () => {
        const r = openResponsePayload(unhex(c.binding_hex), c.payload, c.now, c.http_status, {
          nonce: unb64(c.request.nonce_b64),
          method: c.request.method,
          path: c.request.path
        });
        const got = r.ok ? (c.expect.status !== undefined ? { ok: true, status: r.status } : { ok: true }) : { error: r.error };
        expect(got).toEqual(c.expect);
      });
    }
  });

  describe('verify_handshake (8.4)', () => {
    for (const c of byKind('verify_handshake')) {
      it(c.name, () => {
        const pinned = parsePinnedKeys(c.pinned_keys);
        expect(typeof c.dev).toBe('boolean');
        const r = verifyHandshake({ handshake: c.handshake, pinnedKeys: pinned, audience: c.audience, now: c.now, dev: c.dev });
        const got: Record<string, unknown> = { result: r.result };
        if (r.result === 'ok') got['signing_key_id'] = r.signingKeyId;
        expect(got).toEqual(c.expect);
      });
    }
  });

  describe('binding (6.6)', () => {
    for (const c of byKind('binding')) {
      it(c.name, () => {
        const sk = unhex(c.server_ephemeral_secret_hex);
        const cpk = fromBase64(c.client_public_b64)!;
        let error: string | null = null;
        try {
          deriveBinding(sk, cpk, cpk, publicKeyFromSecret(sk));
        } catch (e) {
          error = (e as { code?: string }).code ?? 'other';
        }
        expect({ error }).toEqual(c.expect);
      });
    }
  });

  describe('details_decision (8.2)', () => {
    for (const c of byKind('details_decision')) {
      it(c.name, () => {
        const pinned = parsePinnedKeys(c.pinned_keys);
        expect(typeof c.dev).toBe('boolean');
        const d = decideDetails({ answer: c.response, pinnedKeys: pinned, audience: c.audience, now: c.now, dev: c.dev });
        const got: Record<string, unknown> = { outcome: d.outcome, verified: d.verified };
        if (d.verified) {
          got['signing_key_id'] = d.signingKeyId;
          got['signed_at'] = d.signedAt;
        }
        if (d.incident) got['incident'] = d.incident;
        expect(got).toEqual(c.expect);
      });
    }
  });

  describe('state_change (8.6)', () => {
    for (const c of byKind('state_change')) {
      it(c.name, () => {
        expect({ ends_session: isStateChange(c.snapshot, c.current) }).toEqual(c.expect);
      });
    }
  });

  describe('body_carrier (8.5)', () => {
    for (const c of byKind('body_carrier')) {
      it(c.name, async () => {
        const headers = new Headers(c.content_type ? { 'content-type': c.content_type } : {});
        let got: Record<string, unknown>;
        try {
          const p = await prepareBody('POST', c.body, headers);
          got = p.kind === 'raw' ? { carrier: 'raw', type: p.type } : { carrier: 'data', data: JSON.parse(JSON.stringify(p.data)) };
        } catch (e) {
          expect((e as { code?: string }).code).toBe('invalid_body');
          got = { carrier: 'refuse' };
        }
        expect(got).toEqual(c.expect);
      });
    }
  });

  describe('exclusions_cover (8.5)', () => {
    for (const c of byKind('exclusions_cover')) {
      it(c.name, () => {
        expect({ covered: exclusionsCovered(c.excluded, c.published) }).toEqual(c.expect);
      });
    }
  });

  describe('plain_allowed (8.5)', () => {
    for (const c of byKind('plain_allowed')) {
      it(c.name, () => {
        expect({ allowed: plainAllowed({ local: c.local, published: c.published, path: c.path, apiBase: c.api_base }) }).toEqual(c.expect);
      });
    }
  });

  describe('segment_bounds (9.5)', () => {
    for (const c of byKind('segment_bounds')) {
      it(c.name, () => {
        expect(segmentBounds(c.size, c.segment_size, c.block_size, c.segment)).toEqual(c.expect);
      });
    }
  });

  describe('manifest_check (7.2.1, 9.3)', () => {
    for (const c of byKind('manifest_check')) {
      it(c.name, () => {
        const r = checkManifest(c.carrier, c.parts, c.envelope);
        expect(r.ok ? { ok: true } : { error: r.error }).toEqual(c.expect);
      });
    }
  });

  describe('open_blocks (9.4)', () => {
    for (const c of byKind('open_blocks')) {
      it(c.name, () => {
        let got: Record<string, unknown>;
        try {
          const plain = openBlocks(unhex(c.wire_hex), {
            fileKey: unhex(c.file_key_hex),
            prefix: unb64(c.prefix_b64),
            firstBlock: c.first_block,
            blockSize: c.block_size,
            final: c.final,
            expectedSize: c.expected_size
          });
          got = { ok: true, plaintext_sha256: sha(plain) };
        } catch (e) {
          got = { error: (e as { code?: string }).code ?? 'other' };
        }
        expect(got).toEqual(c.expect);
      });
    }
  });
});

describe('strict base64 (6.1)', () => {
  it('rejects non-canonical and malformed input', () => {
    expect(fromBase64('QQ==')).toEqual(new Uint8Array([65]));
    for (const bad of ['QR==', 'QQ=', 'QQ', 'Q===', 'QQ==QQ==', ' QQ==', 'QQ==\n', 'Q-_=', '***', 1 as unknown as string]) {
      expect(fromBase64(bad)).toBeNull();
    }
    expect(fromBase64('')).toEqual(new Uint8Array(0));
    const r = nacl.randomBytes(100);
    for (let n = 0; n < 100; n++) expect(toBase64(r.subarray(0, n))).toBe(b64(r.subarray(0, n)));
  });

  it('rejects payloads shorter than 40 bytes', () => {
    expect(splitPayload(b64(new Uint8Array(39)))).toBeNull();
    expect(splitPayload(b64(new Uint8Array(40)))).not.toBeNull();
  });

  it('parses TIME strictly', () => {
    for (const bad of ['2026-11-29T12:34:56.000Z', '2026-11-29 12:34:56Z', '2026-02-30T00:00:00Z', '2026-11-29T12:34:56+00:00', '']) {
      expect(parseTime(bad)).toBeNull();
    }
  });
});
