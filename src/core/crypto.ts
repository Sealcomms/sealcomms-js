// Constructions of SPEC section 6.
import nacl from 'tweetnacl';
import { blake2b } from '@noble/hashes/blake2.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hmac } from '@noble/hashes/hmac.js';
import { VERSION, concat, fromBase64, toBase64, toHex, utf8, wipe } from './encoding.js';

export const NONCE_BYTES = 24;
export const KEY_BYTES = 32;
export const MIN_PAYLOAD_BYTES = 40;

export function randomBytes(n: number): Uint8Array {
  return nacl.randomBytes(n);
}

export function blake2b256(key: Uint8Array | undefined, msg: Uint8Array): Uint8Array {
  return key ? blake2b(msg, { key, dkLen: 32 }) : blake2b(msg, { dkLen: 32 });
}

export function sha256Bytes(msg: Uint8Array): Uint8Array {
  return sha256(msg);
}

/** key_id(pub) = hex(SHA-256(pub)[0..8]) (6.3). */
export function keyId(publicKey: Uint8Array): string {
  return toHex(sha256(publicKey).subarray(0, 8));
}

export function handshakeMessage(id: string, publicKeyB64: string, expiresAt: string, audience: string): string {
  return `${VERSION}\nhandshake\n${id}\n${publicKeyB64}\n${expiresAt}\n${audience}`;
}

export function detailsMessage(
  state: string,
  kid: string,
  publicKeyB64: string,
  signedAt: string,
  audience: string,
  params: string,
  exclusions: string
): string {
  return `${VERSION}\ndetails\n${state}\n${kid}\n${publicKeyB64}\n${signedAt}\n${audience}\n${params}\n${exclusions}`;
}

/** The signed `params` line of 6.5, from the top-level params (decimal, fixed order). */
export function paramsString(p: {
  block_size: number;
  segment_size: number;
  parallel_segments: number;
  window_minutes: number;
  nonce_bytes: number;
  replay_ttl: number;
}): string {
  return `block_size=${p.block_size};segment_size=${p.segment_size};parallel_segments=${p.parallel_segments};window_minutes=${p.window_minutes};nonce_bytes=${p.nonce_bytes};replay_ttl=${p.replay_ttl}`;
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
}

/** exclusions = hex(SHA-256(join("\n", sort_bytes(dedupe(list)))))[0..32] (6.5). */
export function exclusionsDigest(list: readonly string[]): string {
  const unique = [...new Set(list)].map((x) => ({ x, b: utf8(x) }));
  unique.sort((a, b) => compareBytes(a.b, b.b));
  return toHex(sha256(utf8(unique.map((u) => u.x).join('\n')))).slice(0, 32);
}

export function signDetached(message: string, signingSecret: Uint8Array): string {
  return toBase64(nacl.sign.detached(utf8(message), signingSecret));
}

/** Decodes pinned keys; entries that are not 32-byte base64 are ignored (4.3). */
export function parsePinnedKeys(input: string | readonly string[] | undefined | null): Uint8Array[] {
  if (!input) return [];
  const list = typeof input === 'string' ? input.split(',') : input;
  const out: Uint8Array[] = [];
  for (const raw of list) {
    const k = fromBase64(typeof raw === 'string' ? raw.trim() : raw);
    if (k && k.length === 32 && !out.some((o) => equalBytes(o, k))) out.push(k);
  }
  return out;
}

/** Returns the pinned key that verifies the signature, or null. */
export function verifyWithPinned(message: string, signatureB64: unknown, pinned: readonly Uint8Array[]): Uint8Array | null {
  const sig = fromBase64(signatureB64);
  if (!sig || sig.length !== 64) return null;
  const msg = utf8(message);
  for (const key of pinned) {
    if (nacl.sign.detached.verify(msg, sig, key)) return key;
  }
  return null;
}

export function generateKeyPair(): { publicKey: Uint8Array; secretKey: Uint8Array } {
  return nacl.box.keyPair();
}

export function publicKeyFromSecret(secret: Uint8Array): Uint8Array {
  return nacl.scalarMult.base(secret);
}

export class BindingError extends Error {
  readonly code = 'handshake_invalid';
}

/**
 * binding = BLAKE2b-256(key = X25519(sk, peer), msg = "sealcomms-v1/binding" || c_pk || s_pk) (6.6).
 * Throws BindingError for wrong key lengths or an all-zero shared secret.
 */
export function deriveBinding(ownSecret: Uint8Array, peerPublic: Uint8Array, clientPublic: Uint8Array, serverPublic: Uint8Array): Uint8Array {
  if (ownSecret.length !== 32 || peerPublic.length !== 32 || clientPublic.length !== 32 || serverPublic.length !== 32) {
    throw new BindingError('handshake public keys must be 32 bytes');
  }
  const shared = nacl.scalarMult(ownSecret, peerPublic);
  try {
    let acc = 0;
    for (let i = 0; i < shared.length; i++) acc |= shared[i]!;
    if (acc === 0) throw new BindingError('low-order point');
    return blake2b256(shared, concat(utf8(`${VERSION}/binding`), clientPublic, serverPublic));
  } finally {
    wipe(shared);
  }
}

export type Direction = 'req' | 'res';

/**
 * minute_key = BLAKE2b-256(key = binding, msg = "sealcomms-v1/minute/" || dir || "/" || MINUTE) (6.7).
 * `req`: browser-to-API payloads and upload file keys; `res`: responses, descriptors and download file keys.
 */
export function minuteKey(binding: Uint8Array, minute: string, dir: Direction): Uint8Array {
  if (dir !== 'req' && dir !== 'res') throw new TypeError('minute key direction must be "req" or "res"');
  return blake2b256(binding, utf8(`${VERSION}/minute/${dir}/${minute}`));
}

/** file_key = BLAKE2b-256(key = minute_key, msg = "sealcomms-v1/file/" || prefix) (9.2). */
export function fileKey(minuteKeyBytes: Uint8Array, prefix: Uint8Array): Uint8Array {
  return blake2b256(minuteKeyBytes, concat(utf8(`${VERSION}/file/`), prefix));
}

/** K_hs of 7.7 (exposed for JavaScript servers and tests). */
export function handshakeStoreKey(transportSecret: Uint8Array): Uint8Array {
  return blake2b256(transportSecret, utf8(`${VERSION}/handshake-store`));
}

export function secretboxSeal(plain: Uint8Array, nonce: Uint8Array, key: Uint8Array): Uint8Array {
  return nacl.secretbox(plain, nonce, key);
}

export function secretboxOpen(box: Uint8Array, nonce: Uint8Array, key: Uint8Array): Uint8Array | null {
  return nacl.secretbox.open(box, nonce, key);
}

/** payload = base64(nonce || secretbox(plain, nonce, key)). */
export function sealPayload(plain: Uint8Array, key: Uint8Array, nonce: Uint8Array = randomBytes(NONCE_BYTES)): string {
  if (nonce.length !== NONCE_BYTES) throw new TypeError('nonce must be 24 bytes');
  return toBase64(concat(nonce, nacl.secretbox(plain, nonce, key)));
}

/** Decodes a payload into nonce and box; null when not strict base64 or shorter than 40 bytes. */
export function splitPayload(payload: unknown): { nonce: Uint8Array; box: Uint8Array } | null {
  const raw = fromBase64(payload);
  if (!raw || raw.length < MIN_PAYLOAD_BYTES) return null;
  return { nonce: raw.subarray(0, NONCE_BYTES), box: raw.subarray(NONCE_BYTES) };
}

export function routeString(client: string, route: string, apiMethod: string, apiPath: string, minute: string, nonceB64: string): string {
  return `${client}\n${route}\n${apiMethod.toUpperCase()} ${apiPath}\n${minute}\n${nonceB64}`;
}

/** HMAC-SHA256 route signature of 6.10, base64. */
export function routeSignature(secret: string, stringToSign: string): string {
  return toBase64(hmac(sha256, utf8(secret), utf8(stringToSign)));
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

/** Constant-time comparison of two strings by their UTF-8 bytes (length leaks, contents do not). */
export function constantTimeEqual(a: string, b: string): boolean {
  return equalBytes(utf8(a), utf8(b));
}
