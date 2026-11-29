import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';

const require = createRequire(import.meta.url);
const specRoot = dirname(require.resolve('@santosalan/sealcomms-spec/package.json'));

export const VECTOR_FILES = [
  'key-ids.json',
  'binding.json',
  'minute.json',
  'handshake.json',
  'details.json',
  'request-envelope.json',
  'response-envelope.json',
  'file-blocks.json',
  'bff-route.json',
  'query.json',
  'negative.json'
] as const;

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function loadVector(name: (typeof VECTOR_FILES)[number]): any {
  return JSON.parse(readFileSync(join(specRoot, 'vectors', name), 'utf8'));
}

export const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
export const unhex = (h: string): Uint8Array => new Uint8Array(Buffer.from(h, 'hex'));
export const b64 = (b: Uint8Array): string => Buffer.from(b).toString('base64');
export const unb64 = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, 'base64'));

export function pattern(n: number, seed = 0): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = (i * 31 + 7 + seed) & 0xff;
  return out;
}
