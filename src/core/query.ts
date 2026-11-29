// Path and query rules of 6.8 and 7.3.

/** Every trailing "/" removed; a path of only slashes becomes "/". Inner slashes, percent-encoding and case untouched (6.8). */
export function normalizePath(path: string): string {
  let p = path === '' ? '/' : path;
  while (p.length > 1 && p.endsWith('/')) p = p.slice(0, -1);
  return p;
}

const HEXDIGIT = /^[0-9a-fA-F]{2}$/;

function decodeComponent(s: string): Uint8Array {
  const bytes: number[] = [];
  const src = new TextEncoder().encode(s.replace(/\+/g, ' '));
  for (let i = 0; i < src.length; i++) {
    const c = src[i]!;
    if (c === 0x25 && i + 2 < src.length) {
      const pair = String.fromCharCode(src[i + 1]!, src[i + 2]!);
      if (HEXDIGIT.test(pair)) {
        bytes.push(parseInt(pair, 16));
        i += 2;
        continue;
      }
    }
    bytes.push(c);
  }
  return Uint8Array.from(bytes);
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
}

export type QueryPair = [Uint8Array, Uint8Array];

/** normalize_query(q) of 7.3: byte-string pairs stable-sorted by base name, duplicates kept in order. */
export function normalizeQuery(q: string): QueryPair[] {
  const pairs: QueryPair[] = [];
  for (const part of q.split('&')) {
    if (part === '') continue;
    const eq = part.indexOf('=');
    const name = eq === -1 ? part : part.slice(0, eq);
    const value = eq === -1 ? '' : part.slice(eq + 1);
    pairs.push([decodeComponent(name), decodeComponent(value)]);
  }
  // Stable sort by base name (the decoded name before the first "["): every pair of one base keeps its
  // original order (7.3).
  const base = (n: Uint8Array) => {
    const i = n.indexOf(0x5b);
    return i === -1 ? n : n.subarray(0, i);
  };
  pairs.sort((x, y) => compareBytes(base(x[0]), base(y[0])));
  return pairs;
}

export function queriesEqual(a: string, b: string): boolean {
  const x = normalizeQuery(a);
  const y = normalizeQuery(b);
  if (x.length !== y.length) return false;
  for (let i = 0; i < x.length; i++) {
    if (compareBytes(x[i]![0], y[i]![0]) !== 0 || compareBytes(x[i]![1], y[i]![1]) !== 0) return false;
  }
  return true;
}

/**
 * Query-name grammar of 7.3 on a decoded name: base *( "[" key "]" ), where base is one or more bytes
 * other than control characters, space, ".", "[" and "]", and key is zero or more such bytes.
 */
export function queryNameValid(name: Uint8Array): boolean {
  const plain = (b: number) => b > 0x20 && b !== 0x7f && b !== 0x2e && b !== 0x5b && b !== 0x5d;
  let i = 0;
  while (i < name.length && plain(name[i]!)) i++;
  if (i === 0) return false;
  while (i < name.length) {
    if (name[i] !== 0x5b) return false;
    i++;
    while (i < name.length && plain(name[i]!)) i++;
    if (name[i] !== 0x5d) return false;
    i++;
  }
  return true;
}

/** True when every decoded name of the query follows the grammar of 7.3. */
export function queryNamesValid(q: string): boolean {
  return normalizeQuery(q).every(([name]) => queryNameValid(name));
}
