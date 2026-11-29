// Client IP and rate key (13.3), plus IP / CIDR helpers used by the BFF trust rule.

/** Parses an IPv4 or IPv6 address into bytes (4 or 16); IPv4-mapped IPv6 becomes IPv4. Null when invalid. */
export function parseIp(input: string): Uint8Array | null {
  let s = input.trim();
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  const v4 = parseIpv4(s);
  if (v4) return v4;
  const v6 = parseIpv6(s);
  if (!v6) return null;
  const mapped = v6.slice(0, 10).every((b) => b === 0) && v6[10] === 0xff && v6[11] === 0xff;
  return mapped ? v6.slice(12) : v6;
}

function parseIpv4(s: string): Uint8Array | null {
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const p = parts[i]!;
    if (!/^(0|[1-9]\d{0,2})$/.test(p) || Number(p) > 255) return null;
    out[i] = Number(p);
  }
  return out;
}

function parseIpv6(s: string): Uint8Array | null {
  if (!/^[0-9a-fA-F:.]+$/.test(s) || s.length < 2) return null;
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const parseGroups = (h: string): number[] | null => {
    if (h === '') return [];
    const groups = h.split(':');
    const out: number[] = [];
    for (let i = 0; i < groups.length; i++) {
      const g = groups[i]!;
      if (i === groups.length - 1 && g.includes('.')) {
        const v4 = parseIpv4(g);
        if (!v4) return null;
        out.push((v4[0]! << 8) | v4[1]!, (v4[2]! << 8) | v4[3]!);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
        out.push(parseInt(g, 16));
      }
    }
    return out;
  };
  const head = parseGroups(halves[0]!);
  const tail = halves.length === 2 ? parseGroups(halves[1]!) : [];
  if (!head || !tail) return null;
  let groups: number[];
  if (halves.length === 2) {
    if (head.length + tail.length > 7) return null;
    groups = [...head, ...new Array(8 - head.length - tail.length).fill(0), ...tail];
  } else {
    if (head.length !== 8) return null;
    groups = head;
  }
  const out = new Uint8Array(16);
  groups.forEach((g, i) => {
    out[i * 2] = g >> 8;
    out[i * 2 + 1] = g & 255;
  });
  return out;
}

/** RFC 5952 text form. */
export function formatIp(b: Uint8Array): string {
  if (b.length === 4) return Array.from(b).join('.');
  const g: number[] = [];
  for (let i = 0; i < 8; i++) g.push((b[i * 2]! << 8) | b[i * 2 + 1]!);
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (g[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen && j - i >= 2) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = g.map((x) => x.toString(16));
  if (bestStart === -1) return hex.join(':');
  return `${hex.slice(0, bestStart).join(':')}::${hex.slice(bestStart + bestLen).join(':')}`;
}

export interface Cidr {
  bytes: Uint8Array;
  bits: number;
}

export function parseCidr(s: string): Cidr | null {
  const [addr, bitsText] = s.trim().split('/');
  const bytes = parseIp(addr ?? '');
  if (!bytes) return null;
  const max = bytes.length * 8;
  let bits = max;
  if (bitsText !== undefined) {
    if (!/^\d{1,3}$/.test(bitsText)) return null;
    bits = Number(bitsText);
    // An IPv4-mapped CIDR keeps its meaning on the IPv4 address.
    if (bytes.length === 4 && /:/.test(addr!) && bits >= 96) bits -= 96;
    if (bits > max) return null;
  }
  return { bytes, bits };
}

export function inCidr(ip: Uint8Array, c: Cidr): boolean {
  if (ip.length !== c.bytes.length) return false;
  let bits = c.bits;
  for (let i = 0; i < ip.length && bits > 0; i++, bits -= 8) {
    const mask = bits >= 8 ? 0xff : (0xff << (8 - bits)) & 0xff;
    if ((ip[i]! & mask) !== (c.bytes[i]! & mask)) return false;
  }
  return true;
}

/** Parses a trusted proxy list; invalid entries are ignored. */
export function parseTrustedProxies(list: readonly string[] | string | undefined): Cidr[] {
  const items = typeof list === 'string' ? list.split(',') : (list ?? []);
  return items.map((x) => parseCidr(x)).filter((x): x is Cidr => x !== null);
}

export function isTrusted(ip: string | Uint8Array, trusted: readonly Cidr[]): boolean {
  const b = typeof ip === 'string' ? parseIp(ip) : ip;
  return !!b && trusted.some((c) => inCidr(b, c));
}

/** Rate key: the IPv4 address, or the IPv6 /64 prefix in RFC 5952 form with `/64`. */
export function rateKey(ip: Uint8Array): string {
  if (ip.length === 4) return formatIp(ip);
  const p = new Uint8Array(16);
  p.set(ip.subarray(0, 8));
  return `${formatIp(p)}/64`;
}

/** Client IP and rate key of 13.3. */
export function clientIp(input: { peer: string; xForwardedFor?: string | null; trustedProxies: readonly string[] | readonly Cidr[] }): { clientIp: string; rateKey: string } | null {
  const trusted = (input.trustedProxies as readonly (string | Cidr)[]).map((t) => (typeof t === 'string' ? parseCidr(t) : t)).filter((x): x is Cidr => x !== null);
  const peer = parseIp(input.peer);
  if (!peer) return null;
  let client = peer;
  if (inAny(peer, trusted) && input.xForwardedFor) {
    const entries = input.xForwardedFor.split(',').map((e) => e.trim());
    let lastValid = peer;
    let chosen: Uint8Array | null = null;
    let leftmost: Uint8Array | null = null;
    for (let i = entries.length - 1; i >= 0; i--) {
      const ip = parseIp(entries[i]!);
      if (!ip) {
        chosen = lastValid;
        break;
      }
      lastValid = ip;
      leftmost = ip;
      if (!inAny(ip, trusted)) {
        chosen = ip;
        break;
      }
    }
    client = chosen ?? leftmost ?? peer;
  }
  return { clientIp: formatIp(client), rateKey: rateKey(client) };
}

function inAny(ip: Uint8Array, trusted: readonly Cidr[]): boolean {
  return trusted.some((c) => inCidr(ip, c));
}

function masked(ip: Uint8Array, bits: number): Uint8Array {
  const out = new Uint8Array(ip.length);
  for (let i = 0, b = bits; i < ip.length; i++, b -= 8) out[i] = b >= 8 ? ip[i]! : b > 0 ? ip[i]! & ((0xff << (8 - b)) & 0xff) : 0;
  return out;
}

export const HANDSHAKE_PREFIXES = { v4: [32, 24], v6: [64, 56, 48] } as const;
export const DEFAULT_HANDSHAKE_SHARES = { v4: { 32: 2, 24: 10 }, v6: { 64: 2, 56: 10, 48: 10 } } as const;

/** Prefix bucket keys of a client address for the handshake cap (5.2), e.g. `v4/24:203.0.113.0`. */
export function handshakeBuckets(address: string): string[] | null {
  const ip = parseIp(address);
  if (!ip) return null;
  const fam = ip.length === 4 ? 'v4' : 'v6';
  return HANDSHAKE_PREFIXES[fam].map((bits) => `${fam}/${bits}:${formatIp(masked(ip, bits))}`);
}

/** Bucket limit: max(1, floor(cap * share / 100)). */
export function handshakeBucketLimit(cap: number, sharePercent: number): number {
  return Math.max(1, Math.floor((cap * sharePercent) / 100));
}
