// Route pattern language of 4.6: `/`-patterns match paths, others route names; `*` is one
// non-empty segment, `**` (at most one per pattern) zero or more segments, `{name}` one captured
// segment. Limits are checked first and matching is linear (head and tail, no backtracking).

export type PatternKind = 'path' | 'name';

export const PATH_MAX_BYTES = 2048;
export const NAME_MAX_BYTES = 256;
export const MAX_SEGMENTS = 64;

export class RoutePatternError extends Error {
  constructor(pattern: string, reason: string) {
    super(`invalid route pattern ${JSON.stringify(pattern)}: ${reason}`);
    this.name = 'RoutePatternError';
  }
}

type Seg = { t: 'lit'; v: string } | { t: 'one' } | { t: 'cap'; name: string };

export interface CompiledPattern {
  readonly source: string;
  readonly kind: PatternKind;
  /** Segments before `**` (all segments when there is no `**`). */
  readonly head: readonly Seg[];
  /** Segments after `**`; null when the pattern has no `**`. */
  readonly tail: readonly Seg[] | null;
  readonly placeholders: readonly string[];
}

const PLACEHOLDER = /^\{([a-z_][a-z0-9_]*)\}$/;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]/;
const encoder = new TextEncoder();

function split(subject: string, kind: PatternKind): string[] {
  if (kind === 'path') {
    const p = subject.startsWith('/') ? subject.slice(1) : subject;
    return p === '' ? [] : p.split('/');
  }
  return subject.split('.');
}

/** True when the subject is within the limits of 4.6 (bytes, then segments). */
export function withinLimits(kind: PatternKind, subject: string): boolean {
  const max = kind === 'path' ? PATH_MAX_BYTES : NAME_MAX_BYTES;
  // The UTF-8 length is at least the UTF-16 length: reject cheaply before encoding.
  if (subject.length > max) return false;
  if (encoder.encode(subject).length > max) return false;
  const sep = kind === 'path' ? '/' : '.';
  const start = kind === 'path' && subject.startsWith('/') ? 1 : 0;
  let segments = start === subject.length ? 0 : 1;
  for (let i = start; i < subject.length; i++) if (subject[i] === sep) segments++;
  return segments <= MAX_SEGMENTS;
}

/** A `{name}` capture never matches `.`, `..`, `%2F` / `%5C` / `%2E`, a backslash or a control character. */
export function captureValid(segment: string): boolean {
  if (segment === '' || segment === '.' || segment === '..') return false;
  if (segment.includes('\\') || CONTROL.test(segment)) return false;
  return !/%(2f|5c|2e)/i.test(segment);
}

/** Compiles a pattern; throws RoutePatternError when it is invalid. */
export function compilePattern(pattern: string): CompiledPattern {
  if (typeof pattern !== 'string' || pattern === '') throw new RoutePatternError(String(pattern), 'empty');
  if (CONTROL.test(pattern)) throw new RoutePatternError(pattern, 'control character');
  const kind: PatternKind = pattern.startsWith('/') ? 'path' : 'name';
  if (!withinLimits(kind, pattern)) throw new RoutePatternError(pattern, 'over the length or segment limit');
  const head: Seg[] = [];
  let tail: Seg[] | null = null;
  const placeholders: string[] = [];
  for (const s of split(pattern, kind)) {
    const target = tail ?? head;
    if (s === '**') {
      if (tail) throw new RoutePatternError(pattern, 'more than one **');
      tail = [];
    } else if (s === '*') target.push({ t: 'one' });
    else {
      const m = PLACEHOLDER.exec(s);
      if (m) {
        if (placeholders.includes(m[1]!)) throw new RoutePatternError(pattern, `placeholder {${m[1]}} used twice`);
        placeholders.push(m[1]!);
        target.push({ t: 'cap', name: m[1]! });
      } else if (/[*{}]/.test(s)) throw new RoutePatternError(pattern, `bad segment ${JSON.stringify(s)}`);
      else target.push({ t: 'lit', v: s });
    }
  }
  return { source: pattern, kind, head, tail, placeholders };
}

export function isValidPattern(pattern: string): boolean {
  try {
    compilePattern(pattern);
    return true;
  } catch {
    return false;
  }
}

function segMatch(seg: Seg, part: string, caps: Record<string, string>): boolean {
  if (seg.t === 'lit') return part === seg.v;
  if (part === '') return false;
  if (seg.t === 'one') return true;
  if (!captureValid(part)) return false;
  caps[seg.name] = part;
  return true;
}

/**
 * Matches a subject of the given kind in linear time; returns the captures, or null. A subject over the
 * limits never matches (callers refuse it with `route_too_long` before matching).
 */
export function matchPattern(p: CompiledPattern | string, subjectType: PatternKind, subject: string): Record<string, string> | null {
  const c = typeof p === 'string' ? compilePattern(p) : p;
  if (c.kind !== subjectType || !withinLimits(subjectType, subject)) return null;
  const parts = split(subject, subjectType);
  const tailLen = c.tail?.length ?? 0;
  if (c.tail === null ? parts.length !== c.head.length : parts.length < c.head.length + tailLen) return null;
  const caps: Record<string, string> = {};
  for (let i = 0; i < c.head.length; i++) if (!segMatch(c.head[i]!, parts[i]!, caps)) return null;
  if (c.tail) {
    const off = parts.length - tailLen;
    for (let i = 0; i < tailLen; i++) if (!segMatch(c.tail[i]!, parts[off + i]!, caps)) return null;
  }
  return caps;
}

/** A list of path patterns (client lists are path patterns only). */
export class PathPatternList {
  private readonly compiled: CompiledPattern[];
  constructor(patterns: readonly string[] | undefined, what = 'route list') {
    this.compiled = (patterns ?? []).map((p) => {
      const c = compilePattern(p);
      if (c.kind !== 'path') throw new RoutePatternError(p, `${what} accepts path patterns only (starting with "/")`);
      return c;
    });
  }

  get empty(): boolean {
    return this.compiled.length === 0;
  }

  matches(path: string): boolean {
    return this.compiled.some((c) => matchPattern(c, 'path', path) !== null);
  }
}

/** URL path of a base (absolute URL or path), normalized without trailing "/"; "" for the root. */
export function basePathOf(apiBase: string | URL): string {
  let p: string;
  if (apiBase instanceof URL) p = apiBase.pathname;
  else if (/^[a-z][a-z0-9+.-]*:/i.test(apiBase)) p = new URL(apiBase).pathname;
  else p = apiBase.split(/[?#]/)[0] ?? '';
  while (p.endsWith('/')) p = p.slice(0, -1);
  return p;
}

/**
 * Path relative to a base path (4.7): strips the base when the path equals it (giving "/") or starts with
 * it followed by "/". Returns null for a path outside the base. An empty base strips nothing.
 */
export function relativeToBase(path: string, basePath: string): string | null {
  let base = basePath;
  while (base.endsWith('/')) base = base.slice(0, -1);
  if (base === '') return path === '' ? '/' : path;
  if (path === base) return '/';
  if (path.startsWith(`${base}/`)) return path.slice(base.length) || '/';
  return null;
}

/**
 * Plain sending decision of 8.5: a route goes out unsealed only if it matches both the client's own
 * exclusions and the verified published `excluded_routes`. With `apiBase`, both lists are matched against
 * the path relative to the URL path of `apiBase` (4.7) and a path outside it never matches. Invalid
 * patterns and over-limit paths never match.
 */
export function plainAllowed(input: { local: readonly string[]; published: readonly string[]; path: string; apiBase?: string | URL }): boolean {
  if (!withinLimits('path', input.path)) return false;
  if (input.apiBase !== undefined) {
    const rel = relativeToBase(input.path, basePathOf(input.apiBase));
    if (rel === null) return false;
    return plainAllowed({ local: input.local, published: input.published, path: rel });
  }
  const matchesAny = (list: readonly string[]) =>
    list.some((p) => {
      try {
        return matchPattern(p, 'path', input.path) !== null;
      } catch {
        return false;
      }
    });
  return matchesAny(input.local) && matchesAny(input.published);
}

/**
 * Coverage check of 8.5 for direct deployments: every published pattern is identical to an excluded path
 * pattern, or has no `*`, `**` or `{name}` and matches an excluded path pattern. Name patterns never cover.
 */
export function exclusionsCovered(excluded: readonly string[], published: readonly string[]): boolean {
  const paths = excluded.filter((e) => e.startsWith('/'));
  return published.every((p) => {
    if (paths.includes(p)) return true;
    let c: CompiledPattern;
    try {
      c = compilePattern(p);
    } catch {
      return false;
    }
    if (c.kind !== 'path' || c.tail !== null || c.head.some((s) => s.t !== 'lit')) return false;
    return paths.some((e) => {
      try {
        return matchPattern(e, 'path', p) !== null;
      } catch {
        return false;
      }
    });
  });
}
