// Route pattern language of 4.6: `/`-patterns match paths, others route names; `*` is one
// non-empty segment, `**` zero or more segments, `{name}` one captured segment.

export type PatternKind = 'path' | 'name';

export class RoutePatternError extends Error {
  constructor(pattern: string, reason: string) {
    super(`invalid route pattern ${JSON.stringify(pattern)}: ${reason}`);
    this.name = 'RoutePatternError';
  }
}

type Seg = { t: 'lit'; v: string } | { t: 'one' } | { t: 'many' } | { t: 'cap'; name: string };

export interface CompiledPattern {
  readonly source: string;
  readonly kind: PatternKind;
  readonly segments: readonly Seg[];
  readonly placeholders: readonly string[];
}

const PLACEHOLDER = /^\{([a-z_][a-z0-9_]*)\}$/;

function split(subject: string, kind: PatternKind): string[] {
  if (kind === 'path') {
    const p = subject.startsWith('/') ? subject.slice(1) : subject;
    return p === '' ? [] : p.split('/');
  }
  return subject.split('.');
}

/** Compiles a pattern; throws RoutePatternError when it is invalid. */
export function compilePattern(pattern: string): CompiledPattern {
  if (typeof pattern !== 'string' || pattern === '') throw new RoutePatternError(String(pattern), 'empty');
  const kind: PatternKind = pattern.startsWith('/') ? 'path' : 'name';
  const segments: Seg[] = [];
  const placeholders: string[] = [];
  for (const s of split(pattern, kind)) {
    if (s === '*') segments.push({ t: 'one' });
    else if (s === '**') segments.push({ t: 'many' });
    else {
      const m = PLACEHOLDER.exec(s);
      if (m) {
        if (placeholders.includes(m[1]!)) throw new RoutePatternError(pattern, `placeholder {${m[1]}} used twice`);
        placeholders.push(m[1]!);
        segments.push({ t: 'cap', name: m[1]! });
      } else if (/[*{}]/.test(s)) throw new RoutePatternError(pattern, `bad segment ${JSON.stringify(s)}`);
      else segments.push({ t: 'lit', v: s });
    }
  }
  return { source: pattern, kind, segments, placeholders };
}

export function isValidPattern(pattern: string): boolean {
  try {
    compilePattern(pattern);
    return true;
  } catch {
    return false;
  }
}

/** Matches a subject of the given kind; returns the captures, or null. */
export function matchPattern(p: CompiledPattern | string, subjectType: PatternKind, subject: string): Record<string, string> | null {
  const c = typeof p === 'string' ? compilePattern(p) : p;
  if (c.kind !== subjectType) return null;
  const parts = split(subject, subjectType);
  const go = (si: number, pi: number, caps: Record<string, string>): Record<string, string> | null => {
    if (si === c.segments.length) return pi === parts.length ? caps : null;
    const seg = c.segments[si]!;
    if (seg.t === 'many') {
      for (let k = pi; k <= parts.length; k++) {
        const r = go(si + 1, k, caps);
        if (r) return r;
      }
      return null;
    }
    if (pi >= parts.length) return null;
    const part = parts[pi]!;
    if (seg.t === 'lit') return part === seg.v ? go(si + 1, pi + 1, caps) : null;
    if (part === '') return null;
    if (seg.t === 'one') return go(si + 1, pi + 1, caps);
    return go(si + 1, pi + 1, { ...caps, [seg.name]: part });
  };
  return go(0, 0, {});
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

/**
 * Plain sending decision of 8.5: a route goes out unsealed only if it matches both the client's own
 * exclusions and the verified published `excluded_routes`. Invalid published patterns never match.
 */
export function plainAllowed(input: { local: readonly string[]; published: readonly string[]; path: string }): boolean {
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
