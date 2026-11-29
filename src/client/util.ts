// Route matching, URL handling, notices and timers for the client.
import { DEFAULT_MESSAGES, type MessageKey } from '../core/errors.js';
import { PathPatternList } from '../core/patterns.js';
import { normalizePath } from '../core/query.js';

function withSlash(p: string): string {
  return p.startsWith('/') ? p : `/${p}`;
}

/**
 * Matches a browser path against path patterns (4.6), both as the full path and relative to the API
 * base path. Invalid patterns and name patterns throw at construction.
 */
export class RouteMatcher {
  private readonly list: PathPatternList;
  constructor(patterns: readonly string[] | undefined, private readonly basePath: string, what = 'route list') {
    this.list = new PathPatternList(patterns, what);
  }

  get empty(): boolean {
    return this.list.empty;
  }

  matches(pathname: string, fullOnly = false): boolean {
    const full = normalizePath(pathname);
    if (this.list.matches(full)) return true;
    if (fullOnly) return false;
    const base = normalizePath(this.basePath);
    if (base !== '/' && (full === base || full.startsWith(`${base}/`))) return this.list.matches(normalizePath(withSlash(full.slice(base.length))));
    return false;
  }
}

export function joinUrl(base: string, path: string): string {
  if (/^[a-z][a-z0-9+.-]*:/i.test(path)) return path;
  return `${base.replace(/\/+$/, '')}/${path.replace(/^\/+/, '')}`;
}

export function locationOrigin(): string | undefined {
  const loc = (globalThis as { location?: { origin?: string } }).location;
  return loc?.origin && loc.origin !== 'null' ? loc.origin : undefined;
}

export function resolveBase(apiBase: string): URL {
  const origin = locationOrigin();
  if (/^[a-z][a-z0-9+.-]*:/i.test(apiBase)) return new URL(apiBase);
  if (!origin) throw new TypeError('apiBase must be an absolute URL outside browsers');
  return new URL(apiBase || '/', origin);
}

/** audience = lowercase host plus ":port" when not the scheme default (13.3). */
export function audienceOf(url: URL): string {
  return url.host.toLowerCase();
}

export function browserAudience(): string | undefined {
  const loc = (globalThis as { location?: { host?: string } }).location;
  return loc?.host ? loc.host.toLowerCase() : undefined;
}

export type Translate = (key: MessageKey) => string | null | undefined;

/** Shows at most one notice every 3 s (8.8). */
export class Notifier {
  private last = -Infinity;
  constructor(
    private readonly sink: ((key: MessageKey, text: string) => void) | undefined,
    private readonly translate: Translate | undefined,
    private readonly messages: Partial<Record<MessageKey, string>> | undefined,
    private readonly nowMs: () => number
  ) {}

  text(key: MessageKey): string {
    const t = this.translate?.(key);
    if (typeof t === 'string' && t !== '' && t !== key) return t;
    return this.messages?.[key] ?? DEFAULT_MESSAGES[key];
  }

  notify(key: MessageKey): boolean {
    const now = this.nowMs();
    if (now - this.last < 3000) return false;
    this.last = now;
    try {
      this.sink?.(key, this.text(key));
    } catch {
      /* host hook errors never break the transport */
    }
    return true;
  }
}

export function safePath(path: string): string {
  return path.split('?')[0]!.split('#')[0]!;
}
