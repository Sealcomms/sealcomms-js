// Browser client (section 8): details state machine, clock, handshake and login, sealed requests,
// response checks, retries, session storage, incidents and in-memory segmented downloads.
import { decideDetails, isStateChange, verifyHandshake, type DetailsDecision, type SessionSnapshot, type TransportParams, DEFAULT_PARAMS } from '../core/details.js';
import { deriveBinding, fileKey, generateKeyPair, parsePinnedKeys, randomBytes } from '../core/crypto.js';
import { fromBase64, isPlainObject, parseTime, toBase64, wipe } from '../core/encoding.js';
import {
  BLOCK_SIZE,
  openResponsePayload,
  sealRequest,
  type DownloadDescriptor,
  type FileManifestEntry,
  type SealedRequest
} from '../core/envelope.js';
import { openBlocks } from '../core/blocks.js';
import { contentDisposition } from '../core/http.js';
import { SealcommsError, messageKeyFor, parseMechanismError, type MessageKey } from '../core/errors.js';
import { parseStrictJson } from '../core/json.js';
import { plainAllowed, withinLimits } from '../core/patterns.js';
import { normalizePath, queryNamesValid } from '../core/query.js';
import { BindingStore, type BindingStorageMode, type KeyValueStorage, type WrapKeyStore } from './storage.js';
import { Notifier, RouteMatcher, browserAudience, joinUrl, resolveBase, safePath, type Translate } from './util.js';
import { manifestEntry, newPrefix, prepareBody, sealFile, type PreparedBody } from './body.js';

export type TransportState = 'UNKNOWN' | 'SECURE' | 'PLAIN' | 'UNAVAILABLE';
export type SessionEndReason = 'session_ended' | 'state_changed' | 'logout';

export interface EndpointPaths {
  details: string;
  handshake: string;
  clientIncidents: string;
  incidents: string;
}

export const DEFAULT_ENDPOINTS: EndpointPaths = {
  details: '/sealcomms/details',
  handshake: '/sealcomms/handshake',
  clientIncidents: '/sealcomms/client-incidents',
  incidents: '/sealcomms/incidents'
};

export interface Logger {
  warn(message: string, ...args: unknown[]): void;
  error?(message: string, ...args: unknown[]): void;
}

export interface SealcommsClientOptions {
  /** Base URL the client calls (API or BFF). Relative values resolve against `location.origin`. */
  apiBase: string;
  /** Comma-separated string or list of base64 Ed25519 public keys (32 bytes each). */
  pinnedSigningKeys?: string | readonly string[];
  /** Binding key storage at rest (8.6.1). Default `auto`. */
  bindingStorage?: BindingStorageMode;
  /** Dev mode: only then may a client without pinned keys accept unsigned answers. Default false. */
  dev?: boolean;
  endpoints?: Partial<EndpointPaths>;
  /** Routes that consume a handshake (login, password reset, ...). Globs with `*`. */
  handshakeRoutes?: readonly string[];
  /** Handshake routes whose 2xx answer creates a session. Defaults to `handshakeRoutes`. */
  loginRoutes?: readonly string[];
  /** Routes outside the mechanism; must match the server configuration. */
  excludedRoutes?: readonly string[];
  /** `host[:port]` the server signs for. Defaults to `location.host` (required outside browsers). */
  audience?: string;
  /** Underlying fetch. Defaults to globalThis.fetch. */
  fetch?: typeof fetch;
  /** Storage in the same scope as the session token. Defaults to localStorage. */
  storage?: KeyValueStorage;
  storageKey?: string;
  /** Per-tab storage of this tab's wrapping key ids (L8). Defaults to sessionStorage. */
  tabStorage?: KeyValueStorage;
  /** Wrapping key holder for `wrapped` mode. Defaults to IndexedDB; `null` disables wrapping. */
  wrapKeyStore?: WrapKeyStore | null;
  subtle?: SubtleCrypto | null;
  secureContext?: boolean;
  /** Credentials mode for the mechanism's own calls (details, handshake, reports). */
  credentials?: RequestCredentials;
  /** Host notice hook, called at most once every 3 s with a message key and its text. */
  notify?: (key: MessageKey, text: string) => void;
  /** Host i18n hook; return null/undefined to fall back to `messages` or the English defaults. */
  translate?: Translate;
  messages?: Partial<Record<MessageKey, string>>;
  /** Called whenever the session ends: clear the session token and navigate to the login. */
  onSessionEnd?: (event: { reason: SessionEndReason }) => void | Promise<void>;
  onStateChange?: (state: TransportState, decision: DetailsDecision | null) => void;
  logger?: Logger;
  /** Refresh details on timers (300 s, or 3 s while unavailable). Default true. */
  autoRefresh?: boolean;
  /** Clock in milliseconds. Default Date.now. */
  now?: () => number;
  /**
   * Pinned keys read from run-time configuration. Ignored (with a warning) unless `allowRuntimePins` is
   * true; voids the BFF-compromise guarantee of 2.4. Prefer `pinnedSigningKeys` fixed at build time.
   */
  runtimePinnedSigningKeys?: string | readonly string[];
  /** Explicit opt-in for `runtimePinnedSigningKeys`. Default false. */
  allowRuntimePins?: boolean;
  /**
   * Build-time copy of the server's published exclusions (path patterns). Outside browsers (Node, SSR)
   * a route is sent in plain only if it matches this list as well (N7); without it nothing goes out in
   * plain. In browsers it is an extra condition when given.
   */
  publishedExclusions?: readonly string[];
  /** Treat this client as server-side (Node/SSR). Default: true when there is no `window`/`document`. */
  serverSide?: boolean;
  /**
   * Server-side clients acting for a user (SSR): the `x-forwarded-for` value to send on every request,
   * i.e. the user's address appended to a trusted incoming chain, or the socket peer alone (F4, 10).
   * Build it with `forwardedFor()` from `@santosalan/sealcomms/bff`. Ignored in browsers.
   */
  forwardedFor?: string | (() => string | null | undefined);
  /**
   * Headers that authenticate the mechanism's own session requests (incident reports of 5.4), e.g. the
   * bearer token. Cookie sessions need nothing beyond `credentials`.
   */
  sessionHeaders?: () => HeadersInit | Promise<HeadersInit>;
  /** In-memory downloads of this size or more show `sealcomms.download_unsupported` first. Default 500 MB. */
  largeDownloadBytes?: number;
}

export interface SealcommsRequestInit extends Omit<RequestInit, 'body'> {
  body?: BodyInit | Record<string, unknown> | unknown[] | null;
  /** Query parameters supplied separately; appended to the URL before sealing. */
  query?: Record<string, string | number | boolean | null | undefined | ReadonlyArray<string | number | boolean>>;
}

export interface DownloadedFile {
  ok: true;
  via: 'memory' | 'service-worker';
  name: string | null;
  type: string;
  size: number;
  etag: string;
  blob?: Blob;
  cancelled?: boolean;
}

export type DownloadResult = DownloadedFile | { ok: false; response: Response };

const PRELOGIN_CODES = new Set(['handshake_signature', 'details_signature', 'downgrade_attempt']);
const SESSION_CODES = new Set(['response_invalid', 'rid_mismatch', 'response_window', 'file_invalid']);
const NULL_BODY_STATUS = new Set([101, 103, 204, 205, 304]);
const PROOF_METHODS = new Set(['GET', 'HEAD', 'DELETE']);
const ROUTE_HEADERS = ['x-sealcomms-client', 'x-sealcomms-route', 'x-sealcomms-route-signature'];
export const LARGE_DOWNLOAD_BYTES = 500 * 1024 * 1024;
const CACHE_SECONDS = 300;
const RETRY_SECONDS = 3;

interface GoodAnswer {
  decision: DetailsDecision;
  obtainedAt: number;
}

interface Session {
  binding: Uint8Array | null;
  snapshot: SessionSnapshot;
}

interface Exchange {
  url: URL;
  method: string;
  headers: Headers;
  prepared: PreparedBody;
  init: SealcommsRequestInit;
  handshake?: { id: string; public_key: string };
  segment?: number;
  silent?: boolean;
}

type ReadOutcome =
  | { kind: 'sealed'; response: Response; data: unknown }
  | { kind: 'segment'; response: Response; descriptor: unknown; headers: Record<string, string>; minuteKey: Uint8Array }
  | { kind: 'mechanism'; code: string; serverTime: number | null; status: number };

interface SegmentResult {
  descriptor: DownloadDescriptor;
  plain: Uint8Array;
}

export interface SegmentRequest {
  url: string;
  init: { method: string; headers: Record<string, string>; credentials?: RequestCredentials; body?: string };
  sealed: SealedRequest;
  now: number;
  method: string;
  path: string;
}

export class SealcommsClient {
  readonly audience: string;
  readonly pinnedKeys: readonly Uint8Array[];
  readonly dev: boolean;
  readonly endpoints: EndpointPaths;
  readonly bindingStore: BindingStore;
  readonly notifier: Notifier;
  readonly base: URL;

  private readonly options: SealcommsClientOptions;
  private readonly fetchImpl: typeof fetch;
  private readonly nowMs: () => number;
  private readonly excluded: RouteMatcher;
  private readonly handshakeRoutes: RouteMatcher;
  private readonly loginRoutes: RouteMatcher;
  private readonly endpointPaths: Set<string>;

  private _state: TransportState = 'UNKNOWN';
  private good: GoodAnswer | null = null;
  private last: DetailsDecision | null = null;
  private lastAttemptAt = -Infinity;
  private inflight: Promise<DetailsDecision> | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private offset = 0;
  private lastSignedAt = -Infinity;
  private session: Session | null = null;
  private startPromise: Promise<void> | null = null;
  private readonly reported = new Map<string, number>();
  private destroyed = false;
  /** Set by the service worker controller to unregister on session end. */
  sessionEndHooks: Array<() => Promise<void> | void> = [];

  constructor(options: SealcommsClientOptions) {
    this.options = options;
    this.base = resolveBase(options.apiBase ?? '');
    const audience = options.audience ?? browserAudience();
    if (!audience) throw new TypeError('audience is required outside browsers');
    this.audience = audience.toLowerCase();
    if (options.runtimePinnedSigningKeys !== undefined && options.allowRuntimePins === true) {
      this.pinnedKeys = parsePinnedKeys(options.runtimePinnedSigningKeys);
      this.warn('sealcomms: pinned keys taken from run-time configuration (allowRuntimePins); a BFF that serves the page can change them');
    } else {
      if (options.runtimePinnedSigningKeys !== undefined) this.warn('sealcomms: runtimePinnedSigningKeys ignored without allowRuntimePins');
      this.pinnedKeys = parsePinnedKeys(options.pinnedSigningKeys);
    }
    this.dev = options.dev === true;
    const f = options.fetch ?? globalThis.fetch;
    if (typeof f !== 'function') throw new TypeError('fetch is not available');
    this.fetchImpl = (input, init) => {
      const xff = this.serverSide ? this.forwardedForValue() : null;
      if (!xff) return f(input, init);
      if (typeof Request !== 'undefined' && input instanceof Request) {
        const req = new Request(input, init);
        req.headers.set('x-forwarded-for', xff);
        return f(req);
      }
      const headers = new Headers(init?.headers);
      headers.set('x-forwarded-for', xff);
      return f(input, { ...init, headers });
    };
    this.nowMs = options.now ?? (() => Date.now());
    this.endpoints = { ...DEFAULT_ENDPOINTS, ...(options.endpoints ?? {}) };
    const basePath = this.base.pathname;
    this.excluded = new RouteMatcher(options.excludedRoutes, basePath, 'excludedRoutes');
    this.handshakeRoutes = new RouteMatcher(options.handshakeRoutes, basePath, 'handshakeRoutes');
    this.loginRoutes = new RouteMatcher(options.loginRoutes ?? options.handshakeRoutes, basePath, 'loginRoutes');
    this.endpointPaths = new Set(Object.values(this.endpoints).map((p) => new URL(this.endpointUrl(p)).pathname));
    const storage = options.storage ?? (globalThis as { localStorage?: KeyValueStorage }).localStorage;
    if (!storage) throw new TypeError('storage is required when localStorage is unavailable');
    this.bindingStore = new BindingStore({
      mode: options.bindingStorage ?? 'auto',
      storage,
      storageKey: options.storageKey,
      wrapKeyStore: options.wrapKeyStore,
      subtle: options.subtle,
      secureContext: options.secureContext,
      random: randomBytes,
      tabStorage: options.tabStorage
    });
    this.notifier = new Notifier(options.notify, options.translate, options.messages, this.nowMs);
    if (this.pinnedKeys.length === 0) {
      if (this.dev) this.warn('sealcomms: dev mode without pinned signing keys; answers are not verified');
      else this.warn('sealcomms: no valid pinned signing keys and dev mode is off; the transport stays unavailable');
    }
  }

  // ---- public state ----

  get state(): TransportState {
    return this._state;
  }

  get decision(): DetailsDecision | null {
    return this.good?.decision ?? this.last;
  }

  get params(): TransportParams {
    return this.good?.decision.params ?? DEFAULT_PARAMS;
  }

  get hasSession(): boolean {
    return this.session !== null;
  }

  get snapshot(): SessionSnapshot | null {
    return this.session ? { ...this.session.snapshot } : null;
  }

  /** Corrected clock in Unix seconds (8.3). */
  clientNow(): number {
    return this.localNow() + this.offset;
  }

  get clockOffset(): number {
    return this.offset;
  }

  translate(key: MessageKey): string {
    return this.notifier.text(key);
  }

  /** Loads the stored session and the first details answer. Idempotent. */
  start(): Promise<void> {
    if (!this.startPromise) this.startPromise = this.doStart();
    return this.startPromise;
  }

  /** Stops timers. */
  destroy(): void {
    this.destroyed = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }

  /** Explicit logout: removes binding, snapshot and the wrapping key (8.6.1). */
  async logout(): Promise<void> {
    await this.endSession('logout');
  }

  /** Ends the session: clears binding, snapshot and wrapping key, runs hooks and the host callback. */
  async endSession(reason: SessionEndReason): Promise<void> {
    const s = this.session;
    this.session = null;
    if (s?.binding) wipe(s.binding);
    await this.bindingStore.clear({ deleteWrapKey: true });
    for (const hook of this.sessionEndHooks) {
      try {
        await hook();
      } catch {
        /* best effort */
      }
    }
    if (reason === 'state_changed') this.notifier.notify('sealcomms.state_changed');
    else if (reason === 'session_ended') this.notifier.notify('sealcomms.session_ended');
    try {
      await this.options.onSessionEnd?.({ reason });
    } catch (e) {
      this.warn('sealcomms: onSessionEnd hook failed', e);
    }
  }

  /** Forces a details load (coalesced with concurrent loads). */
  refreshDetails(): Promise<DetailsDecision> {
    if (!this.inflight) {
      this.inflight = this.loadDetails().finally(() => {
        this.inflight = null;
      });
    }
    return this.inflight;
  }

  // ---- requests ----

  /** Sealed fetch: same contract as fetch; mechanism failures reject with SealcommsError. */
  async fetch(input: RequestInfo | URL, init: SealcommsRequestInit = {}): Promise<Response> {
    const req = await this.normalizeRequest(input, init);
    const target = typeof Request !== 'undefined' && input instanceof Request ? input : req.url.href;
    if (req.url.origin !== this.base.origin) return this.fetchImpl(target, stripCustom(init) as RequestInit);
    // Limits come before any exclusion matching: an oversized path is never sent in plain (4.6).
    if (!withinLimits('path', normalizePath(req.url.pathname))) throw this.refuse('route_too_long', 'sealcomms.generic');
    if (this.isOutside(req.url)) return this.fetchImpl(target, stripCustom(init) as RequestInit);
    if (this.excluded.matches(req.url.pathname)) {
      await this.ensureReady(false);
      if (this._state === 'PLAIN') return this.fetchImpl(target, stripCustom(init) as RequestInit);
      if (this._state !== 'SECURE') throw this.refuse('unavailable');
      if (this.publishedAllows(req.url.pathname)) return this.fetchImpl(target, stripCustom(init) as RequestInit);
      const logger = this.options.logger ?? (globalThis.console as Logger | undefined);
      try {
        (logger?.error ?? logger?.warn)?.call(logger, `sealcomms: ${req.url.pathname} is excluded locally but not in the server's published exclusions; refused`);
      } catch {
        /* ignore */
      }
      throw this.refuse('exclusion_not_published', 'sealcomms.generic');
    }
    if (req.method === 'HEAD') throw this.refuse('unsupported_method', 'sealcomms.generic');
    if (!queryNamesValid(req.url.search.replace(/^\?/, ''))) throw this.refuse('invalid_query', 'sealcomms.generic');
    const isHandshake = this.handshakeRoutes.matches(req.url.pathname);
    await this.ensureReady(isHandshake);
    const state = this._state;
    if (state !== 'SECURE' && state !== 'PLAIN') throw this.refuse('unavailable');
    if (state === 'PLAIN') return this.sendPlain(input, init, req.url, isHandshake);
    const prepared = await this.prepare(req.method, req.body, req.headers);
    const ex: Exchange = { url: req.url, method: req.method, headers: req.headers, prepared, init };
    if (isHandshake) return this.login(ex);
    const binding = this.session?.binding;
    if (!binding) {
      await this.endSession('session_ended');
      throw new SealcommsError('missing_key', { messageKey: 'sealcomms.session_ended' });
    }
    return this.run(ex, binding);
  }

  /**
   * Downloads a file through the segmented protocol (9.5). Uses the service worker when registered and
   * `serviceWorker` is not false, otherwise assembles the file in memory.
   */
  async download(input: string | URL, init: SealcommsRequestInit = {}, options: { serviceWorker?: boolean } = {}): Promise<DownloadResult> {
    const req = await this.normalizeRequest(input, init);
    await this.ensureReady(false);
    if (this._state !== 'SECURE') {
      if (this._state === 'PLAIN') throw new SealcommsError('plain_state', { message: 'sealcomms: downloads in the plain state are handled by the host', messageKey: 'sealcomms.generic' });
      throw this.refuse('unavailable');
    }
    const binding = this.session?.binding;
    if (!binding) {
      await this.endSession('session_ended');
      throw new SealcommsError('missing_key', { messageKey: 'sealcomms.session_ended' });
    }
    if (!withinLimits('path', normalizePath(req.url.pathname))) throw this.refuse('route_too_long', 'sealcomms.generic');
    if (!queryNamesValid(req.url.search.replace(/^\?/, ''))) throw this.refuse('invalid_query', 'sealcomms.generic');
    const prepared = await this.prepare(req.method, req.body, req.headers);
    if (prepared.kind === 'multipart' || prepared.kind === 'raw') throw new TypeError('download requests carry form data only');
    const ex: Exchange = { url: req.url, method: req.method, headers: req.headers, prepared, init, segment: 0 };
    if (options.serviceWorker !== false && this.serviceWorkerDownload) {
      const viaWorker = await this.serviceWorkerDownload(this, ex as unknown as DownloadExchange);
      if (viaWorker) return viaWorker;
    }
    return this.downloadInMemory(ex, binding);
  }

  /** Installed by the service worker controller (see registerDownloadWorker). */
  serviceWorkerDownload: ((client: SealcommsClient, ex: DownloadExchange) => Promise<DownloadedFile | null>) | null = null;

  // ---- internals: details ----

  private localNow(): number {
    return this.nowMs() / 1000;
  }

  private warn(message: string, ...args: unknown[]): void {
    const logger = this.options.logger ?? (globalThis.console as Logger | undefined);
    try {
      logger?.warn(message, ...args);
    } catch {
      /* ignore */
    }
  }

  private async doStart(): Promise<void> {
    const loaded = await this.bindingStore.load();
    if (loaded.status === 'ok') this.session = { binding: loaded.session.binding, snapshot: loaded.session.snapshot };
    else if (loaded.status === 'invalid') {
      this.warn(`sealcomms: stored session not usable (${loaded.reason}); ending it`);
      await this.endSession('session_ended');
    }
    await this.refreshDetails();
  }

  private async loadDetails(): Promise<DetailsDecision> {
    this.lastAttemptAt = this.localNow();
    let answer: unknown = null;
    try {
      const res = await this.fetchImpl(this.endpointUrl(this.endpoints.details), {
        method: 'GET',
        headers: { accept: 'application/json' },
        cache: 'no-store',
        credentials: this.options.credentials
      });
      if (res.status === 200) answer = strictDetails(new Uint8Array(await res.arrayBuffer()));
    } catch {
      answer = null;
    }
    const decision = decideDetails({ answer, pinnedKeys: this.pinnedKeys, audience: this.audience, now: this.localNow(), dev: this.dev });
    await this.applyDecision(decision);
    return decision;
  }

  private keepable(g: GoodAnswer, now: number): boolean {
    const d = g.decision;
    if (d.verified && d.outcome === 'secure' && d.signedAt !== null) return now - d.signedAt <= 86400;
    return now - g.obtainedAt <= CACHE_SECONDS;
  }

  private async applyDecision(d: DetailsDecision): Promise<void> {
    const now = this.localNow();
    this.last = d;
    if (d.incident) void this.reportIncident(d.incident, this.pagePath());
    if (d.devAccepted) this.warn(`sealcomms: dev mode accepted an unverified "${d.state}" answer`);
    if (d.verified && d.state === 'secure' && d.signedAt !== null && Math.abs(now - d.signedAt) <= CACHE_SECONDS && d.signedAt >= this.lastSignedAt) {
      this.lastSignedAt = d.signedAt;
      this.offset = d.signedAt - now;
    } else if (d.devAccepted && d.serverTime !== null) {
      this.offset = d.serverTime - now;
    }
    if ((d.verified || d.devAccepted) && this.session && isStateChange(this.session.snapshot, { outcome: d.outcome, keyId: d.keyId })) {
      await this.endSession('state_changed');
    }
    if (d.outcome !== 'unavailable') {
      this.good = { decision: d, obtainedAt: now };
      this.setState(d.outcome === 'secure' ? 'SECURE' : 'PLAIN');
      this.schedule(CACHE_SECONDS);
      return;
    }
    if (!d.verified && this.good && this.keepable(this.good, now)) {
      this.schedule(RETRY_SECONDS);
      return;
    }
    this.good = null;
    this.setState('UNAVAILABLE');
    this.schedule(RETRY_SECONDS);
  }

  private setState(s: TransportState): void {
    const changed = s !== this._state;
    this._state = s;
    if (changed) {
      try {
        this.options.onStateChange?.(s, this.decision);
      } catch {
        /* host hook */
      }
    }
  }

  private schedule(seconds: number): void {
    if (this.options.autoRefresh === false || this.destroyed) return;
    if (this.timer) clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      this.timer = null;
      void this.refreshDetails();
    }, seconds * 1000);
    (this.timer as { unref?: () => void }).unref?.();
  }

  private async ensureReady(forHandshake: boolean): Promise<void> {
    await this.start();
    const now = this.localNow();
    const g = this.good;
    if (!g) {
      if (this._state === 'UNKNOWN' || now - this.lastAttemptAt >= RETRY_SECONDS) await this.refreshDetails();
    } else if (now - g.obtainedAt > CACHE_SECONDS) {
      if (forHandshake || !this.keepable(g, now)) await this.refreshDetails();
      else void this.refreshDetails();
    }
    if (this.good && !this.keepable(this.good, this.localNow())) {
      this.good = null;
      this.setState('UNAVAILABLE');
    }
    if (forHandshake && (!this.good || this.localNow() - this.good.obtainedAt > CACHE_SECONDS)) {
      throw this.refuse('unavailable');
    }
  }

  private refuse(code: string, messageKey?: MessageKey): SealcommsError {
    const err = new SealcommsError(code, messageKey ? { messageKey } : {});
    this.notifier.notify(err.messageKey);
    return err;
  }

  // ---- internals: routing ----

  endpointUrl(path: string): string {
    return joinUrl(this.base.href, path);
  }

  /** Body preparation; local refusals (e.g. `forbidden_field`) are notified like other local errors. */
  private async prepare(method: string, body: unknown, headers: Headers): Promise<PreparedBody> {
    try {
      return await prepareBody(method, body, headers);
    } catch (e) {
      if (e instanceof SealcommsError) this.notifier.notify(e.messageKey);
      throw e;
    }
  }

  private isOutside(url: URL): boolean {
    if (url.origin !== this.base.origin) return true;
    return this.endpointPaths.has(url.pathname);
  }

  /** The verified (or dev-mode) published exclusions of the current answer allow plain sending. */
  private publishedAllows(pathname: string): boolean {
    const path = normalizePath(pathname);
    const published = this.good?.decision.excludedRoutes ?? [];
    // Both lists are relative to the apiBase path (4.7); a path outside it never goes out in plain.
    if (!plainAllowed({ local: ['/**', '/'], published, path, apiBase: this.base })) return false;
    const buildTime = this.options.publishedExclusions;
    if (buildTime) return plainAllowed({ local: ['/**', '/'], published: buildTime, path, apiBase: this.base });
    // Server-side clients need the build-time copy (N7).
    return !this.serverSide;
  }

  private warnedNoForwardedFor = false;

  private forwardedForValue(): string | null {
    const o = this.options.forwardedFor;
    const v = typeof o === 'function' ? o() : o;
    if (v) return v;
    if (!this.warnedNoForwardedFor) {
      this.warnedNoForwardedFor = true;
      this.warn('sealcomms: server-side client without forwardedFor; the API cannot tell users apart (F4)');
    }
    return null;
  }

  private get serverSide(): boolean {
    if (this.options.serverSide !== undefined) return this.options.serverSide;
    const g = globalThis as { window?: unknown; document?: unknown };
    return typeof g.window === 'undefined' || typeof g.document === 'undefined';
  }

  private pagePath(): string | undefined {
    const loc = (globalThis as { location?: { pathname?: string } }).location;
    return loc?.pathname;
  }

  private async normalizeRequest(input: RequestInfo | URL, init: SealcommsRequestInit): Promise<{ url: URL; method: string; headers: Headers; body: unknown }> {
    let urlString: string;
    let method = init.method;
    const headers = new Headers();
    let body: unknown = init.body;
    if (typeof Request !== 'undefined' && input instanceof Request) {
      urlString = input.url;
      method = method ?? input.method;
      input.headers.forEach((v, k) => headers.set(k, v));
      if (body === undefined && input.body) {
        const ct = (input.headers.get('content-type') ?? '').toLowerCase();
        const copy = input.clone();
        body = ct.startsWith('multipart/form-data') ? await copy.formData() : ct.includes('json') || ct.startsWith('text/') || ct.includes('urlencoded') ? await copy.text() : await copy.blob();
      }
    } else {
      urlString = input instanceof URL ? input.href : String(input);
    }
    new Headers(init.headers ?? undefined).forEach((v, k) => headers.set(k, v));
    const url = new URL(/^[a-z][a-z0-9+.-]*:/i.test(urlString) ? urlString : joinUrl(this.base.href, urlString));
    if (init.query) {
      for (const [k, v] of Object.entries(init.query)) {
        if (v === undefined || v === null) continue;
        if (Array.isArray(v)) for (const item of v) url.searchParams.append(k, String(item));
        else url.searchParams.append(k, String(v));
      }
    }
    return { url, method: (method ?? 'GET').toUpperCase(), headers, body };
  }

  // ---- internals: plain state ----

  private async sendPlain(input: RequestInfo | URL, init: SealcommsRequestInit, url: URL, isHandshake: boolean): Promise<Response> {
    if (isHandshake && this.pinnedKeys.length > 0 && !this.good?.decision.verified) {
      void this.reportIncident('downgrade_attempt', safePath(url.pathname));
      throw this.refuse('downgrade_attempt', 'sealcomms.unavailable');
    }
    const target = typeof Request !== 'undefined' && input instanceof Request ? input : url.href;
    const res = await this.fetchImpl(target, stripCustom(init) as RequestInit);
    if (isHandshake && res.ok && this.loginRoutes.matches(url.pathname)) {
      await this.storeSession(null, { state: 'plain', key_id: '' });
    }
    return res;
  }

  private async storeSession(binding: Uint8Array | null, snapshot: SessionSnapshot): Promise<void> {
    const old = this.session;
    if (old?.binding && old.binding !== binding) wipe(old.binding);
    this.session = { binding, snapshot };
    try {
      await this.bindingStore.save(binding, snapshot);
    } catch (e) {
      this.warn('sealcomms: binding could not be stored', e);
      await this.endSession('session_ended');
      throw new SealcommsError('unavailable', { messageKey: 'sealcomms.unavailable', cause: e });
    }
  }

  // ---- internals: login ----

  private async obtainHandshake(now: number, routePath: string) {
    let res: Response;
    try {
      res = await this.fetchImpl(this.endpointUrl(this.endpoints.handshake), {
        method: 'POST',
        headers: { accept: 'application/json' },
        cache: 'no-store',
        credentials: this.options.credentials
      });
    } catch (e) {
      const err = this.refuse('unavailable');
      (err as { cause?: unknown }).cause = e;
      throw err;
    }
    if (res.status === 429) throw this.refuse('rate_limited');
    if (res.status !== 200) throw this.refuse('unavailable');
    let body: unknown = null;
    try {
      body = await res.json();
    } catch {
      body = null;
    }
    const v = verifyHandshake({
      handshake: isPlainObject(body) ? body['handshake'] : undefined,
      pinnedKeys: this.pinnedKeys,
      audience: this.audience,
      now,
      dev: this.dev
    });
    if (v.result === 'invalid') {
      void this.reportIncident('handshake_signature', routePath);
      throw this.refuse('handshake_signature');
    }
    if (v.result === 'unverified') this.warn('sealcomms: dev mode accepted an unsigned handshake');
    return v;
  }

  private async login(ex: Exchange): Promise<Response> {
    let tempOffset: number | undefined;
    const keyIdAtLogin = this.good?.decision.keyId ?? '';
    for (let attempt = 0; attempt < 2; attempt++) {
      const now = tempOffset === undefined ? this.clientNow() : this.localNow() + tempOffset;
      const hs = await this.obtainHandshake(now, safePath(ex.url.pathname));
      const kp = generateKeyPair();
      let binding: Uint8Array;
      try {
        binding = deriveBinding(kp.secretKey, hs.publicKey, kp.publicKey, hs.publicKey);
      } catch {
        void this.reportIncident('handshake_signature', safePath(ex.url.pathname));
        throw this.refuse('handshake_signature');
      } finally {
        wipe(kp.secretKey);
      }
      const out = await this.attempt({ ...ex, handshake: { id: hs.id, public_key: toBase64(kp.publicKey) } }, binding, now);
      if (out.kind === 'mechanism') {
        wipe(binding);
        if (out.code === 'window_expired' && attempt === 0 && out.serverTime !== null) {
          tempOffset = out.serverTime - this.localNow();
          continue;
        }
        throw await this.mechanismFailure(out, ex);
      }
      if (out.kind === 'segment') {
        wipe(out.minuteKey, binding);
        throw this.clientFailure('response_invalid', ex, true);
      }
      if (out.response.ok && this.loginRoutes.matches(ex.url.pathname)) {
        await this.storeSession(binding, { state: 'secure', key_id: keyIdAtLogin });
        const st = isPlainObject(out.data) ? parseTime(out.data['server_time']) : null;
        if (st !== null) this.offset = st - this.localNow();
      } else {
        wipe(binding);
      }
      return out.response;
    }
    throw this.refuse('window_expired');
  }

  // ---- internals: sealed exchanges ----

  private async run(ex: Exchange, binding: Uint8Array): Promise<Response> {
    let tempOffset: number | undefined;
    for (let attempt = 0; attempt < 2; attempt++) {
      const now = tempOffset === undefined ? this.clientNow() : this.localNow() + tempOffset;
      const out = await this.attempt(ex, binding, now);
      if (out.kind === 'mechanism') {
        if (out.code === 'window_expired' && attempt === 0 && out.serverTime !== null) {
          tempOffset = out.serverTime - this.localNow();
          continue;
        }
        throw await this.mechanismFailure(out, ex);
      }
      if (out.kind === 'segment') {
        if (ex.segment === undefined) {
          // A transparent download: the answer is segment 0 of a file.
          return this.assembleTransparent(ex, binding, out, now);
        }
        wipe(out.minuteKey);
        throw this.clientFailure('response_invalid', ex);
      }
      return out.response;
    }
    throw this.refuse('window_expired');
  }

  private async mechanismFailure(out: { code: string; status: number }, ex: Exchange): Promise<SealcommsError> {
    const err = new SealcommsError(out.code, { status: out.status });
    if (out.code === 'missing_key') {
      await this.endSession('session_ended');
      return err;
    }
    if (out.code === 'misconfigured' || out.code === 'replay_store_unavailable') void this.refreshDetails();
    if (!ex.silent) this.notifier.notify(err.messageKey);
    return err;
  }

  private clientFailure(code: 'response_invalid' | 'rid_mismatch' | 'response_window' | 'file_invalid', ex: Exchange, noReport = false): SealcommsError {
    if (!ex.silent && !noReport) void this.reportIncident(code, safePath(ex.url.pathname));
    const err = new SealcommsError(code);
    if (!ex.silent) this.notifier.notify(err.messageKey);
    return err;
  }

  /** Seals and sends one attempt. */
  private async attempt(ex: Exchange, binding: Uint8Array, now: number): Promise<ReadOutcome> {
    const { init, sealed } = await this.buildWire(ex, binding, now);
    try {
      const res = await this.fetchImpl(ex.url.href, init);
      return await this.readResponse(res, ex, binding, sealed, now);
    } finally {
      wipe(sealed.minuteKey);
    }
  }

  private async buildWire(ex: Exchange, binding: Uint8Array, now: number): Promise<{ init: RequestInit; sealed: SealedRequest }> {
    const headers = new Headers(ex.headers);
    for (const h of ['content-type', 'content-length', 'x-sealcomms-proof', 'x-sealcomms-nonce', ...ROUTE_HEADERS]) headers.delete(h);
    if (!headers.has('accept')) headers.set('accept', 'application/json');
    const p = ex.prepared;
    const base = {
      method: ex.method,
      path: ex.url.pathname,
      query: ex.url.search.replace(/^\?/, ''),
      segment: ex.segment
    };
    const { query: _q, body: _b, ...rest } = ex.init;
    const init: RequestInit = { ...rest, method: ex.method, headers, cache: 'no-store' };
    const useProof = PROOF_METHODS.has(ex.method) || ex.segment !== undefined;
    if (p.kind === 'multipart') {
      const prefixes = p.files.map(() => newPrefix(randomBytes));
      const files: Record<string, FileManifestEntry> = {};
      p.files.forEach((f, i) => (files[`f${i}`] = manifestEntry(f, prefixes[i]!)));
      const sealed = sealRequest(binding, now, { ...base, files, data: p.data });
      const form = new FormData();
      form.append('request', sealed.payload);
      for (let i = 0; i < p.files.length; i++) {
        const blob = await sealFile(p.files[i]!.blob, sealed.minuteKey, prefixes[i]!);
        form.append(`f${i}`, blob, `f${i}`);
      }
      headers.set('x-sealcomms-nonce', sealed.nonceB64);
      init.body = form;
      return { init, sealed };
    }
    if (p.kind === 'raw') {
      const prefix = newPrefix(randomBytes);
      const sealed = sealRequest(binding, now, {
        ...base,
        body: { prefix: toBase64(prefix), block_size: BLOCK_SIZE, size: p.raw.size, type: p.type || 'application/octet-stream' },
        data: p.data
      });
      headers.set('x-sealcomms-proof', sealed.payload);
      headers.set('content-type', 'application/octet-stream');
      init.body = await sealFile(p.raw, sealed.minuteKey, prefix);
      return { init, sealed };
    }
    const data = ex.method === 'GET' || ex.method === 'HEAD' ? null : p.data;
    const sealed = sealRequest(binding, now, { ...base, data });
    if (useProof && !ex.handshake) {
      headers.set('x-sealcomms-proof', sealed.payload);
      return { init, sealed };
    }
    headers.set('content-type', 'application/json');
    init.body = ex.handshake ? JSON.stringify({ handshake: ex.handshake, request: sealed.payload }) : JSON.stringify({ request: sealed.payload });
    return { init, sealed };
  }

  private async readResponse(res: Response, ex: Exchange, binding: Uint8Array, sealed: SealedRequest, now: number): Promise<ReadOutcome> {
    const ctx = { nonce: sealed.nonce, method: ex.method, path: ex.url.pathname };
    const envelopeHeader = res.headers.get('x-sealcomms-envelope');
    if (envelopeHeader !== null && res.status === 200) {
      const opened = openResponsePayload(binding, envelopeHeader, now, res.status, ctx);
      if (!opened.ok) {
        await res.body?.cancel().catch(() => undefined);
        throw this.clientFailure(opened.error, ex);
      }
      if (opened.status !== 200) {
        wipe(opened.minuteKey);
        await res.body?.cancel().catch(() => undefined);
        throw this.clientFailure('response_invalid', ex);
      }
      return { kind: 'segment', response: res, descriptor: opened.envelope['file'], headers: opened.headers, minuteKey: opened.minuteKey };
    }
    const bytes = new Uint8Array(await res.arrayBuffer());
    let body: unknown;
    try {
      body = bytes.length === 0 ? undefined : parseStrictJson(bytes).value;
    } catch {
      body = undefined;
    }
    // Only a top-level {"response": R} with no other key is a sealed body (8.5 step 5).
    if (isPlainObject(body) && typeof body['response'] === 'string' && Object.keys(body).length === 1) {
      const opened = openResponsePayload(binding, body['response'], now, res.status, ctx);
      if (!opened.ok) throw this.clientFailure(opened.error, ex);
      wipe(opened.minuteKey);
      const response = sealedToResponse(opened.status, opened.headers, opened.data);
      if (!response) throw this.clientFailure('response_invalid', ex);
      return { kind: 'sealed', response, data: opened.data };
    }
    const mech = parseMechanismError(body);
    if (mech) return { kind: 'mechanism', code: mech.code, serverTime: mech.serverTime, status: res.status };
    throw this.clientFailure('response_invalid', ex);
  }

  // ---- internals: downloads ----

  /** Validates a descriptor against 9.5; returns null when invalid. */
  checkDescriptor(raw: unknown, n: number, first: DownloadDescriptor | null): DownloadDescriptor | null {
    if (!isPlainObject(raw)) return null;
    const d = raw as unknown as DownloadDescriptor;
    const int = (v: unknown, min: number) => typeof v === 'number' && Number.isSafeInteger(v) && v >= min;
    if (!int(d.size, 0) || !int(d.segment, 0) || !int(d.segments, 1) || !int(d.segment_size, 1) || !int(d.first_block, 0)) return null;
    if (d.segment !== n || n >= d.segments) return null;
    if (d.block_size !== BLOCK_SIZE) return null;
    if (d.segment_size !== this.params.segment_size || d.segment_size % BLOCK_SIZE !== 0) return null;
    if (d.first_block !== (n * d.segment_size) / BLOCK_SIZE) return null;
    if (d.segments !== Math.max(1, Math.ceil(d.size / d.segment_size))) return null;
    if (typeof d.type !== 'string' || typeof d.etag !== 'string' || !/^[\x21-\x7e]{1,128}$/.test(d.etag) || (d.name !== null && typeof d.name !== 'string')) return null;
    const prefix = fromBase64(d.prefix);
    if (!prefix || prefix.length !== 16) return null;
    if (first && (first.etag !== d.etag || first.segments !== d.segments || first.size !== d.size || first.name !== d.name)) return null;
    return d;
  }

  segmentLength(d: DownloadDescriptor, n: number): number {
    return Math.min(d.segment_size, d.size - n * d.segment_size);
  }

  private async openSegment(
    out: { response: Response; descriptor: unknown; minuteKey: Uint8Array },
    n: number,
    first: DownloadDescriptor | null,
    ex: Exchange
  ): Promise<SegmentResult> {
    let fk: Uint8Array | null = null;
    try {
      const d = this.checkDescriptor(out.descriptor, n, first);
      if (!d) throw new Error('descriptor');
      fk = fileKey(out.minuteKey, fromBase64(d.prefix)!);
      const wire = new Uint8Array(await out.response.arrayBuffer());
      const plain = openBlocks(wire, {
        fileKey: fk,
        prefix: fromBase64(d.prefix)!,
        firstBlock: d.first_block,
        final: n === d.segments - 1,
        expectedSize: this.segmentLength(d, n)
      });
      return { descriptor: d, plain };
    } catch {
      await out.response.body?.cancel().catch(() => undefined);
      throw this.clientFailure('file_invalid', ex);
    } finally {
      wipe(out.minuteKey, fk);
    }
  }

  private async fetchSegment(ex: Exchange, binding: Uint8Array, n: number, first: DownloadDescriptor | null): Promise<SegmentResult | Response> {
    const seg: Exchange = { ...ex, segment: n };
    let tempOffset: number | undefined;
    for (let attempt = 0; attempt < 2; attempt++) {
      const now = tempOffset === undefined ? this.clientNow() : this.localNow() + tempOffset;
      const out = await this.attempt(seg, binding, now);
      if (out.kind === 'segment') return this.openSegment(out, n, first, seg);
      if (out.kind === 'sealed') return out.response;
      if (out.code === 'window_expired' && attempt === 0 && out.serverTime !== null) {
        tempOffset = out.serverTime - this.localNow();
        continue;
      }
      throw await this.mechanismFailure(out, seg);
    }
    throw this.refuse('window_expired');
  }

  private async remainingSegments(ex: Exchange, binding: Uint8Array, first: DownloadDescriptor, parts: Uint8Array[]): Promise<void> {
    const total = first.segments;
    let next = 1;
    const parallel = Math.max(1, Math.min(8, this.params.parallel_segments));
    const worker = async () => {
      while (next < total) {
        const n = next++;
        const r = await this.fetchSegment(ex, binding, n, first);
        if (r instanceof Response) throw this.clientFailure('file_invalid', ex);
        parts[n] = r.plain;
      }
    };
    await Promise.all(Array.from({ length: Math.min(parallel, Math.max(0, total - 1)) }, worker));
    const size = parts.reduce((s, p) => s + (p?.length ?? 0), 0);
    if (size !== first.size) throw this.clientFailure('file_invalid', ex);
  }

  private async downloadInMemory(ex: Exchange, binding: Uint8Array): Promise<DownloadResult> {
    const r0 = await this.fetchSegment(ex, binding, 0, null);
    if (r0 instanceof Response) return { ok: false, response: r0 };
    const d = r0.descriptor;
    if (d.size >= (this.options.largeDownloadBytes ?? LARGE_DOWNLOAD_BYTES)) this.notifier.notify('sealcomms.download_unsupported');
    const parts: Uint8Array[] = [r0.plain];
    await this.remainingSegments(ex, binding, d, parts);
    return { ok: true, via: 'memory', name: d.name, type: d.type, size: d.size, etag: d.etag, blob: new Blob(parts as BlobPart[], { type: d.type }) };
  }

  private async assembleTransparent(
    ex: Exchange,
    binding: Uint8Array,
    out: { response: Response; descriptor: unknown; headers: Record<string, string>; minuteKey: Uint8Array },
    _now: number
  ): Promise<Response> {
    const sealedHeaders = out.headers;
    const r0 = await this.openSegment(out, 0, null, ex);
    const d = r0.descriptor;
    if (d.size >= (this.options.largeDownloadBytes ?? LARGE_DOWNLOAD_BYTES)) this.notifier.notify('sealcomms.download_unsupported');
    const parts: Uint8Array[] = [r0.plain];
    await this.remainingSegments(ex, binding, d, parts);
    const headers = new Headers(sealedHeaders);
    headers.set('content-type', d.type || 'application/octet-stream');
    headers.set('content-length', String(d.size));
    headers.set('content-disposition', contentDisposition(d.name));
    headers.set('etag', JSON.stringify(d.etag));
    return new Response(new Blob(parts as BlobPart[], { type: d.type }), { status: 200, headers });
  }

  // ---- service worker support (used by the controller) ----

  /** Builds a fully sealed request for download segment `n` (9.6). */
  buildSegmentRequest(ex: DownloadExchange, n: number, tempOffset?: number): Promise<SegmentRequest> {
    const binding = this.session?.binding;
    if (!binding) return Promise.reject(new SealcommsError('missing_key', { messageKey: 'sealcomms.session_ended' }));
    const e = ex as unknown as Exchange;
    const now = tempOffset === undefined ? this.clientNow() : this.localNow() + tempOffset;
    return this.buildWire({ ...e, segment: n }, binding, now).then(({ init, sealed }) => {
      const headers: Record<string, string> = {};
      (init.headers as Headers).forEach((v, k) => (headers[k] = v));
      const plainInit: SegmentRequest['init'] = { method: e.method, headers };
      if (init.credentials) plainInit.credentials = init.credentials;
      if (typeof init.body === 'string') plainInit.body = init.body;
      wipe(sealed.minuteKey);
      return { url: e.url.href, init: plainInit, sealed, now, method: e.method, path: e.url.pathname };
    });
  }

  /**
   * Opens a segment descriptor for the service worker: returns the file key and block parameters,
   * or a failure code (reported and notified here).
   */
  openSegmentDescriptor(
    req: SegmentRequest,
    header: string | null | undefined,
    status: number,
    n: number,
    first: DownloadDescriptor | null
  ): { ok: true; descriptor: DownloadDescriptor; key: Uint8Array; prefix: Uint8Array } | { ok: false; code: string } {
    const binding = this.session?.binding;
    const ex = { url: new URL(req.url), silent: false } as Exchange;
    if (!binding || typeof header !== 'string' || status !== 200) {
      this.clientFailure('response_invalid', ex);
      return { ok: false, code: 'response_invalid' };
    }
    const opened = openResponsePayload(binding, header, req.now, status, { nonce: req.sealed.nonce, method: req.method, path: req.path });
    if (!opened.ok) {
      this.clientFailure(opened.error, ex);
      return { ok: false, code: opened.error };
    }
    const d = opened.status === 200 ? this.checkDescriptor(opened.envelope['file'], n, first) : null;
    if (!d) {
      wipe(opened.minuteKey);
      this.clientFailure('file_invalid', ex);
      return { ok: false, code: 'file_invalid' };
    }
    const prefix = fromBase64(d.prefix)!;
    const key = fileKey(opened.minuteKey, prefix);
    wipe(opened.minuteKey);
    return { ok: true, descriptor: d, key, prefix };
  }

  /** Classifies a clear segment answer for the service worker. */
  async segmentClearAnswer(req: SegmentRequest, status: number, text: string | undefined, attempt: number): Promise<{ retry: number } | { code: string }> {
    let body: unknown;
    try {
      body = text ? parseStrictJson(text).value : undefined;
    } catch {
      body = undefined;
    }
    const ex = { url: new URL(req.url) } as Exchange;
    const mech = parseMechanismError(body);
    if (!mech) {
      // A sealed JSON answer (e.g. 404) or anything else is not a file.
      if (isPlainObject(body) && typeof body['response'] === 'string') {
        this.notifier.notify('sealcomms.file');
        return { code: 'response_invalid' };
      }
      this.clientFailure('response_invalid', ex);
      return { code: 'response_invalid' };
    }
    if (mech.code === 'window_expired' && attempt === 0 && mech.serverTime !== null) return { retry: mech.serverTime - this.localNow() };
    const err = await this.mechanismFailure({ code: mech.code, status }, ex);
    return { code: err.code };
  }

  /** Reports a client incident (5.3 / 5.4), at most once per code per 60 s. Best effort. */
  async reportIncident(code: string, path?: string): Promise<void> {
    const now = this.nowMs();
    const last = this.reported.get(code);
    if (last !== undefined && now - last < 60000) return;
    this.reported.set(code, now);
    try {
      if (PRELOGIN_CODES.has(code)) {
        const body: Record<string, string> = { code };
        if (path && /^\/?[A-Za-z0-9._/-]{1,255}$/.test(path)) body['path'] = path;
        await this.fetchImpl(this.endpointUrl(this.endpoints.clientIncidents), {
          method: 'POST',
          headers: { 'content-type': 'application/json', accept: 'application/json' },
          body: JSON.stringify(body),
          cache: 'no-store',
          credentials: this.options.credentials
        });
        return;
      }
      if (SESSION_CODES.has(code)) {
        const binding = this.session?.binding;
        if (!binding || this._state !== 'SECURE') return;
        const data: Record<string, string> = { code };
        if (path) data['path'] = safePath(path).slice(0, 255);
        const url = new URL(this.endpointUrl(this.endpoints.incidents));
        const headers = new Headers(this.options.sessionHeaders ? await this.options.sessionHeaders() : undefined);
        headers.set('accept', 'application/json');
        const ex: Exchange = { url, method: 'POST', headers, prepared: { kind: 'json', data }, init: { credentials: this.options.credentials }, silent: true };
        await this.run(ex, binding);
      }
    } catch {
      /* reports are best effort and never recursive */
    }
  }
}

export type DownloadExchange = { readonly __brand: 'DownloadExchange' };

function stripCustom(init: SealcommsRequestInit): RequestInit {
  const { query: _q, ...rest } = init;
  return rest as RequestInit;
}

/**
 * Builds the response the application sees: the authoritative envelope status (the wire status is
 * always 200), only the sealed envelope headers (never wire headers), and `data` as JSON; an empty body
 * for 204/205/304. Returns null for statuses a fetch Response cannot carry (1xx).
 */
function sealedToResponse(status: number, sealedHeaders: Record<string, string>, data: unknown): Response | null {
  if (status < 200 || status > 599) return null;
  const headers = new Headers();
  for (const [k, v] of Object.entries(sealedHeaders)) {
    try {
      headers.append(k, v);
    } catch {
      return null;
    }
  }
  const nullBody = NULL_BODY_STATUS.has(status);
  if (!nullBody) headers.set('content-type', 'application/json');
  return new Response(nullBody ? null : JSON.stringify(data ?? null), { status, headers });
}

/** Parses a details answer strictly; null when invalid or when a `params` value is not an integer literal. */
function strictDetails(bytes: Uint8Array): unknown {
  try {
    const j = parseStrictJson(bytes);
    for (const p of j.nonIntegers) if (p.startsWith('/sealcomms/params/')) return null;
    return j.value;
  } catch {
    return null;
  }
}

export function messageFor(code: string): MessageKey {
  return messageKeyFor(code);
}
