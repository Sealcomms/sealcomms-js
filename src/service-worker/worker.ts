// Download service worker profile (9.6). The worker never sees the binding key or a minute key:
// the page builds every sealed request and hands over one file key per segment.
import { BlockStreamOpener, FileInvalidError } from '../core/blocks.js';
import { wipe } from '../core/encoding.js';
import { contentDisposition } from '../core/http.js';

export const DEFAULT_SCOPE = '/__sealcomms-download/';
export const DEFAULT_SCRIPT = '/sealcomms-download-sw.js';

export interface TransferInfo {
  name: string | null;
  size: number;
  blockSize: number;
  segments: number;
  segmentSize: number;
}

interface PortLike {
  postMessage(message: unknown): void;
  onmessage: ((ev: { data: unknown }) => void) | null;
  close?(): void;
}

export interface DownloadWorkerOptions {
  /** Origin of the worker (self.location.origin). */
  origin: string;
  scope?: string;
  fetch?: typeof fetch;
  /** How long the worker waits for a page answer or a resume before failing. Default 20 s. */
  resumeWaitMs?: number;
  /** A registered transfer not navigated within this time is discarded. Default 60 s. */
  discardMs?: number;
}

class ResumeSignal extends Error {}
class AbortSignalError extends Error {}
class WorkerFailure extends Error {
  constructor(readonly code: 'file_invalid' | 'response_invalid') {
    super(code);
  }
}

interface Pending {
  resolve: (v: Record<string, unknown>) => void;
  reject: (e: unknown) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface Transfer {
  id: string;
  port: PortLike;
  pending: Map<number, Pending>;
  q: number;
  navigated: boolean;
  discardTimer: ReturnType<typeof setTimeout> | null;
  delivered: number;
  info: TransferInfo | null;
  run: StreamRun | null;
  closed: boolean;
}

interface SegmentKey {
  key: Uint8Array;
  prefix: Uint8Array;
  firstBlock: number;
  body: ReadableStream<Uint8Array> | null;
  abort: AbortController;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function toBytes(v: unknown): Uint8Array | null {
  if (v instanceof Uint8Array) return v;
  if (v instanceof ArrayBuffer) return new Uint8Array(v);
  return null;
}

function parseInfo(v: unknown): TransferInfo | null {
  if (!isRecord(v)) return null;
  const n = (x: unknown, min: number) => typeof x === 'number' && Number.isSafeInteger(x) && x >= min;
  if (!n(v['size'], 0) || !n(v['blockSize'], 1) || !n(v['segments'], 1) || !n(v['segmentSize'], 1)) return null;
  if (v['name'] !== null && typeof v['name'] !== 'string') return null;
  return { name: v['name'] as string | null, size: v['size'] as number, blockSize: v['blockSize'] as number, segments: v['segments'] as number, segmentSize: v['segmentSize'] as number };
}

export class DownloadWorker {
  readonly scope: string;
  private readonly origin: string;
  readonly fetchImpl: typeof fetch;
  readonly resumeWaitMs: number;
  private readonly discardMs: number;
  private readonly transfers = new Map<string, Transfer>();

  constructor(options: DownloadWorkerOptions) {
    this.origin = options.origin;
    this.scope = options.scope ?? DEFAULT_SCOPE;
    const f = options.fetch ?? globalThis.fetch;
    this.fetchImpl = (i, init) => f(i, init);
    this.resumeWaitMs = options.resumeWaitMs ?? 20000;
    this.discardMs = options.discardMs ?? 60000;
  }

  get transferCount(): number {
    return this.transfers.size;
  }

  /** Handles a message posted to the worker (`register` / `resume`), with the transferred ports. */
  handleMessage(data: unknown, ports: readonly PortLike[] = []): void {
    if (!isRecord(data) || typeof data['id'] !== 'string' || !/^[0-9a-f]{32}$/.test(data['id'])) return;
    const port = ports[0];
    if (!port) return;
    const id = data['id'];
    if (data['t'] === 'register') {
      if (this.transfers.has(id)) return;
      const t: Transfer = {
        id,
        port,
        pending: new Map(),
        q: 0,
        navigated: false,
        discardTimer: null,
        delivered: 0,
        info: null,
        run: null,
        closed: false
      };
      t.discardTimer = setTimeout(() => {
        if (!t.navigated) this.close(t);
      }, this.discardMs);
      this.attach(t, port);
      this.transfers.set(id, t);
    } else if (data['t'] === 'resume') {
      const t = this.transfers.get(id);
      if (!t) return;
      try {
        t.port.close?.();
      } catch {
        /* ignore */
      }
      t.port = port;
      this.attach(t, port);
      const pending = [...t.pending.values()];
      t.pending.clear();
      for (const p of pending) {
        clearTimeout(p.timer);
        p.reject(new ResumeSignal('resume'));
      }
      t.run?.restart();
    }
  }

  private attach(t: Transfer, port: PortLike): void {
    port.onmessage = (ev) => {
      if (port !== t.port) return;
      const msg = ev.data;
      if (!isRecord(msg)) return;
      if (msg['t'] === 'ping') {
        port.postMessage({ t: 'pong', delivered: t.delivered });
        return;
      }
      if (typeof msg['q'] === 'number' && t.pending.has(msg['q'])) {
        const p = t.pending.get(msg['q'])!;
        t.pending.delete(msg['q']);
        clearTimeout(p.timer);
        p.resolve(msg);
        return;
      }
      if (msg['t'] === 'abort') {
        t.run?.fail(new AbortSignalError('aborted by page'));
        this.close(t);
      }
    };
  }

  /** Sends a request to the page and waits for its answer (or a resume, or the timeout). */
  ask(t: Transfer, message: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (t.closed) return Promise.reject(new AbortSignalError('closed'));
    const q = ++t.q;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        t.pending.delete(q);
        reject(new WorkerFailure('response_invalid'));
      }, this.resumeWaitMs);
      t.pending.set(q, { resolve, reject, timer });
      t.port.postMessage({ ...message, q });
    });
  }

  post(t: Transfer, message: Record<string, unknown>): void {
    try {
      t.port.postMessage(message);
    } catch {
      /* page gone */
    }
  }

  close(t: Transfer): void {
    if (t.closed) return;
    t.closed = true;
    if (t.discardTimer) clearTimeout(t.discardTimer);
    for (const p of t.pending.values()) {
      clearTimeout(p.timer);
      p.reject(new AbortSignalError('closed'));
    }
    t.pending.clear();
    this.transfers.delete(t.id);
    try {
      t.port.close?.();
    } catch {
      /* ignore */
    }
  }

  /** Handles a fetch inside the scope; returns null for requests the worker does not serve. */
  handleFetch(request: Request): Promise<Response> | null {
    let url: URL;
    try {
      url = new URL(request.url);
    } catch {
      return null;
    }
    if (url.origin !== this.origin || !url.pathname.startsWith(this.scope)) return null;
    if (request.method !== 'GET') return Promise.resolve(new Response(null, { status: 405, headers: { 'cache-control': 'no-store' } }));
    const id = url.pathname.slice(this.scope.length);
    const t = this.transfers.get(id);
    if (!t) return Promise.resolve(new Response(null, { status: 404, headers: { 'cache-control': 'no-store' } }));
    const range = /^bytes=(\d+)-$/.exec(request.headers.get('range') ?? '');
    const start = range && t.info ? Number(range[1]) : 0;
    return this.serve(t, start, !!(range && t.info));
  }

  private async serve(t: Transfer, start: number, partial: boolean): Promise<Response> {
    t.navigated = true;
    if (t.discardTimer) clearTimeout(t.discardTimer);
    t.discardTimer = null;
    if (t.info && start > t.info.size) {
      return new Response(null, { status: 416, headers: { 'content-range': `bytes */${t.info.size}`, 'cache-control': 'no-store' } });
    }
    t.run?.fail(new AbortSignalError('superseded'));
    const run = new StreamRun(this, t, start);
    t.run = run;
    try {
      await run.prepare();
    } catch (e) {
      run.terminal(e);
      return new Response(null, { status: 502, headers: { 'cache-control': 'no-store' } });
    }
    const info = t.info!;
    const headers = new Headers({
      'content-type': 'application/octet-stream',
      'content-disposition': contentDisposition(info.name),
      'content-length': String(info.size - start),
      'accept-ranges': 'bytes',
      'cache-control': 'no-store'
    });
    if (partial) headers.set('content-range', `bytes ${start}-${Math.max(start, info.size - 1)}/${info.size}`);
    return new Response(run.stream, { status: partial ? 206 : 200, headers });
  }

  /** Called by a run when it ends. */
  finished(t: Transfer, run: StreamRun, message: Record<string, unknown> | null): void {
    if (t.run !== run) return;
    if (message) this.post(t, message);
    t.run = null;
    this.close(t);
  }
}

class StreamRun {
  stream!: ReadableStream<Uint8Array>;
  private segment: number;
  private skip: number;
  private current: SegmentKey | null = null;
  private restartRequested = false;
  private done = false;
  private iterator: AsyncGenerator<Uint8Array> | null = null;
  private controller: ReadableStreamDefaultController<Uint8Array> | null = null;

  constructor(
    private readonly worker: DownloadWorker,
    private readonly t: Transfer,
    private readonly start: number
  ) {
    const segSize = t.info?.segmentSize;
    this.segment = segSize ? Math.floor(start / segSize) : 0;
    this.skip = segSize ? start - this.segment * segSize : 0;
  }

  restart(): void {
    this.restartRequested = true;
    this.current?.abort.abort();
  }

  fail(e: unknown): void {
    this.current?.abort.abort();
    if (!this.done) {
      this.done = true;
      this.wipeCurrent();
      try {
        this.controller?.error(e);
      } catch {
        /* already closed */
      }
    }
  }

  terminal(e: unknown): void {
    if (this.done) return;
    this.done = true;
    this.wipeCurrent();
    if (e === null) this.worker.finished(this.t, this, { t: 'done' });
    else if (e instanceof AbortSignalError) this.worker.finished(this.t, this, null);
    else {
      const code = e instanceof FileInvalidError || (e instanceof WorkerFailure && e.code === 'file_invalid') ? 'file_invalid' : 'response_invalid';
      this.worker.finished(this.t, this, { t: 'error', code });
    }
  }

  private wipeCurrent(): void {
    if (this.current) wipe(this.current.key);
    this.current = null;
  }

  /** Obtains the key of the first segment, then creates the stream (pulling starts on creation). */
  async prepare(): Promise<void> {
    this.current = await this.exchange(this.segment);
    this.stream = new ReadableStream<Uint8Array>({
      start: (controller) => {
        this.controller = controller;
      },
      pull: async (controller) => {
        try {
          this.iterator ??= this.produce();
          const { value, done } = await this.iterator.next();
          if (done) {
            controller.close();
            this.terminal(null);
          } else controller.enqueue(value);
        } catch (e) {
          controller.error(e);
          this.terminal(e);
        }
      },
      cancel: () => {
        this.current?.abort.abort();
        if (!this.done) {
          this.done = true;
          this.wipeCurrent();
          this.worker.finished(this.t, this, { t: 'cancelled' });
        }
      }
    });
  }

  private async exchange(n: number): Promise<SegmentKey> {
    let retried = false;
    for (;;) {
      if (this.done) throw new AbortSignalError('done');
      let ac: AbortController | null = null;
      try {
        const reply = await this.worker.ask(this.t, { t: 'segment', n });
        if (reply['t'] === 'abort' || typeof reply['url'] !== 'string') throw new AbortSignalError('aborted by page');
        const url = new URL(reply['url']);
        ac = new AbortController();
        const init = isRecord(reply['init']) ? (reply['init'] as RequestInit) : {};
        let res: Response;
        try {
          res = await this.worker.fetchImpl(url.href, { ...init, signal: ac.signal, cache: 'no-store' });
        } catch {
          if (this.restartRequested) throw new ResumeSignal('resume');
          throw new WorkerFailure('response_invalid');
        }
        const message: Record<string, unknown> = res.ok
          ? { t: 'response', n, ok: true, status: res.status, header: res.headers.get('x-sealcomms-envelope') }
          : { t: 'response', n, ok: false, status: res.status, text: await res.text() };
        const answer = await this.worker.ask(this.t, message);
        if (answer['t'] === 'key') {
          const key = toBytes(answer['key']);
          const prefix = toBytes(answer['prefix']);
          const info = parseInfo(answer['info']);
          const firstBlock = answer['firstBlock'];
          if (!key || key.length !== 32 || !prefix || prefix.length !== 16 || !info || typeof firstBlock !== 'number') {
            await res.body?.cancel().catch(() => undefined);
            throw new WorkerFailure('response_invalid');
          }
          this.t.info = info;
          return { key, prefix, firstBlock, body: res.body, abort: ac };
        }
        await res.body?.cancel().catch(() => undefined);
        if (answer['t'] === 'retry' && !retried) {
          retried = true;
          continue;
        }
        throw new AbortSignalError('aborted by page');
      } catch (e) {
        if (e instanceof ResumeSignal) {
          ac?.abort();
          this.restartRequested = false;
          continue;
        }
        throw e;
      }
    }
  }

  private async *produce(): AsyncGenerator<Uint8Array> {
    const info = (): TransferInfo => this.t.info!;
    for (let n = this.segment; n < info().segments; n++) {
      if (!this.current) this.current = await this.exchange(n);
      const segSkip = n === this.segment ? this.skip : 0;
      const length = Math.min(info().segmentSize, info().size - n * info().segmentSize);
      let emitted = 0;
      for (;;) {
        const cur = this.current!;
        let seen = 0;
        try {
          const opener = new BlockStreamOpener({
            fileKey: cur.key,
            prefix: cur.prefix,
            firstBlock: cur.firstBlock,
            blockSize: info().blockSize,
            final: n === info().segments - 1,
            expectedSize: length
          });
          const take = (parts: Uint8Array[]): Uint8Array[] => {
            const res: Uint8Array[] = [];
            for (const p of parts) {
              const from = Math.max(0, Math.max(segSkip, emitted) - seen);
              seen += p.length;
              if (from < p.length) {
                const chunk = p.subarray(from);
                emitted = seen;
                this.t.delivered += chunk.length;
                res.push(chunk);
              }
            }
            return res;
          };
          if (!cur.body) throw new WorkerFailure('response_invalid');
          const reader = cur.body.getReader();
          for (;;) {
            let r: ReadableStreamReadResult<Uint8Array>;
            try {
              r = await reader.read();
            } catch {
              if (this.restartRequested) throw new ResumeSignal('resume');
              throw new WorkerFailure('response_invalid');
            }
            if (r.done) break;
            yield* take(opener.push(r.value));
          }
          yield* take(opener.finish());
          break;
        } catch (e) {
          if (e instanceof ResumeSignal || this.restartRequested) {
            this.restartRequested = false;
            wipe(cur.key);
            this.current = await this.exchange(n);
            continue;
          }
          throw e;
        }
      }
      wipe(this.current!.key);
      this.current = null;
    }
  }
}

export interface ServiceWorkerScopeLike {
  location: { origin: string };
  addEventListener(type: 'message', fn: (ev: { data: unknown; ports: readonly PortLike[] }) => void): void;
  addEventListener(type: 'fetch', fn: (ev: { request: Request; respondWith(r: Promise<Response>): void }) => void): void;
  addEventListener(type: 'install' | 'activate', fn: (ev: { waitUntil(p: Promise<unknown>): void }) => void): void;
  skipWaiting?(): Promise<void>;
  clients?: { claim(): Promise<void> };
}

/** Wires the download worker into a service worker global scope. */
export function installDownloadWorker(scope: ServiceWorkerScopeLike, options: Omit<DownloadWorkerOptions, 'origin'> = {}): DownloadWorker {
  const worker = new DownloadWorker({ ...options, origin: scope.location.origin });
  scope.addEventListener('install', (ev) => {
    if (scope.skipWaiting) ev.waitUntil(scope.skipWaiting());
  });
  scope.addEventListener('activate', (ev) => {
    if (scope.clients) ev.waitUntil(scope.clients.claim());
  });
  scope.addEventListener('message', (ev) => worker.handleMessage(ev.data, ev.ports));
  scope.addEventListener('fetch', (ev) => {
    const r = worker.handleFetch(ev.request);
    if (r) ev.respondWith(r);
  });
  return worker;
}
