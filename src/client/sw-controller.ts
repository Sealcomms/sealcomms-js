// Page side of the download service worker profile (9.6).
import { randomBytes } from '../core/crypto.js';
import { toHex, wipe } from '../core/encoding.js';
import { SealcommsError } from '../core/errors.js';
import type { DownloadDescriptor } from '../core/envelope.js';
import type { DownloadExchange, DownloadedFile, SealcommsClient, SegmentRequest } from './client.js';

export const DOWNLOAD_SW_SCRIPT = '/sealcomms-download-sw.js';
export const DOWNLOAD_SW_SCOPE = '/__sealcomms-download/';

interface PortLike {
  postMessage(message: unknown): void;
  onmessage: ((ev: { data: unknown }) => void) | null;
  close?(): void;
}

export interface WorkerTarget {
  postMessage(message: unknown, transfer: PortLike[]): void;
}

export interface DownloadControllerOptions {
  scope?: string;
  /** Returns the active worker, or null to fall back to in-memory downloads. */
  getWorker: () => WorkerTarget | null;
  /** Starts the browser download of `url` (default: a hidden iframe); returns a cleanup function. */
  navigate?: (url: string) => () => void;
  createChannel?: () => { port1: PortLike; port2: PortLike };
  unregister?: () => Promise<unknown>;
  firstKeyTimeoutMs?: number;
  pingIntervalMs?: number;
  pongTimeoutMs?: number;
}

function iframeNavigate(url: string): () => void {
  const doc = (globalThis as { document?: Document }).document;
  if (!doc) return () => undefined;
  const frame = doc.createElement('iframe');
  frame.style.display = 'none';
  frame.setAttribute('aria-hidden', 'true');
  frame.src = url;
  doc.body.appendChild(frame);
  return () => setTimeout(() => frame.remove(), 1000);
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export class DownloadWorkerController {
  readonly scope: string;
  private readonly o: DownloadControllerOptions;

  constructor(
    private readonly client: SealcommsClient,
    options: DownloadControllerOptions
  ) {
    this.o = options;
    this.scope = options.scope ?? DOWNLOAD_SW_SCOPE;
  }

  /** Runs one download through the worker; resolves null when the page should fall back to memory. */
  download(ex: DownloadExchange): Promise<DownloadedFile | null> {
    const worker = this.o.getWorker();
    if (!worker) return Promise.resolve(null);
    const createChannel = this.o.createChannel ?? (() => new MessageChannel() as unknown as { port1: PortLike; port2: PortLike });
    const navigate = this.o.navigate ?? iframeNavigate;
    const firstKeyTimeout = this.o.firstKeyTimeoutMs ?? 20000;
    const pingInterval = this.o.pingIntervalMs ?? 5000;
    const pongTimeout = this.o.pongTimeoutMs ?? 15000;
    const id = toHex(randomBytes(16));
    const client = this.client;

    return new Promise<DownloadedFile | null>((resolve, reject) => {
      let port = null as unknown as PortLike;
      let first: DownloadDescriptor | null = null;
      let keyDelivered = false;
      let finished = false;
      let lastPong = Date.now();
      let cleanupFrame: () => void = () => undefined;
      const attempts = new Map<number, number>();
      const offsets = new Map<number, number>();
      const requests = new Map<number, SegmentRequest>();

      const finish = () => {
        finished = true;
        clearTimeout(firstKeyTimer);
        clearInterval(pingTimer);
        try {
          port.close?.();
        } catch {
          /* ignore */
        }
        cleanupFrame();
      };
      const fail = (err: unknown) => {
        if (finished) return;
        finish();
        reject(err);
      };
      const result = (cancelled: boolean): DownloadedFile => ({
        ok: true,
        via: 'service-worker',
        name: first?.name ?? null,
        type: first?.type ?? 'application/octet-stream',
        size: first?.size ?? 0,
        etag: first?.etag ?? '',
        cancelled
      });

      const onMessage = async (msg: Record<string, unknown>, from: PortLike) => {
        if (finished || from !== port) return;
        const q = msg['q'];
        const n = typeof msg['n'] === 'number' ? msg['n'] : -1;
        switch (msg['t']) {
          case 'segment': {
            try {
              const req = await client.buildSegmentRequest(ex, n, offsets.get(n));
              requests.set(n, req);
              from.postMessage({ url: req.url, init: req.init, q });
            } catch (e) {
              from.postMessage({ t: 'abort', q });
              fail(e);
            }
            return;
          }
          case 'response': {
            const req = requests.get(n);
            if (!req) {
              from.postMessage({ t: 'abort', q });
              fail(new SealcommsError('response_invalid'));
              return;
            }
            if (msg['ok'] === true) {
              const opened = client.openSegmentDescriptor(req, msg['header'] as string | null, msg['status'] as number, n, first);
              if (!opened.ok) {
                from.postMessage({ t: 'abort', q });
                fail(new SealcommsError(opened.code));
                return;
              }
              const d = opened.descriptor;
              if (!first) first = d;
              keyDelivered = true;
              clearTimeout(firstKeyTimer);
              from.postMessage({
                t: 'key',
                key: opened.key,
                prefix: opened.prefix,
                firstBlock: d.first_block,
                info: { name: d.name, size: d.size, blockSize: d.block_size, segments: d.segments, segmentSize: d.segment_size },
                q
              });
              wipe(opened.key);
              return;
            }
            const attempt = attempts.get(n) ?? 0;
            const answer = await client.segmentClearAnswer(req, msg['status'] as number, msg['text'] as string | undefined, attempt);
            if ('retry' in answer) {
              attempts.set(n, attempt + 1);
              offsets.set(n, answer.retry);
              from.postMessage({ t: 'retry', q });
              return;
            }
            from.postMessage({ t: 'abort', q });
            fail(new SealcommsError(answer.code));
            return;
          }
          case 'pong':
            lastPong = Date.now();
            return;
          case 'done':
            if (finished) return;
            finish();
            resolve(result(false));
            return;
          case 'cancelled':
            if (finished) return;
            finish();
            resolve(result(true));
            return;
          case 'error': {
            const code = msg['code'] === 'file_invalid' ? 'file_invalid' : 'response_invalid';
            void client.reportIncident(code, new URL(requests.get(0)?.url ?? client.base.href).pathname);
            client.notifier.notify('sealcomms.file');
            fail(new SealcommsError(code));
            return;
          }
        }
      };

      const open = (kind: 'register' | 'resume') => {
        const channel = createChannel();
        const p = channel.port1;
        p.onmessage = (ev) => {
          if (isRecord(ev.data)) void onMessage(ev.data, p);
        };
        const old = port;
        port = p;
        worker.postMessage({ t: kind, id }, [channel.port2]);
        if (old && old !== p) {
          try {
            old.close?.();
          } catch {
            /* ignore */
          }
        }
      };

      const firstKeyTimer = setTimeout(() => {
        if (keyDelivered || finished) return;
        try {
          port.postMessage({ t: 'abort' });
        } catch {
          /* ignore */
        }
        finish();
        resolve(null);
      }, firstKeyTimeout);
      const pingTimer = setInterval(() => {
        if (finished) return;
        if (Date.now() - lastPong > pongTimeout) {
          lastPong = Date.now();
          open('resume');
          return;
        }
        try {
          port.postMessage({ t: 'ping' });
        } catch {
          /* resumed on the next tick */
        }
      }, pingInterval);

      open('register');
      cleanupFrame = navigate(`${this.scope}${id}`);
    });
  }

  async unregister(): Promise<void> {
    await this.o.unregister?.();
  }
}

/**
 * Registers the download service worker (only in a secure context with service workers) and plugs it
 * into the client. Returns null when unavailable; downloads then fall back to memory.
 */
export async function registerDownloadWorker(
  client: SealcommsClient,
  options: { scriptUrl?: string; scope?: string } = {}
): Promise<DownloadWorkerController | null> {
  const g = globalThis as { isSecureContext?: boolean; navigator?: { serviceWorker?: ServiceWorkerContainer } };
  const container = g.navigator?.serviceWorker;
  if (!g.isSecureContext || !container) return null;
  const scope = options.scope ?? DOWNLOAD_SW_SCOPE;
  let reg: ServiceWorkerRegistration;
  try {
    reg = await container.register(options.scriptUrl ?? DOWNLOAD_SW_SCRIPT, { scope, updateViaCache: 'none' });
  } catch {
    return null;
  }
  const controller = new DownloadWorkerController(client, {
    scope,
    getWorker: () => (reg.active as unknown as WorkerTarget | null) ?? null,
    unregister: () => reg.unregister()
  });
  attachDownloadController(client, controller);
  return controller;
}

/** Plugs a controller into the client: downloads try it first, and the session end unregisters it. */
export function attachDownloadController(client: SealcommsClient, controller: DownloadWorkerController): void {
  client.serviceWorkerDownload = (_c, ex) => controller.download(ex);
  client.sessionEndHooks.push(async () => {
    client.serviceWorkerDownload = null;
    await controller.unregister();
  });
}
