import { afterEach, describe, expect, it, vi } from 'vitest';
import { MessageChannel as NodeMessageChannel } from 'node:worker_threads';
import { DownloadWorker, installDownloadWorker } from '../src/service-worker/index.js';
import { DownloadWorkerController, attachDownloadController, type SealcommsClient } from '../src/index.js';
import { ORIGIN } from './helpers/fake-server.js';
import { harness, settle, type Harness } from './helpers/setup.js';

const file = new Uint8Array(65536 * 4 + 777).map((_, i) => (i * 31 + 7) & 255);
const SCOPE = '/__sealcomms-download/';

interface Rig {
  h: Harness;
  worker: DownloadWorker;
  controller: DownloadWorkerController;
  served: Promise<Response | null>[];
  pageToWorker: unknown[];
  workerToPage: unknown[];
  workerMessages: unknown[];
  bodies: Promise<Uint8Array | null>[];
}

const clients: SealcommsClient[] = [];
afterEach(() => {
  for (const c of clients.splice(0)) c.destroy();
  vi.useRealTimers();
});

async function rig(options: {
  controller?: Partial<ConstructorParameters<typeof DownloadWorkerController>[1]>;
  worker?: Partial<ConstructorParameters<typeof DownloadWorker>[0]>;
  readBody?: boolean;
  dropPongsOnFirstChannel?: boolean;
} = {}): Promise<Rig> {
  const h = harness();
  clients.push(h.client);
  await h.client.start();
  await h.login();
  h.server.route('GET', '/api/v1/files/1', () => ({ file: { name: 'résumé (final).pdf', type: 'application/pdf', bytes: file } }));
  const worker = new DownloadWorker({ origin: ORIGIN, fetch: h.server.fetch, ...options.worker });
  const served: Promise<Response | null>[] = [];
  const bodies: Promise<Uint8Array | null>[] = [];
  const pageToWorker: unknown[] = [];
  const workerToPage: unknown[] = [];
  const workerMessages: unknown[] = [];
  let channels = 0;
  const controller = new DownloadWorkerController(h.client, {
    getWorker: () => ({
      postMessage: (msg, transfer) => {
        workerMessages.push(msg);
        worker.handleMessage(msg, transfer);
      }
    }),
    createChannel: () => {
      const ch = new NodeMessageChannel();
      const index = channels++;
      const p1 = ch.port1 as unknown as { postMessage: (m: unknown) => void; onmessage: unknown };
      const origPost = p1.postMessage.bind(p1);
      p1.postMessage = (m: unknown) => {
        pageToWorker.push(m);
        origPost(m);
      };
      const p2 = ch.port2 as unknown as { postMessage: (m: unknown) => void };
      const origPost2 = p2.postMessage.bind(p2);
      p2.postMessage = (m: unknown) => {
        workerToPage.push(m);
        if (options.dropPongsOnFirstChannel && index === 0 && (m as { t?: string }).t === 'pong') return;
        origPost2(m);
      };
      return ch as never;
    },
    navigate: (url) => {
      const p = worker.handleFetch(new Request(`${ORIGIN}${url}`));
      served.push(p ?? Promise.resolve(null));
      if (options.readBody !== false) {
        bodies.push((p ?? Promise.resolve(null)).then(async (r) => (r ? new Uint8Array(await r.arrayBuffer()) : null)).catch(() => null));
      }
      return () => undefined;
    },
    ...options.controller
  });
  attachDownloadController(h.client, controller);
  return { h, worker, controller, served, pageToWorker, workerToPage, workerMessages, bodies };
}

async function waitServed(r: Rig): Promise<Response> {
  const p = await vi.waitFor(() => {
    if (!r.served[0]) throw new Error('not navigated yet');
    return r.served[0];
  });
  return (await p)!;
}

describe('download service worker (9.6)', () => {
  it('streams a multi-segment download to the browser', async () => {
    const r = await rig();
    const result = await r.h.client.download('/v1/files/1', { headers: r.h.auth() });
    expect(result).toMatchObject({ ok: true, via: 'service-worker', name: 'résumé (final).pdf', size: file.length, cancelled: false });
    const res = (await r.served[0])!;
    expect(res.status).toBe(200);
    expect(res.headers.get('content-disposition')).toBe("attachment; filename*=UTF-8''r%C3%A9sum%C3%A9%20%28final%29.pdf");
    expect(res.headers.get('content-length')).toBe(String(file.length));
    expect(res.headers.get('accept-ranges')).toBe('bytes');
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(await r.bodies[0]).toEqual(file);
    expect(r.worker.transferCount).toBe(0);
    expect(r.workerToPage.at(-1)).toEqual({ t: 'done' });
    const reg = r.workerMessages[0] as { t: string; id: string };
    expect(reg.t).toBe('register');
    expect(reg.id).toMatch(/^[0-9a-f]{32}$/);
  });

  it('never hands the binding key or a minute key to the worker', async () => {
    const r = await rig();
    await r.h.client.download('/v1/files/1', { headers: r.h.auth() });
    await r.bodies[0];
    const binding = (r.h.client as unknown as { session: { binding: Uint8Array } }).session.binding;
    const keyMessages = r.pageToWorker.filter((m) => (m as { t?: string }).t === 'key') as Array<{ key: Uint8Array }>;
    expect(keyMessages.length).toBe(3);
    for (const m of keyMessages) {
      expect(Buffer.from(m.key).equals(Buffer.from(binding))).toBe(false);
      expect(Object.keys(m).sort()).toEqual(['firstBlock', 'info', 'key', 'prefix', 'q', 't']);
    }
    const allowed = new Set(['url', 'init', 'q', 't', 'key', 'prefix', 'firstBlock', 'info']);
    for (const m of r.pageToWorker) for (const k of Object.keys(m as object)) expect(allowed.has(k)).toBe(true);
  });

  it('serves a range request after the first answer as 206, resuming at the containing segment', async () => {
    const r = await rig({ readBody: false });
    const p = r.h.client.download('/v1/files/1', { headers: r.h.auth() });
    const first = (await waitServed(r));
    expect(first.status).toBe(200);
    const transferId = (r.workerMessages[0] as { id: string }).id;
    const ranged = (await r.worker.handleFetch(new Request(`${ORIGIN}${SCOPE}${transferId}`, { headers: { range: 'bytes=150000-' } })))!;
    await first.body?.cancel().catch(() => undefined);
    expect(ranged.status).toBe(206);
    expect(ranged.headers.get('content-range')).toBe(`bytes 150000-${file.length - 1}/${file.length}`);
    expect(ranged.headers.get('content-length')).toBe(String(file.length - 150000));
    expect(new Uint8Array(await ranged.arrayBuffer())).toEqual(file.subarray(150000));
    expect((await p).ok).toBe(true);
    const segs = r.workerToPage.filter((m) => (m as { t?: string }).t === 'segment').map((m) => (m as { n: number }).n);
    expect(segs).toEqual([0, 1, 2]);
  });

  it('reports file_invalid when a block is tampered', async () => {
    const r = await rig();
    const orig = r.h.server.fetch;
    const tamper: typeof fetch = async (input, init) => {
      const res = await orig(input, init);
      if (!res.headers.get('x-sealcomms-envelope')) return res;
      const buf = new Uint8Array(await res.arrayBuffer());
      buf[100]! ^= 1;
      return new Response(buf, { status: 200, headers: res.headers });
    };
    (r.worker as unknown as { fetchImpl: typeof fetch }).fetchImpl = tamper;
    await expect(r.h.client.download('/v1/files/1', { headers: r.h.auth() })).rejects.toMatchObject({ code: 'file_invalid' });
    await r.bodies[0];
    await settle();
    expect(r.workerToPage).toContainEqual({ t: 'error', code: 'file_invalid' });
    expect(r.h.notices).toContain('sealcomms.file');
    expect(r.h.server.incidents.some((i) => i.code === 'file_invalid')).toBe(true);
  });

  it('retries a segment once after window_expired', async () => {
    const r = await rig();
    let n = 0;
    r.h.server.intercept = (req) => (req.url.endsWith('/v1/files/1') && n++ === 1 ? r.h.server.error('window_expired') : undefined);
    const result = await r.h.client.download('/v1/files/1', { headers: r.h.auth() });
    expect(result.ok).toBe(true);
    expect(await r.bodies[0]).toEqual(file);
    expect(r.pageToWorker.filter((m) => (m as { t?: string }).t === 'retry').length).toBe(1);
  });

  it('aborts on a mechanism error other than window_expired', async () => {
    const r = await rig();
    r.h.server.failNext = ['replayed'];
    await expect(r.h.client.download('/v1/files/1', { headers: r.h.auth() })).rejects.toMatchObject({ code: 'replayed' });
    expect(r.pageToWorker.some((m) => (m as { t?: string }).t === 'abort')).toBe(true);
  });

  it('falls back to memory when the first key is not delivered within the timeout', async () => {
    const r = await rig({ controller: { getWorker: () => ({ postMessage: () => undefined }), firstKeyTimeoutMs: 30, navigate: () => () => undefined } });
    const result = await r.h.client.download('/v1/files/1', { headers: r.h.auth() });
    expect(result.ok && result.via).toBe('memory');
  });

  it('falls back to memory when no worker is active', async () => {
    const r = await rig({ controller: { getWorker: () => null } });
    const result = await r.h.client.download('/v1/files/1', { headers: r.h.auth() });
    expect(result.ok && result.via).toBe('memory');
  });

  it('resumes on a new channel when pongs stop and still delivers every byte once', async () => {
    const r = await rig({ controller: { pingIntervalMs: 5, pongTimeoutMs: 20 }, dropPongsOnFirstChannel: true });
    const orig = r.h.server.fetch;
    (r.worker as unknown as { fetchImpl: typeof fetch }).fetchImpl = async (input, init) => {
      await new Promise((res) => setTimeout(res, 40));
      return orig(input, init);
    };
    const result = await r.h.client.download('/v1/files/1', { headers: r.h.auth() });
    expect(result.ok).toBe(true);
    expect(r.workerMessages.some((m) => (m as { t: string }).t === 'resume')).toBe(true);
    expect(await r.bodies[0]).toEqual(file);
  });

  it('reports cancelled when the browser cancels the download', async () => {
    const r = await rig({ readBody: false });
    const p = r.h.client.download('/v1/files/1', { headers: r.h.auth() });
    const res = (await waitServed(r));
    const reader = res.body!.getReader();
    await reader.read();
    await reader.cancel();
    expect(await p).toMatchObject({ ok: true, via: 'service-worker', cancelled: true });
    expect(r.worker.transferCount).toBe(0);
  });

  it('discards a registered transfer that is never navigated', async () => {
    const worker = new DownloadWorker({ origin: ORIGIN, discardMs: 20 });
    const ch = new NodeMessageChannel();
    worker.handleMessage({ t: 'register', id: 'a'.repeat(32) }, [ch.port2 as never]);
    expect(worker.transferCount).toBe(1);
    await new Promise((res) => setTimeout(res, 40));
    expect(worker.transferCount).toBe(0);
    ch.port1.close();
  });

  it('serves only same-origin requests inside its scope', async () => {
    const worker = new DownloadWorker({ origin: ORIGIN });
    expect(worker.handleFetch(new Request('https://other.example/__sealcomms-download/x'))).toBeNull();
    expect(worker.handleFetch(new Request(`${ORIGIN}/api/v1/files/1`))).toBeNull();
    expect((await worker.handleFetch(new Request(`${ORIGIN}${SCOPE}${'b'.repeat(32)}`)))!.status).toBe(404);
    expect((await worker.handleFetch(new Request(`${ORIGIN}${SCOPE}x`, { method: 'POST' })))!.status).toBe(405);
    worker.handleMessage({ t: 'register', id: 'not-hex' }, []);
    expect(worker.transferCount).toBe(0);
  });

  it('installs into a service worker scope', () => {
    const listeners: Record<string, (ev: unknown) => void> = {};
    const scope = {
      location: { origin: ORIGIN },
      addEventListener: (t: string, fn: (ev: unknown) => void) => void (listeners[t] = fn),
      skipWaiting: vi.fn(async () => undefined),
      clients: { claim: vi.fn(async () => undefined) }
    };
    installDownloadWorker(scope as never);
    expect(Object.keys(listeners).sort()).toEqual(['activate', 'fetch', 'install', 'message']);
    const respondWith = vi.fn();
    listeners['fetch']!({ request: new Request('https://other.example/x'), respondWith });
    expect(respondWith).not.toHaveBeenCalled();
    listeners['fetch']!({ request: new Request(`${ORIGIN}${SCOPE}${'c'.repeat(32)}`), respondWith });
    expect(respondWith).toHaveBeenCalledTimes(1);
    const waitUntil = vi.fn();
    listeners['install']!({ waitUntil });
    listeners['activate']!({ waitUntil });
    expect(waitUntil).toHaveBeenCalledTimes(2);
  });

  it('unregisters the worker when the session ends', async () => {
    const unregister = vi.fn(async () => true);
    const r = await rig({ controller: { unregister } });
    await r.h.client.logout();
    expect(unregister).toHaveBeenCalledTimes(1);
    expect(r.h.client.serviceWorkerDownload).toBeNull();
  });
});
