import { IDBFactory } from 'fake-indexeddb';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { BindingStore, indexedDbWrapKeyStore, memoryStorage, WRAP_DB, WRAP_RECORD, WRAP_STORE, type WrapKeyStore } from '../src/index.js';
import { fromBase64, toBase64 } from '../src/core/index.js';
import { harness, useClock } from './helpers/setup.js';

const snapshot = { state: 'secure' as const, key_id: '7701d26e3d766896' };
const binding = () => new Uint8Array(32).map((_, i) => i + 1);

function readRawWrapKey(factory: IDBFactory): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const req = factory.open(WRAP_DB, 1);
    req.onsuccess = () => {
      const tx = req.result.transaction(WRAP_STORE, 'readonly');
      const get = tx.objectStore(WRAP_STORE).get(WRAP_RECORD);
      get.onsuccess = () => {
        req.result.close();
        resolve(get.result);
      };
      get.onerror = () => reject(get.error);
    };
    req.onerror = () => reject(req.error);
  });
}

describe('binding storage modes (8.6.1)', () => {
  let idb: IDBFactory;
  beforeEach(() => {
    idb = new IDBFactory();
  });

  it('wrapped: stores {v, iv, ct} and a non-extractable AES-GCM key in IndexedDB', async () => {
    const storage = memoryStorage();
    const store = new BindingStore({ mode: 'wrapped', storage, wrapKeyStore: indexedDbWrapKeyStore(idb) });
    expect(await store.save(binding(), snapshot)).toBe('wrapped');
    const rec = JSON.parse(storage.dump()['sealcomms.session']!);
    expect(Object.keys(rec)).toEqual(['v', 'snapshot', 'binding']);
    expect(Object.keys(rec.binding)).toEqual(['v', 'iv', 'ct']);
    expect(rec.binding.v).toBe('sealcomms-v1');
    expect(fromBase64(rec.binding.iv)!.length).toBe(12);
    expect(fromBase64(rec.binding.ct)!.length).toBe(48);
    expect(storage.dump()['sealcomms.session']).not.toContain(toBase64(binding()));
    const key = (await readRawWrapKey(idb)) as CryptoKey;
    expect(key.type).toBe('secret');
    expect(key.extractable).toBe(false);
    expect(key.algorithm).toMatchObject({ name: 'AES-GCM', length: 256 });
    await expect(crypto.subtle.exportKey('raw', key)).rejects.toThrow();

    const loaded = await new BindingStore({ mode: 'wrapped', storage, wrapKeyStore: indexedDbWrapKeyStore(idb) }).load();
    expect(loaded).toMatchObject({ status: 'ok', session: { snapshot, mode: 'wrapped' } });
    if (loaded.status === 'ok') expect(loaded.session.binding).toEqual(binding());
  });

  it('wrapped: reuses the wrapping key across sessions', async () => {
    const storage = memoryStorage();
    const store = new BindingStore({ mode: 'wrapped', storage, wrapKeyStore: indexedDbWrapKeyStore(idb) });
    await store.save(binding(), snapshot);
    const first = storage.dump()['sealcomms.session']!;
    await store.save(new Uint8Array(32).fill(5), snapshot);
    storage.setItem('sealcomms.session', first);
    const loaded = await store.load();
    expect(loaded.status === 'ok' && loaded.session.binding).toEqual(binding());
  });

  it('wrapped: a missing wrapping key makes the record unusable (never treated as a key)', async () => {
    const storage = memoryStorage();
    const keys = indexedDbWrapKeyStore(idb);
    const store = new BindingStore({ mode: 'auto', storage, wrapKeyStore: keys });
    await store.save(binding(), snapshot);
    await keys.delete();
    expect(await store.load()).toEqual({ status: 'invalid', reason: 'wrapping key missing' });
  });

  it('wrapped: a tampered ciphertext or a key from another profile fails to unwrap', async () => {
    const storage = memoryStorage();
    const store = new BindingStore({ mode: 'wrapped', storage, wrapKeyStore: indexedDbWrapKeyStore(idb) });
    await store.save(binding(), snapshot);
    const rec = JSON.parse(storage.dump()['sealcomms.session']!);
    const ct = fromBase64(rec.binding.ct)!;
    ct[0]! ^= 1;
    rec.binding.ct = toBase64(ct);
    storage.setItem('sealcomms.session', JSON.stringify(rec));
    expect(await store.load()).toEqual({ status: 'invalid', reason: 'unwrap failed' });

    const other = new BindingStore({ mode: 'wrapped', storage, wrapKeyStore: indexedDbWrapKeyStore(new IDBFactory()) });
    await store.save(binding(), snapshot);
    expect((await other.load()).status).toBe('invalid');
  });

  it('wrapped: fails when wrapping is impossible instead of storing in plain', async () => {
    const storage = memoryStorage();
    await expect(new BindingStore({ mode: 'wrapped', storage, wrapKeyStore: null }).save(binding(), snapshot)).rejects.toThrow();
    await expect(new BindingStore({ mode: 'wrapped', storage, wrapKeyStore: indexedDbWrapKeyStore(idb), secureContext: false }).save(binding(), snapshot)).rejects.toThrow();
    expect(storage.dump()).toEqual({});
  });

  it('wrapped: refuses a plain record', async () => {
    const storage = memoryStorage();
    await new BindingStore({ mode: 'plain', storage }).save(binding(), snapshot);
    expect(await new BindingStore({ mode: 'wrapped', storage, wrapKeyStore: indexedDbWrapKeyStore(idb) }).load()).toEqual({ status: 'invalid', reason: 'plain record in wrapped mode' });
  });

  it('auto: wraps when IndexedDB, subtle and a secure context are available', async () => {
    const storage = memoryStorage();
    expect(await new BindingStore({ mode: 'auto', storage, wrapKeyStore: indexedDbWrapKeyStore(idb) }).save(binding(), snapshot)).toBe('wrapped');
  });

  it('auto: falls back to plain without IndexedDB, without subtle or outside a secure context', async () => {
    for (const opts of [{ wrapKeyStore: null }, { wrapKeyStore: indexedDbWrapKeyStore(idb), subtle: null }, { wrapKeyStore: indexedDbWrapKeyStore(idb), secureContext: false }]) {
      const storage = memoryStorage();
      const store = new BindingStore({ mode: 'auto', storage, ...opts });
      expect(await store.save(binding(), snapshot)).toBe('plain');
      expect(JSON.parse(storage.dump()['sealcomms.session']!).binding).toBe(toBase64(binding()));
      expect(await store.load()).toMatchObject({ status: 'ok', session: { mode: 'plain' } });
    }
  });

  it('auto: falls back to plain when the wrapping key store fails', async () => {
    const broken: WrapKeyStore = {
      get: () => Promise.reject(new Error('blocked')),
      put: () => Promise.reject(new Error('blocked')),
      delete: () => Promise.resolve()
    };
    const storage = memoryStorage();
    expect(await new BindingStore({ mode: 'auto', storage, wrapKeyStore: broken }).save(binding(), snapshot)).toBe('plain');
  });

  it('auto: detects a store that cannot keep CryptoKey objects', async () => {
    const forgetful: WrapKeyStore = { get: async () => null, put: async () => undefined, delete: async () => undefined };
    const storage = memoryStorage();
    expect(await new BindingStore({ mode: 'auto', storage, wrapKeyStore: forgetful }).save(binding(), snapshot)).toBe('plain');
  });

  it('plain: stores base64 beside the token and refuses wrapped records', async () => {
    const storage = memoryStorage();
    await new BindingStore({ mode: 'wrapped', storage, wrapKeyStore: indexedDbWrapKeyStore(idb) }).save(binding(), snapshot);
    expect(await new BindingStore({ mode: 'plain', storage }).load()).toEqual({ status: 'invalid', reason: 'wrapped record in plain mode' });
  });

  it('rejects unknown or inconsistent records', async () => {
    const cases = [
      'not json',
      '{"v":"sealcomms-v2","snapshot":{"state":"secure","key_id":"a"},"binding":"x"}',
      '{"v":"sealcomms-v1","snapshot":{"state":"other","key_id":""},"binding":null}',
      '{"v":"sealcomms-v1","snapshot":{"state":"plain","key_id":"x"},"binding":null}',
      '{"v":"sealcomms-v1","snapshot":{"state":"plain","key_id":""},"binding":"AAAA"}',
      '{"v":"sealcomms-v1","snapshot":{"state":"secure","key_id":"a"},"binding":null}',
      '{"v":"sealcomms-v1","snapshot":{"state":"secure","key_id":"a"},"binding":"AAAA"}'
    ];
    for (const raw of cases) {
      const store = new BindingStore({ mode: 'auto', storage: memoryStorage({ 'sealcomms.session': raw }), wrapKeyStore: null });
      expect((await store.load()).status).toBe('invalid');
    }
    expect(await new BindingStore({ storage: memoryStorage(), wrapKeyStore: null }).load()).toEqual({ status: 'none' });
  });

  it('clear removes the record and, when asked, the wrapping key', async () => {
    const storage = memoryStorage();
    const keys = indexedDbWrapKeyStore(idb);
    const store = new BindingStore({ mode: 'wrapped', storage, wrapKeyStore: keys });
    await store.save(binding(), snapshot);
    await store.clear();
    expect(storage.dump()).toEqual({});
    expect(await keys.get()).not.toBeNull();
    await store.clear({ deleteWrapKey: true });
    expect(await keys.get()).toBeNull();
  });

  it('two tabs creating the wrapping key concurrently end up with one key (atomic get-else-add)', async () => {
    const storageA = memoryStorage();
    const storageB = memoryStorage();
    const a = new BindingStore({ mode: 'wrapped', storage: storageA, wrapKeyStore: indexedDbWrapKeyStore(idb), lock: (_n, fn) => fn() });
    const b = new BindingStore({ mode: 'wrapped', storage: storageB, wrapKeyStore: indexedDbWrapKeyStore(idb), lock: (_n, fn) => fn() });
    await Promise.all([a.save(binding(), snapshot), b.save(new Uint8Array(32).fill(9), snapshot)]);
    const la = await a.load();
    const lb = await b.load();
    expect(la.status === 'ok' && la.session.binding).toEqual(binding());
    expect(lb.status === 'ok' && lb.session.binding).toEqual(new Uint8Array(32).fill(9));
  });

  it('getOrAdd keeps the first key', async () => {
    const keys = indexedDbWrapKeyStore(idb);
    const gen = () => crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']) as Promise<CryptoKey>;
    const k1 = await gen();
    const k2 = await gen();
    const [r1, r2] = await Promise.all([keys.getOrAdd!(k1), keys.getOrAdd!(k2)]);
    const iv = new Uint8Array(12);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, r1, new Uint8Array([1, 2, 3]));
    await expect(crypto.subtle.decrypt({ name: 'AES-GCM', iv }, r2, ct)).resolves.toBeDefined();
  });

  it('creates and deletes the wrapping key under the cross-tab lock', async () => {
    const names: string[] = [];
    const lock = <T>(name: string, fn: () => Promise<T>) => {
      names.push(name);
      return fn();
    };
    const storage = memoryStorage();
    const store = new BindingStore({ mode: 'wrapped', storage, wrapKeyStore: indexedDbWrapKeyStore(idb), lock });
    await store.save(binding(), snapshot);
    await store.clear({ deleteWrapKey: true });
    expect(names).toEqual(['sealcomms-binding-wrap', 'sealcomms-binding-wrap']);
  });

  it('does not delete a record or key that another tab has meanwhile replaced', async () => {
    const storage = memoryStorage();
    const keys = indexedDbWrapKeyStore(idb);
    const tabA = new BindingStore({ mode: 'wrapped', storage, wrapKeyStore: keys });
    const tabB = new BindingStore({ mode: 'wrapped', storage, wrapKeyStore: keys });
    await tabA.save(binding(), snapshot);
    await tabB.save(new Uint8Array(32).fill(4), snapshot); // a new login in tab B
    await tabA.clear({ deleteWrapKey: true }); // tab A ends its (old) session
    expect(await keys.get()).not.toBeNull();
    const loaded = await tabB.load();
    expect(loaded.status === 'ok' && loaded.session.binding).toEqual(new Uint8Array(32).fill(4));
  });

  it('rejects an invalid mode', () => {
    expect(() => new BindingStore({ mode: 'secret' as never, storage: memoryStorage() })).toThrow(TypeError);
  });
});

describe('client with wrapped storage', () => {
  beforeEach(() => useClock());
  afterEach(() => vi.useRealTimers());

  it('logs in, restores the session after a reload, and deletes the wrapping key when the session ends', async () => {
    const idb = new IDBFactory();
    const keys = indexedDbWrapKeyStore(idb);
    const h = harness({ bindingStorage: 'wrapped', wrapKeyStore: keys });
    await h.client.start();
    await h.login();
    const rec = JSON.parse(h.storage.dump()['sealcomms.session']!);
    expect(typeof rec.binding).toBe('object');
    expect(await keys.get()).not.toBeNull();

    const reload = harness({ bindingStorage: 'wrapped', wrapKeyStore: indexedDbWrapKeyStore(idb), storage: h.storage }, h.server);
    reload.token.value = h.token.value;
    await reload.client.start();
    expect(reload.client.hasSession).toBe(true);
    expect((await reload.client.fetch('/v1/notes', { headers: reload.auth() })).status).toBe(404);

    await reload.client.logout();
    expect(await keys.get()).toBeNull();
    expect(h.storage.dump()).toEqual({});
  });

  it('ends the session with session_ended when the wrapping key is gone', async () => {
    const idb = new IDBFactory();
    const keys = indexedDbWrapKeyStore(idb);
    const h = harness({ bindingStorage: 'auto', wrapKeyStore: keys });
    await h.client.start();
    await h.login();
    await keys.delete();
    const reload = harness({ bindingStorage: 'auto', wrapKeyStore: keys, storage: h.storage }, h.server);
    await reload.client.start();
    expect(reload.ended).toEqual(['session_ended']);
    expect(reload.client.hasSession).toBe(false);
  });

  it('ends the session when wrapped storage is required but impossible', async () => {
    const h = harness({ bindingStorage: 'wrapped', wrapKeyStore: null });
    await h.client.start();
    await expect(h.login()).rejects.toMatchObject({ code: 'unavailable' });
    expect(h.ended).toEqual(['session_ended']);
    expect(h.storage.dump()).toEqual({});
  });
});
