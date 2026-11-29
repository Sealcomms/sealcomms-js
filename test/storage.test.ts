import { IDBFactory } from 'fake-indexeddb';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { BindingStore, indexedDbWrapKeyStore, memoryStorage, WRAP_DB, WRAP_RECORD, WRAP_STORE, type WrapKeyStore } from '../src/index.js';
import { fromBase64, toBase64 } from '../src/core/index.js';
import { harness, useClock } from './helpers/setup.js';

const snapshot = { state: 'secure' as const, key_id: '7701d26e3d766896' };
const binding = () => new Uint8Array(32).map((_, i) => i + 1);

function readRaw(factory: IDBFactory, key: string): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const req = factory.open(WRAP_DB, 1);
    req.onsuccess = () => {
      const tx = req.result.transaction(WRAP_STORE, 'readonly');
      const get = tx.objectStore(WRAP_STORE).get(key);
      get.onsuccess = () => {
        req.result.close();
        resolve(get.result);
      };
      get.onerror = () => reject(get.error);
    };
    req.onerror = () => reject(req.error);
  });
}

const kidOf = (storage: ReturnType<typeof memoryStorage>): string => JSON.parse(storage.dump()['sealcomms.session']!).binding.kid;

describe('binding storage modes (8.6.1)', () => {
  let idb: IDBFactory;
  beforeEach(() => {
    idb = new IDBFactory();
  });

  const store = (storage: ReturnType<typeof memoryStorage>, extra: Partial<ConstructorParameters<typeof BindingStore>[0]> = {}) =>
    new BindingStore({ mode: 'wrapped', storage, wrapKeyStore: indexedDbWrapKeyStore(idb), tabStorage: memoryStorage(), ...extra });

  it('wrapped: stores {v, kid, iv, ct} and a non-extractable AES-GCM key under a per-login id', async () => {
    const storage = memoryStorage();
    const tab = memoryStorage();
    const s = store(storage, { tabStorage: tab });
    expect(await s.save(binding(), snapshot)).toBe('wrapped');
    const rec = JSON.parse(storage.dump()['sealcomms.session']!);
    expect(Object.keys(rec)).toEqual(['v', 'snapshot', 'binding']);
    expect(Object.keys(rec.binding)).toEqual(['v', 'kid', 'iv', 'ct']);
    expect(rec.binding.kid).toMatch(/^[0-9a-f]{32}$/);
    expect(fromBase64(rec.binding.iv)!.length).toBe(12);
    expect(fromBase64(rec.binding.ct)!.length).toBe(48);
    expect(storage.dump()['sealcomms.session']).not.toContain(toBase64(binding()));
    expect(JSON.parse(tab.dump()['sealcomms.session.wrap-ids']!)).toEqual([rec.binding.kid]);
    const raw = (await readRaw(idb, `${WRAP_RECORD}:${rec.binding.kid}`)) as { key: CryptoKey; created: number };
    expect(raw.key.type).toBe('secret');
    expect(raw.key.extractable).toBe(false);
    expect(raw.key.algorithm).toMatchObject({ name: 'AES-GCM', length: 256 });
    await expect(crypto.subtle.exportKey('raw', raw.key)).rejects.toThrow();
    const loaded = await store(storage).load();
    expect(loaded).toMatchObject({ status: 'ok', session: { snapshot, mode: 'wrapped' } });
    if (loaded.status === 'ok') expect(loaded.session.binding).toEqual(binding());
  });

  it('wrapped: every login gets a new key id and the previous one of this tab is deleted', async () => {
    const storage = memoryStorage();
    const keys = indexedDbWrapKeyStore(idb);
    const s = store(storage, { wrapKeyStore: keys });
    await s.save(binding(), snapshot);
    const first = kidOf(storage);
    await s.save(new Uint8Array(32).fill(5), snapshot);
    const second = kidOf(storage);
    expect(second).not.toBe(first);
    expect(await keys.get(first)).toBeNull();
    expect((await keys.list()).map((k) => k.id)).toEqual([second]);
  });

  it('wrapped: a missing wrapping key makes the record unusable (never treated as a key)', async () => {
    const storage = memoryStorage();
    const keys = indexedDbWrapKeyStore(idb);
    const s = store(storage, { mode: 'auto', wrapKeyStore: keys });
    await s.save(binding(), snapshot);
    await keys.delete(kidOf(storage));
    expect(await s.load()).toEqual({ status: 'invalid', reason: 'wrapping key missing' });
  });

  it('wrapped: a tampered ciphertext, an unknown kid or another profile fails to unwrap', async () => {
    const storage = memoryStorage();
    const s = store(storage);
    await s.save(binding(), snapshot);
    const rec = JSON.parse(storage.dump()['sealcomms.session']!);
    const ct = fromBase64(rec.binding.ct)!;
    ct[0]! ^= 1;
    storage.setItem('sealcomms.session', JSON.stringify({ ...rec, binding: { ...rec.binding, ct: toBase64(ct) } }));
    expect(await s.load()).toEqual({ status: 'invalid', reason: 'unwrap failed' });
    storage.setItem('sealcomms.session', JSON.stringify({ ...rec, binding: { ...rec.binding, kid: 'f'.repeat(32) } }));
    expect(await s.load()).toEqual({ status: 'invalid', reason: 'wrapping key missing' });
    const { kid: _k, ...noKid } = rec.binding;
    storage.setItem('sealcomms.session', JSON.stringify({ ...rec, binding: noKid }));
    expect(await s.load()).toEqual({ status: 'invalid', reason: 'bad wrapped record' });
    await s.save(binding(), snapshot);
    const other = new BindingStore({ mode: 'wrapped', storage, wrapKeyStore: indexedDbWrapKeyStore(new IDBFactory()) });
    expect((await other.load()).status).toBe('invalid');
  });

  it('wrapped: fails when wrapping is impossible instead of storing in plain', async () => {
    const storage = memoryStorage();
    await expect(new BindingStore({ mode: 'wrapped', storage, wrapKeyStore: null }).save(binding(), snapshot)).rejects.toThrow();
    await expect(store(storage, { secureContext: false }).save(binding(), snapshot)).rejects.toThrow();
    expect(storage.dump()).toEqual({});
  });

  it('wrapped: refuses a plain record', async () => {
    const storage = memoryStorage();
    await new BindingStore({ mode: 'plain', storage }).save(binding(), snapshot);
    expect(await store(storage).load()).toEqual({ status: 'invalid', reason: 'plain record in wrapped mode' });
  });

  it('auto: wraps when IndexedDB, subtle and a secure context are available', async () => {
    expect(await store(memoryStorage(), { mode: 'auto' }).save(binding(), snapshot)).toBe('wrapped');
  });

  it('auto: falls back to plain without IndexedDB, without subtle or outside a secure context', async () => {
    for (const opts of [{ wrapKeyStore: null }, { subtle: null }, { secureContext: false }]) {
      const storage = memoryStorage();
      const s = store(storage, { mode: 'auto', ...opts });
      expect(await s.save(binding(), snapshot)).toBe('plain');
      expect(JSON.parse(storage.dump()['sealcomms.session']!).binding).toBe(toBase64(binding()));
      expect(await s.load()).toMatchObject({ status: 'ok', session: { mode: 'plain' } });
    }
  });

  it('auto: falls back to plain when the wrapping key store fails or cannot keep CryptoKey objects', async () => {
    const broken: WrapKeyStore = {
      get: () => Promise.reject(new Error('blocked')),
      add: () => Promise.reject(new Error('blocked')),
      delete: () => Promise.resolve(),
      list: () => Promise.resolve([])
    };
    const forgetful: WrapKeyStore = { get: async () => null, add: async () => undefined, delete: async () => undefined, list: async () => [] };
    for (const wrapKeyStore of [broken, forgetful]) {
      expect(await new BindingStore({ mode: 'auto', storage: memoryStorage(), wrapKeyStore }).save(binding(), snapshot)).toBe('plain');
    }
  });

  it('plain: stores base64 beside the token and refuses wrapped records', async () => {
    const storage = memoryStorage();
    await store(storage).save(binding(), snapshot);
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
      const s = new BindingStore({ mode: 'auto', storage: memoryStorage({ 'sealcomms.session': raw }), wrapKeyStore: null });
      expect((await s.load()).status).toBe('invalid');
    }
    expect(await new BindingStore({ storage: memoryStorage(), wrapKeyStore: null }).load()).toEqual({ status: 'none' });
  });

  it("clear removes the record and, when asked, this tab's key", async () => {
    const storage = memoryStorage();
    const keys = indexedDbWrapKeyStore(idb);
    const s = store(storage, { wrapKeyStore: keys });
    await s.save(binding(), snapshot);
    const kid = kidOf(storage);
    await s.clear();
    expect(storage.dump()).toEqual({});
    expect(await keys.get(kid)).not.toBeNull();
    await s.save(binding(), snapshot);
    await s.clear({ deleteWrapKey: true });
    expect(await keys.list()).toEqual([]);
  });

  it("one tab's logout deletes only its own key id", async () => {
    const keys = indexedDbWrapKeyStore(idb);
    const storageA = memoryStorage();
    const storageB = memoryStorage();
    const tabA = store(storageA, { wrapKeyStore: keys });
    const tabB = store(storageB, { wrapKeyStore: keys });
    await Promise.all([tabA.save(binding(), snapshot), tabB.save(new Uint8Array(32).fill(9), snapshot)]);
    const kidA = kidOf(storageA);
    const kidB = kidOf(storageB);
    expect(kidA).not.toBe(kidB);
    await tabA.clear({ deleteWrapKey: true });
    expect(await keys.get(kidA)).toBeNull();
    expect(await keys.get(kidB)).not.toBeNull();
    const lb = await tabB.load();
    expect(lb.status === 'ok' && lb.session.binding).toEqual(new Uint8Array(32).fill(9));
  });

  it('a tab ending a session does not touch a record that another tab replaced, nor its key', async () => {
    const storage = memoryStorage();
    const keys = indexedDbWrapKeyStore(idb);
    const tabA = store(storage, { wrapKeyStore: keys });
    const tabB = store(storage, { wrapKeyStore: keys });
    await tabA.save(binding(), snapshot);
    const kidA = kidOf(storage);
    await tabB.save(new Uint8Array(32).fill(4), snapshot); // a new login in tab B
    await tabA.clear({ deleteWrapKey: true });
    expect(await keys.get(kidA)).toBeNull();
    const loaded = await tabB.load();
    expect(loaded.status === 'ok' && loaded.session.binding).toEqual(new Uint8Array(32).fill(4));
  });

  it('sweeps orphaned key ids older than the maximum age under the lock', async () => {
    const keys = indexedDbWrapKeyStore(idb);
    const names: string[] = [];
    const lock = <T>(name: string, fn: () => Promise<T>) => {
      names.push(name);
      return fn();
    };
    // An orphan left by a tab that was closed without logging out.
    const gone = store(memoryStorage(), { wrapKeyStore: keys });
    await gone.save(binding(), snapshot);
    const orphan = (await keys.list())[0]!.id;
    let now = Date.now();
    const storage = memoryStorage();
    const s = store(storage, { wrapKeyStore: keys, lock, now: () => now, wrapKeyMaxAgeMs: 1000 });
    await s.save(binding(), snapshot);
    expect(await keys.get(orphan)).not.toBeNull();
    now += 5000;
    await s.save(binding(), snapshot);
    expect(await keys.get(orphan)).toBeNull();
    expect((await keys.list()).map((k) => k.id)).toEqual([kidOf(storage)]);
    expect(new Set(names)).toEqual(new Set(['sealcomms-binding-wrap']));
  });

  it('rejects an invalid mode', () => {
    expect(() => new BindingStore({ mode: 'secret' as never, storage: memoryStorage() })).toThrow(TypeError);
  });
});

describe('client with wrapped storage', () => {
  beforeEach(() => useClock());
  afterEach(() => vi.useRealTimers());

  it('logs in, restores the session after a reload in the same tab, and deletes its key when the session ends', async () => {
    const idb = new IDBFactory();
    const keys = indexedDbWrapKeyStore(idb);
    const tab = memoryStorage();
    const h = harness({ bindingStorage: 'wrapped', wrapKeyStore: keys, tabStorage: tab });
    await h.client.start();
    await h.login();
    expect(typeof JSON.parse(h.storage.dump()['sealcomms.session']!).binding).toBe('object');
    expect((await keys.list()).length).toBe(1);

    const reload = harness({ bindingStorage: 'wrapped', wrapKeyStore: indexedDbWrapKeyStore(idb), storage: h.storage, tabStorage: tab }, h.server);
    reload.token.value = h.token.value;
    await reload.client.start();
    expect(reload.client.hasSession).toBe(true);
    expect((await reload.client.fetch('/v1/notes', { headers: reload.auth() })).status).toBe(404);

    await reload.client.logout();
    expect(await keys.list()).toEqual([]);
    expect(h.storage.dump()).toEqual({});
  });

  it('ends the session with session_ended when the wrapping key is gone', async () => {
    const idb = new IDBFactory();
    const keys = indexedDbWrapKeyStore(idb);
    const h = harness({ bindingStorage: 'auto', wrapKeyStore: keys });
    await h.client.start();
    await h.login();
    await keys.delete(kidOf(h.storage));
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
