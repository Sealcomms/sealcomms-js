// Session binding storage (8.6, 8.6.1).
import { VERSION, fromBase64, isPlainObject, toBase64, utf8, wipe } from '../core/encoding.js';
import type { SessionSnapshot } from '../core/details.js';

export type BindingStorageMode = 'auto' | 'wrapped' | 'plain';

/** Key/value storage in the same scope and lifetime as the session token (Web Storage compatible). */
export interface KeyValueStorage {
  getItem(key: string): string | null | Promise<string | null>;
  setItem(key: string, value: string): void | Promise<void>;
  removeItem(key: string): void | Promise<void>;
}

/**
 * Holder of the non-extractable AES-GCM wrapping keys, one per login, keyed by a random key id (L8).
 * `add` is atomic: it fails when the id already exists.
 */
export interface WrapKeyStore {
  get(id: string): Promise<CryptoKey | null>;
  add(id: string, key: CryptoKey): Promise<void>;
  delete(id: string): Promise<void>;
  /** Every stored key id with its creation time (ms). */
  list(): Promise<Array<{ id: string; created: number }>>;
}

/** Runs `fn` under a named cross-tab lock. */
export type LockFn = <T>(name: string, fn: () => Promise<T>) => Promise<T>;

/** Web Locks API when available (coordinates tabs of one origin); otherwise runs `fn` directly. */
export const defaultLock: LockFn = (name, fn) => {
  const locks = (globalThis as { navigator?: { locks?: { request: (n: string, f: () => Promise<unknown>) => Promise<unknown> } } }).navigator?.locks;
  return locks ? (locks.request(name, fn) as Promise<Awaited<ReturnType<typeof fn>>>) : fn();
};

export const WRAP_LOCK = 'sealcomms-binding-wrap';

export function memoryStorage(initial: Record<string, string> = {}): KeyValueStorage & { dump(): Record<string, string> } {
  const map = new Map(Object.entries(initial));
  return {
    getItem: (k) => map.get(k) ?? null,
    setItem: (k, v) => void map.set(k, v),
    removeItem: (k) => void map.delete(k),
    dump: () => Object.fromEntries(map)
  };
}

export const WRAP_DB = 'sealcomms';
export const WRAP_STORE = 'keys';
/** Prefix of the IndexedDB record keys: `binding-wrap:<key id>`. */
export const WRAP_RECORD = 'binding-wrap';
const WRAP_AAD = utf8(`${VERSION}/binding-wrap`) as Uint8Array<ArrayBuffer>;
const bs = (u: Uint8Array): Uint8Array<ArrayBuffer> => u as Uint8Array<ArrayBuffer>;

function request<T>(r: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

/** Wrapping keys kept in IndexedDB: database `sealcomms`, object store `keys`, records `binding-wrap:<id>`. */
export function indexedDbWrapKeyStore(factory: IDBFactory | undefined = globalThis.indexedDB): WrapKeyStore {
  const open = async (): Promise<IDBDatabase> => {
    if (!factory) throw new Error('IndexedDB unavailable');
    const req = factory.open(WRAP_DB, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(WRAP_STORE)) req.result.createObjectStore(WRAP_STORE);
    };
    return request(req);
  };
  const run = async <T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> => {
    const db = await open();
    try {
      const tx = db.transaction(WRAP_STORE, mode);
      const done = new Promise<void>((resolve, reject) => {
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error);
      });
      const result = await request(fn(tx.objectStore(WRAP_STORE)));
      await done;
      return result;
    } finally {
      db.close();
    }
  };
  const recordKey = (id: string) => `${WRAP_RECORD}:${id}`;
  return {
    async get(id) {
      const v = (await run('readonly', (s) => s.get(recordKey(id)) as IDBRequest<unknown>)) as { key?: CryptoKey } | undefined;
      const key = v && typeof v === 'object' ? v.key : undefined;
      return key && typeof key === 'object' && key.type === 'secret' ? key : null;
    },
    async add(id, key) {
      await run('readwrite', (s) => s.add({ key, created: Date.now() }, recordKey(id)));
    },
    async delete(id) {
      await run('readwrite', (s) => s.delete(recordKey(id)));
    },
    async list() {
      const db = await open();
      try {
        return await new Promise<Array<{ id: string; created: number }>>((resolve, reject) => {
          const out: Array<{ id: string; created: number }> = [];
          const tx = db.transaction(WRAP_STORE, 'readonly');
          const cursor = tx.objectStore(WRAP_STORE).openCursor();
          cursor.onsuccess = () => {
            const c = cursor.result;
            if (!c) return;
            const k = String(c.key);
            if (k.startsWith(`${WRAP_RECORD}:`)) {
              const created = (c.value as { created?: unknown })?.created;
              out.push({ id: k.slice(WRAP_RECORD.length + 1), created: typeof created === 'number' ? created : 0 });
            }
            c.continue();
          };
          tx.oncomplete = () => resolve(out);
          tx.onerror = () => reject(tx.error);
        });
      } finally {
        db.close();
      }
    }
  };
}

export interface StoredSession {
  binding: Uint8Array | null;
  snapshot: SessionSnapshot;
  mode: 'wrapped' | 'plain';
}

export type LoadResult = { status: 'none' } | { status: 'ok'; session: StoredSession } | { status: 'invalid'; reason: string };

export interface BindingStoreOptions {
  mode?: BindingStorageMode;
  storage: KeyValueStorage;
  storageKey?: string;
  /** Defaults to IndexedDB when available. */
  wrapKeyStore?: WrapKeyStore | null;
  subtle?: SubtleCrypto | null;
  /** Defaults to globalThis.isSecureContext (true when undefined, e.g. Node). */
  secureContext?: boolean;
  random?: (n: number) => Uint8Array;
  /** Cross-tab lock; defaults to the Web Locks API when available. */
  lock?: LockFn;
  /**
   * Per-tab storage of the wrapping key ids this tab created (L8). Defaults to sessionStorage, or an
   * in-memory store when unavailable.
   */
  tabStorage?: KeyValueStorage;
  /** Orphaned wrapping keys older than this are deleted (ms). Default 30 days: keep it above the session lifetime. */
  wrapKeyMaxAgeMs?: number;
  /** Clock in milliseconds. Default Date.now. */
  now?: () => number;
}

export class BindingStore {
  readonly mode: BindingStorageMode;
  private readonly storage: KeyValueStorage;
  readonly storageKey: string;
  private readonly wrapKeys: WrapKeyStore | null;
  private readonly subtle: SubtleCrypto | null;
  private readonly secureContext: boolean;
  private readonly random: (n: number) => Uint8Array;
  private readonly lock: LockFn;
  private readonly tabStorage: KeyValueStorage;
  private readonly maxAge: number;
  private readonly nowMs: () => number;
  /** The record this instance last loaded or saved (undefined: none seen yet). */
  private lastRecord: string | null | undefined = undefined;

  constructor(o: BindingStoreOptions) {
    this.mode = o.mode ?? 'auto';
    if (!['auto', 'wrapped', 'plain'].includes(this.mode)) throw new TypeError(`invalid bindingStorage mode: ${String(this.mode)}`);
    this.storage = o.storage;
    this.storageKey = o.storageKey ?? 'sealcomms.session';
    this.subtle = o.subtle === undefined ? (globalThis.crypto?.subtle ?? null) : o.subtle;
    this.wrapKeys =
      o.wrapKeyStore === undefined ? (typeof globalThis.indexedDB !== 'undefined' ? indexedDbWrapKeyStore() : null) : o.wrapKeyStore;
    const ctx = (globalThis as { isSecureContext?: boolean }).isSecureContext;
    this.secureContext = o.secureContext ?? (ctx === undefined ? true : ctx);
    this.random = o.random ?? ((n) => globalThis.crypto.getRandomValues(new Uint8Array(n)));
    this.lock = o.lock ?? defaultLock;
    const ss = (globalThis as { sessionStorage?: KeyValueStorage }).sessionStorage;
    this.tabStorage = o.tabStorage ?? ss ?? memoryStorage();
    this.maxAge = o.wrapKeyMaxAgeMs ?? 30 * 24 * 3600 * 1000;
    this.nowMs = o.now ?? (() => Date.now());
  }

  private get tabKey(): string {
    return `${this.storageKey}.wrap-ids`;
  }

  private async ownIds(): Promise<string[]> {
    try {
      const v = JSON.parse((await this.tabStorage.getItem(this.tabKey)) ?? '[]') as unknown;
      return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
    } catch {
      return [];
    }
  }

  private async setOwnIds(ids: string[]): Promise<void> {
    try {
      if (ids.length === 0) await this.tabStorage.removeItem(this.tabKey);
      else await this.tabStorage.setItem(this.tabKey, JSON.stringify(ids));
    } catch {
      /* best effort */
    }
  }

  private async currentKid(): Promise<string | null> {
    try {
      const raw = await this.storage.getItem(this.storageKey);
      const rec = raw ? (JSON.parse(raw) as { binding?: { kid?: unknown } }) : null;
      return rec && typeof rec.binding === 'object' && rec.binding && typeof rec.binding.kid === 'string' ? rec.binding.kid : null;
    } catch {
      return null;
    }
  }

  /**
   * Must run under the lock. Deletes this tab's keys that the current record does not use (or all of
   * them with `dropOwn`), and keys of any tab older than the maximum age that the record does not use.
   */
  private async sweep(dropOwn: boolean): Promise<void> {
    if (!this.wrapKeys) return;
    const inUse = await this.currentKid();
    const own = await this.ownIds();
    const keep: string[] = [];
    for (const id of own) {
      if (id === inUse && !dropOwn) keep.push(id);
      else await this.wrapKeys.delete(id).catch(() => undefined);
    }
    await this.setOwnIds(keep);
    try {
      const all = await this.wrapKeys.list();
      const now = this.nowMs();
      for (const k of all) {
        if (k.id !== inUse && !keep.includes(k.id) && now - k.created > this.maxAge) await this.wrapKeys.delete(k.id).catch(() => undefined);
      }
    } catch {
      /* best effort */
    }
  }

  private wrappingPossible(): boolean {
    return this.secureContext && !!this.subtle && !!this.wrapKeys;
  }

  /** Creates a fresh wrapping key under a new per-login key id (atomic add, read back). */
  private async newWrapKey(): Promise<{ id: string; key: CryptoKey } | null> {
    if (!this.wrappingPossible()) return null;
    const key = (await this.subtle!.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])) as CryptoKey;
    for (let attempt = 0; attempt < 3; attempt++) {
      const id = Array.from(this.random(16), (b) => b.toString(16).padStart(2, '0')).join('');
      try {
        await this.wrapKeys!.add(id, key);
      } catch (e) {
        if ((e as { name?: string })?.name === 'ConstraintError') continue;
        throw e;
      }
      // Read back so a store that cannot persist CryptoKey objects is detected now.
      const stored = await this.wrapKeys!.get(id);
      if (!stored) return null;
      await this.setOwnIds([...(await this.ownIds()), id]);
      return { id, key: stored };
    }
    throw new Error('could not allocate a wrapping key id');
  }

  /** Stores binding and snapshot; returns the mode actually used. Throws when `wrapped` is required but impossible. */
  async save(binding: Uint8Array | null, snapshot: SessionSnapshot): Promise<'wrapped' | 'plain'> {
    let stored: unknown = null;
    let used: 'wrapped' | 'plain' = 'plain';
    const write = async () => {
      if (binding) {
        let wk: { id: string; key: CryptoKey } | null = null;
        if (this.mode !== 'plain') {
          try {
            wk = await this.newWrapKey();
          } catch (e) {
            if (this.mode === 'wrapped') throw e;
            wk = null;
          }
          if (!wk && this.mode === 'wrapped') throw new Error('wrapped binding storage is not available');
        }
        if (wk) {
          const iv = this.random(12);
          const ct = new Uint8Array(await this.subtle!.encrypt({ name: 'AES-GCM', iv: bs(iv), additionalData: WRAP_AAD }, wk.key, bs(binding)));
          stored = { v: VERSION, kid: wk.id, iv: toBase64(iv), ct: toBase64(ct) };
          used = 'wrapped';
        } else {
          stored = toBase64(binding);
        }
      }
      const record = { v: VERSION, snapshot: { state: snapshot.state, key_id: snapshot.key_id }, binding: stored };
      const text = JSON.stringify(record);
      await this.storage.setItem(this.storageKey, text);
      this.lastRecord = text;
      await this.sweep(false);
    };
    if (binding && this.mode !== 'plain' && this.wrappingPossible()) await this.lock(WRAP_LOCK, write);
    else await write();
    return used;
  }

  async load(): Promise<LoadResult> {
    let raw: string | null;
    try {
      raw = await this.storage.getItem(this.storageKey);
    } catch {
      return { status: 'invalid', reason: 'storage read failed' };
    }
    this.lastRecord = raw ?? null;
    if (raw === null || raw === undefined) return { status: 'none' };
    let rec: unknown;
    try {
      rec = JSON.parse(raw);
    } catch {
      return { status: 'invalid', reason: 'unparsable record' };
    }
    if (!isPlainObject(rec) || rec['v'] !== VERSION || !isPlainObject(rec['snapshot'])) return { status: 'invalid', reason: 'unknown format' };
    const snap = rec['snapshot'];
    const state = snap['state'];
    const kid = snap['key_id'];
    if ((state !== 'secure' && state !== 'plain') || typeof kid !== 'string') return { status: 'invalid', reason: 'bad snapshot' };
    if (state === 'plain' && kid !== '') return { status: 'invalid', reason: 'bad snapshot' };
    const snapshot: SessionSnapshot = { state, key_id: kid };
    const b = rec['binding'];
    if (state === 'plain') {
      return b === null ? { status: 'ok', session: { binding: null, snapshot, mode: 'plain' } } : { status: 'invalid', reason: 'binding in plain session' };
    }
    if (typeof b === 'string') {
      if (this.mode === 'wrapped') return { status: 'invalid', reason: 'plain record in wrapped mode' };
      const key = fromBase64(b);
      if (!key || key.length !== 32) return { status: 'invalid', reason: 'bad binding' };
      return { status: 'ok', session: { binding: key, snapshot, mode: 'plain' } };
    }
    if (isPlainObject(b)) {
      if (this.mode === 'plain') return { status: 'invalid', reason: 'wrapped record in plain mode' };
      const iv = fromBase64(b['iv']);
      const ct = fromBase64(b['ct']);
      const kid = b['kid'];
      if (b['v'] !== VERSION || typeof kid !== 'string' || !/^[0-9a-f]{32}$/.test(kid) || !iv || iv.length !== 12 || !ct) {
        return { status: 'invalid', reason: 'bad wrapped record' };
      }
      let key: CryptoKey | null = null;
      try {
        key = this.wrappingPossible() ? await this.wrapKeys!.get(kid) : null;
      } catch {
        key = null;
      }
      if (!key) return { status: 'invalid', reason: 'wrapping key missing' };
      try {
        const plain = new Uint8Array(await this.subtle!.decrypt({ name: 'AES-GCM', iv: bs(iv), additionalData: WRAP_AAD }, key, bs(ct)));
        if (plain.length !== 32) {
          wipe(plain);
          return { status: 'invalid', reason: 'bad binding length' };
        }
        return { status: 'ok', session: { binding: plain, snapshot, mode: 'wrapped' } };
      } catch {
        return { status: 'invalid', reason: 'unwrap failed' };
      }
    }
    return { status: 'invalid', reason: 'missing binding' };
  }

  /**
   * Removes the record under the cross-tab lock and, when asked, the wrapping keys this tab created
   * (another tab's key is left to the age-based orphan sweep). When another tab has meanwhile stored a
   * different session record, that record and the key it uses are not touched. Never throws.
   */
  async clear(options: { deleteWrapKey?: boolean } = {}): Promise<void> {
    try {
      await this.lock(WRAP_LOCK, async () => {
        let current: string | null = null;
        try {
          current = await this.storage.getItem(this.storageKey);
        } catch {
          current = null;
        }
        const replaced = current !== null && this.lastRecord !== undefined && current !== this.lastRecord;
        if (!replaced) {
          try {
            await this.storage.removeItem(this.storageKey);
          } catch {
            /* best effort */
          }
        }
        if (options.deleteWrapKey) await this.sweep(!replaced);
      });
    } catch {
      /* best effort */
    } finally {
      this.lastRecord = null;
    }
  }
}
