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

/** Holder of the non-extractable AES-GCM wrapping key. */
export interface WrapKeyStore {
  get(): Promise<CryptoKey | null>;
  put(key: CryptoKey): Promise<void>;
  delete(): Promise<void>;
  /**
   * Atomic "get, else add": stores `candidate` only when no key exists and returns the stored key
   * (the existing one when another tab won). Stores without it fall back to get/put.
   */
  getOrAdd?(candidate: CryptoKey): Promise<CryptoKey>;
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
export const WRAP_RECORD = 'binding-wrap';
const WRAP_AAD = utf8(`${VERSION}/binding-wrap`) as Uint8Array<ArrayBuffer>;
const bs = (u: Uint8Array): Uint8Array<ArrayBuffer> => u as Uint8Array<ArrayBuffer>;

function request<T>(r: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

/** Wrapping key kept in IndexedDB: database `sealcomms`, object store `keys`, record `binding-wrap`. */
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
      const result = await request(fn(tx.objectStore(WRAP_STORE)));
      await new Promise<void>((resolve, reject) => {
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error);
      });
      return result;
    } finally {
      db.close();
    }
  };
  return {
    async get() {
      const v = await run('readonly', (s) => s.get(WRAP_RECORD) as IDBRequest<unknown>);
      return v && typeof v === 'object' && (v as CryptoKey).type === 'secret' ? (v as CryptoKey) : null;
    },
    async put(key) {
      await run('readwrite', (s) => s.put(key, WRAP_RECORD));
    },
    async delete() {
      await run('readwrite', (s) => s.delete(WRAP_RECORD));
    },
    async getOrAdd(candidate) {
      for (let attempt = 0; attempt < 3; attempt++) {
        const db = await open();
        try {
          const result = await new Promise<CryptoKey | 'retry'>((resolve, reject) => {
            const tx = db.transaction(WRAP_STORE, 'readwrite');
            const store = tx.objectStore(WRAP_STORE);
            let chosen: CryptoKey | null = null;
            const get = store.get(WRAP_RECORD);
            get.onsuccess = () => {
              const v = get.result as CryptoKey | undefined;
              if (v && typeof v === 'object' && v.type === 'secret') chosen = v;
              else {
                const add = store.add(candidate, WRAP_RECORD);
                add.onsuccess = () => (chosen = candidate);
                add.onerror = (ev) => {
                  if (add.error?.name === 'ConstraintError') {
                    ev.preventDefault();
                    chosen = null;
                  }
                };
              }
            };
            tx.oncomplete = () => resolve(chosen ?? 'retry');
            tx.onabort = () => (tx.error?.name === 'ConstraintError' ? resolve('retry') : reject(tx.error));
            tx.onerror = () => undefined;
          });
          if (result !== 'retry') return result;
        } finally {
          db.close();
        }
      }
      const winner = await this.get();
      if (!winner) throw new Error('wrapping key could not be stored');
      return winner;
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
  }

  private wrappingPossible(): boolean {
    return this.secureContext && !!this.subtle && !!this.wrapKeys;
  }

  private async wrapKey(create: boolean): Promise<CryptoKey | null> {
    if (!this.wrappingPossible()) return null;
    const existing = await this.wrapKeys!.get();
    if (existing || !create) return existing;
    // Creation is serialized across tabs and atomic in the store, so two tabs never use different keys.
    return this.lock(WRAP_LOCK, async () => {
      const again = await this.wrapKeys!.get();
      if (again) return again;
      const key = (await this.subtle!.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])) as CryptoKey;
      if (this.wrapKeys!.getOrAdd) await this.wrapKeys!.getOrAdd(key);
      else await this.wrapKeys!.put(key);
      // Read back so a store that cannot persist CryptoKey objects is detected now, not on the next page load.
      return (await this.wrapKeys!.get()) ?? null;
    });
  }

  /** Stores binding and snapshot; returns the mode actually used. Throws when `wrapped` is required but impossible. */
  async save(binding: Uint8Array | null, snapshot: SessionSnapshot): Promise<'wrapped' | 'plain'> {
    let stored: unknown = null;
    let used: 'wrapped' | 'plain' = 'plain';
    if (binding) {
      let key: CryptoKey | null = null;
      if (this.mode !== 'plain') {
        try {
          key = await this.wrapKey(true);
        } catch (e) {
          if (this.mode === 'wrapped') throw e;
          key = null;
        }
        if (!key && this.mode === 'wrapped') throw new Error('wrapped binding storage is not available');
      }
      if (key) {
        const iv = this.random(12);
        const ct = new Uint8Array(await this.subtle!.encrypt({ name: 'AES-GCM', iv: bs(iv), additionalData: WRAP_AAD }, key, bs(binding)));
        stored = { v: VERSION, iv: toBase64(iv), ct: toBase64(ct) };
        used = 'wrapped';
      } else {
        stored = toBase64(binding);
      }
    }
    const record = { v: VERSION, snapshot: { state: snapshot.state, key_id: snapshot.key_id }, binding: stored };
    const text = JSON.stringify(record);
    await this.storage.setItem(this.storageKey, text);
    this.lastRecord = text;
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
      if (b['v'] !== VERSION || !iv || iv.length !== 12 || !ct) return { status: 'invalid', reason: 'bad wrapped record' };
      let key: CryptoKey | null = null;
      try {
        key = await this.wrapKey(false);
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

  /** Removes the record and, when asked, the wrapping key. Never throws. */
  /**
   * Removes the record and, when asked, the wrapping key, under the cross-tab lock. When another tab has
   * meanwhile stored a different session record, neither that record nor the key it uses is touched.
   * Never throws.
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
        if (current !== null && this.lastRecord !== undefined && current !== this.lastRecord) return;
        try {
          await this.storage.removeItem(this.storageKey);
        } catch {
          /* best effort */
        }
        if (options.deleteWrapKey && this.wrapKeys) {
          try {
            await this.wrapKeys.delete();
          } catch {
            /* best effort */
          }
        }
      });
    } catch {
      /* best effort */
    } finally {
      this.lastRecord = null;
    }
  }
}
