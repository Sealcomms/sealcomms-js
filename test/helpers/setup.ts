import { vi } from 'vitest';
import { SealcommsClient, memoryStorage, type SealcommsClientOptions, type MessageKey } from '../../src/index.js';
import { FakeServer, PINNED, AUDIENCE } from './fake-server.js';

export const START = Date.UTC(2026, 10, 29, 12, 34, 56);

export function useClock(): void {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] });
  vi.setSystemTime(START);
}

export interface Harness {
  server: FakeServer;
  client: SealcommsClient;
  notices: MessageKey[];
  ended: string[];
  storage: ReturnType<typeof memoryStorage>;
  token: { value: string | null };
  auth: () => Record<string, string>;
  login: () => Promise<Response>;
}

export function harness(overrides: Partial<SealcommsClientOptions> = {}, server = new FakeServer(() => Date.now())): Harness {
  const notices: MessageKey[] = [];
  const ended: string[] = [];
  const storage = (overrides.storage as ReturnType<typeof memoryStorage>) ?? memoryStorage();
  const token = { value: null as string | null };
  const client = new SealcommsClient({
    apiBase: server.base,
    audience: AUDIENCE,
    pinnedSigningKeys: PINNED,
    handshakeRoutes: ['/v1/auth/login'],
    excludedRoutes: ['/public/*'],
    fetch: server.fetch,
    storage,
    bindingStorage: 'plain',
    wrapKeyStore: null,
    notify: (k) => notices.push(k),
    onSessionEnd: ({ reason }) => {
      ended.push(reason);
      token.value = null;
    },
    logger: { warn: () => undefined },
    sessionHeaders: (): Record<string, string> => (token.value ? { authorization: `Bearer ${token.value}` } : {}),
    ...overrides
  });
  const auth = (): Record<string, string> => (token.value ? { authorization: `Bearer ${token.value}` } : {});
  const login = async () => {
    const res = await client.fetch('/v1/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'user@example.test', password: ' secret ' })
    });
    if (res.ok) token.value = ((await res.clone().json()) as { token: string }).token;
    return res;
  };
  return { server, client, notices, ended, storage, token, auth, login };
}

/** Lets pending promise chains (fire-and-forget reports) settle. */
export async function settle(times = 20): Promise<void> {
  for (let i = 0; i < times; i++) await Promise.resolve();
  await new Promise<void>((r) => {
    const t = (globalThis as { setImmediate?: (f: () => void) => void }).setImmediate;
    if (t) t(r);
    else r();
  });
}
