# @santosalan/sealcomms

JavaScript/TypeScript implementation of **Sealcomms** (`sealcomms-v1`): end-to-end encrypted transport between a browser, an optional BFF and an API, built on libsodium-compatible primitives (X25519, XSalsa20-Poly1305, Ed25519, BLAKE2b) through `tweetnacl` and `@noble/hashes`.

The protocol is specified in [`@santosalan/sealcomms-spec`](../sealcomms-spec) (`SPEC.md`). This package follows it (draft 1.4.2) and is tested against every vector file of the spec. Points where the spec was ambiguous are listed in [SPEC-FEEDBACK.md](SPEC-FEEDBACK.md).

| Import | What it is |
| --- | --- |
| `@santosalan/sealcomms` (also `/client`) | Framework-agnostic browser client: details verification with pinned keys, state machine, clock, handshake and login, sealed `fetch`, uploads, segmented downloads, binding storage, incidents, message keys. |
| `@santosalan/sealcomms/core` | Isomorphic constructions (section 6), block format (section 9), details and handshake decisions. Also used by JavaScript servers and tests. |
| `@santosalan/sealcomms/bff` | Node/edge helpers for any BFF over standard `Request` / `Headers` / `Response`. |
| `@santosalan/sealcomms/service-worker` (also `/sw`) | Download service worker logic (9.6). A ready-made script is shipped as `@santosalan/sealcomms/sealcomms-download-sw.js`. |

ESM and CommonJS builds are included. The only runtime dependencies are `tweetnacl` and `@noble/hashes`. `@noble/hashes` v2 is ESM-only, so the CommonJS build needs Node ≥ 20.19 or 22.12 (`require(esm)`).

## Install

```bash
npm install @santosalan/sealcomms
# or straight from git: the `prepare` script builds dist/ on install
npm install github:Sealcomms/sealcomms-js
```

## Browser usage

```ts
import { createSealcommsClient, createSecureFetch, registerDownloadWorker, isSealcommsError } from '@santosalan/sealcomms';

const sealcomms = createSealcommsClient({
  apiBase: 'https://app.example.com/api',
  pinnedSigningKeys: import.meta.env.VITE_SEALCOMMS_PINNED_KEYS, // inlined at build time: "base64A,base64B"
  handshakeRoutes: ['/v1/auth/login', '/v1/auth/password/reset'],
  loginRoutes: ['/v1/auth/login'],
  excludedRoutes: ['/v1/public/**'], // sent in plain only if the server also publishes it
  sessionHeaders: () => ({ authorization: `Bearer ${auth.token}` }),
  notify: (key, text) => toast.show(text),
  translate: (key) => i18n.t(key),
  onSessionEnd: ({ reason }) => {
    auth.clear();
    router.push('/login');
  }
});

await sealcomms.start();                 // loads the stored session and verifies the details answer
await registerDownloadWorker(sealcomms); // optional: streaming downloads to disk

const secureFetch = createSecureFetch(sealcomms);

// Login: a handshake route. The handshake, binding derivation and sealing happen inside.
const res = await secureFetch('/v1/auth/login', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ email, password })
});

// Any protected route: same contract as fetch. Statuses and JSON bodies are the host's own.
const notes = await secureFetch('/v1/notes', { headers: { authorization: `Bearer ${auth.token}` }, query: { page: 2 } });

// Uploads: FormData with files becomes the multipart carrier, binary bodies the raw sealed body.
const form = new FormData();
form.append('attachments[]', file);
await secureFetch('/v1/notes/7/attachments', { method: 'POST', body: form, headers });

// Downloads: segmented, through the service worker when registered, in memory otherwise.
const result = await sealcomms.download('/v1/notes/7/attachments/3', { headers });
if (result.ok && result.blob) saveAs(result.blob, result.name ?? 'download');

try {
  await secureFetch('/v1/notes', { headers });
} catch (e) {
  if (isSealcommsError(e)) console.log(e.code, e.messageKey); // already notified through `notify`
}
```

`createSecureFetch` returns a function with the `fetch` signature, so it plugs into any HTTP library that accepts a custom fetch (ofetch/`$fetch`, ky, axios fetch adapters, openapi-fetch, ...). By default, mechanism failures (`window_expired` after the retry, `missing_key`, `replayed`, refused local requests, untrusted responses) reject with a `SealcommsError` carrying `code`, `messageKey` and, for server codes, `status`. With `createSecureFetch(client, { errors: 'response' })` they resolve instead to a clear `Response` with an `x-sealcomms-error` header.

Relative URLs are joined to `apiBase`. Absolute URLs on other origins, excluded routes and the mechanism endpoints are passed through untouched.

### Service worker for downloads

Serve `node_modules/@santosalan/sealcomms/dist/sealcomms-download-sw.js` at `/sealcomms-download-sw.js` (the default `scriptUrl`). The worker controls `/__sealcomms-download/` only. It needs a secure context, and it is unregistered whenever the session ends. To build your own worker, call `installDownloadWorker(self)` from `@santosalan/sealcomms/service-worker`.

### Non-browser clients (8.10)

Pass `audience` (the public `host[:port]` of the endpoint), an absolute `apiBase`, pinned keys embedded at build time, a `fetch`, and a `storage` adapter backed by the platform keychain. Use `bindingStorage: 'plain'`, or a `wrapKeyStore` plus `subtle` if you have a keystore that holds non-extractable `CryptoKey`s. Never enable `dev` in release builds.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `apiBase` | — (required) | Base URL the browser calls (API or BFF). Relative values resolve against `location.origin`. |
| `pinnedSigningKeys` | none | Comma-separated string or array of base64 Ed25519 public keys (32 bytes). Invalid entries are ignored. Any pinned key is trusted. **A build-time constant** (2.4): inline it into the bundle, never read it from run-time configuration. |
| `publishedExclusions` | none | Build-time copy of the server's `published_exclusions`. **Server-side clients (Node/SSR) send nothing in plain without it** (N7). In browsers it is an extra condition when given. |
| `serverSide` | auto | Treat the client as server-side; the default is true when there is no `window`/`document`. |
| `forwardedFor` | none | Server-side clients acting for a user (SSR): the `x-forwarded-for` value sent on every request (F4). Build it with `forwardedFor(request, trust)` from `/bff`: the user's address appended to a trusted chain, or the socket peer alone. The SSR server must be in the API's trusted proxies. |
| `tabStorage` | `sessionStorage` | Per-tab list of the wrapping key ids this tab created (L8). |
| `runtimePinnedSigningKeys`, `allowRuntimePins` | none, `false` | Run-time pins, used only with `allowRuntimePins: true` (a warning is logged). This voids the BFF-compromise guarantee of 2.4. |
| `bindingStorage` | `'auto'` | `'auto'`, `'wrapped'` or `'plain'` (see the security notes). |
| `dev` | `false` | Without pinned keys, accept unsigned answers and handshakes with a warning. Without pins and without `dev`, the client stays `UNAVAILABLE`. |
| `endpoints` | `/sealcomms/details`, `/sealcomms/handshake`, `/sealcomms/client-incidents`, `/sealcomms/incidents` | Endpoint paths relative to `apiBase` (`details`, `handshake`, `clientIncidents`, `incidents`). |
| `handshakeRoutes` | `[]` | Path patterns (4.6) of routes that consume a handshake. |
| `loginRoutes` | `handshakeRoutes` | Handshake routes whose 2xx answer creates a session (the binding is stored). |
| `excludedRoutes` | `[]` | Path patterns of routes outside the mechanism. A route goes out in plain only if it also matches the server's signed `excluded_routes`; otherwise it is refused locally (`exclusion_not_published`). |
| `audience` | `location.host` | `host[:port]` the server signs for (required outside browsers). |
| `fetch` | `globalThis.fetch` | Underlying fetch. |
| `storage` | `localStorage` | Web Storage-like adapter (`getItem` / `setItem` / `removeItem`, sync or async) in the same scope as the session token. |
| `storageKey` | `'sealcomms.session'` | Key of the session record. |
| `wrapKeyStore` | IndexedDB (`sealcomms` / `keys` / `binding-wrap`) | Holder of the AES-GCM wrapping key; `null` disables wrapping. |
| `subtle`, `secureContext` | `crypto.subtle`, `isSecureContext` | Overrides for tests and non-browser runtimes. |
| `credentials` | fetch default | Credentials mode for details, handshake and report calls. |
| `sessionHeaders` | none | Headers that authenticate the mechanism's own session requests (incident reports). |
| `notify(key, text)` | none | Notice hook, called at most once every 3 s. |
| `translate(key)` | none | i18n hook; return `null` to fall back to `messages`, then to English. |
| `messages` | English set | Per-key text overrides. |
| `onSessionEnd({ reason })` | none | `session_ended`, `state_changed` or `logout`. Clear the token and go to the login here. |
| `onStateChange(state, decision)` | none | `UNKNOWN` → `SECURE` / `PLAIN` / `UNAVAILABLE`. |
| `logger` | `console` | `warn` is used for dev mode and unusable records. Nothing secret is ever logged. |
| `autoRefresh` | `true` | Timers: refresh after 300 s, retry after 3 s while unavailable. |
| `now` | `Date.now` | Clock in milliseconds. |
| `largeDownloadBytes` | 500 MB | Size from which an in-memory download first shows `sealcomms.download_unsupported`. |

Route lists use the pattern language of 4.6. Every pattern starts with `/` (client lists are path patterns only).
- `*` matches one segment, and `**` (at most one per pattern) matches zero or more.
- Control characters are invalid, and patterns and paths are limited to 2048 bytes and 64 segments.
- Matching is linear: no backtracking.
- Patterns are matched against the request path **relative to the URL path of `apiBase`** (4.7). `excludedRoutes`, `handshakeRoutes`, `loginRoutes`, `publishedExclusions` and the verified published exclusions all follow this rule.
  - With `apiBase: 'https://app.example.com/api'`, write `/public/**` for `/api/public/...`, not `/api/public/**`.
  - The base is stripped on a segment boundary. A path outside `apiBase` never matches, so it is never sent in plain and never treated as a handshake route.
  - Invalid patterns throw at construction.
- A path over the limits is refused locally (`route_too_long`) before any exclusion matching, so it is never sent in plain.
- A query whose names break the grammar of 7.3 (`.`, spaces, unbalanced brackets) is refused locally (`invalid_query`).

Bodies (8.5, R1):
- JSON bodies (`application/json`, `*/*+json`) and plain objects go into the envelope `data`. A declared JSON string must parse as strict JSON, or the request is refused locally (`invalid_body`).
- Form-encoded bodies (`application/x-www-form-urlencoded` strings and `URLSearchParams`) are parsed with the bracket grammar into `data`. A field name outside the grammar is refused (`invalid_body`).
- A string without a content type is `data` only if it is strict JSON; otherwise it is refused (`invalid_body`).
- Only explicit other types (`text/plain`, `text/csv`, `application/octet-stream`, …) and `Blob`/`ArrayBuffer` values are raw sealed bodies with their `type`.
- `FormData` with files is multipart; without files its fields become `data`.
- Form field names whose bracket segments include `__proto__`, `constructor` or `prototype` are refused locally (`forbidden_field`, with the `sealcomms.generic` notice). Nested form objects have a null prototype.

Responses: the application sees the envelope status and **only the sealed headers** (the server's `response_headers` allowlist), never wire headers. HEAD on protected routes is refused locally (`unsupported_method`).

Message keys: `sealcomms.unavailable`, `sealcomms.clock`, `sealcomms.session_ended`, `sealcomms.state_changed`, `sealcomms.throttled`, `sealcomms.file`, `sealcomms.download_unsupported`, `sealcomms.generic`, `sealcomms.close`. `messageKeyFor(code)` maps error codes to them.

### Client API summary

- `createSealcommsClient(options)` / `new SealcommsClient(options)`
- `client.start()`, `client.refreshDetails()`, `client.destroy()`
- `client.state`, `client.decision`, `client.params`, `client.hasSession`, `client.snapshot`, `client.clientNow()`, `client.clockOffset`
- `client.fetch(input, init)`, `createSecureFetch(client, { errors })`
- `client.download(input, init, { serviceWorker })` → `{ ok: true, via, name, type, size, etag, blob? }` or `{ ok: false, response }`
- `client.logout()`, `client.endSession(reason)`, `client.translate(key)`, `client.reportIncident(code, path)`
- `registerDownloadWorker(client, { scriptUrl, scope })`, `DownloadWorkerController`, `attachDownloadController`
- `BindingStore`, `indexedDbWrapKeyStore()`, `memoryStorage()`
- `SealcommsError`, `isSealcommsError`, `messageKeyFor`, `DEFAULT_MESSAGES`, `MESSAGE_KEYS`
- `decideDetails`, `verifyHandshake`, `isStateChange` (pure decisions of 8.2, 8.4 and 8.6)

## BFF usage

The helpers work on standard `Request` / `Headers` / `Response`, so they fit Nitro/h3 (`toWebRequest(event)`), Hono, Next.js route handlers, Remix, Bun, Deno, or Express through a small adapter.

```ts
import { bffConfigFromEnv, createBffSigner, forwardRequest, proxyMechanismEndpoint } from '@santosalan/sealcomms/bff';

const signer = createBffSigner(bffConfigFromEnv()); // SEALCOMMS_BFF_CLIENT_ID, SEALCOMMS_BFF_SECRET
if (!signer.configured) console.error(`sealcomms: ${signer.problem}`); // sealed requests will get 503 misconfigured

const API = 'http://api.internal';

export async function handle(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const apiPath = url.pathname.replace(/^\/bff\//, '/api/');

  // Details and handshake: no-store, forwarded public host (the API signs that audience).
  if (url.pathname === '/bff/sealcomms/details' || url.pathname === '/bff/sealcomms/handshake') {
    return proxyMechanismEndpoint(request, { apiUrl: API + apiPath });
  }

  // Everything else: strip browser route headers, sign when a sealed payload is present,
  // keep the query string, forward bodies and answers byte for byte.
  return forwardRequest(request, {
    signer,
    target: (browserUrl, method) => ({ url: API + apiPath, method }),
    transformHeaders: (headers, req) => {
      // e.g. turn a session cookie into a bearer token
    }
  });
}
```

A minimal Express adapter (Node ≥ 18):

```ts
import express from 'express';
import { Readable } from 'node:stream';

const app = express(); // no body parser in front of the BFF routes: bodies must stay byte for byte
app.all('/bff/*', async (req, res) => {
  const request = new Request(`https://${req.headers.host}${req.originalUrl}`, {
    method: req.method,
    headers: req.headers as Record<string, string>,
    body: ['GET', 'HEAD'].includes(req.method) ? undefined : (Readable.toWeb(req) as ReadableStream),
    duplex: 'half'
  } as RequestInit);
  const answer = await handle(request);
  res.status(answer.status);
  answer.headers.forEach((v, k) => res.setHeader(k, v));
  if (answer.body) Readable.fromWeb(answer.body as never).pipe(res);
  else res.end();
});
```

And with h3 / Nitro:

```ts
import { defineEventHandler, toWebRequest } from 'h3';
export default defineEventHandler((event) => handle(toWebRequest(event)));
```

Lower-level pieces, for BFFs that build API calls themselves:

- `createBffSigner({ clientId, secret, now })` → `{ configured, problem, clientId, sign({ route, apiMethod, apiPath, nonceB64 }) }`
- `extractNonce(headers, body)`: nonce from the proof header, the JSON `request` or the multipart `x-sealcomms-nonce`.
- `prepareApiHeaders({ signer, browserMethod, browserUrl, apiMethod, apiUrl, headers, body, forwarded })`: strips browser route headers and hop-by-hop headers, signs, and sets `x-forwarded-host/proto/for`. Returns `503 misconfigured` for sealed requests without a valid secret. It returns `400 invalid_payload` for an undecodable sealed carrier, including a multipart request without `x-sealcomms-nonce`. Pass `excluded: true` (or `excluded: (url, method) => boolean` to `forwardRequest`) for routes outside the mechanism. Forwarded host and proto lists use their first entry.
- `routeOf(method, path)`, `stripRouteHeaders`, `forwardedFrom`, `forwardedFor`, `applyForwarded`, `forwardResponse`, `misconfiguredResponse`.

**Forwarded headers.** The BFF does **not** trust incoming `x-forwarded-*` by default. Pass `trust: { trustForwardedHeaders: true, trustedProxies: ['10.0.0.0/8'], peer }` to `forwardRequest` / `proxyMechanismEndpoint`, where `peer` is the socket address (e.g. `req.socket.remoteAddress`). Only then are the front proxy's host, proto and `x-forwarded-for` chain used, with the first entry of host/proto lists. The peer is always sent: alone when it is not trusted, appended to the chain when it is. An untrusted chain is never copied, and a warning is logged once when no peer is given. Without trust, the host and scheme are the BFF's own view of the request URL. Browser or API paths over 2048 bytes or 64 segments get a clear `414 route_too_long` from the BFF.

The BFF never opens payloads and never logs them. Keep your own access logs free of `x-sealcomms-proof` and request bodies.

## Security notes

- **TLS is still required.** Pinned keys travel with your JavaScript. An active attacker without TLS replaces both.
- **Pin your signing keys.** Pinning is what stops a forged handshake and a forced downgrade to plain transport. A client without pins is `UNAVAILABLE` unless `dev: true`. Dev mode is for local development only and must never reach production builds.
- **Page compromise is out of scope.** XSS, or an extension with page access, can read the binding key exactly as it reads the session token.
- **What `wrapped` storage does:** the binding key is stored as AES-256-GCM ciphertext `{v, iv, ct}` (additional data `sealcomms-v1/binding-wrap`) beside the token. The wrapping key is a **non-extractable** `CryptoKey` kept in IndexedDB (database `sealcomms`, store `keys`, record `binding-wrap`). A copy of browser storage (a storage dump, disk forensics, local storage sync or backup, a script that can read storage but cannot run in the page later) does not reveal the binding key.
- **What `wrapped` storage does not do:** it does not protect against code running in the page. Such code can call `decrypt` through the key handle, or read the unwrapped key, which must be in memory while the session is active: WebCrypto has no XSalsa20-Poly1305 or BLAKE2b, so v1 needs the raw key bytes. It changes nothing on the wire.
- `auto` (the default) wraps when `isSecureContext`, `crypto.subtle` and IndexedDB are available and the key can be created and read back, and otherwise falls back to `plain` (base64 beside the token). `wrapped` never falls back: if wrapping is impossible, the login fails with `unavailable` and the session is ended. A missing wrapping key or a failed unwrap ends the session (`session_ended`). The ciphertext is never used as a key.
- Every login gets its own wrapping key, stored in IndexedDB under a random key id. The tab's `sessionStorage` lists the ids that tab created.
  - A logout or session end in one tab deletes only that tab's ids.
  - Keys that are orphaned and older than `wrapKeyMaxAgeMs` (30 days) are swept under the Web Lock.
  - A record replaced by another tab is never touched.
- **Clear error bodies are unauthenticated.** The client acts on them only as the spec describes (one clock retry, session end on `missing_key`, notices). Clear bodies of any other shape are rejected (`response_invalid`).
- Every response is bound to its request: rid, method, path and status are checked, and the response must fall in the ±1 minute window. Files are checked for block order, truncation, extension and size.
- Secrets, nonces, payloads, proof headers and decrypted contents are never logged. Ephemeral secrets, shared secrets, minute keys and file keys are wiped after use (best effort in JavaScript).
- Sealed JSON responses always travel as HTTP 200, and the host status inside the envelope is authoritative. The application sees the envelope status, with an empty body for 204/205/304. Any other wire status with a sealed body, and any wire 204/205/304, is `response_invalid`.
- The clock moves from a verified statement's `signed_at` only when it is within 300 s of the local clock, and never backwards.

## Development

The tests run against the `sealcomms-spec` commit pinned in `package.json` (`sealcomms.specCommit`). They use the `SEALCOMMS_SPEC_DIR` checkout or a `../sealcomms-spec` checkout, and a test fails if that checkout's HEAD differs from the pin. Set `SEALCOMMS_SPEC_UNPINNED=1` together with `SEALCOMMS_SPEC_DIR` to run against another revision on purpose.


```bash
npm install
npm run typecheck
npm test          # vitest: every spec vector file, client, storage, BFF, service worker
npm run build     # tsup: dist/ (ESM, CJS, d.ts, sealcomms-download-sw.js)
npm run size      # bundle size report
```

The tests load the vectors from `@santosalan/sealcomms-spec` (a `file:` devDependency on `../sealcomms-spec`).

## License

MIT © Alan Santos. See [LICENSE](LICENSE).
