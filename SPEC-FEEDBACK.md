# Spec feedback (`sealcomms-v1`, draft 1.1.0)

**All items below are resolved by spec draft 1.2.0** (see `CHANGES-1.2.md`); each section notes how. Original text kept for the record.

Points found while implementing `sealcomms-js` from `SPEC.md`, `NOTES-for-implementers.md` and the vectors. For each one: the problem, and the reading this package implements (the most conservative one when the text allows several). All vectors pass as published; none of these points needed a vector change.

## 1. Sealed responses with 204, 205 or 304 (5.5, 6.9, vector `empty_body_204`)

> **Status:** Resolved in 1.2.0: sealed JSON always travels as HTTP 200, and the envelope status is authoritative (5.5, decision 29). The client now requires HTTP 200, exposes the envelope status, and gives 204/205/304 an empty body.

The sealed JSON carrier sends the host status as the HTTP status with the body `{"response": R}`. HTTP does not allow a body with 204, 205 or 304: `fetch` cannot even build such a response, and browsers drop the body. The vector `empty_body_204` seals `status: 204`, but a client can never receive it.

**Implemented:** the client fails closed: an HTTP 204/205/304 without a sealed body is `response_invalid`. Hosts should avoid these statuses on protected routes for now.

**Suggestion:** say that the server sends HTTP 200 for these statuses, and that the client accepts envelope status 204/205/304 under HTTP 200 (the envelope status is authenticated, the HTTP status is not).

## 2. Dev mode against a server without a signing key (5.1, 8.2 step 1)

> **Status:** Resolved in 1.2.0: a `secure` server without a signing key publishes `signing_key_id: ""` and `signing_keys: []` (5.1, decision 31). Dev-mode clients now reach `SECURE`.

Without a signing key the statement is absent (5.1) and `signing_key_id` is unspecified for the top level of a `secure` answer (5.2 uses `null` for the handshake). Step 1 of 8.2 makes a non-string `signing_key_id` `UNAVAILABLE` before dev mode is considered, so a server without a signing key can never be `SECURE`, even for a dev-mode client.

**Implemented:** step 1 as written. Dev mode works with a server that has a signing key; the dev client simply pins nothing.

**Suggestion:** state the top-level value without a signing key (`null`), and require a string in step 1 only when a statement will be verified.

## 3. "No pinned keys" versus the `dev` flag (4.3, 8.2 step 2, 8.4 step 4)

> **Status:** Resolved in 1.2.0: no pins and `dev: true` are both required (4.3, 8.2, decision 32). The implementation is unchanged, and the vectors now carry `dev`.

8.2 step 2 reads "No pinned keys (dev mode): accept as is", which equates the absence of pins with dev mode, while 4.3 makes `dev` a separate flag (default `false`) and 8.4 step 4 accepts unsigned handshakes "only in dev mode".

**Implemented:** unsigned answers and handshakes are accepted only when there are no valid pinned keys **and** `dev: true`. Without pins and without `dev`, the client stays `UNAVAILABLE` and logs a warning. With pins, `dev` changes nothing. The vectors `details_dev_mode_unpinned_plain` and `handshake_unpinned_dev_mode` are run with `dev: true`, and the tests also check that the same inputs are refused without it.

## 4. How long a previous good answer is kept (8.1 versus 8.3)

> **Status:** Resolved in 1.2.0: answers are kept per state (8.3, decision 36), as implemented.

The state diagram says "keep previous good state until its TTL, then UNAVAILABLE"; 8.3 says the previous answer is kept and retried every 3 s, "except that, with pinned keys, a PLAIN answer is never kept longer than 300 s". If the TTL were the 300 s cache time for every state, the PLAIN exception would be redundant.

**Implemented:** a verified `secure` answer is kept while its statement would still pass the 24 h freshness check of 8.2 (local clock). A `plain` answer, and any dev-mode answer, is kept at most 300 s after it was obtained. Handshake routes always require an answer not older than 300 s (8.3), refreshing first.

## 5. Deleting the wrapping key (8.6 versus 8.6.1)

> **Status:** Resolved in 1.2.0: the wrapping key is deleted on every session end (8.6.1, decision 38), as implemented.

8.6 says ending a session clears binding, snapshot and token "including the wrapping key record of 8.6.1". 8.6.1 says the wrapping key "MAY be kept across sessions, and MUST be deleted when the user logs out explicitly".

**Implemented:** the wrapping key is deleted on every session end (logout, `missing_key`, state change, unusable record). A new one is generated at the next login.

## 6. Download routes without `segment` (9.5)

> **Status:** Resolved in 1.2.0: a missing `segment` means 0 (9.5), as implemented.

The spec does not say what a server answers when a download route receives an envelope without `segment`.

**Implemented:** `client.download()` always sends `"segment": 0`. The plain `fetch` wrapper does not add `segment`; if the answer is a download segment anyway, it is accepted only as segment 0 (the descriptor must say `segment: 0`), and the remaining segments are requested with `segment`.

## 7. Telling login routes from other handshake routes (7.7 step 6, 8.4 step 7)

> **Status:** Resolved in 1.2.0: `loginRoutes` is part of 4.3 (decision 39), as implemented.

A handshake route may create a session (login) or not (password reset). The client must store the binding only in the first case. If it stores a binding after a password reset, the next requests are sealed with a binding the server never attached, which ends in `missing_key`.

**Implemented:** the option `loginRoutes` (defaults to `handshakeRoutes`). A 2xx sealed answer on a login route stores the binding and the snapshot; other handshake routes discard the binding after the exchange.

**Suggestion:** name this list in 4.3 and NOTES 2.5.

## 8. Route lists behind a BFF (4.3, 7.8, NOTES 2.5)

> **Status:** Resolved in 1.2.0: client route lists are written for browser-facing paths (4.3), as implemented.

`excludedRoutes` and `handshakeRoutes` "MUST match the server configuration", but behind a BFF the browser path (`/bff/notes`) differs from the API path (`/api/v1/notes`), and the browser does not know route names.

**Implemented:** client globs are matched against the full browser path and against the path relative to `apiBase`. The client lists must be written for the browser-facing paths.

## 9. Session incident reports need the host's authentication (5.4)

> **Status:** Resolved in 1.2.0: `sessionHeaders()` is part of 4.3, as implemented.

`POST /sealcomms/incidents` is "sealed, authenticated", but the library does not hold the host's session token.

**Implemented:** the option `sessionHeaders()` supplies headers for the mechanism's own session requests (for example the bearer token). Cookie sessions only need `credentials`.

## 10. Undecodable sealed carriers at the BFF (10.2)

> **Status:** Resolved in 1.2.0: 10.2 now mandates `400 invalid_payload` (decision 40), and this also covers a multipart request without `x-sealcomms-nonce`. The BFF helpers apply it; excluded multipart routes must be passed as `excluded`.

10.2 says the multipart `x-sealcomms-nonce` "MUST decode to 24 bytes", but does not say what the BFF does otherwise, or with an undecodable proof header or JSON `request`. Forwarding unsigned would surface as a confusing `route_mismatch` (the same reasoning as decision 22).

**Implemented:** the BFF answers a clear `400 invalid_payload` itself. Without any sealed carrier (excluded or plain routes) it forwards without route headers, as 10.7 says.

## 11. Exact shape of a clear mechanism error (5.6 versus section 1)

> **Status:** Resolved in 1.2.0: the error body is closed and never gains fields within v1 (1, 5.6, decision 33), as implemented.

Section 1 says receivers ignore unknown JSON fields; 5.6 says a clear body is accepted "only if it has exactly this shape".

**Implemented:** the exact shape: the top-level object has the single key `sealcomms_error`, whose object has exactly `code` and `server_time` (a valid `TIME`). Anything else is `response_invalid`. Adding fields to the error body in a later v1 revision would therefore break this client.

**Suggestion:** say explicitly whether additive fields are allowed there.

## 12. `params` in the details answer (5.1)

> **Status:** Resolved in 1.2.0: the v1 defaults apply, as implemented.

The spec does not say whether the client validates `params`.

**Implemented:** positive integer values are taken as given, and missing or invalid ones fall back to the v1 defaults. `segment_size` matters because descriptors must match it (9.5). `block_size` is checked on every descriptor and is always 65536.

## 13. Clock correction from an old `secure` statement (8.3, 14)

> **Status:** Resolved in 1.2.0: `signed_at` moves the clock only when it is within 300 s of the local clock (8.3, decision 37). Implemented.

The first verified `secure` statement after a page load sets the clock offset even if it is up to 24 h old (for example a replayed one). The monotonic rule only protects against moving back after a newer statement. The effect is limited to `window_expired` followed by the single retry, but the offset stays wrong until a fresh statement arrives.

**Implemented:** as written.

**Suggestion:** use `signed_at` for correction only when it is close to the answer's `server_time`, or only when the statement is fresh, for example ≤ 300 s.

## 14. Service worker messages (9.6)

> **Status:** Resolved in 1.2.0: 9.6 states these rules, as implemented.

- `q` is read as a correlation id: the page echoes the `q` of each worker request in its reply.
- When the page gives up waiting for the first key (20 s), it posts `{t: "abort"}` without `q` on the port, so the worker frees the transfer. The spec lists `abort` only as a reply.
- The worker does not see `type`; the browser download is served as `application/octet-stream` with the `content-disposition` of 9.6.

## 15. Notes, not spec issues

> **Status:** Resolved in 1.2.0: NOTES now lists `/service-worker`, `/sw` and slice-based uploads.

- NOTES 1 lists the sub-paths `/core`, `/client`, `/bff` and `/sw`. This package exports the client at the root and at `/client`, plus `/core`, `/bff`, and `/service-worker` (with `/sw` as an alias).
- NOTES 1 mentions uploads through a Web Worker. Uploads are sealed on the main thread in 1 MiB slices; the wire format is unaffected.
- The `downgrade_attempt` check before a plain login (8.4) cannot trigger with pinned keys, because a `PLAIN` state is only reached through a verified statement. The guard is kept.

## Draft 1.3.0 notes

Implementation readings taken for 1.3.0 (no blocking issues):

- **`bff_routes` for a client without an entry (7.3.1).** The text says both that a client with no entry is allowed nothing, and that outside production a client without any entry is allowed everything. The core `checkRoute` reads it as follows: when `bffRoutes` is passed, a missing or empty entry allows nothing; when `bffRoutes` is omitted, every route is allowed. The host decides by passing it or not.
- **Matching published exclusions.** `excluded_routes` from the details answer is matched against the full browser path only. The local `excludedRoutes` are matched against the full path and against the path relative to `apiBase`.
- **Envelope status 100–199.** The spec allows it, but a fetch `Response` cannot carry it, so the client treats it as `response_invalid`.
- **The refused-exclusion code.** The spec gives only the message (`generic`). The client uses `exclusion_not_published` as the local code.

## Draft 1.4.0 notes

- **L9 and form encodings.** Superseded by 1.4.1 (R1): form bodies are `data`, untyped strings must be strict JSON, and only explicit other types are raw.
- **N7.** "Server-side" is detected as "no `window` or no `document`", and the `serverSide` option overrides it. In browsers the build-time `publishedExclusions`, when given, is an extra condition on top of the verified list.
- **M4 without a known peer.** A standard `Request` does not carry the socket peer. The helpers send it when `trust.peer` is given, and log a one-time warning when it is not.
- **L8 sweep.** The age limit for orphaned keys is the `wrapKeyMaxAgeMs` option (default 30 days), because the library does not know the host's session lifetime.

## Draft 1.4.1 notes

- **R1.** Implemented as specified. A refused body uses the local code `invalid_body` with the `sealcomms.generic` notice. `URLSearchParams` with an explicit non-form content type is refused.
- **N5.** The spec commit `90248a0` is not on `github:Sealcomms/sealcomms-spec` yet (its `main` is at `0fbe722`), so a git `devDependency` would not install. The SHA is pinned in `package.json` (`sealcomms.specCommit`) and checked by the test suite against the local checkout. Switch to `"@santosalan/sealcomms-spec": "github:Sealcomms/sealcomms-spec#<sha>"` once it is pushed.

## Draft 1.4.2 notes

- **4.7.** Every client list and the published exclusions are matched only against the path relative to the `apiBase` URL path. `plainAllowed` takes an optional `apiBase` for the vectors.
- **F4.** The server-side client takes a `forwardedFor` value or function. `@santosalan/sealcomms/bff` exports `forwardedFor(request, trust)` to build it. Without it, a server-side client logs a one-time warning.
- **Pin.** The spec commit `cdf9a60` is still not on GitHub, so it remains pinned through `sealcomms.specCommit`.
