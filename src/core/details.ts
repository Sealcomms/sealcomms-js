// Client decisions: details answer (8.2), handshake verification (8.4) and state change (8.6).
import { detailsMessage, exclusionsDigest, handshakeMessage, keyId, paramsString, verifyWithPinned } from './crypto.js';
import { VERSION, fromBase64, isPlainObject, parseTime } from './encoding.js';

export type DetailsOutcome = 'secure' | 'plain' | 'unavailable';
export type ServerState = 'secure' | 'plain' | 'misconfigured';

export interface TransportParams {
  block_size: number;
  segment_size: number;
  parallel_segments: number;
  window_minutes: number;
  nonce_bytes: number;
  replay_ttl: number;
}

export const DEFAULT_PARAMS: TransportParams = {
  block_size: 65536,
  segment_size: 4194304,
  parallel_segments: 2,
  window_minutes: 1,
  nonce_bytes: 24,
  replay_ttl: 240
};

export interface DetailsDecision {
  outcome: DetailsOutcome;
  verified: boolean;
  /** State announced by the server, when the answer could be parsed. */
  state: ServerState | null;
  /** Transport key id (secure only, otherwise ""). */
  keyId: string;
  publicKey: string;
  /** Key id derived from the pinned key that verified the statement ("" when unverified). */
  signingKeyId: string;
  /** Unix seconds of statement.signed_at when verified. */
  signedAt: number | null;
  serverTime: number | null;
  params: TransportParams;
  /** Published exclusions (browser-facing path patterns) of a `secure` answer; [] otherwise. */
  excludedRoutes: string[];
  incident: 'details_signature' | 'downgrade_attempt' | null;
  /** Set when the decision is a dev-mode acceptance without verification. */
  devAccepted: boolean;
  reason: string;
}

export interface DetailsDecisionInput {
  answer: unknown;
  pinnedKeys: readonly Uint8Array[];
  audience: string;
  /** Local, uncorrected clock in Unix seconds. */
  now: number;
  /** Dev mode: only then may a client without pinned keys accept unsigned answers. */
  dev?: boolean;
}

const STATES: readonly ServerState[] = ['secure', 'plain', 'misconfigured'];
const PLAIN_WINDOW = 300;
const SECURE_WINDOW = 86400;

/** The six positive integers of `params`, or null (5.1, 8.2 step 1). */
function readParams(raw: unknown): TransportParams | null {
  if (!isPlainObject(raw)) return null;
  const out = { ...DEFAULT_PARAMS };
  for (const k of Object.keys(DEFAULT_PARAMS) as Array<keyof TransportParams>) {
    const v = raw[k];
    if (typeof v !== 'number' || !Number.isSafeInteger(v) || v <= 0) return null;
    out[k] = v;
  }
  return out;
}

function unavailable(base: Partial<DetailsDecision>, reason: string, incident: DetailsDecision['incident'] = null): DetailsDecision {
  return {
    outcome: 'unavailable',
    verified: false,
    state: base.state ?? null,
    keyId: '',
    publicKey: '',
    signingKeyId: '',
    signedAt: null,
    serverTime: base.serverTime ?? null,
    params: DEFAULT_PARAMS,
    excludedRoutes: [],
    incident,
    devAccepted: false,
    reason
  };
}

function outcomeOf(state: ServerState): DetailsOutcome {
  return state === 'misconfigured' ? 'unavailable' : state;
}

/** The details decision of 8.2. Never throws. */
export function decideDetails(input: DetailsDecisionInput): DetailsDecision {
  const { answer, pinnedKeys, audience, now } = input;
  // Step 1: parse.
  if (!isPlainObject(answer) || !isPlainObject(answer['sealcomms'])) return unavailable({}, 'malformed answer');
  const d = answer['sealcomms'];
  if (d['version'] !== VERSION) return unavailable({}, 'wrong version');
  const state = d['state'];
  if (typeof state !== 'string' || !(STATES as readonly string[]).includes(state)) return unavailable({}, 'unknown state');
  const st = state as ServerState;
  const serverTime = parseTime(d['server_time']);
  let kid = '';
  let pub = '';
  if (st === 'secure') {
    const pk = fromBase64(d['public_key']);
    if (!pk || pk.length !== 32 || typeof d['key_id'] !== 'string' || typeof d['signing_key_id'] !== 'string') {
      return unavailable({ state: st, serverTime }, 'malformed secure answer');
    }
    kid = d['key_id'];
    pub = d['public_key'] as string;
  }
  let params: TransportParams = DEFAULT_PARAMS;
  let excludedRoutes: string[] = [];
  if (st === 'secure') {
    const p = readParams(d['params']);
    const ex = d['excluded_routes'];
    if (!p || !Array.isArray(ex) || !ex.every((x) => typeof x === 'string')) return unavailable({ state: st, serverTime }, 'malformed params or excluded_routes');
    params = p;
    excludedRoutes = [...(ex as string[])];
  }
  const accepted = (verified: boolean, signingKeyId: string, signedAt: number | null, devAccepted: boolean): DetailsDecision => ({
    outcome: outcomeOf(st),
    verified,
    state: st,
    keyId: kid,
    publicKey: pub,
    signingKeyId,
    signedAt,
    serverTime,
    params,
    excludedRoutes,
    incident: null,
    devAccepted,
    reason: verified ? 'verified' : 'dev mode'
  });

  // Step 2: no pinned keys.
  if (pinnedKeys.length === 0) {
    if (!input.dev) return unavailable({ state: st, serverTime }, 'no pinned keys outside dev mode');
    return accepted(false, '', null, true);
  }

  // Step 3: pinned keys.
  const statement = d['statement'];
  if (statement === undefined) {
    return unavailable({ state: st, serverTime }, 'statement absent', st === 'plain' ? 'downgrade_attempt' : 'details_signature');
  }
  const bad = (reason: string) => unavailable({ state: st, serverTime }, reason, 'details_signature');
  if (!isPlainObject(statement)) return bad('statement not an object');
  const fields = ['state', 'key_id', 'public_key', 'signed_at', 'audience', 'params', 'exclusions', 'signing_key_id', 'signature'] as const;
  for (const f of fields) if (typeof statement[f] !== 'string') return bad(`statement.${f} not a string`);
  const s = statement as Record<(typeof fields)[number], string>;
  if (s.audience !== audience) return bad('audience');
  if (s.state !== st) return bad('state');
  const signedAt = parseTime(s.signed_at);
  if (signedAt === null) return bad('signed_at');
  const window = st === 'secure' ? SECURE_WINDOW : PLAIN_WINDOW;
  if (Math.abs(now - signedAt) > window) return bad('signed_at outside window');
  if (st === 'secure') {
    if (s.key_id !== kid || s.public_key !== pub) return bad('transport key differs');
    if (s.params !== paramsString(params)) return bad('params differ');
    if (s.exclusions !== exclusionsDigest(excludedRoutes)) return bad('exclusions differ');
  } else if (s.key_id !== '' || s.public_key !== '' || s.params !== '' || s.exclusions !== '') {
    return bad('key fields not empty');
  }
  const signer = verifyWithPinned(
    detailsMessage(s.state, s.key_id, s.public_key, s.signed_at, s.audience, s.params, s.exclusions),
    s.signature,
    pinnedKeys
  );
  if (!signer) return bad('signature');
  const signerId = keyId(signer);
  if (s.signing_key_id !== signerId) return bad('statement signing_key_id');
  if (st === 'secure' && d['signing_key_id'] !== signerId) return bad('top-level signing_key_id');
  return accepted(true, signerId, signedAt, false);
}

export interface HandshakeAnswer {
  id: string;
  public_key: string;
  expires_at: string;
  signing_key_id?: string | null;
  signature?: string | null;
}

export type HandshakeVerification =
  | { result: 'ok'; signingKeyId: string; expiresAt: number; publicKey: Uint8Array; id: string }
  | { result: 'unverified'; signingKeyId: ''; expiresAt: number; publicKey: Uint8Array; id: string }
  | { result: 'invalid'; reason: string };

/** Handshake verification of 8.4 steps 2-4. `now` is the corrected client clock. */
export function verifyHandshake(input: {
  handshake: unknown;
  pinnedKeys: readonly Uint8Array[];
  audience: string;
  now: number;
  dev?: boolean;
}): HandshakeVerification {
  const h = input.handshake;
  if (!isPlainObject(h)) return { result: 'invalid', reason: 'not an object' };
  const { id, public_key: pk, expires_at: exp } = h as Record<string, unknown>;
  if (typeof id !== 'string' || typeof pk !== 'string' || typeof exp !== 'string') return { result: 'invalid', reason: 'fields' };
  if (id === '') return { result: 'invalid', reason: 'empty id' };
  const expiresAt = parseTime(exp);
  if (expiresAt === null) return { result: 'invalid', reason: 'expires_at' };
  if (!(input.now < expiresAt && expiresAt <= input.now + 300)) return { result: 'invalid', reason: 'expiry window' };
  const publicKey = fromBase64(pk);
  if (!publicKey || publicKey.length !== 32) return { result: 'invalid', reason: 'public_key' };
  if (input.pinnedKeys.length === 0) {
    if (input.dev) return { result: 'unverified', signingKeyId: '', expiresAt, publicKey, id };
    return { result: 'invalid', reason: 'no pinned keys outside dev mode' };
  }
  const signer = verifyWithPinned(handshakeMessage(id, pk, exp, input.audience), h['signature'], input.pinnedKeys);
  if (!signer) return { result: 'invalid', reason: 'signature' };
  return { result: 'ok', signingKeyId: keyId(signer), expiresAt, publicKey, id };
}

export interface SessionSnapshot {
  state: 'secure' | 'plain';
  key_id: string;
}

/** State change rule of 8.6: secure <-> plain, or a different transport key id in secure. */
export function isStateChange(snapshot: SessionSnapshot, current: { outcome: DetailsOutcome; key_id?: string; keyId?: string }): boolean {
  if (current.outcome === 'unavailable') return false;
  if (current.outcome !== snapshot.state) return true;
  const kid = current.key_id ?? current.keyId ?? '';
  return current.outcome === 'secure' && kid !== snapshot.key_id;
}
