// Error codes of section 11 and the message keys of 8.8.
import { isPlainObject, parseTime } from './encoding.js';

export const SERVER_ERROR_CODES = [
  'plain_body',
  'missing_proof',
  'invalid_payload',
  'window_expired',
  'route_mismatch',
  'route_signature',
  'route_signature_required',
  'route_not_allowed',
  'client_mismatch',
  'unsupported_method',
  'route_too_long',
  'invalid_query',
  'replayed',
  'replay_store_unavailable',
  'misconfigured',
  'handshake_required',
  'handshake_expired',
  'handshake_invalid',
  'missing_key',
  'file_manifest',
  'file_invalid',
  'segment_out_of_range',
  'unsupported_response',
  'rate_limited',
  'not_enabled'
] as const;

export const CLIENT_ERROR_CODES = [
  'response_invalid',
  'rid_mismatch',
  'response_window',
  'file_invalid',
  'handshake_signature',
  'details_signature',
  'downgrade_attempt',
  'unavailable',
  'forbidden_field',
  'invalid_body'
] as const;

export type ServerErrorCode = (typeof SERVER_ERROR_CODES)[number];
export type ClientErrorCode = (typeof CLIENT_ERROR_CODES)[number];
export type ErrorCode = ServerErrorCode | ClientErrorCode;

/** HTTP status of each server code (11.1). */
export const SERVER_ERROR_STATUS: Record<ServerErrorCode, number> = {
  plain_body: 400,
  missing_proof: 400,
  invalid_payload: 400,
  window_expired: 400,
  route_mismatch: 400,
  route_signature: 400,
  route_signature_required: 403,
  route_not_allowed: 403,
  client_mismatch: 403,
  unsupported_method: 405,
  route_too_long: 414,
  invalid_query: 400,
  replayed: 409,
  replay_store_unavailable: 503,
  misconfigured: 503,
  handshake_required: 400,
  handshake_expired: 400,
  handshake_invalid: 400,
  missing_key: 401,
  file_manifest: 400,
  file_invalid: 400,
  segment_out_of_range: 400,
  unsupported_response: 500,
  rate_limited: 429,
  not_enabled: 404
};

export const MESSAGE_KEYS = [
  'sealcomms.unavailable',
  'sealcomms.clock',
  'sealcomms.session_ended',
  'sealcomms.state_changed',
  'sealcomms.throttled',
  'sealcomms.file',
  'sealcomms.download_unsupported',
  'sealcomms.generic',
  'sealcomms.close'
] as const;

export type MessageKey = (typeof MESSAGE_KEYS)[number];

/** English fallback texts; hosts override them through `messages` or `translate`. */
export const DEFAULT_MESSAGES: Record<MessageKey, string> = {
  'sealcomms.unavailable': 'Secure communication is unavailable right now. Please try again in a moment.',
  'sealcomms.clock': 'Your device clock seems to be wrong. Please correct the date and time and try again.',
  'sealcomms.session_ended': 'Your session has ended. Please sign in again.',
  'sealcomms.state_changed': 'The secure connection settings have changed. Please sign in again.',
  'sealcomms.throttled': 'Too many attempts. Please wait a minute and try again.',
  'sealcomms.file': 'The file could not be transferred securely.',
  'sealcomms.download_unsupported': 'This browser cannot stream large downloads to disk; the file will be assembled in memory, which may be slow.',
  'sealcomms.generic': 'The secure request could not be completed.',
  'sealcomms.close': 'Close'
};

/** Message key shown for an error code (8.8); unknown codes map to `sealcomms.generic`. */
export function messageKeyFor(code: string): MessageKey {
  switch (code) {
    case 'unavailable':
    case 'misconfigured':
    case 'replay_store_unavailable':
    case 'downgrade_attempt':
    case 'not_enabled':
      return 'sealcomms.unavailable';
    case 'window_expired':
      return 'sealcomms.clock';
    case 'missing_key':
      return 'sealcomms.session_ended';
    case 'state_changed':
      return 'sealcomms.state_changed';
    case 'rate_limited':
      return 'sealcomms.throttled';
    case 'file_invalid':
    case 'file_manifest':
    case 'segment_out_of_range':
      return 'sealcomms.file';
    default:
      return 'sealcomms.generic';
  }
}

export class SealcommsError extends Error {
  readonly code: string;
  readonly messageKey: MessageKey;
  /** HTTP status of a clear mechanism error, when the error came from the server. */
  readonly status: number | undefined;

  constructor(code: string, options: { message?: string; status?: number; messageKey?: MessageKey; cause?: unknown } = {}) {
    super(options.message ?? `sealcomms: ${code}`, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = 'SealcommsError';
    this.code = code;
    this.status = options.status;
    this.messageKey = options.messageKey ?? messageKeyFor(code);
  }
}

export function isSealcommsError(e: unknown): e is SealcommsError {
  return e instanceof SealcommsError;
}

export interface MechanismError {
  code: string;
  serverTime: number | null;
}

/**
 * Accepts a clear body only if it has exactly the shape of 5.6:
 * {"sealcomms_error": {"code": "...", "server_time": "..."}}.
 */
export function parseMechanismError(body: unknown): MechanismError | null {
  if (!isPlainObject(body)) return null;
  const keys = Object.keys(body);
  if (keys.length !== 1 || keys[0] !== 'sealcomms_error') return null;
  const inner = body['sealcomms_error'];
  if (!isPlainObject(inner)) return null;
  const innerKeys = Object.keys(inner);
  if (innerKeys.length !== 2 || !innerKeys.includes('code') || !innerKeys.includes('server_time')) return null;
  const code = inner['code'];
  if (typeof code !== 'string' || !/^[a-z_]{1,64}$/.test(code)) return null;
  const serverTime = parseTime(inner['server_time']);
  if (serverTime === null) return null;
  return { code, serverTime };
}

export function mechanismErrorBody(code: string, serverTime: string): string {
  return JSON.stringify({ sealcomms_error: { code, server_time: serverTime } });
}
