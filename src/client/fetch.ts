// `createSecureFetch`: a fetch-compatible function hosts plug into any HTTP library.
import { SealcommsError } from '../core/errors.js';
import { SealcommsClient, type SealcommsClientOptions, type SealcommsRequestInit } from './client.js';

export interface SecureFetchOptions {
  /**
   * `throw` (default): mechanism failures reject with SealcommsError.
   * `response`: they resolve to a clear Response (`x-sealcomms-error` header and a
   * `{"sealcomms_error": {"code", "message_key"}}` body) for libraries that expect a Response.
   */
  errors?: 'throw' | 'response';
}

export type SecureFetch = (input: RequestInfo | URL, init?: SealcommsRequestInit) => Promise<Response>;

export function createSecureFetch(client: SealcommsClient, options: SecureFetchOptions = {}): SecureFetch {
  return async (input, init) => {
    try {
      return await client.fetch(input, init ?? {});
    } catch (e) {
      if (options.errors !== 'response' || !(e instanceof SealcommsError)) throw e;
      const status = e.status && e.status >= 400 && e.status <= 599 ? e.status : 503;
      return new Response(JSON.stringify({ sealcomms_error: { code: e.code, message_key: e.messageKey } }), {
        status,
        headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-sealcomms-error': e.code }
      });
    }
  };
}

export function createSealcommsClient(options: SealcommsClientOptions): SealcommsClient {
  return new SealcommsClient(options);
}
