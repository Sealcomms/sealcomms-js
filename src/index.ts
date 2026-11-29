// `@santosalan/sealcomms`: framework-agnostic browser client (section 8) plus the isomorphic core.
export { SealcommsClient, DEFAULT_ENDPOINTS, LARGE_DOWNLOAD_BYTES } from './client/client.js';
export type {
  SealcommsClientOptions,
  SealcommsRequestInit,
  TransportState,
  SessionEndReason,
  EndpointPaths,
  Logger,
  DownloadResult,
  DownloadedFile
} from './client/client.js';
export { createSecureFetch, createSealcommsClient } from './client/fetch.js';
export type { SecureFetch, SecureFetchOptions } from './client/fetch.js';
export { BindingStore, indexedDbWrapKeyStore, memoryStorage, defaultLock, WRAP_DB, WRAP_STORE, WRAP_RECORD, WRAP_LOCK } from './client/storage.js';
export type { BindingStorageMode, KeyValueStorage, WrapKeyStore, BindingStoreOptions, StoredSession, LoadResult, LockFn } from './client/storage.js';
export {
  DownloadWorkerController,
  registerDownloadWorker,
  attachDownloadController,
  DOWNLOAD_SW_SCRIPT,
  DOWNLOAD_SW_SCOPE
} from './client/sw-controller.js';
export type { DownloadControllerOptions, WorkerTarget } from './client/sw-controller.js';
export { setBracketField, formToObject } from './client/body.js';
export {
  SealcommsError,
  isSealcommsError,
  messageKeyFor,
  parseMechanismError,
  MESSAGE_KEYS,
  DEFAULT_MESSAGES,
  SERVER_ERROR_CODES,
  CLIENT_ERROR_CODES,
  SERVER_ERROR_STATUS
} from './core/errors.js';
export type { MessageKey, ErrorCode, ServerErrorCode, ClientErrorCode } from './core/errors.js';
export { decideDetails, verifyHandshake, isStateChange, DEFAULT_PARAMS } from './core/details.js';
export type { DetailsDecision, SessionSnapshot, TransportParams } from './core/details.js';
