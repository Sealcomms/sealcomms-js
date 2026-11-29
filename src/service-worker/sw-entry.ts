// Standalone script served at /sealcomms-download-sw.js.
import { installDownloadWorker, type ServiceWorkerScopeLike } from './worker.js';

installDownloadWorker(self as unknown as ServiceWorkerScopeLike);
