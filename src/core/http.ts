// Small HTTP helpers shared by the client and the download service worker.

/** `attachment; filename*=UTF-8''<percent-encoded>` (RFC 6266 / RFC 8187). */
export function contentDisposition(name: string | null | undefined): string {
  const n = name && name !== '' ? name : 'download';
  const enc = encodeURIComponent(n).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  return `attachment; filename*=UTF-8''${enc}`;
}
