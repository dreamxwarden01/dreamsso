export type IconFailure = { code: string; message: string; http_status?: number };
const messages: Record<string,string> = {
  cloudflare_challenge: 'Cloudflare returned a browser challenge. Make the icon publicly accessible or choose another icon URL.',
  http_forbidden: 'The icon server returned HTTP 403 Forbidden.',
  http_unauthorized: 'The icon server requires authentication (HTTP 401). Icons must be publicly accessible.',
  http_not_found: 'The icon URL was not found (HTTP 404).',
  http_rate_limited: 'The icon server is rate limiting requests (HTTP 429). Try again later.',
  http_error: 'The icon server returned an unsuccessful HTTP response.',
  redirect_blocked: 'The icon URL redirected to a different or unsafe destination.',
  redirect_limit: 'The icon URL redirected too many times.',
  url_invalid: 'Use a public HTTPS icon URL without credentials, a custom port or a fragment.',
  destination_blocked: 'The icon destination resolves to a private, local or otherwise disallowed address.',
  dns_failed: 'The icon hostname could not be resolved.',
  tls_error: 'The icon server failed HTTPS certificate verification.',
  connection_failed: 'A connection to the icon server could not be completed.',
  timeout: 'The icon request exceeded its time limit.',
  response_too_large: 'The icon response exceeds the 1 MiB download limit.',
  no_icon_found: 'No supported public icon was found. Set a custom app icon URL and refresh again.',
  fetch_interrupted: 'The icon refresh was interrupted. Refresh again to retry.',
  image_too_large: 'The image exceeds the supported file size or pixel limit.',
  image_unsupported: 'This image format or SVG feature is not supported. Use a simple SVG, PNG, WebP, JPEG, GIF or ICO.',
  image_invalid: 'The downloaded file is not a valid supported image.',
  image_timeout: 'The image could not be processed within the time limit.',
};
export class AppIconError extends Error {
  constructor(readonly code: string, readonly http_status?: number) { super(messages[code] || messages.connection_failed); }
}
export function iconFailure(error: unknown): IconFailure {
  const code=error && typeof error==='object' && 'code' in error && typeof error.code==='string' && messages[error.code]
    ? error.code : 'connection_failed';
  const status=error instanceof AppIconError ? error.http_status : undefined;
  return {code,message:messages[code],...(typeof status==='number' && Number.isInteger(status) && status>=100 && status<=599 ? {http_status:status}: {})};
}
