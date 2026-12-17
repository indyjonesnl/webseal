const PARAM = 'pub';

export function encodePub(pem: string): string {
  const bytes = new TextEncoder().encode(pem);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function decodePub(v: string): string | null {
  if (!/^[A-Za-z0-9_-]*$/.test(v) || v.length % 4 === 1) return null;
  try {
    const b64 = v.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

export function readPubFromUrl(loc: Location): { pem?: string; error?: string } {
  const v = new URLSearchParams(loc.search).get(PARAM);
  if (v === null || v === '') return {};
  const pem = decodePub(v);
  if (pem === null) return { error: 'The pub parameter in the URL is not valid; ignoring it.' };
  return { pem };
}

export const PRIVATE_KEY_RE = /PRIVATE KEY/;

export function writePubToUrl(pem: string): void {
  const url = new URL(location.href);
  if (pem.trim() && !PRIVATE_KEY_RE.test(pem)) url.searchParams.set(PARAM, encodePub(pem.trim()));
  else url.searchParams.delete(PARAM);
  history.replaceState(null, '', url);
}
