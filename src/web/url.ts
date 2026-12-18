const PARAM = 'pub';
const NS_PARAM = 'ns';

export function isValidNamespace(ns: string): boolean {
  return ns.length <= 63 && /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/.test(ns);
}

function setParam(name: string, value: string | null): void {
  const url = new URL(location.href);
  if (value) url.searchParams.set(name, value);
  else url.searchParams.delete(name);
  const next = url.pathname + url.search + url.hash;
  if (next === location.pathname + location.search + location.hash) return;
  try {
    history.replaceState(null, '', url);
  } catch {
    // browsers may rate-limit replaceState; URL sync is best-effort
  }
}

export function readNsFromUrl(loc: Location): { ns?: string; error?: string } {
  const v = new URLSearchParams(loc.search).get(NS_PARAM);
  if (v === null || v === '') return {};
  if (!isValidNamespace(v)) return { error: 'The ns parameter in the URL is not valid; ignoring it.' };
  return { ns: v };
}

export function writeNsToUrl(ns: string | null): void {
  setParam(NS_PARAM, ns && isValidNamespace(ns) ? ns : null);
}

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

export function clearDemoParamInUrl(): void {
  setParam('demo', null);
}

export const PRIVATE_KEY_RE = /PRIVATE KEY/;

export function writePubToUrl(pem: string): void {
  setParam(PARAM, pem.trim() && !PRIVATE_KEY_RE.test(pem) ? encodePub(pem.trim()) : null);
}
