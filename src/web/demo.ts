import { WebsealError } from '../core/errors';

/** Wrap DER bytes as PEM: base64 in 64-character lines with BEGIN/END lines and a trailing newline. */
export function toPem(label: string, der: ArrayBuffer): string {
  const bytes = new Uint8Array(der);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  const lines = btoa(bin).match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

/** Generate a throwaway RSA-OAEP 2048 / SHA-256 key pair for the demo. Keys exist only in memory. */
export async function generateDemoKeys(): Promise<{ publicKeyPem: string; privateKeyPem: string }> {
  if (typeof crypto === 'undefined' || !crypto.subtle) {
    throw new WebsealError(
      'Web Crypto is unavailable: the demo needs a secure context (open this page over HTTPS or localhost).',
      'FAILED',
    );
  }
  const pair = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['encrypt', 'decrypt'],
  );
  const [spki, pkcs8] = await Promise.all([
    crypto.subtle.exportKey('spki', pair.publicKey),
    crypto.subtle.exportKey('pkcs8', pair.privateKey),
  ]);
  return { publicKeyPem: toPem('PUBLIC KEY', spki), privateKeyPem: toPem('PRIVATE KEY', pkcs8) };
}
