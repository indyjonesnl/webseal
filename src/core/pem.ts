import { extractSpkiFromCertificate, wrapPkcs1AsPkcs8 } from './asn1';
import { WebsealError } from './errors';

const RSA_OAEP = (hash = 'SHA-256') => ({ name: 'RSA-OAEP', hash }) as const;

export function decodePemBlocks(text: string): { label: string; der: Uint8Array }[] {
  const out: { label: string; der: Uint8Array }[] = [];
  const re = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
  for (const m of text.matchAll(re)) {
    const b64 = m[2].replace(/\s+/g, '');
    let bin: string;
    try {
      bin = atob(b64);
    } catch {
      throw new WebsealError(`Invalid base64 in PEM block "${m[1]}"`, 'USAGE');
    }
    const der = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) der[i] = bin.charCodeAt(i);
    out.push({ label: m[1], der });
  }
  return out;
}

export async function importPublicKey(pem: string): Promise<CryptoKey> {
  const blocks = decodePemBlocks(pem);
  const block = blocks.find((b) => b.label === 'CERTIFICATE' || b.label === 'PUBLIC KEY');
  if (!block) {
    throw new WebsealError('No CERTIFICATE or PUBLIC KEY PEM block found', 'USAGE');
  }
  try {
    const spki = block.label === 'CERTIFICATE' ? extractSpkiFromCertificate(block.der) : block.der;
    return await crypto.subtle.importKey('spki', spki as BufferSource, RSA_OAEP(), true, ['encrypt']);
  } catch (e) {
    if (e instanceof WebsealError) throw e;
    throw new WebsealError('Could not import public key: not a valid RSA public key or certificate', 'USAGE');
  }
}

const PASSPHRASE_MSG =
  'Encrypted private keys are not supported; remove the passphrase first (e.g. openssl pkey -in key.pem -out plain.pem)';

export async function importPrivateKey(pem: string): Promise<CryptoKey> {
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----\s*Proc-Type:\s*4,\s*ENCRYPTED/.test(pem)) {
    throw new WebsealError(PASSPHRASE_MSG, 'USAGE');
  }
  const blocks = decodePemBlocks(pem);
  const block = blocks.find((b) =>
    ['RSA PRIVATE KEY', 'PRIVATE KEY', 'ENCRYPTED PRIVATE KEY'].includes(b.label),
  );
  if (!block) {
    throw new WebsealError('No RSA PRIVATE KEY or PRIVATE KEY PEM block found', 'USAGE');
  }
  if (block.label === 'ENCRYPTED PRIVATE KEY') {
    throw new WebsealError(PASSPHRASE_MSG, 'USAGE');
  }
  try {
    const pkcs8 = block.label === 'RSA PRIVATE KEY' ? wrapPkcs1AsPkcs8(block.der) : block.der;
    return await crypto.subtle.importKey('pkcs8', pkcs8 as BufferSource, RSA_OAEP(), true, ['decrypt']);
  } catch {
    throw new WebsealError('Could not import private key: not a valid RSA private key', 'USAGE');
  }
}

export async function keysArePair(pub: CryptoKey, priv: CryptoKey): Promise<boolean> {
  const [a, b] = await Promise.all([
    crypto.subtle.exportKey('jwk', pub),
    crypto.subtle.exportKey('jwk', priv),
  ]);
  return a.n === b.n && a.e === b.e;
}
