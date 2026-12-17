import { WebsealError } from './errors';

// kubeseal (Go hybrid encrypt) uses a fixed all-zero 12-byte GCM nonce and does NOT store it in the
// ciphertext; this is safe because the AES key is random and used exactly once.
const NONCE_LEN = 12;
const ZERO_NONCE = new Uint8Array(NONCE_LEN);
const GCM_TAG_LEN = 16;

const oaep = (label: Uint8Array) => ({ name: 'RSA-OAEP', label: label as BufferSource });
const bs = (u: Uint8Array) => u as BufferSource;

function toB64(u: Uint8Array): string {
  let s = '';
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
  return btoa(s);
}

/** Sealed Secrets per-value format (as produced by kubeseal): base64(uint16-BE len(rsaCt) || rsaCt || AES-256-GCM ct+tag), zero nonce. */
export async function sealValue(pub: CryptoKey, plaintext: Uint8Array, label: Uint8Array): Promise<string> {
  const rawKey = crypto.getRandomValues(new Uint8Array(32));
  const aesKey = await crypto.subtle.importKey('raw', bs(rawKey), 'AES-GCM', false, ['encrypt']);
  const rsaCt = new Uint8Array(await crypto.subtle.encrypt(oaep(label), pub, bs(rawKey)));
  const aesCt = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv: bs(ZERO_NONCE) }, aesKey, bs(plaintext)),
  );
  const out = new Uint8Array(2 + rsaCt.length + aesCt.length);
  out[0] = rsaCt.length >> 8;
  out[1] = rsaCt.length & 0xff;
  out.set(rsaCt, 2);
  out.set(aesCt, 2 + rsaCt.length);
  rawKey.fill(0);
  return toB64(out);
}

export async function unsealValue(priv: CryptoKey, b64: string, label: Uint8Array): Promise<Uint8Array> {
  const fail = () => new WebsealError('Decryption failed: wrong key, wrong scope/name/namespace, or corrupted value', 'FAILED');
  try {
    const bin = atob(b64.trim());
    const data = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    if (data.length < 2) throw fail();
    const rsaLen = (data[0] << 8) | data[1];
    if (rsaLen === 0 || data.length < 2 + rsaLen + GCM_TAG_LEN) throw fail();
    const rsaCt = data.subarray(2, 2 + rsaLen);
    const aesCt = data.subarray(2 + rsaLen);
    const rawKey = new Uint8Array(await crypto.subtle.decrypt(oaep(label), priv, bs(rsaCt)));
    if (rawKey.length !== 32) {
      rawKey.fill(0);
      throw fail();
    }
    const aesKey = await crypto.subtle.importKey('raw', bs(rawKey), 'AES-GCM', false, ['decrypt']);
    rawKey.fill(0);
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bs(ZERO_NONCE) }, aesKey, bs(aesCt)));
  } catch (e) {
    if (e instanceof WebsealError) throw e;
    throw fail();
  }
}
