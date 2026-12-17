import { WebsealError } from './errors';

interface Tlv {
  tag: number;
  /** offset of first content byte */
  start: number;
  /** offset one past the last content byte */
  end: number;
}

function bad(): never {
  throw new WebsealError('Invalid DER structure', 'USAGE');
}

/** Read one DER TLV at `off`. Supports definite lengths up to 4 length bytes. */
function readTlv(buf: Uint8Array, off: number, limit = buf.length): Tlv {
  if (off + 2 > limit) bad();
  const tag = buf[off];
  let len = buf[off + 1];
  let p = off + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || p + n > limit) bad();
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[p++];
  }
  if (p + len > limit) bad();
  return { tag, start: p, end: p + len };
}

/** Extract the SubjectPublicKeyInfo DER from an X.509 certificate DER. */
export function extractSpkiFromCertificate(der: Uint8Array): Uint8Array {
  const cert = readTlv(der, 0);
  if (cert.tag !== 0x30) bad();
  const tbs = readTlv(der, cert.start, cert.end);
  if (tbs.tag !== 0x30) bad();
  let off = tbs.start;
  let field = readTlv(der, off, tbs.end);
  if (field.tag === 0xa0) {
    // explicit [0] version
    off = field.end;
  }
  // serialNumber, signature, issuer, validity, subject
  for (let i = 0; i < 5; i++) {
    field = readTlv(der, off, tbs.end);
    off = field.end;
  }
  const spki = readTlv(der, off, tbs.end);
  if (spki.tag !== 0x30) bad();
  return der.slice(off, spki.end);
}

function encodeLen(n: number): number[] {
  if (n < 0x80) return [n];
  const bytes: number[] = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) bytes.unshift(v & 0xff);
  return [0x80 | bytes.length, ...bytes];
}

function tlv(tag: number, content: Uint8Array): Uint8Array {
  const head = [tag, ...encodeLen(content.length)];
  const out = new Uint8Array(head.length + content.length);
  out.set(head);
  out.set(content, head.length);
  return out;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

// SEQUENCE { OID rsaEncryption (1.2.840.113549.1.1.1), NULL }
const RSA_ALGORITHM_ID = new Uint8Array([
  0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
]);

/** Wrap a PKCS#1 RSAPrivateKey DER into a PKCS#8 PrivateKeyInfo DER. */
export function wrapPkcs1AsPkcs8(der: Uint8Array): Uint8Array {
  const version = new Uint8Array([0x02, 0x01, 0x00]);
  return tlv(0x30, concat(version, RSA_ALGORITHM_ID, tlv(0x04, der)));
}
