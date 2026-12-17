import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { requirements, checkPair } from '../src/core/actions';

const fx = (n: string) => readFileSync(new URL(`./fixtures/${n}`, import.meta.url), 'utf8');

describe('requirements', () => {
  it('seal needs public key and input only', () => {
    expect(requirements('seal', { publicKey: '', privateKey: '', input: '' }).missing).toEqual(['public key', 'input']);
    expect(requirements('seal', { publicKey: 'k', privateKey: '', input: 'x' }).missing).toEqual([]);
  });
  it.each(['validate', 'decrypt'] as const)('%s needs private key and input, never public key', (a) => {
    expect(requirements(a, { publicKey: '', privateKey: '', input: '' }).missing).toEqual(['private key', 'input']);
    expect(requirements(a, { publicKey: '', privateKey: 'k', input: '' }).missing).toEqual(['input']);
    expect(requirements(a, { publicKey: '', privateKey: 'k', input: 'x' }).missing).toEqual([]);
  });
});

describe('checkPair', () => {
  it('ok for fixtures (cert, spki, pkcs1, pkcs8)', async () => {
    for (const pub of ['cert.pem', 'pub-spki.pem'])
      for (const priv of ['key-pkcs8.pem', 'key-pkcs1.pem']) expect((await checkPair(fx(pub), fx(priv))).ok).toBe(true);
  });
  it('not ok for mismatch', async () => {
    const kp = await crypto.subtle.generateKey(
      { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt', 'decrypt']);
    const der = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
    const pem = `-----BEGIN PUBLIC KEY-----\n${btoa(String.fromCharCode(...der))}\n-----END PUBLIC KEY-----\n`;
    const r = await checkPair(pem, fx('key-pkcs8.pem'));
    expect(r.ok).toBe(false);
    expect(r.message).toBeTruthy();
  });
  it('not ok for garbage', async () => {
    expect((await checkPair('nope', fx('key-pkcs8.pem'))).ok).toBe(false);
  });
});
