import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { importPublicKey, importPrivateKey, keysArePair, decodePemBlocks } from '../src/core/pem';
import { WebsealError } from '../src/core/errors';

const fx = (n: string) => readFileSync(new URL(`./fixtures/${n}`, import.meta.url), 'utf8');

describe('pem', () => {
  it('imports cert PEM', async () => {
    const k = await importPublicKey(fx('cert.pem'));
    expect(k.type).toBe('public');
    expect(k.usages).toContain('encrypt');
    expect((k.algorithm as RsaHashedKeyAlgorithm).hash.name).toBe('SHA-256');
  });
  it('imports SPKI PEM', async () => {
    const k = await importPublicKey(fx('pub-spki.pem'));
    expect(k.type).toBe('public');
  });
  it('imports PKCS#1 and PKCS#8 private keys', async () => {
    for (const n of ['key-pkcs1.pem', 'key-pkcs8.pem']) {
      const k = await importPrivateKey(fx(n));
      expect(k.type).toBe('private');
      expect(k.usages).toContain('decrypt');
      expect(k.extractable).toBe(true);
    }
  });
  it('cert and key from fixtures are a pair', async () => {
    const pub = await importPublicKey(fx('cert.pem'));
    expect(await keysArePair(pub, await importPrivateKey(fx('key-pkcs1.pem')))).toBe(true);
    expect(await keysArePair(pub, await importPrivateKey(fx('key-pkcs8.pem')))).toBe(true);
    expect(await keysArePair(await importPublicKey(fx('pub-spki.pem')), await importPrivateKey(fx('key-pkcs8.pem')))).toBe(true);
  });
  it('keysArePair false for a freshly generated other key', async () => {
    const other = await crypto.subtle.generateKey(
      { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['encrypt', 'decrypt'],
    );
    const pub = await importPublicKey(fx('cert.pem'));
    expect(await keysArePair(pub, other.privateKey)).toBe(false);
  });
  it('tolerates CRLF, surrounding whitespace, missing trailing newline', async () => {
    const mangled = '  \n\t' + fx('cert.pem').trim().replace(/\n/g, '\r\n') + '  ';
    const k = await importPublicKey(mangled);
    expect(k.type).toBe('public');
    const p = await importPrivateKey('\r\n' + fx('key-pkcs8.pem').trim().replace(/\n/g, '\r\n'));
    expect(p.type).toBe('private');
  });
  it('rejects ENCRYPTED PRIVATE KEY with message containing "passphrase"', async () => {
    const pem = '-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n';
    const err = await importPrivateKey(pem).catch((e) => e);
    expect(err).toBeInstanceOf(WebsealError);
    expect(err.code).toBe('USAGE');
    expect(err.message).toContain('passphrase');
  });
  it('uses first RSA block of a multi-block PEM', async () => {
    const multi = '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n'.replaceAll('CERTIFICATE', 'DSA PARAMETERS') + fx('key-pkcs1.pem') + fx('key-pkcs8.pem');
    expect(decodePemBlocks(multi).length).toBe(3);
    const k = await importPrivateKey(multi);
    const pub = await importPublicKey(fx('cert.pem'));
    expect(await keysArePair(pub, k)).toBe(true);
    const pubMulti = fx('key-pkcs8.pem') + fx('cert.pem') + fx('pub-spki.pem');
    expect((await importPublicKey(pubMulti)).type).toBe('public');
  });
  it('garbage input throws WebsealError code USAGE', async () => {
    for (const bad of ['', 'hello', '-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----']) {
      const e1 = await importPublicKey(bad).catch((e) => e);
      expect(e1).toBeInstanceOf(WebsealError);
      expect(e1.code).toBe('USAGE');
      const e2 = await importPrivateKey(bad).catch((e) => e);
      expect(e2).toBeInstanceOf(WebsealError);
      expect(e2.code).toBe('USAGE');
    }
  });
});
