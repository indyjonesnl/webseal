import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { parse } from 'yaml';
import { seal, validate, decrypt } from '../src/core/actions';
import { WebsealError } from '../src/core/errors';
import type { Scope } from '../src/core/scope';

const fx = (n: string) => readFileSync(new URL(`./fixtures/${n}`, import.meta.url), 'utf8');
const priv = fx('key-pkcs8.pem');

async function wrongKeyPem() {
  const kp = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt', 'decrypt']);
  const der = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
  return `-----BEGIN PRIVATE KEY-----\n${btoa(String.fromCharCode(...der))}\n-----END PRIVATE KEY-----\n`;
}

describe('validate', () => {
  it.each<[string, Scope]>([
    ['strict.sealed.yaml', 'strict'],
    ['namespace-wide.sealed.yaml', 'namespace-wide'],
    ['cluster-wide.sealed.yaml', 'cluster-wide'],
  ])('%s validates under %s without exposing plaintext', async (f, scope) => {
    const r = await validate({ yaml: fx(f), privateKeyPem: priv });
    expect(r.scope).toBe(scope);
    expect(r.allOk).toBe(true);
    expect(r.keys.map((k) => k.key)).toEqual(['blob', 'password', 'username']);
    const s = JSON.stringify(r);
    expect(s).not.toContain('admin');
    expect(s).not.toContain('s3cr3t!');
  });

  it('forced wrong scope reports the scope it decrypts under', async () => {
    const r = await validate({ yaml: fx('strict.sealed.yaml'), privateKeyPem: priv, scope: 'cluster-wide' });
    expect(r.allOk).toBe(false);
    for (const k of r.keys) {
      expect(k.ok).toBe(false);
      expect(k.decryptsUnder).toBe('strict');
    }
    const s = JSON.stringify(r);
    expect(s).not.toContain('admin');
    expect(s).not.toContain('s3cr3t!');
  });

  it('renamed metadata.name fails with generic hint', async () => {
    const o = parse(fx('strict.sealed.yaml'));
    o.metadata.name = 'other';
    const { stringify } = await import('yaml');
    const r = await validate({ yaml: stringify(o), privateKeyPem: priv });
    expect(r.allOk).toBe(false);
    for (const k of r.keys) {
      expect(k.hint).toBe('failed: wrong key, different name/namespace, or corrupt data');
      expect(k.decryptsUnder).toBeUndefined();
    }
  });

  it('wrong private key fails all keys with generic hint', async () => {
    const r = await validate({ yaml: fx('strict.sealed.yaml'), privateKeyPem: await wrongKeyPem() });
    expect(r.allOk).toBe(false);
    expect(r.keys).toHaveLength(3);
    for (const k of r.keys) expect(k.hint).toBe('failed: wrong key, different name/namespace, or corrupt data');
  });
});

describe('decrypt', () => {
  it('strict fixture: utf8 in stringData, binary in data base64', async () => {
    const o = parse(await decrypt({ yaml: fx('strict.sealed.yaml'), privateKeyPem: priv }));
    expect(o.apiVersion).toBe('v1');
    expect(o.kind).toBe('Secret');
    expect(o.metadata).toEqual({ name: 'mysecret', namespace: 'team-a' });
    expect(o.type).toBe('Opaque');
    expect(o.stringData).toEqual({ username: 'admin', password: 's3cr3t!' });
    expect(o.data).toEqual({ blob: '/+8A' });
  });

  it('preserves a leading UTF-8 BOM in stringData', async () => {
    const y = 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\n  namespace: n\ndata:\n  k: 77u/eA==\n';
    const sealed = await seal({ yaml: y, publicKeyPem: fx('cert.pem'), scope: 'strict' });
    const o = parse(await decrypt({ yaml: sealed, privateKeyPem: priv }));
    expect(o.stringData.k.charCodeAt(0)).toBe(0xfeff);
    expect(o.stringData.k).toBe('\u{feff}x');
  });

  it('wide scopes decrypt too', async () => {
    for (const f of ['namespace-wide.sealed.yaml', 'cluster-wide.sealed.yaml']) {
      const o = parse(await decrypt({ yaml: fx(f), privateKeyPem: priv }));
      expect(o.stringData.username).toBe('admin');
    }
  });

  it('wrong key throws FAILED listing keys', async () => {
    const e = await decrypt({ yaml: fx('strict.sealed.yaml'), privateKeyPem: await wrongKeyPem() }).then(() => null, (x) => x);
    expect(e).toBeInstanceOf(WebsealError);
    expect(e.code).toBe('FAILED');
    expect(e.message).toMatch(/blob.*password.*username/);
  });
});
