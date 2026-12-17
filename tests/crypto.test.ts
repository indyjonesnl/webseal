import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { parse } from 'yaml';
import { sealValue, unsealValue } from '../src/core/crypto';
import { oaepLabel, scopeFromAnnotations, type Scope } from '../src/core/scope';
import { importPublicKey, importPrivateKey } from '../src/core/pem';
import { WebsealError } from '../src/core/errors';

const fx = (n: string) => readFileSync(new URL(`./fixtures/${n}`, import.meta.url), 'utf8');
const enc = (s: string) => new TextEncoder().encode(s);
const dec = (u: Uint8Array) => new TextDecoder().decode(u);

describe('value crypto', () => {
  it('round-trips various values', async () => {
    const pub = await importPublicKey(fx('cert.pem'));
    const priv = await importPrivateKey(fx('key-pkcs8.pem'));
    const label = oaepLabel('strict', 'team-a', 'mysecret');
    const values = [new Uint8Array(0), enc('line1\nline2\n'), enc('héllo\n世界'), new Uint8Array([0xff, 0xef, 0x00])];
    for (const v of values) {
      const out = await unsealValue(priv, await sealValue(pub, v, label), label);
      expect(Array.from(out)).toEqual(Array.from(v));
    }
  });
  it('is randomized', async () => {
    const pub = await importPublicKey(fx('cert.pem'));
    const l = oaepLabel('cluster-wide');
    expect(await sealValue(pub, enc('x'), l)).not.toBe(await sealValue(pub, enc('x'), l));
  });
  it('fails with wrong label', async () => {
    const pub = await importPublicKey(fx('cert.pem'));
    const priv = await importPrivateKey(fx('key-pkcs8.pem'));
    const ct = await sealValue(pub, enc('x'), oaepLabel('strict', 'a', 'b'));
    await expect(unsealValue(priv, ct, oaepLabel('strict', 'a', 'c'))).rejects.toMatchObject({ code: 'FAILED' });
  });
  it('fails on tampered / malformed input', async () => {
    const pub = await importPublicKey(fx('cert.pem'));
    const priv = await importPrivateKey(fx('key-pkcs8.pem'));
    const l = oaepLabel('cluster-wide');
    const ct = await sealValue(pub, enc('secret'), l);
    const bytes = Uint8Array.from(atob(ct), (c) => c.charCodeAt(0));
    bytes[bytes.length - 1] ^= 1;
    const tampered = btoa(String.fromCharCode(...bytes));
    for (const bad of [tampered, '!!!notbase64', '', 'AAA=', btoa('\xff\xff abc')]) {
      const p = unsealValue(priv, bad, l);
      await expect(p).rejects.toBeInstanceOf(WebsealError);
      await expect(p).rejects.toMatchObject({ code: 'FAILED' });
    }
  });
  it.each(['strict', 'namespace-wide', 'cluster-wide'] as Scope[])(
    'decrypts every kubeseal %s fixture value',
    async (scope) => {
      const priv = await importPrivateKey(fx('key-pkcs8.pem'));
      const doc = parse(fx(`${scope}.sealed.yaml`));
      expect(scopeFromAnnotations(doc.metadata.annotations)).toBe(scope);
      const label = oaepLabel(scope, doc.metadata.namespace, doc.metadata.name);
      const data = doc.spec.encryptedData as Record<string, string>;
      expect(Object.keys(data).sort()).toEqual(['blob', 'password', 'username']);
      expect(dec(await unsealValue(priv, data.username, label))).toBe('admin');
      expect(dec(await unsealValue(priv, data.password, label))).toBe('s3cr3t!');
      expect(Array.from(await unsealValue(priv, data.blob, label))).toEqual([0xff, 0xef, 0x00]);
    },
  );
});
