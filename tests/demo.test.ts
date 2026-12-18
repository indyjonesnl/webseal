import { describe, it, expect, vi, afterEach } from 'vitest';
import { generateDemoKeys, toPem } from '../src/web/demo';
import { importPublicKey, importPrivateKey, keysArePair } from '../src/core/pem';
import { seal, decrypt, validate, checkPair } from '../src/core/actions';
import { exampleSecret } from '../src/web/example';
import { WebsealError } from '../src/core/errors';

afterEach(() => vi.unstubAllGlobals());

describe('demo keys', () => {
  it('toPem wraps at 64 chars with BEGIN/END PUBLIC KEY lines', () => {
    const der = new Uint8Array(100).fill(7).buffer;
    const pem = toPem('PUBLIC KEY', der);
    const lines = pem.split('\n');
    expect(lines[0]).toBe('-----BEGIN PUBLIC KEY-----');
    expect(lines[lines.length - 2]).toBe('-----END PUBLIC KEY-----');
    expect(lines[lines.length - 1]).toBe('');
    for (const l of lines.slice(1, -2)) expect(l.length).toBeLessThanOrEqual(64);
    expect(lines[1].length).toBe(64);
  });
  it('generated keys have the PUBLIC KEY and PRIVATE KEY labels', async () => {
    const k = await generateDemoKeys();
    expect(k.publicKeyPem.startsWith('-----BEGIN PUBLIC KEY-----\n')).toBe(true);
    expect(k.privateKeyPem.startsWith('-----BEGIN PRIVATE KEY-----\n')).toBe(true);
  });
  it('generated keys import with the app parsers and form a pair', async () => {
    const k = await generateDemoKeys();
    const pub = await importPublicKey(k.publicKeyPem);
    const priv = await importPrivateKey(k.privateKeyPem);
    expect(await keysArePair(pub, priv)).toBe(true);
  });
  it('two calls give different keys', async () => {
    const a = await generateDemoKeys();
    const b = await generateDemoKeys();
    expect(a.publicKeyPem).not.toBe(b.publicKeyPem);
  });
  it('seal then decrypt round trip works with the generated pair', async () => {
    const k = await generateDemoKeys();
    const sealed = await seal({ yaml: exampleSecret(), publicKeyPem: k.publicKeyPem, scope: 'namespace-wide' });
    expect(sealed).not.toContain('change-me');
    const out = await decrypt({ yaml: sealed, privateKeyPem: k.privateKeyPem });
    expect(out).toContain('change-me');
    expect((await checkPair(k.publicKeyPem, k.privateKeyPem)).ok).toBe(true);
  });
  it('strict-scope round trip works with the generated pair and fails when forced to cluster-wide', async () => {
    const k = await generateDemoKeys();
    const sealed = await seal({ yaml: exampleSecret(), publicKeyPem: k.publicKeyPem, scope: 'strict' });
    expect(sealed).not.toContain('change-me');
    const out = await decrypt({ yaml: sealed, privateKeyPem: k.privateKeyPem });
    expect(out).toContain('admin');
    expect(out).toContain('change-me');
    const v = await validate({ yaml: sealed, privateKeyPem: k.privateKeyPem, scope: 'cluster-wide' });
    expect(v.allOk).toBe(false);
    await expect(decrypt({ yaml: sealed, privateKeyPem: k.privateKeyPem, scope: 'cluster-wide' })).rejects.toThrow();
  });
  it('throws a clear WebsealError when crypto.subtle is unavailable', async () => {
    vi.stubGlobal('crypto', {});
    const p = generateDemoKeys();
    await expect(p).rejects.toBeInstanceOf(WebsealError);
    await expect(p).rejects.toThrow(/secure context/i);
  });
  it('generation finishes in under 5 seconds', async () => {
    const t = performance.now();
    await generateDemoKeys();
    expect(performance.now() - t).toBeLessThan(5000);
  });
});
