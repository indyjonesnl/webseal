import { readFile } from 'node:fs/promises';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { run } from '../src/cli/run';

const fx = (n: string) => new URL('./fixtures/' + n, import.meta.url).pathname;

async function cli(argv: string[], env: Record<string, string | undefined> = {}, stdin = '') {
  let out = '';
  let err = '';
  const code = await run(argv, env, {
    stdin: async () => stdin,
    readFile: (p) => readFile(p, 'utf8'),
    stdout: (s) => (out += s),
    stderr: (s) => (err += s),
  });
  return { code, out, err };
}

describe('cli', () => {
  it('seals a secret', async () => {
    const r = await cli(['seal', fx('plain.secret.yaml'), '--public-key', fx('pub-spki.pem')]);
    expect(r.code).toBe(0);
    expect(parse(r.out).kind).toBe('SealedSecret');
  });

  it('seals from stdin', async () => {
    const yaml = await readFile(fx('plain.secret.yaml'), 'utf8');
    const r = await cli(['seal', '-', '--public-key', fx('pub-spki.pem')], {}, yaml);
    expect(r.code).toBe(0);
    expect(parse(r.out).kind).toBe('SealedSecret');
  });

  it('validates with --json, no values', async () => {
    const r = await cli(['validate', fx('strict.sealed.yaml'), '--private-key', fx('key-pkcs1.pem'), '--json']);
    expect(r.code).toBe(0);
    const j = JSON.parse(r.out);
    expect(j.keys.length).toBeGreaterThan(0);
    expect(j.keys.every((k: { ok: boolean }) => k.ok)).toBe(true);
    expect(r.out).not.toContain('admin');
  });

  it('validates human output', async () => {
    const r = await cli(['validate', fx('strict.sealed.yaml'), '--private-key', fx('key-pkcs1.pem')]);
    expect(r.code).toBe(0);
    expect(r.out).toContain('OK');
  });

  it('validate with wrong scope override exits 1', async () => {
    const r = await cli(['validate', fx('strict.sealed.yaml'), '--private-key', fx('key-pkcs1.pem'), '--scope', 'cluster-wide']);
    expect(r.code).toBe(1);
  });

  it('decrypts', async () => {
    const r = await cli(['decrypt', fx('strict.sealed.yaml'), '--private-key', fx('key-pkcs8.pem')]);
    expect(r.code).toBe(0);
    expect(r.out).toContain('admin');
  });

  it('missing private key exits 2', async () => {
    const r = await cli(['decrypt', fx('strict.sealed.yaml')]);
    expect(r.code).toBe(2);
    expect(r.err).toContain('private key');
  });

  it('seal without public key exits 2', async () => {
    const r = await cli(['seal', fx('plain.secret.yaml')]);
    expect(r.code).toBe(2);
    expect(r.err).toContain('public key');
  });

  it('rejects inline PEM in flag', async () => {
    const pem = await readFile(fx('key-pkcs1.pem'), 'utf8');
    const r = await cli(['decrypt', fx('strict.sealed.yaml'), '--private-key', pem]);
    expect(r.code).toBe(2);
    expect(r.err).toContain('pass a file path, not key material');
    expect(r.err).not.toContain('MII');
  });

  it('env var path and PEM work', async () => {
    const a = await cli(['decrypt', fx('strict.sealed.yaml')], { WEBSEAL_PRIVATE_KEY: fx('key-pkcs1.pem') });
    expect(a.code).toBe(0);
    const pem = await readFile(fx('key-pkcs1.pem'), 'utf8');
    const b = await cli(['decrypt', fx('strict.sealed.yaml')], { WEBSEAL_PRIVATE_KEY: pem });
    expect(b.code).toBe(0);
    expect(b.out).toContain('admin');
  });

  it('unknown command / scope exit 2 with usage', async () => {
    const a = await cli(['frobnicate']);
    expect(a.code).toBe(2);
    expect(a.err).toContain('Usage');
    const b = await cli(['seal', fx('plain.secret.yaml'), '--public-key', fx('pub-spki.pem'), '--scope', 'nope']);
    expect(b.code).toBe(2);
    expect(b.err).toContain('Usage');
  });

  it('strict seal of secret without namespace exits 2', async () => {
    const r = await cli(['seal', '--public-key', fx('pub-spki.pem')], {}, 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: x\nstringData:\n  a: b\n');
    expect(r.code).toBe(2);
  });

  it('missing key fails fast without reading stdin', async () => {
    for (const argv of [['decrypt'], ['validate'], ['seal']]) {
      let called = false;
      let err = '';
      const code = await run(argv, {}, {
        stdin: async () => {
          called = true;
          return new Promise<string>(() => {});
        },
        readFile: (p) => readFile(p, 'utf8'),
        stdout: () => {},
        stderr: (x) => (err += x),
      });
      expect(code).toBe(2);
      expect(called).toBe(false);
      expect(err).toContain(argv[0] === 'seal' ? 'public key' : 'private key');
    }
  });

  it('validate with a different valid private key exits 1 without plaintext', async () => {
    const kp = await crypto.subtle.generateKey(
      { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['encrypt', 'decrypt'],
    );
    const der = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
    let bin = '';
    for (const b of der) bin += String.fromCharCode(b);
    const pem = '-----BEGIN PRIVATE KEY-----\n' + btoa(bin).replace(/(.{64})/g, '$1\n') + '\n-----END PRIVATE KEY-----\n';
    const r = await cli(['validate', fx('strict.sealed.yaml'), '--json'], { WEBSEAL_PRIVATE_KEY: pem });
    expect(r.code).toBe(1);
    expect(JSON.parse(r.out).allOk).toBe(false);
    expect(r.out + r.err).not.toContain('admin');
  });

  it('does not echo an unreadable key value', async () => {
    const blob = 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0MTIzNDU2Nzg5';
    const r = await cli(['decrypt', fx('strict.sealed.yaml'), '--private-key', blob]);
    expect(r.code).toBe(2);
    expect(r.err).toContain('Cannot read private key file');
    expect(r.err).not.toContain(blob);
    const e = await cli(['decrypt', fx('strict.sealed.yaml')], { WEBSEAL_PRIVATE_KEY: blob });
    expect(e.code).toBe(2);
    expect(e.err).not.toContain(blob);
  });

  it('public key env var path and PEM both work', async () => {
    const a = await cli(['seal', fx('plain.secret.yaml')], { WEBSEAL_PUBLIC_KEY: fx('pub-spki.pem') });
    expect(a.code).toBe(0);
    const pem = await readFile(fx('pub-spki.pem'), 'utf8');
    const b = await cli(['seal', fx('plain.secret.yaml')], { WEBSEAL_PUBLIC_KEY: pem });
    expect(b.code).toBe(0);
    expect(parse(b.out).kind).toBe('SealedSecret');
  });
});
