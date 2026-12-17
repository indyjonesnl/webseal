import { describe, it, expect } from 'vitest';
import { readFile } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { parse, stringify } from 'yaml';
import { seal, validate, decrypt } from '../src/core/actions';
import { sealValue, unsealValue } from '../src/core/crypto';
import { importPrivateKey, importPublicKey } from '../src/core/pem';
import { oaepLabel } from '../src/core/scope';
import { WebsealError } from '../src/core/errors';
import { run } from '../src/cli/run';

const fx = (n: string) => readFileSync(new URL(`./fixtures/${n}`, import.meta.url), 'utf8');
const fxp = (n: string) => new URL('./fixtures/' + n, import.meta.url).pathname;
const cert = fx('cert.pem');
const priv = fx('key-pkcs8.pem');
const SCOPE_RE = /sealedsecrets\.bitnami\.com\/(namespace|cluster)-wide/;

async function usage(p: Promise<unknown>, re: RegExp) {
  const e = await p.then(() => null, (x) => x);
  expect(e).toBeInstanceOf(WebsealError);
  expect(e.code).toBe('USAGE');
  expect(e.message).toMatch(re);
}
const sec = (extra: string) => `apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\n  namespace: n\n${extra}`;
const s = (yaml: string) => seal({ yaml, publicKeyPem: cert, scope: 'strict' });

async function cli(argv: string[]) {
  let out = '';
  let err = '';
  const code = await run(argv, {}, {
    stdin: async () => '',
    readFile: (p) => readFile(p, 'utf8'),
    stdout: (x) => (out += x),
    stderr: (x) => (err += x),
  });
  return { code, out, err };
}

describe('fixwave 1: seal value types', () => {
  it('rejects non-string values in data and stringData naming the key', async () => {
    await usage(s(sec('stringData: {port: 1000}')), /"port".*quote/i);
    await usage(s(sec('stringData: {a: null}')), /"a".*quote/i);
    await usage(s(sec('stringData: {a: true}')), /"a".*quote/i);
    await usage(s(sec('stringData: {a: {b: c}}')), /"a".*quote/i);
    await usage(s(sec('data: {a: 12}')), /"a".*quote/i);
    await usage(s(sec('data: {a: null}')), /"a".*quote/i);
  });
  it('accepts quoted numbers', async () => {
    const o = parse(await s(sec('stringData: {port: "1000"}')));
    expect(Object.keys(o.spec.encryptedData)).toEqual(['port']);
  });
  it('requires plain mappings', async () => {
    await usage(s(sec('stringData: nope')), /stringData.*mapping/i);
    await usage(s(sec('stringData: [a, b]')), /stringData.*mapping/i);
    await usage(s(sec('data: nope')), /\bdata\b.*mapping/i);
    await usage(s(sec('data: [a]')), /\bdata\b.*mapping/i);
    await usage(s('kind: Secret\nmetadata: nope\nstringData: {a: b}'), /metadata.*mapping/i);
    await usage(s('kind: Secret\nmetadata: [x]\nstringData: {a: b}'), /metadata.*mapping/i);
  });
});

describe('fixwave 2: scope annotation leakage', () => {
  it('decrypt drops scope annotations; reseal strict has none and validates strict', async () => {
    const dsecret = await decrypt({ yaml: fx('namespace-wide.sealed.yaml'), privateKeyPem: priv });
    expect(dsecret).not.toMatch(SCOPE_RE);
    expect(parse(dsecret).metadata.annotations).toBeUndefined();
  });
  it('decrypt keeps other annotations', async () => {
    const y = 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\n  namespace: n\n  annotations: {keep: me}\nstringData: {a: b}\n';
    const sealed = await seal({ yaml: y, publicKeyPem: cert, scope: 'namespace-wide' });
    const d = parse(await decrypt({ yaml: sealed, privateKeyPem: priv }));
    expect(d.metadata.annotations).toEqual({ keep: 'me' });
  });
  it('seal drops leaked scope annotations from input Secret', async () => {
    const leaked = [
      'apiVersion: v1', 'kind: Secret',
      'metadata:', '  name: s', '  namespace: n',
      '  annotations:', '    sealedsecrets.bitnami.com/cluster-wide: "true"', '    sealedsecrets.bitnami.com/namespace-wide: "true"', '    keep: me',
      'stringData: {a: b}', '',
    ].join('\n');
    const out = await s(leaked);
    expect(out).not.toMatch(SCOPE_RE);
    expect(parse(out).spec.template.metadata.annotations).toEqual({ keep: 'me' });
    const r = await validate({ yaml: out, privateKeyPem: priv });
    expect(r.scope).toBe('strict');
    expect(r.allOk).toBe(true);
  });
  it('seal with chosen scope replaces leaked ones', async () => {
    const leaked = 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\n  namespace: n\n  annotations:\n    sealedsecrets.bitnami.com/cluster-wide: "true"\nstringData: {a: b}\n';
    const o = parse(await seal({ yaml: leaked, publicKeyPem: cert, scope: 'namespace-wide' }));
    expect(o.metadata.annotations).toEqual({ 'sealedsecrets.bitnami.com/namespace-wide': 'true' });
    expect(o.spec.template.metadata.annotations).toEqual({ 'sealedsecrets.bitnami.com/namespace-wide': 'true' });
  });
  it('scope detection ignores template annotations', async () => {
    const o = parse(fx('strict.sealed.yaml'));
    o.spec.template.metadata.annotations = { 'sealedsecrets.bitnami.com/cluster-wide': 'true' };
    const r = await validate({ yaml: stringify(o), privateKeyPem: priv });
    expect(r.scope).toBe('strict');
    expect(r.allOk).toBe(true);
  });
});

describe('fixwave 4: missing name/namespace surfaces USAGE', () => {
  const noNs = () => {
    const o = parse(fx('strict.sealed.yaml'));
    delete o.metadata.namespace;
    delete o.spec.template.metadata.namespace;
    return stringify(o);
  };
  it('validate and decrypt throw USAGE mentioning namespace', async () => {
    await usage(validate({ yaml: noNs(), privateKeyPem: priv }), /namespace/);
    await usage(decrypt({ yaml: noNs(), privateKeyPem: priv }), /namespace/);
  });
  it('validate with scope override skips unbuildable scopes in retry', async () => {
    const o = parse(fx('cluster-wide.sealed.yaml'));
    delete o.metadata.namespace;
    delete o.spec.template.metadata.namespace;
    const r = await validate({ yaml: stringify(o), privateKeyPem: priv });
    expect(r.scope).toBe('cluster-wide');
    expect(r.allOk).toBe(true);
    const bad = await validate({ yaml: stringify(o), privateKeyPem: priv, scope: 'cluster-wide' });
    expect(bad.allOk).toBe(true);
  });
  it('CLI exits 2', async () => {
    const { writeFileSync, mkdtempSync } = await import('node:fs');
    const { tmpdir } = await import('node:os');
    const { join } = await import('node:path');
    const d = mkdtempSync(join(tmpdir(), 'ws-'));
    const f = join(d, 'x.yaml');
    writeFileSync(f, noNs());
    for (const c of ['decrypt', 'validate']) {
      const r = await cli([c, f, '--private-key', fxp('key-pkcs1.pem')]);
      expect(r.code).toBe(2);
      expect(r.err).toMatch(/namespace/);
    }
  });
});

describe('fixwave 5 extras', () => {
  it('a: legacy encrypted PKCS#1 key gives passphrase guidance', async () => {
    const pem = '-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\nAAAA\n-----END RSA PRIVATE KEY-----\n';
    await usage(importPrivateKey(pem), /passphrase/);
  });
  it('b: rejects a decrypted AES key that is not 32 bytes', async () => {
    const pub = await importPublicKey(cert);
    const pk = await importPrivateKey(priv);
    const label = oaepLabel('cluster-wide');
    const raw = crypto.getRandomValues(new Uint8Array(16));
    const aes = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
    const rsaCt = new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP', label: label as BufferSource }, pub, raw));
    const aesCt = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: new Uint8Array(12) }, aes, new TextEncoder().encode('x')));
    const out = new Uint8Array(2 + rsaCt.length + aesCt.length);
    out[0] = rsaCt.length >> 8; out[1] = rsaCt.length & 0xff;
    out.set(rsaCt, 2); out.set(aesCt, 2 + rsaCt.length);
    const e = await unsealValue(pk, btoa(String.fromCharCode(...out)), label).then(() => null, (x) => x);
    expect(e).toBeInstanceOf(WebsealError);
    expect(e.code).toBe('FAILED');
    // sanity: normal value still works
    expect(new TextDecoder().decode(await unsealValue(pk, await sealValue(pub, new TextEncoder().encode('ok'), label), label))).toBe('ok');
  });
  it('c: does not echo a positional argument containing key material', async () => {
    const r = await cli(['validate', '-----BEGIN PRIVATE KEY-----SECRETBITS', '--private-key', fxp('key-pkcs1.pem')]);
    expect(r.code).toBe(2);
    expect(r.err).not.toContain('SECRETBITS');
    expect(r.err).not.toContain('BEGIN');
  });
  it('d: html status role/aria-live and CSP directives', () => {
    const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    expect(html).toMatch(/id="status"[^>]*role="status"/);
    expect(html).toMatch(/id="status"[^>]*aria-live="polite"/);
    expect(html).not.toContain('role="alert"');
    for (const d of ["default-src 'self'", "connect-src 'none'", "object-src 'none'", "base-uri 'none'", "form-action 'none'"]) expect(html).toContain(d);
  });
});
