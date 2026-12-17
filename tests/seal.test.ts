import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { parse } from 'yaml';
import { seal } from '../src/core/actions';
import { unsealValue } from '../src/core/crypto';
import { oaepLabel, type Scope } from '../src/core/scope';
import { importPrivateKey } from '../src/core/pem';
import { WebsealError } from '../src/core/errors';

const fx = (n: string) => readFileSync(new URL(`./fixtures/${n}`, import.meta.url), 'utf8');
const dec = (u: Uint8Array) => new TextDecoder().decode(u);
const cert = fx('cert.pem');
const plain = fx('plain.secret.yaml');

async function usage(p: Promise<unknown>, re: RegExp) {
  const e = await p.then(() => null, (x) => x);
  expect(e).toBeInstanceOf(WebsealError);
  expect(e.code).toBe('USAGE');
  expect(e.message).toMatch(re);
}

describe('seal', () => {
  it('strict: 3 keys, no scope annotation, kubeseal-like layout', async () => {
    const out = await seal({ yaml: plain, publicKeyPem: cert, scope: 'strict' });
    const o = parse(out);
    expect(o.apiVersion).toBe('bitnami.com/v1alpha1');
    expect(o.kind).toBe('SealedSecret');
    expect(o.metadata).toEqual({ name: 'mysecret', namespace: 'team-a' });
    expect(Object.keys(o.spec.encryptedData)).toEqual(['blob', 'password', 'username']);
    expect(o.spec.template).toEqual({ metadata: { name: 'mysecret', namespace: 'team-a' }, type: 'Opaque' });
    const ref = parse(fx('strict.sealed.yaml'));
    expect(Object.keys(o)).toEqual(Object.keys(ref));
    expect(Object.keys(o.spec)).toEqual(Object.keys(ref.spec));
    expect(out).not.toMatch(/cluster-wide|namespace-wide/);
  });

  it.each<[Scope, string | null]>([
    ['strict', null],
    ['namespace-wide', 'sealedsecrets.bitnami.com/namespace-wide'],
    ['cluster-wide', 'sealedsecrets.bitnami.com/cluster-wide'],
  ])('%s: annotation and decryptable values', async (scope, ann) => {
    const o = parse(await seal({ yaml: plain, publicKeyPem: cert, scope }));
    if (ann) {
      expect(o.metadata.annotations).toEqual({ [ann]: 'true' });
      expect(o.spec.template.metadata.annotations).toEqual({ [ann]: 'true' });
    } else expect(o.metadata.annotations).toBeUndefined();
    const priv = await importPrivateKey(fx('key-pkcs8.pem'));
    const label = oaepLabel(scope, 'team-a', 'mysecret');
    const want: Record<string, string> = { username: 'admin', password: 's3cr3t!' };
    for (const [k, v] of Object.entries(want)) expect(dec(await unsealValue(priv, o.spec.encryptedData[k], label))).toBe(v);
    expect(Array.from(await unsealValue(priv, o.spec.encryptedData.blob, label))).toEqual([0xff, 0xef, 0x00]);
  });

  it('stringData wins over data; template keeps labels/annotations minus kubectl.kubernetes.io/*', async () => {
    const y = `apiVersion: v1
kind: Secret
metadata:
  name: s
  namespace: n
  labels: {app: x}
  annotations:
    kubectl.kubernetes.io/last-applied-configuration: "{}"
    keep: me
type: kubernetes.io/basic-auth
data: {k: b2xk}
stringData: {k: new}
`;
    const o = parse(await seal({ yaml: y, publicKeyPem: cert, scope: 'strict' }));
    expect(o.spec.template.metadata).toEqual({ annotations: { keep: 'me' }, labels: { app: 'x' }, name: 's', namespace: 'n' });
    expect(o.spec.template.type).toBe('kubernetes.io/basic-auth');
    const priv = await importPrivateKey(fx('key-pkcs8.pem'));
    expect(dec(await unsealValue(priv, o.spec.encryptedData.k, oaepLabel('strict', 'n', 's')))).toBe('new');
  });

  it('rejects bad input with distinct USAGE messages', async () => {
    const s = (yaml: string, scope: Scope = 'strict') => seal({ yaml, publicKeyPem: cert, scope });
    await usage(s('data: {a: "!!!"}\nkind: Secret\nmetadata: {name: a, namespace: b}'), /"a".*base64/i);
    await usage(s('kind: List\nitems: []'), /List/);
    await usage(s(plain + '---\n' + plain), /multiple|one document|single/i);
    await usage(s('kind: ConfigMap\nmetadata: {name: a}'), /ConfigMap.*Secret|expected.*Secret/i);
    await usage(s('a: [unclosed'), /yaml/i);
    await usage(s('kind: Secret\nmetadata: {name: a}\nstringData: {x: y}'), /namespace/);
  });
});
