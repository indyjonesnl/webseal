import { stringify } from 'yaml';
import { WebsealError } from './errors';
import { importPrivateKey, importPublicKey, keysArePair } from './pem';
import { annotationsForScope, oaepLabel, scopeFromAnnotations, SCOPES, type Scope } from './scope';
import { sealValue, unsealValue } from './crypto';
import { parseSingleResource } from './secret';

const enc = new TextEncoder();

function decodeBase64(key: string, v: unknown): Uint8Array {
  const s = String(v).replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 !== 0) {
    throw new WebsealError(`Value for key "${key}" in data is not valid base64`, 'USAGE');
  }
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

function omitEmpty<T extends Record<string, unknown>>(o: T): Partial<T> {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as Partial<T>;
}

const nonEmpty = (o: Record<string, string> | undefined) => (o && Object.keys(o).length ? o : undefined);

export async function seal(input: { yaml: string; publicKeyPem: string; scope: Scope }): Promise<string> {
  const secret = parseSingleResource(input.yaml, 'Secret');
  const meta = secret.metadata ?? {};
  const name: string | undefined = meta.name;
  const namespace: string | undefined = meta.namespace;
  const label = oaepLabel(input.scope, namespace, name);

  const values = new Map<string, Uint8Array>();
  for (const [k, v] of Object.entries(secret.data ?? {})) values.set(k, decodeBase64(k, v));
  for (const [k, v] of Object.entries(secret.stringData ?? {})) values.set(k, enc.encode(String(v)));
  if (values.size === 0) throw new WebsealError('Secret has no data or stringData to seal', 'USAGE');

  const pub = await importPublicKey(input.publicKeyPem);
  const encryptedData: Record<string, string> = {};
  for (const k of [...values.keys()].sort()) encryptedData[k] = await sealValue(pub, values.get(k)!, label);

  const scopeAnn = annotationsForScope(input.scope);
  const kept = Object.fromEntries(
    Object.entries((meta.annotations ?? {}) as Record<string, string>).filter(([k]) => !k.startsWith('kubectl.kubernetes.io/')),
  );
  const templateAnn = nonEmpty({ ...kept, ...scopeAnn });

  const sealed = {
    apiVersion: 'bitnami.com/v1alpha1',
    kind: 'SealedSecret',
    metadata: omitEmpty({ annotations: nonEmpty(scopeAnn), name, namespace }),
    spec: {
      encryptedData,
      template: omitEmpty({
        metadata: omitEmpty({ annotations: templateAnn, labels: nonEmpty(meta.labels), name, namespace }),
        type: secret.type,
      }),
    },
  };
  return stringify(sealed);
}

// ---- validate / decrypt ----

export type KeyStatus = { key: string; ok: boolean; hint?: string; decryptsUnder?: Scope };
export type ValidateResult = { scope: Scope; keys: KeyStatus[]; allOk: boolean };

const GENERIC_HINT = 'failed: wrong key, different name/namespace, or corrupt data';

type Parsed = {
  name?: string;
  namespace?: string;
  scope: Scope;
  encrypted: [string, string][];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  template: any;
};

function parseSealed(yaml: string): Parsed {
  const s = parseSingleResource(yaml, 'SealedSecret');
  const meta = s.metadata ?? {};
  const tmeta = s.spec?.template?.metadata ?? {};
  const encrypted = Object.entries((s.spec?.encryptedData ?? {}) as Record<string, unknown>).map(
    ([k, v]) => [k, String(v)] as [string, string],
  );
  if (encrypted.length === 0) throw new WebsealError('SealedSecret has no spec.encryptedData', 'USAGE');
  return {
    name: meta.name ?? tmeta.name,
    namespace: meta.namespace ?? tmeta.namespace,
    scope: scopeFromAnnotations(meta.annotations ?? tmeta.annotations),
    encrypted,
    template: s.spec?.template ?? {},
  };
}

async function tryUnseal(priv: CryptoKey, p: Parsed, scope: Scope, b64: string): Promise<Uint8Array | null> {
  try {
    return await unsealValue(priv, b64, oaepLabel(scope, p.namespace, p.name));
  } catch {
    return null;
  }
}

export async function validate(input: { yaml: string; privateKeyPem: string; scope?: Scope }): Promise<ValidateResult> {
  const p = parseSealed(input.yaml);
  const scope = input.scope ?? p.scope;
  const priv = await importPrivateKey(input.privateKeyPem);
  const keys: KeyStatus[] = [];
  for (const [key, b64] of p.encrypted) {
    const pt = await tryUnseal(priv, p, scope, b64);
    if (pt) {
      pt.fill(0);
      keys.push({ key, ok: true });
      continue;
    }
    let other: Scope | undefined;
    for (const s of SCOPES.filter((x) => x !== scope)) {
      const r = await tryUnseal(priv, p, s, b64);
      if (r) {
        r.fill(0);
        other = s;
        break;
      }
    }
    keys.push(other ? { key, ok: false, hint: `decrypts under scope ${other}`, decryptsUnder: other } : { key, ok: false, hint: GENERIC_HINT });
  }
  return { scope, keys, allOk: keys.every((k) => k.ok) };
}

export async function decrypt(input: { yaml: string; privateKeyPem: string; scope?: Scope }): Promise<string> {
  const p = parseSealed(input.yaml);
  const scope = input.scope ?? p.scope;
  const priv = await importPrivateKey(input.privateKeyPem);
  const stringData: Record<string, string> = {};
  const data: Record<string, string> = {};
  const failed: string[] = [];
  const dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  for (const [key, b64] of p.encrypted) {
    const pt = await tryUnseal(priv, p, scope, b64);
    if (!pt) {
      failed.push(key);
      continue;
    }
    try {
      stringData[key] = dec.decode(pt);
    } catch {
      let bin = '';
      for (const b of pt) bin += String.fromCharCode(b);
      data[key] = btoa(bin);
    }
  }
  if (failed.length) {
    throw new WebsealError(`Decryption failed for key(s): ${failed.join(', ')} (wrong key, scope, name/namespace, or corrupt data)`, 'FAILED');
  }
  const tm = p.template.metadata ?? {};
  const secret = {
    apiVersion: 'v1',
    kind: 'Secret',
    metadata: omitEmpty({
      annotations: nonEmpty(tm.annotations),
      labels: nonEmpty(tm.labels),
      name: p.name,
      namespace: p.namespace,
    }),
    type: p.template.type,
    ...(Object.keys(data).length ? { data } : {}),
    ...(Object.keys(stringData).length ? { stringData } : {}),
  };
  return stringify(omitEmpty(secret));
}

// ---- requirements / key pair ----

export type Action = 'seal' | 'validate' | 'decrypt';
type Missing = 'public key' | 'private key' | 'input';

export function requirements(action: Action, s: { publicKey: string; privateKey: string; input: string }): { missing: Missing[] } {
  const missing: Missing[] = [];
  if (action === 'seal' && !s.publicKey) missing.push('public key');
  if (action !== 'seal' && !s.privateKey) missing.push('private key');
  if (!s.input) missing.push('input');
  return { missing };
}

export async function checkPair(publicKeyPem: string, privateKeyPem: string): Promise<{ ok: boolean; message?: string }> {
  try {
    const ok = await keysArePair(await importPublicKey(publicKeyPem), await importPrivateKey(privateKeyPem));
    return ok ? { ok } : { ok, message: 'Public and private key do not belong together' };
  } catch (e) {
    return { ok: false, message: e instanceof Error ? e.message : String(e) };
  }
}
