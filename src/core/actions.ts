import { stringify } from 'yaml';
import { WebsealError } from './errors';
import { importPublicKey } from './pem';
import { annotationsForScope, oaepLabel, type Scope } from './scope';
import { sealValue } from './crypto';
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
