import { parseAllDocuments } from 'yaml';
import { WebsealError } from './errors';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function parseSingleResource(yaml: string, kind: 'Secret' | 'SealedSecret'): any {
  const docs = parseAllDocuments(yaml).filter((d) => d.contents !== null);
  for (const d of docs) {
    if (d.errors.length) throw new WebsealError(`Invalid YAML: ${d.errors[0].message}`, 'USAGE');
  }
  if (docs.length === 0) throw new WebsealError('Input is empty: expected a YAML ' + kind, 'USAGE');
  if (docs.length > 1) {
    throw new WebsealError(`Input has multiple YAML documents (${docs.length}); provide exactly one ${kind}`, 'USAGE');
  }
  const obj = docs[0].toJS();
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new WebsealError(`Input is not a YAML mapping: expected a ${kind}`, 'USAGE');
  }
  if (obj.kind === 'List') {
    throw new WebsealError(`Kubernetes List is not supported; provide a single ${kind}, not a List`, 'USAGE');
  }
  if (obj.kind !== kind) {
    throw new WebsealError(`Unexpected kind ${JSON.stringify(obj.kind)}: expected ${kind}`, 'USAGE');
  }
  return obj;
}
