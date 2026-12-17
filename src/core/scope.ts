import { WebsealError } from './errors';

export type Scope = 'strict' | 'namespace-wide' | 'cluster-wide';
export const SCOPES: Scope[] = ['strict', 'namespace-wide', 'cluster-wide'];

const NS_ANNOTATION = 'sealedsecrets.bitnami.com/namespace-wide';
const CLUSTER_ANNOTATION = 'sealedsecrets.bitnami.com/cluster-wide';

export function oaepLabel(scope: Scope, ns?: string, name?: string): Uint8Array {
  const enc = new TextEncoder();
  switch (scope) {
    case 'strict':
      if (!ns) throw new WebsealError('namespace is required for strict scope', 'USAGE');
      if (!name) throw new WebsealError('name is required for strict scope', 'USAGE');
      return enc.encode(`${ns}/${name}`);
    case 'namespace-wide':
      if (!ns) throw new WebsealError('namespace is required for namespace-wide scope', 'USAGE');
      return enc.encode(ns);
    case 'cluster-wide':
      return new Uint8Array(0);
  }
}

export function scopeFromAnnotations(a?: Record<string, string>): Scope {
  if (a?.[CLUSTER_ANNOTATION] === 'true') return 'cluster-wide';
  if (a?.[NS_ANNOTATION] === 'true') return 'namespace-wide';
  return 'strict';
}

export function annotationsForScope(scope: Scope): Record<string, string> {
  if (scope === 'cluster-wide') return { [CLUSTER_ANNOTATION]: 'true' };
  if (scope === 'namespace-wide') return { [NS_ANNOTATION]: 'true' };
  return {};
}
