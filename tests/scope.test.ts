import { describe, it, expect } from 'vitest';
import { oaepLabel, scopeFromAnnotations, annotationsForScope, SCOPES } from '../src/core/scope';
import { WebsealError } from '../src/core/errors';

const dec = (u: Uint8Array) => new TextDecoder().decode(u);

describe('scope', () => {
  it('lists scopes', () => {
    expect(SCOPES).toEqual(['strict', 'namespace-wide', 'cluster-wide']);
  });
  it('computes OAEP labels', () => {
    expect(dec(oaepLabel('strict', 'team-a', 'mysecret'))).toBe('team-a/mysecret');
    expect(dec(oaepLabel('namespace-wide', 'team-a'))).toBe('team-a');
    expect(oaepLabel('cluster-wide').length).toBe(0);
  });
  it('throws USAGE naming the missing field', () => {
    expect(() => oaepLabel('strict', 'team-a')).toThrow(/name/);
    expect(() => oaepLabel('strict', undefined, 'x')).toThrow(/namespace/);
    expect(() => oaepLabel('namespace-wide')).toThrow(/namespace/);
    try {
      oaepLabel('strict', 'team-a');
    } catch (e) {
      expect(e).toBeInstanceOf(WebsealError);
      expect((e as WebsealError).code).toBe('USAGE');
    }
  });
  it('round-trips annotations', () => {
    for (const s of SCOPES) expect(scopeFromAnnotations(annotationsForScope(s))).toBe(s);
    expect(scopeFromAnnotations(undefined)).toBe('strict');
    expect(annotationsForScope('strict')).toEqual({});
  });
  it('cluster-wide wins over namespace-wide; non-"true" ignored', () => {
    expect(
      scopeFromAnnotations({
        'sealedsecrets.bitnami.com/cluster-wide': 'true',
        'sealedsecrets.bitnami.com/namespace-wide': 'true',
      }),
    ).toBe('cluster-wide');
    expect(scopeFromAnnotations({ 'sealedsecrets.bitnami.com/cluster-wide': 'false' })).toBe('strict');
  });
});
