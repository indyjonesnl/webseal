// @vitest-environment jsdom
import { describe, it, expect } from 'vitest';
import { encodePub, decodePub, isValidNamespace, readNsFromUrl, writeNsToUrl, writePubToUrl } from '../src/web/url';

describe('url', () => {
  it('round-trips a multi-line PEM', () => {
    const pem = '-----BEGIN CERTIFICATE-----\nMIIB+/ab==\nüñí\n-----END CERTIFICATE-----\n';
    const enc = encodePub(pem);
    expect(enc).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(decodePub(enc)).toBe(pem);
  });
  it('returns null for malformed input', () => {
    expect(decodePub('%%%')).toBeNull();
    expect(decodePub('a')).toBeNull();
  });
});

describe('namespace url helpers', () => {
  it('validates DNS-1123 labels', () => {
    expect(isValidNamespace('default')).toBe(true);
    expect(isValidNamespace('team-a1')).toBe(true);
    expect(isValidNamespace('')).toBe(false);
    expect(isValidNamespace('Team')).toBe(false);
    expect(isValidNamespace('-a')).toBe(false);
    expect(isValidNamespace('a-')).toBe(false);
    expect(isValidNamespace('a'.repeat(63))).toBe(true);
    expect(isValidNamespace('a'.repeat(64))).toBe(false);
  });
  it('reads ns from the URL', () => {
    expect(readNsFromUrl({ search: '' } as Location)).toEqual({});
    expect(readNsFromUrl({ search: '?ns=team-a' } as Location)).toEqual({ ns: 'team-a' });
    expect(readNsFromUrl({ search: '?ns=Bad_NS' } as Location).error).toMatch(/not valid/);
  });
  it('write helpers preserve other params', () => {
    history.replaceState(null, '', '/?x=1&pub=abc');
    writeNsToUrl('team-a');
    expect(location.search).toContain('x=1');
    expect(location.search).toContain('pub=abc');
    expect(location.search).toContain('ns=team-a');
    writePubToUrl('');
    expect(location.search).toContain('ns=team-a');
    expect(location.search).not.toContain('pub=');
    writeNsToUrl(null);
    expect(location.search).toBe('?x=1');
  });
});
