import { describe, it, expect } from 'vitest';
import { encodePub, decodePub } from '../src/web/url';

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
