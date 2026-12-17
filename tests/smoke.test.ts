import { describe, it, expect } from 'vitest';
import * as core from '../src/core/index';

describe('smoke', () => {
  it('has Web Crypto', () => {
    expect(globalThis.crypto.subtle).toBeDefined();
  });
  it('core index resolves', () => {
    expect(core.VERSION).toBe('0.1.0');
  });
});
