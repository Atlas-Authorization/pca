import { describe, expect, it } from 'vitest';
import { healthTestBytes, proportionCutoff } from './entropy';

describe('proportionCutoff domain and sub-integer entropy', () => {
  it('refuses h = 0 with the exact range message', () => {
    expect(() => proportionCutoff(0, 512)).toThrow(new RangeError('proportionCutoff: h must be a multiple of 1/8 in [1/8, 64]'));
  });
  it('accepts the smallest and largest h (1/8 and 64)', () => {
    expect(proportionCutoff(0.125, 512)).toBe(497);
    expect(proportionCutoff(64, 512)).toBe(1);
  });
  it('applies the 1/4 and 1/8 fractional steps of 2^-h', () => {
    expect(proportionCutoff(0.25, 512)).toBe(468);
    expect(proportionCutoff(0.375, 512)).toBe(439);
    expect(proportionCutoff(0.625, 512)).toBe(383);
    expect(proportionCutoff(0.75, 512)).toBe(357);
    expect(proportionCutoff(0.875, 512)).toBe(333);
  });
  it('accepts the maximum window and refuses one more, with the exact message', () => {
    expect(proportionCutoff(8, 65_536)).toBe(337);
    expect(() => proportionCutoff(8, 65_537)).toThrow(new RangeError('proportionCutoff: the window must be an integer in [2, 65536]'));
  });
});

describe('healthTestBytes with tiny buffers', () => {
  it('a one-byte buffer passes (no proportion window to run)', () => {
    expect(healthTestBytes(Uint8Array.of(5))).toEqual({ ok: true });
  });
});
