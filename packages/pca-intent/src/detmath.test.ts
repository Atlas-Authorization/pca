import { describe, expect, it } from 'vitest';
import { detExp, detLn, detLog2, detPowInt } from './detmath';

describe('detLn: an integer-arithmetic natural logarithm', () => {
  it('exact and special values', () => {
    expect(detLn(1)).toBe(0);
    expect(detLn(0)).toBe(Number.NEGATIVE_INFINITY);
    expect(detLn(-0)).toBe(Number.NEGATIVE_INFINITY);
    expect(Number.isNaN(detLn(-1))).toBe(true);
    expect(Number.isNaN(detLn(Number.NaN))).toBe(true);
    expect(detLn(Infinity)).toBe(Infinity);
  });
  it('agrees with the platform logarithm to a few ulps over the whole range, and is antisymmetric under inversion up to rounding', () => {
    for (const x of [2, 0.5, 100, 1e-5, 0.9, 1.1, 3, 1e10, 1e-300, 1e300, 5e-324, Number.MAX_VALUE]) {
      const want = Math.log(x);
      expect(Math.abs(detLn(x) - want), String(x)).toBeLessThanOrEqual(4 * Number.EPSILON * Math.abs(want));
    }
    expect(detLn(2)).toBeCloseTo(Math.LN2, 15);
  });
  it('is deterministic: pinned values', () => {
    expect(detLn(100)).toBe(4.605170185988092);
    expect(detLn(0.5)).toBe(-0.6931471805599453);
  });
});

describe('detLog2, detExp and detPowInt', () => {
  it('log2 of a power of two is its exponent exactly', () => {
    for (const e of [-1074, -1022, -10, -1, 0, 1, 3, 52, 1023]) expect(detLog2(2 ** e), String(e)).toBe(e);
    expect(Number.isNaN(detLog2(-1))).toBe(true);
    expect(detLog2(0)).toBe(Number.NEGATIVE_INFINITY);
    expect(detLog2(Infinity)).toBe(Infinity);
  });
  it('log2 and exp agree with the platform functions to a few ulps', () => {
    for (const x of [0.3, 0.5, 0.9, 1.5, 3, 100, 1e-9]) expect(Math.abs(detLog2(x) - Math.log2(x))).toBeLessThanOrEqual(4 * Number.EPSILON * Math.max(1, Math.abs(Math.log2(x))));
    for (const x of [0, 1, -1, 0.5, -0.5, 10, -10, 100, -100, 700, -700, 1e-10, -1e-10]) {
      const want = Math.exp(x);
      expect(Math.abs(detExp(x) - want), String(x)).toBeLessThanOrEqual(4 * Number.EPSILON * want);
    }
  });
  it('exp edges', () => {
    expect(detExp(0)).toBe(1);
    expect(detExp(710)).toBe(Infinity);
    expect(detExp(-746)).toBe(0);
    expect(detExp(Number.NEGATIVE_INFINITY)).toBe(0);
    expect(Number.isNaN(detExp(Number.NaN))).toBe(true);
    expect(detExp(1)).toBe(2.718281828459045);
  });
  it('detPowInt multiplies in sequence', () => {
    expect(detPowInt(2, 10)).toBe(1024);
    expect(detPowInt(0.5, 3)).toBe(0.125);
    expect(detPowInt(7, 0)).toBe(1);
  });
});

describe('detLog2 and detExp: boundaries, tiny arguments and the exact rounding rule', () => {
  it('log2 of a large power of two is exact (the subnormal rescale must not apply to it)', () => {
    expect(detLog2(2 ** 1000)).toBe(1000);
    expect(detLog2(2 ** 970)).toBe(970);
  });
  it('exp of an infinite or huge argument is +Infinity, never NaN', () => {
    expect(detExp(Number.POSITIVE_INFINITY)).toBe(Number.POSITIVE_INFINITY);
    expect(detExp(Number.MAX_VALUE)).toBe(Number.POSITIVE_INFINITY);
    expect(detExp(1e5)).toBe(Number.POSITIVE_INFINITY);
  });
  it('exp at the last argument that still gives a finite double', () => {
    expect(detExp(709.782712893384)).toBe(1.7976931348622732e308);
  });
  it('exp of a tiny argument is 1 plus that argument, rounded once to nearest-even (X = trunc(x * 2^96) is an exact shift)', () => {
    expect(detExp(1e-20)).toBe(1);
    expect(detExp(2 ** -50)).toBe(1 + 2 ** -50);
    // exact ties of the 96-bit sum: the integer term series has no remainder, so Number() resolves them to even
    expect(detExp(2 ** -53)).toBe(1);
    expect(detExp(3 * 2 ** -53)).toBe(1 + 2 ** -51);
    expect(detExp(7 * 2 ** -53)).toBe(1 + 2 ** -50);
  });
});

describe('detExp: the range reduction k = floor((X + LN2/2) / LN2) rounds toward minus infinity for negative X', () => {
  // Each argument is just past -LN2/2, where floor and truncating division of a negative numerator differ by one. A different k gives the
  // same real value but a different 2^-96 truncation error, and these arguments sit within that error of a rounding boundary of the
  // final double, so the last bit shows which k was used.
  it('negative arguments just beyond -ln2/2 give the bits of the floor reduction', () => {
    expect(detExp(-0.34674012053531894)).toBe(0.706989036318033);
    expect(detExp(-0.34677657688121794)).toBe(0.7069632625509897);
    expect(detExp(-0.3467112296652876)).toBe(0.7070094621414533);
    expect(detExp(-0.34670000000000001)).toBeCloseTo(Math.exp(-0.3467), 14);
  });
});
