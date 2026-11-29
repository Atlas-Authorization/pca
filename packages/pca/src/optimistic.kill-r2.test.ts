import { describe, expect, it } from 'vitest';
import { claimStatus, type BondedClaim } from './optimistic';

describe('claimStatus with an unreadable clock', () => {
  it('throws a RangeError with the exact message (never reads the window as closed)', () => {
    expect(() => claimStatus({} as unknown as BondedClaim, Number.NaN)).toThrow(new RangeError('claimStatus: the clock and the challenge window must be finite times'));
  });
});
