import { describe, expect, it } from 'vitest';
import { checkRevocationAge } from './revocation';

describe('checkRevocationAge with an unreadable clock', () => {
  it('names the default subject in the refusal', () => {
    expect(checkRevocationAge(1_000, Number.NaN, 10_000)).toEqual({ ok: false, reason: 'revocation state cannot be aged: the clock is not a finite number' });
  });
  it('names a caller-supplied subject in the refusal', () => {
    expect(checkRevocationAge(1_000, Number.POSITIVE_INFINITY, 10_000, 'epoch')).toEqual({ ok: false, reason: 'epoch cannot be aged: the clock is not a finite number' });
  });
});
