import { describe, expect, it } from 'vitest';
import type { BondPlan, SettlementRecord } from './bond-settlement';
import { commitBondPlan, emptyBondDoc } from './bond-store';

const rec = (claimId: string): SettlementRecord => ({ claimId, action: 'open', amount: 1e308, from: 'a', to: 'escrow', at: 1, evidenceDigest: '', sig: 's' });
const plan = (claimId: string): BondPlan => ({
  claimId,
  expect: 'none',
  next: 'open',
  open: { amount: 1e308, depositor: 'a', maxOpenClaims: 5, maxOpenAmount: Number.POSITIVE_INFINITY },
  moves: [
    { account: 'a', op: 'debit', amount: 1e308 },
    { account: 'escrow', op: 'credit', amount: 1e308 },
  ],
  record: rec(claimId),
});

describe('the aggregate open-bond cap is judged on the real sum (bond store)', () => {
  it('a second huge bond whose sum overflows conflicts as exceeding the aggregate cap', () => {
    const d = emptyBondDoc();
    d.balances.set('a', 1.7e308);
    expect(commitBondPlan(d, plan('b1'), 1).outcome).toBe('committed');
    expect(commitBondPlan(d, plan('b2'), 2)).toMatchObject({ outcome: 'conflict', reason: 'depositor aggregate open-bond cap exceeded', current: 'none' });
  });
});
