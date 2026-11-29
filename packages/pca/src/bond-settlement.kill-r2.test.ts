import { describe, expect, it } from 'vitest';
import { bondAmount, DEFAULT_BOND_POLICY, POWER_CURVE_MAX_GAMMA, type BondCurve } from './bond-settlement';
import { BondLedger, InMemoryBondAccount } from './bond-ledger-testing';
import { generateKeyPair } from './keys';

describe('power curve accepts the largest gamma', () => {
  const pol = (gamma: number) => ({ ...DEFAULT_BOND_POLICY, floor: 0, k: 1, curve: { kind: 'power', gamma } as BondCurve });
  it('gamma = 64 prices exposure 1 the same as gamma = 1', () => {
    expect(POWER_CURVE_MAX_GAMMA).toBe(64);
    expect(bondAmount(pol(64), 1)).toBe(bondAmount(pol(1), 1));
  });
});

describe('the aggregate open-bond cap is judged on the real sum (overflow refuses)', () => {
  const G = generateKeyPair();
  const policy = { floor: 0, k: 0, maxOpenClaims: 10, maxOpenAmount: Number.POSITIVE_INFINITY };
  it('two huge bonds whose sum overflows are refused as exceeding the aggregate cap', () => {
    const l = new BondLedger({ guardianSecret: G.secretKey, accounts: new InMemoryBondAccount({ alice: 1.7e308 }), bondPolicy: policy });
    l.openBond({ claimId: 'c1', amount: 1e308, depositor: 'alice', exposure: 0 });
    expect(() => l.openBond({ claimId: 'c2', amount: 1e308, depositor: 'alice', exposure: 0 })).toThrow('openBond: depositor aggregate open-bond cap exceeded');
  });
});
