import { describe, expect, it } from 'vitest';
import {
  DEFAULT_IMMUNE_CONFIG, INITIAL_IMMUNE_STATE, applyTightening, assess, issueTighteningProposal, observe, type ImmuneState,
} from './immune';
import { encodeKey, generateKeyPair } from './keys';
import { DEFAULT_RISK_POLICY as BASE } from './risk';

const G = generateKeyPair();
const GK = encodeKey(G.publicKey);
const NOW = 1_000_000;
const hot: ImmuneState = { ...INITIAL_IMMUNE_STATE, stepUps: 10, denies: 10, seeded: true, lastAt: 5, ewma: 1 };
const prop = () => issueTighteningProposal({ base: BASE, state: hot, epoch: 1, now: NOW, guardianSecret: G.secretKey });

describe('immune decay edge cases', () => {
  const seeded = (over: Partial<ImmuneState>): ImmuneState => ({ ...INITIAL_IMMUNE_STATE, seeded: true, lastAt: 0, ...over });

  it('a NaN half-life poisons a non-zero counter to NaN but leaves a zero counter at zero', () => {
    const cfg = { ...DEFAULT_IMMUNE_CONFIG, halfLifeMs: Number.NaN };
    const out = observe(seeded({ stepUps: 3, denies: 0 }), { r: 0.5, at: 1000 }, cfg);
    expect(Number.isNaN(out.stepUps)).toBe(true);
    expect(out.denies).toBe(0);
  });

  it('a very long gap decays a counter to exactly zero', () => {
    const cfg = { ...DEFAULT_IMMUNE_CONFIG, halfLifeMs: 1 };
    const out = observe(seeded({ stepUps: 3, denies: 2 }), { r: 0.5, at: 1e9 }, cfg);
    expect(out.stepUps).toBe(0);
    expect(out.denies).toBe(0);
  });

  it('a zero half-life (infinite quantized gap) decays to zero immediately', () => {
    const cfg = { ...DEFAULT_IMMUNE_CONFIG, halfLifeMs: 0 };
    const out = observe(seeded({ stepUps: 3, denies: 2 }), { r: 0.5, at: 10 }, cfg);
    expect(out.stepUps).toBe(0);
    expect(out.denies).toBe(0);
  });
});

describe('assess violation component divides by denySat', () => {
  it('1.5 denies against the default saturation of 3 reads exactly 0.5 (elevated)', () => {
    const a = assess({ ...INITIAL_IMMUNE_STATE, denies: 1.5 });
    expect(a.components.violation).toBe(0.5);
    expect(a.level).toBe('elevated');
    expect(a.signals).toContain('repeated policy violations (1.5)');
  });
});

describe('applyTightening refuses a non-finite clock even with an unbounded age window', () => {
  const opts = { guardian: GK, lastEpoch: 0, maxAgeMs: Infinity };
  it('a finite clock with the same proposal is accepted', () => {
    expect(applyTightening(BASE, prop(), { ...opts, now: NOW }).ok).toBe(true);
  });
  it('an infinite clock is stale', () => {
    expect(applyTightening(BASE, prop(), { ...opts, now: Infinity })).toEqual({ ok: false, reason: 'stale' });
  });
});
