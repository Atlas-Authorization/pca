import { describe, expect, it } from 'vitest';
import { createAttestedComplianceProver, createZkVerifier, policyCommitment } from './zk';
import { mintGrant } from './envelope';
import { buildPCActn, type PCActn } from './pcactn';
import { type DecideInput } from './policy-vm';
import { encodeKey, generateKeyPair } from './keys';
import { DEFAULT_RISK_POLICY, type TrustBudget } from './risk';
import type { Capability } from './capability';
import type { PlanNode } from './merkle';

const P = generateKeyPair();
const A = generateKeyPair();
const NOW = 1_000_000;
const fresh: TrustBudget = { B: 1, tau: NOW, asOf: NOW };
const GRANT: Capability = mintGrant({
  principalSecret: P.secretKey, principalPublic: encodeKey(P.publicKey), holder: encodeKey(A.publicKey), goal: 'secure my account',
  envelope: { predicates: [{ verb: 'revoke_session', resource: '/acct/*' }], caveats: [{ type: 'expires', at: 9e12 }], agent_binding: {}, risk_policy: DEFAULT_RISK_POLICY },
}).grant;
const NODES: PlanNode[] = [{ id: 'n1', verb: 'revoke_session', resource: '/acct/1/s', reversibility_class: 'reversible' }];
const actn = (): PCActn => buildPCActn({ aud: 'a', grant: GRANT, chain: [GRANT], plan: NODES, nodeId: 'n1', counter: 1, signerSecret: A.secretKey });
const input = (p: PCActn): DecideInput => ({
  grant: GRANT, chain: [GRANT], action: { action: { verb: p.action.verb, resource: p.action.resource, params: {}, reversibility_class: p.action.reversibility_class } },
  plan: NODES, risk: { semanticDistance: 0, reversibility: 1, blastRadius: 0, taint: 0, confidence: 1, age: 0 }, budget: fresh, now: NOW, nodeId: p.plan.node_id,
});
const prover = createAttestedComplianceProver(generateKeyPair().secretKey);
const signed = (): PCActn => {
  const p = actn();
  p.zk_compliance = prover.prove({ pcactn: p, decideInput: input(p), issued_at: NOW - 1000, expires_at: NOW + 60_000 });
  return p;
};
const run = (now: () => number) =>
  createZkVerifier({ trustedProverKeys: [prover.publicKey], policyCommitments: [policyCommitment(GRANT)], now })({ pcactn: signed(), grant: GRANT });

describe('attested-VM statement with an unreadable clock', () => {
  it('a finite clock inside the window passes', async () => {
    expect(await run(() => NOW)).toEqual({ enforced: true, ok: true });
  });
  it('a NaN clock is refused with the exact reason', async () => {
    expect(await run(() => Number.NaN)).toEqual({ enforced: true, ok: false, reason: 'compliance statement cannot be dated: the clock is not a finite number' });
  });
});
