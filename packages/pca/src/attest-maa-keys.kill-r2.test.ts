import { describe, expect, it } from 'vitest';
import { createMaaKeyTrust, createMemoryMaaKeyStateStore } from './attest-maa-keys';

const ISSUER = 'https://sharedwus.wus.attest.azure.net';
const MSG = 'createMaaKeyTrust: ttlMs and clockSkewMs must be finite; maxStaleMs and the key-count limits must not be NaN';
const mk = (policy: Record<string, unknown>) => () =>
  createMaaKeyTrust({ policy: { trustedIssuers: [ISSUER], ...policy }, store: createMemoryMaaKeyStateStore(), fetch: (async () => new Response('{}')) as typeof fetch });

describe('MAA key trust window refusal message', () => {
  it('names the finite and NaN requirements exactly', () => {
    expect(mk({ ttlMs: Number.NaN })).toThrow(new TypeError(MSG));
    expect(mk({ clockSkewMs: Number.POSITIVE_INFINITY })).toThrow(new TypeError(MSG));
    expect(mk({ maxStaleMs: Number.NaN })).toThrow(new TypeError(MSG));
  });
});
