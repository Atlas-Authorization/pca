import { describe, expect, it } from 'vitest';
import { type StepUpEvent, buildStepUpEvent, serializeEvent } from './index';

const good = buildStepUpEvent('step_up.approved', { at: 1_700_000_000_000, grant_ref: 'g1', action: { verb: 'stripe.refund', resource: 'pi_1' }, tier: 2, actor: 'u1' });
const ser = (over: Record<string, unknown>): string => serializeEvent({ ...good, ...over } as unknown as StepUpEvent);
const build = (data: Record<string, unknown>, type: unknown = 'step_up.created'): unknown =>
  buildStepUpEvent(type as 'step_up.created', { grant_ref: 'g1', action: { verb: 'v', resource: 'r' }, tier: 2, ...data } as never);
const msg = (f: () => unknown): string => {
  try {
    f();
  } catch (e) {
    expect(e).toBeInstanceOf(TypeError);
    return (e as Error).message;
  }
  return 'did not throw';
};

describe('event field checks refuse with the exact reason', () => {
  it('a value that is not an object, a null and an array are all "not an object"', () => {
    for (const bad of [5, 'str', true, null, []]) {
      expect(msg(() => serializeEvent(bad as unknown as StepUpEvent))).toBe('serializeEvent: not an object');
    }
  });
  it('an unknown type or a tier other than 2 or 3', () => {
    expect(msg(() => build({}, 'step_up.nope'))).toBe('buildStepUpEvent: unknown event type or tier');
    expect(msg(() => build({ tier: 1 }))).toBe('buildStepUpEvent: unknown event type or tier');
    expect(msg(() => ser({ tier: 4 }))).toBe('serializeEvent: unknown event type or tier');
  });
  it('an at that is present but not a finite number', () => {
    for (const at of [Number.NaN, Number.POSITIVE_INFINITY, '5']) {
      expect(msg(() => ser({ at }))).toBe('serializeEvent: at must be a finite number');
      expect(msg(() => build({ at }))).toBe('buildStepUpEvent: at must be a finite number');
    }
  });
  it('a serialized event without an at is refused (the field check lets an absent at through at build time only)', () => {
    expect(msg(() => ser({ at: undefined }))).toBe('serializeEvent: at must be a finite number');
    expect(msg(() => serializeEvent({ id: good.id, type: good.type, grant_ref: 'g', action: good.action, tier: 2 } as unknown as StepUpEvent))).toBe('serializeEvent: at must be a finite number');
  });
  it('a grant_ref that is not a well-formed string', () => {
    for (const grant_ref of [5, undefined, 'a\ud800b']) {
      expect(msg(() => build({ grant_ref }))).toBe('buildStepUpEvent: grant_ref must be a well-formed string');
    }
  });
  it('an action that is missing, not an object, an array, or has a bad verb or resource', () => {
    const m = 'buildStepUpEvent: action must carry well-formed verb and resource strings';
    for (const action of [undefined, null, 'x', 5, [], {}, { verb: 'v' }, { resource: 'r' }, { verb: 1, resource: 'r' }, { verb: 'v', resource: 'a\udc00' }]) {
      expect(msg(() => build({ action }))).toBe(m);
    }
  });
  it('an actor that is present but not a well-formed string', () => {
    expect(msg(() => build({ actor: 5 }))).toBe('buildStepUpEvent: actor must be a well-formed string');
    expect(msg(() => build({ actor: 'a\ud800' }))).toBe('buildStepUpEvent: actor must be a well-formed string');
  });
  it('serializing requires a well-formed id; building does not take one', () => {
    for (const id of [undefined, 5, 'a\ud800']) {
      expect(msg(() => ser({ id }))).toBe('serializeEvent: id must be a well-formed string');
    }
    expect(msg(() => build({}))).toBe('did not throw');
  });
});
