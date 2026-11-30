import { describe, expect, it } from 'vitest';
import { withPCA } from './index';

const MSG = 'undo needs the operation option (the undo coordinator belongs to the authorize pipeline)';

describe('undo without operation is refused at construction', () => {
  it('throws a TypeError with the exact message', () => {
    let caught: unknown;
    try {
      withPCA({ audience: 'a', resolveGrant: async () => null, undo: {} } as never, async () => new Response('x'));
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(TypeError);
    expect((caught as Error).message).toBe(MSG);
  });
});
