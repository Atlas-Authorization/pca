import { describe, expect, it } from 'vitest';
import {
  hybridDecapsulate,
  hybridDecapsulate1024,
  hybridEncapsulate,
  hybridEncapsulate1024,
  mlKemDecapsulationKeyCheck,
  mlKemEncapsulationKeyCheck,
  xwingDecapsulate,
  xwingEncapsulateDerand,
} from './kem';

const bad = 'not bytes' as unknown as Uint8Array;
const bytes = (n: number) => new Uint8Array(n);
const te = (m: string) => new TypeError(m);

describe('KEM argument boundary messages (exact)', () => {
  it('hybridEncapsulate names the function and the argument', () => {
    expect(() => hybridEncapsulate(bad)).toThrow(te('hybridEncapsulate: public key must be a Uint8Array'));
  });
  it('hybridDecapsulate names the function and each argument', () => {
    expect(() => hybridDecapsulate(bad, bytes(40))).toThrow(te('hybridDecapsulate: ciphertext must be a Uint8Array'));
    expect(() => hybridDecapsulate(bytes(40), bad)).toThrow(te('hybridDecapsulate: secret key must be a Uint8Array'));
  });
  it('xwingEncapsulateDerand names the function and each argument', () => {
    expect(() => xwingEncapsulateDerand(bad, bytes(64))).toThrow(te('xwingEncapsulateDerand: public key must be a Uint8Array'));
    expect(() => xwingEncapsulateDerand(bytes(1216), bad)).toThrow(te('xwingEncapsulateDerand: eseed must be a Uint8Array'));
  });
  it('xwingDecapsulate names the function and each argument', () => {
    expect(() => xwingDecapsulate(bad, bytes(32))).toThrow(te('xwingDecapsulate: ciphertext must be a Uint8Array'));
    expect(() => xwingDecapsulate(bytes(1120), bad)).toThrow(te('xwingDecapsulate: secret key must be a Uint8Array'));
  });
  it('the 1024 hybrid names the function and each argument', () => {
    expect(() => hybridEncapsulate1024(bad)).toThrow(te('hybridEncapsulate1024: public key must be a Uint8Array'));
    expect(() => hybridDecapsulate1024(bad, bytes(40))).toThrow(te('hybridDecapsulate1024: ciphertext must be a Uint8Array'));
    expect(() => hybridDecapsulate1024(bytes(40), bad)).toThrow(te('hybridDecapsulate1024: secret key must be a Uint8Array'));
  });
});

describe('ML-KEM key checks refuse an unknown level', () => {
  it('encapsulation-key check throws a RangeError with the exact message', () => {
    expect(() => mlKemEncapsulationKeyCheck(512 as unknown as 768, bytes(800))).toThrow(
      new RangeError('mlKemEncapsulationKeyCheck: level must be 768 or 1024'),
    );
  });
  it('decapsulation-key check throws a RangeError with the exact message', () => {
    expect(() => mlKemDecapsulationKeyCheck(512 as unknown as 768, bytes(1632))).toThrow(
      new RangeError('mlKemDecapsulationKeyCheck: level must be 768 or 1024'),
    );
  });
});
