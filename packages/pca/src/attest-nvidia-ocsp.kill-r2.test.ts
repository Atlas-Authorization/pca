import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { X509Certificate } from 'node:crypto';
import * as asn1js from 'asn1js';
import { describe, expect, it } from 'vitest';
import { parsePemChain } from './attest-nvidia-spdm';
import { verifyNvidiaOcspResponse } from './attest-nvidia-ocsp';

// Real captured NVIDIA OCSP response for the Provisioner ICA (delegated responder), re-wrapped byte-wise to malform ONE thing.
const FX = resolve(__dirname, '../fixtures/real-nvidia-cc');
const chain = parsePemChain(readFileSync(resolve(FX, 'h100-device-cert-chain.pem'), 'utf8')) as X509Certificate[];
const real = new Uint8Array(readFileSync(resolve(FX, 'ocsp', '2-provisioner-ica.nonce.resp.der')));
const NOW = Date.parse('2026-10-08T23:08:00Z');
const opts = { cert: chain[2]!, issuer: chain[3]!, chain, nowMs: NOW };

interface N {
  valueBeforeDecodeView: Uint8Array;
  valueBlock: { value: N[]; valueHexView: Uint8Array };
}
const ab = (u: Uint8Array): ArrayBuffer => {
  const o = new ArrayBuffer(u.length);
  new Uint8Array(o).set(u);
  return o;
};
const tlv = (tag: number, body: Buffer): Buffer => {
  const n = body.length;
  const len = n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]);
  return Buffer.concat([Buffer.from([tag]), len, body]);
};
const raw = (n: N): Buffer => Buffer.from(n.valueBeforeDecodeView);

/** Re-encode the OCSPResponse around an edited BasicOCSPResponse (`kids` = its raw children: tbs, sigAlg, sig, [0] certs). */
function rebuild(edit: (basic: Buffer, kids: Buffer[]) => Buffer): Uint8Array {
  const top = asn1js.fromBER(ab(real)).result as unknown as N;
  const status = raw(top.valueBlock.value[0]!);
  const rb = top.valueBlock.value[1]!.valueBlock.value[0]!;
  const oid = raw(rb.valueBlock.value[0]!);
  const basic = Buffer.from(rb.valueBlock.value[1]!.valueBlock.valueHexView);
  const kids = (asn1js.fromBER(ab(basic)).result as unknown as N).valueBlock.value.map(raw);
  const nb = edit(basic, kids);
  return new Uint8Array(tlv(0x30, Buffer.concat([status, tlv(0xa0, tlv(0x30, Buffer.concat([oid, tlv(0x04, nb)])))])));
}

describe('NVIDIA OCSP: malformed BasicOCSPResponse / embedded certificates (exact refusal reasons)', () => {
  it('the unmodified rewrap still verifies (the helper is faithful)', async () => {
    const r = await verifyNvidiaOcspResponse(rebuild((b) => b), opts);
    expect(r).toMatchObject({ ok: true, status: 'good', responder: 'delegated' });
  });

  it('a stray byte after the BasicOCSPResponse is refused, not parsed as a prefix', async () => {
    const r = await verifyNvidiaOcspResponse(rebuild((b) => Buffer.concat([b, Buffer.from([0])])), opts);
    expect(r).toEqual({ ok: false, reason: 'trailing bytes after BasicOCSPResponse' });
  });

  it('a delegated response with no embedded certificate names that reason (no crash)', async () => {
    const r = await verifyNvidiaOcspResponse(rebuild((_b, k) => tlv(0x30, Buffer.concat(k.slice(0, 3)))), opts);
    expect(r).toEqual({ ok: false, reason: 'no embedded responder certificate verifies the response' });
  });

  it('an embedded certificate that is not valid DER is refused with a fixed text', async () => {
    // The responder certificate is the TLV at byte 422 of the fixture; its serial INTEGER is `02 10 7f 22 ..` at 435. Rewriting the first two
    // content bytes to `00 01` keeps every tag and length (asn1js and pkijs accept the response and the signature, which covers only
    // tbsResponseData, still verifies) but is an illegally padded INTEGER, which OpenSSL's DER parser refuses: the fixed catch text is the result.
    expect([...real.subarray(435, 439)]).toEqual([0x02, 0x10, 0x7f, 0x22]);
    const bad = Uint8Array.from(real);
    bad[437] = 0x00;
    bad[438] = 0x01;
    expect(await verifyNvidiaOcspResponse(bad, opts)).toEqual({ ok: false, reason: 'OCSP response rejected: embedded certificate is not valid DER' });
  });

  it('an embedded certificate with a non-minimal outer length is refused as not canonical DER', async () => {
    const der = rebuild((_b, k) => {
      const certs = asn1js.fromBER(ab(k[3]!)).result as unknown as N;
      const cert = raw(certs.valueBlock.value[0]!.valueBlock.value[0]!);
      const body = cert.subarray(4); // 30 82 hh ll <body>
      const widened = Buffer.concat([Buffer.from([0x30, 0x83, 0x00, (body.length >> 8) & 0xff, body.length & 0xff]), body]);
      return tlv(0x30, Buffer.concat([k[0]!, k[1]!, k[2]!, tlv(0xa0, tlv(0x30, widened))]));
    });
    expect(await verifyNvidiaOcspResponse(der, opts)).toEqual({ ok: false, reason: 'OCSP response rejected: embedded certificate is not canonical DER' });
  });
});
