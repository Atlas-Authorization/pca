/**
 * launch-local.ts with a scripted node program instead of party-main.js: every process prints the config file it was given and
 * the hook environment flag, so each field the launcher writes, the process wiring, the output parsing and the kill timer are
 * observable without running the MPC protocol. (Stryker: active mutant ids are forwarded to child processes in beforeEach.)
 */
import { EventEmitter } from 'node:events';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import * as net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

// Seams for the scripted-node tests: `spawn` is replaced only while `hook.spawn` is set (every other test spawns for real), `T` is
// scaled only while `hook.scale` is set, and every FaultProxy built is recorded.
const hook = vi.hoisted(() => ({ spawn: null as null | ((...a: unknown[]) => unknown), scale: null as number | null, proxies: [] as Array<{ args: unknown[]; self: { port: number } }> }));
vi.mock('node:child_process', async (orig) => {
  const real = (await orig()) as typeof import('node:child_process');
  return { ...real, default: real, spawn: ((...a: unknown[]) => (hook.spawn ? hook.spawn(...a) : (real.spawn as (...x: unknown[]) => unknown)(...a))) as typeof real.spawn };
});
vi.mock('./launch-support', async (orig) => {
  const real = (await orig()) as typeof import('./launch-support');
  return { ...real, T: (ms: number): number => (hook.scale === null ? real.T(ms) : Math.ceil(ms * hook.scale)) };
});
vi.mock('./faults', async (orig) => {
  const real = (await orig()) as typeof import('./faults');
  class Recording extends real.FaultProxy {
    constructor(...a: ConstructorParameters<typeof real.FaultProxy>) {
      super(...a);
      hook.proxies.push({ args: a, self: this });
    }
  }
  return { ...real, FaultProxy: Recording };
});
import { launchLocal, launchNodes, launchOtLocal, type NodeRun } from './launch-local';
import type { NodeConfig } from './party-main';
import { T, until } from './test-timing';

let dir = '';
let echoJs = '';
let hangJs = '';
let noisyJs = '';
let stdinJs = '';
let oneLineJs = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'pca-launch-kill-'));
  echoJs = join(dir, 'echo.js');
  writeFileSync(
    echoJs,
    `const fs = require('fs');
const p = process.argv[2];
const cfg = JSON.parse(fs.readFileSync(p, 'utf8'));
const files = { key: fs.existsSync(cfg.keyPath), cert: fs.existsSync(cfg.certPath) };
const certs = cfg.nodes.map((n) => fs.readFileSync(n.certPath, 'utf8').includes('BEGIN CERTIFICATE'));
const cns = cfg.nodes.map((n) => new (require('crypto').X509Certificate)(fs.readFileSync(n.certPath)).subject);
const mark = process.env.PCA_LAUNCH_TEST_MARK ?? null;
// the bind-first protocol: report a port, take the peer map from stdin, then print the verdict
process.stdout.write(JSON.stringify({ listening: 41000 + cfg.id }) + '\\n');
let buf = '';
process.stdin.on('data', (d) => (buf += d));
process.stdin.on('end', () => {
  const map = JSON.parse(buf.split('\\n')[0]).ports;
  process.stdout.write('not json\\n');
  process.stdout.write(JSON.stringify({ cfg, cfgPath: p, hooksEnv: process.env.PCA_MPC_UNSAFE_TEST_HOOKS ?? null, files, certs, cns, mark, map }) + '\\n\\n');
});
`,
  );
  hangJs = join(dir, 'hang.js');
  writeFileSync(hangJs, `process.stdout.write('{"started":true}\\n'); setInterval(() => {}, 1000);\n`);
  stdinJs = join(dir, 'stdin.js');
  writeFileSync(stdinJs, `process.stdout.write('{"listening":1}\\n'); process.stdin.on('data', () => {}); process.stdin.on('end', () => process.stdout.write('{"stdinEnded":true}\\n')); process.stdin.resume();\n`);
  oneLineJs = join(dir, 'oneline.js');
  writeFileSync(oneLineJs, `process.stdout.write('{"one":1}\\n   \\n');\n`);
  noisyJs = join(dir, 'noisy.js');
  writeFileSync(noisyJs, `process.stderr.write('e'.repeat(3000)); process.stdout.write('first line\\n{"x":1}\\n{"x":2}'); process.exitCode = 5;\n`);
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));
beforeEach(() => {
  const am = (globalThis as { __stryker__?: { activeMutant?: unknown } }).__stryker__?.activeMutant;
  if (am === undefined) delete process.env.__STRYKER_ACTIVE_MUTANT__;
  else process.env.__STRYKER_ACTIVE_MUTANT__ = String(am);
});

type Echo = { cfg: NodeConfig; cfgPath: string; hooksEnv: string | null; files: { key: boolean; cert: boolean }; certs: boolean[]; cns: string[]; mark: string | null; map: Record<string, number> };
const portsOf = (x: Echo): number[] => Object.keys(x.map).map(Number).sort((a, b) => a - b).map((k) => x.map[String(k)]!);
const V = [
  { allow: 1, t: 1, rQuant: 2 },
  { allow: 0, t: 3, rQuant: 0 },
] as const;

describe('launchLocal (scripted node program)', () => {
  it('trusted-dealer: n parties + one dealer, each given its own complete config', async () => {
    const r = await launchLocal({ offline: 'trusted-dealer', insecureTrustedDealer: true, n: 2, Q: 7, vectors: [...V], mainJs: echoJs, dealerSeed: '42', recvTimeoutMs: 1234 });
    expect(r.outputs.map((o) => [o.id, o.role, o.exitCode])).toEqual([[0, 'party', 0], [1, 'party', 0], [2, 'dealer', 0]]);
    expect(r.proxyLog).toEqual([]);
    expect(r.wallMs).toBeGreaterThanOrEqual(0);
    expect(r.wallMs).toBeLessThan(600_000);
    const e = r.outputs.map((o) => o.json as Echo);
    const sid = e[0]!.cfg.sessionId;
    expect(sid).toMatch(/^[0-9a-f]{16}$/);
    const ports = portsOf(e[0]!); // the ports the nodes reported, as every node was told them
    expect(new Set(ports).size).toBe(3);
    for (const x of e) expect(portsOf(x)).toEqual(ports);
    for (const [id, x] of e.entries()) {
      const c = x.cfg;
      expect(c.role).toBe(id === 2 ? 'dealer' : 'party');
      expect(c.id).toBe(id);
      expect(c.n).toBe(2);
      expect(c.Q).toBe(7);
      expect(c.offline).toBe('trusted-dealer');
      expect(c.insecureTrustedDealer).toBe(true);
      expect(c.sessionId).toBe(sid);
      expect(c.input).toEqual(id < 2 ? V[id] : undefined);
      expect(c.listenHost).toBe('127.0.0.1');
      expect(c.nodes.map((n) => [n.id, n.host, n.port])).toEqual(ports.map((_p, j) => [j, '127.0.0.1', 0])); // ports come from the node reports, never from the config
      expect(c.bindFirst).toBe(true);
      expect(x.certs).toEqual([true, true, true]);
      expect(x.cns).toEqual(['CN=mpc-node-0', 'CN=mpc-node-1', 'CN=mpc-node-2']);
      expect(x.files).toEqual({ key: true, cert: true });
      expect(c.keyPath.endsWith(join(`node${id}`, 'key.pem'))).toBe(true);
      expect(c.certPath).toBe(c.nodes[id]!.certPath);
      expect(c.recvTimeoutMs).toBe(T(1234));
      expect(c.connectTimeoutMs).toBe(T(120_000));
      expect(c.dealerSeed).toBe(id === 2 ? '42' : undefined);
      expect(c.unsafeTestHooks).toBeUndefined();
      expect(x.hooksEnv).toBeNull();
      expect(x.cfgPath.endsWith(`cfg${id}.json`)).toBe(true);
      expect(existsSync(x.cfgPath)).toBe(false); // the run directory is removed afterwards
    }
    expect(new Set(e.map((x) => x.cfg.keyPath)).size).toBe(3);
  });
  it('defaults: recvTimeoutMs 30 s; every node gets a distinct identity', async () => {
    const r = await launchLocal({ offline: 'trusted-dealer', insecureTrustedDealer: true, n: 1, vectors: [V[0]], mainJs: echoJs });
    const e = r.outputs.map((o) => o.json as Echo);
    expect(e.map((x) => x.cfg.recvTimeoutMs)).toEqual([T(30_000), T(30_000)]);
    expect(e[0]!.cfg.Q).toBeUndefined();
    expect(e[1]!.cfg.dealerSeed).toBeUndefined();
    const certA = readCert(e[0]!.cfg.nodes[0]!.certPath);
    expect(certA).toBeNull(); // removed with the run directory
  });
  it('no-dealer: exactly n party processes, all with offline no-dealer', async () => {
    const r = await launchLocal({ n: 2, vectors: [...V], mainJs: echoJs, offline: 'no-dealer' });
    expect(r.outputs.map((o) => [o.id, o.role])).toEqual([[0, 'party'], [1, 'party']]);
    for (const o of r.outputs) {
      const c = (o.json as Echo).cfg;
      expect(c.role).toBe('party');
      expect(c.offline).toBe('no-dealer');
      expect(c.nodes.length).toBe(2);
      expect(c.input).toEqual(V[c.id]);
    }
  });
  it('overrides are merged per node; a test hook marks the config and sets the hook environment for that node only', async () => {
    const r = await launchLocal({
offline: 'trusted-dealer', insecureTrustedDealer: true,
      n: 2,
      vectors: [...V],
      mainJs: echoJs,
      overrides: { 1: { behavior: { kind: 'open-lie', round: 'mul0' }, recvTimeoutMs: 5 }, 2: { dealerFault: { macFaultAtInput: 3 } } },
    });
    const e = r.outputs.map((o) => o.json as Echo);
    expect(e[0]!.cfg.unsafeTestHooks).toBeUndefined();
    expect(e[0]!.hooksEnv).toBeNull();
    expect(e[1]!.cfg.behavior).toEqual({ kind: 'open-lie', round: 'mul0' });
    expect(e[1]!.cfg.recvTimeoutMs).toBe(5);
    expect(e[1]!.cfg.unsafeTestHooks).toBe(true);
    expect(e[1]!.hooksEnv).toBe('1');
    expect(e[2]!.cfg.dealerFault).toEqual({ macFaultAtInput: 3 });
    expect(e[2]!.cfg.unsafeTestHooks).toBe(true);
    expect(e[2]!.hooksEnv).toBe('1');
    const ff = await launchLocal({ offline: 'trusted-dealer', insecureTrustedDealer: true, n: 1, vectors: [V[0]], mainJs: echoJs, overrides: { 0: { frameFault: { kind: 'drop', round: 'x' } } } });
    expect((ff.outputs[0]!.json as Echo).hooksEnv).toBe('1');
    expect((ff.outputs[1]!.json as Echo).hooksEnv).toBeNull();
  });
  it('nodes inherit the test process environment, except its hook flag when they have no hooks', async () => {
    process.env.PCA_MPC_UNSAFE_TEST_HOOKS = '1';
    process.env.PCA_LAUNCH_TEST_MARK = 'inherited';
    try {
      const r = await launchLocal({ offline: 'trusted-dealer', insecureTrustedDealer: true, n: 1, vectors: [V[0]], mainJs: echoJs, overrides: { 1: { behavior: { kind: 'crash', round: 'x' } } } });
      expect(r.outputs.map((o) => (o.json as Echo).hooksEnv)).toEqual([null, '1']);
      expect(r.outputs.map((o) => (o.json as Echo).mark)).toEqual(['inherited', 'inherited']);
    } finally {
      delete process.env.PCA_MPC_UNSAFE_TEST_HOOKS;
      delete process.env.PCA_LAUNCH_TEST_MARK;
    }
  });
  it('a node reads the peer port map on stdin and then sees end-of-input', async () => {
    const r = await launchLocal({ n: 1, vectors: [V[0]], mainJs: stdinJs, offline: 'no-dealer', killAfterMs: 10_000 });
    expect(r.outputs[0]!.json).toEqual({ stdinEnded: true });
    const o = await launchOtLocal({ kind: 'ec', count: 1, mainJs: stdinJs, killAfterMs: 10_000 });
    expect(o.outputs.map((x) => x.json)).toEqual([{ stdinEnded: true }, { stdinEnded: true }]);
  }, 30_000);
  it('trailing whitespace-only lines are ignored when reading the verdict', async () => {
    const r = await launchLocal({ n: 1, vectors: [V[0]], mainJs: oneLineJs, offline: 'no-dealer' });
    expect(r.outputs[0]!.json).toEqual({ one: 1 });
    const o = await launchOtLocal({ kind: 'ec', count: 1, mainJs: oneLineJs });
    expect(o.outputs.map((x) => x.json)).toEqual([{ one: 1 }, { one: 1 }]);
  });
  it('a wire fault routes exactly one link (dialer -> target) through a proxy on its own port, with the delay scaled', async () => {
    const r = await launchLocal({ offline: 'trusted-dealer', insecureTrustedDealer: true, n: 2, vectors: [...V], mainJs: echoJs, wireFault: { dialer: 1, target: 0, fault: { kind: 'delay', dir: 'c2s', afterBytes: 0, ms: 10 } } });
    const e = r.outputs.map((o) => o.json as Echo);
    const real = portsOf(e[0]!);
    const seenBy1 = portsOf(e[1]!);
    expect(seenBy1[1]).toBe(real[1]);
    expect(seenBy1[2]).toBe(real[2]);
    expect(seenBy1[0]).not.toBe(real[0]);
    expect(real).not.toContain(seenBy1[0]);
    expect(portsOf(e[2]!)).toEqual(real);
    expect(portsOf(e[0]!)).toEqual(real);
    // the proxy is closed after the run: its port becomes free again
    await until(
      () =>
        new Promise<boolean>((res) => {
          const s = net.createServer();
          s.once('error', () => res(false));
          s.listen(seenBy1[0], '127.0.0.1', () => s.close(() => res(true)));
        }),
      'the proxy port to be released',
      5000,
    );
  });
  it('the proxy forwards to the target node and logs a fired fault', async () => {
    // node 0's program listens on its own port and echoes one byte, so traffic through the proxy reaches the target
    const srvJs = join(dir, 'srv.js');
    writeFileSync(
      srvJs,
      `const fs = require('fs'); const net = require('net');
const cfg = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const readMap = (cb) => {
  let b = '';
  process.stdin.on('data', (d) => {
    b += d;
    const i = b.indexOf('\\n');
    if (i >= 0) { process.stdin.pause(); cb(JSON.parse(b.slice(0, i)).ports); }
  });
};
if (cfg.id === 0) {
  const s = net.createServer((c) => { c.on('data', () => { c.end('ok'); s.close(); }); });
  s.listen(0, '127.0.0.1', () => process.stdout.write(JSON.stringify({ listening: s.address().port }) + '\\n'));
} else if (cfg.id === 1) {
  process.stdout.write('{"listening":1}\\n');
  readMap((ports) => {
    const target = ports[0];
    const tryIt = () => {
      const c = net.connect(target, '127.0.0.1');
      let got = '';
      let t = 0;
      c.on('connect', () => ((t = Date.now()), c.write('x'.repeat(10))));
      c.on('data', (d) => (got += d));
      c.on('error', () => undefined);
      // the proxy accepts before node 0 listens and then drops us: try again until node 0 answers
      c.on('close', () => (got === '' ? setTimeout(tryIt, 50) : process.stdout.write(JSON.stringify({ got, ms: Date.now() - t }) + '\\n')));
    };
    tryIt();
  });
} else {
  process.stdout.write('{"listening":1}\\n');
  readMap(() => process.stdout.write('{}\\n'));
}
`,
    );
    const r = await launchLocal({ offline: 'trusted-dealer', insecureTrustedDealer: true, n: 2, vectors: [...V], mainJs: srvJs, wireFault: { dialer: 1, target: 0, fault: { kind: 'none', dir: 'c2s', afterBytes: 0 } } });
    expect(r.outputs[1]!.json).toMatchObject({ got: 'ok' });
    expect(r.proxyLog).toEqual([]);
    const r2 = await launchLocal({ offline: 'trusted-dealer', insecureTrustedDealer: true, n: 2, vectors: [...V], mainJs: srvJs, wireFault: { dialer: 1, target: 0, fault: { kind: 'bitflip', dir: 'c2s', afterBytes: 0 } } });
    expect(r2.outputs[1]!.json).toMatchObject({ got: 'ok' });
    // one entry per proxied connection: node 1 retries while node 0 is not listening yet, so a slow runner can log it twice
    expect(r2.proxyLog.length).toBeGreaterThanOrEqual(1);
    expect(new Set(r2.proxyLog)).toEqual(new Set(['fault bitflip c2s after 0B']));
    // a delay fault without ms keeps the proxy's one-second default (the launcher only scales an ms that was given)
    const r3 = await launchLocal({ offline: 'trusted-dealer', insecureTrustedDealer: true, n: 2, vectors: [...V], mainJs: srvJs, wireFault: { dialer: 1, target: 0, fault: { kind: 'delay', dir: 'c2s', afterBytes: 0 } } });
    expect(r3.outputs[1]!.json.got).toBe('ok');
    expect(r3.outputs[1]!.json.ms).toBeGreaterThanOrEqual(950);
    expect(r3.proxyLog.length).toBeGreaterThanOrEqual(1);
    expect(new Set(r3.proxyLog)).toEqual(new Set(['fault delay c2s after 0B']));
  }, 60_000);
  it('output: the last non-empty stdout line is parsed; stderr is kept up to 2000 characters; the exit code is reported', async () => {
    const r = await launchLocal({ n: 1, vectors: [V[0]], mainJs: noisyJs, offline: 'no-dealer' });
    expect(r.outputs.length).toBe(1);
    expect(r.outputs[0]!.json).toEqual({ x: 2 });
    expect(r.outputs[0]!.stderr).toBe('e'.repeat(2000));
    expect(r.outputs[0]!.exitCode).toBe(5);
  });
  it('a program that prints nothing parseable gives json null', async () => {
    const bad = join(dir, 'bad.js');
    writeFileSync(bad, `process.stdout.write('{not json');\n`);
    const r = await launchLocal({ n: 1, vectors: [V[0]], mainJs: bad, offline: 'no-dealer' });
    expect(r.outputs[0]!.json).toBeNull();
    const silent = join(dir, 'silent.js');
    writeFileSync(silent, `\n`);
    const r2 = await launchLocal({ n: 1, vectors: [V[0]], mainJs: silent, offline: 'no-dealer' });
    expect(r2.outputs[0]!.json).toBeNull();
    expect(r2.outputs[0]!.exitCode).toBe(0);
  });
  it('a node that never exits is killed after killAfterMs (exit code null)', async () => {
    const t0 = Date.now();
    const r = await launchLocal({ n: 1, vectors: [V[0]], mainJs: hangJs, offline: 'no-dealer', killAfterMs: 1500 });
    expect(r.outputs[0]!.exitCode).toBeNull();
    expect(r.outputs[0]!.json).toEqual({ started: true });
    expect(Date.now() - t0).toBeGreaterThanOrEqual(T(1500) - 50);
  });
});

describe('launchOtLocal (scripted node program)', () => {
  it('two nodes: an OT sender and an OT receiver with the requested kind and count', async () => {
    const r = await launchOtLocal({ kind: 'lwe', count: 3, mainJs: echoJs, recvTimeoutMs: 777 });
    expect(r.outputs.map((o) => [o.id, o.role, o.exitCode])).toEqual([[0, 'dealer', 0], [1, 'party', 0]]);
    expect(r.wallMs).toBeGreaterThanOrEqual(0);
    expect(r.wallMs).toBeLessThan(600_000);
    const e = r.outputs.map((o) => o.json as Echo);
    const ports = portsOf(e[0]!);
    expect(new Set(ports).size).toBe(2);
    for (const [id, x] of e.entries()) {
      const c = x.cfg;
      expect(c.role).toBe(id === 0 ? 'ot-sender' : 'ot-receiver');
      expect(c.id).toBe(id);
      expect(c.n).toBe(2);
      expect(c.ot).toEqual({ kind: 'lwe', count: 3 });
      expect(c.sessionId).toMatch(/^[0-9a-f]{16}$/);
      expect(c.sessionId).toBe(e[0]!.cfg.sessionId);
      expect(c.listenHost).toBe('127.0.0.1');
      expect(c.nodes.map((n) => [n.id, n.host, n.port])).toEqual(ports.map((_p, j) => [j, '127.0.0.1', 0]));
      expect(c.keyPath.endsWith(join(`node${id}`, 'key.pem'))).toBe(true);
      expect(c.certPath).toBe(c.nodes[id]!.certPath);
      expect(x.files).toEqual({ key: true, cert: true });
      expect(x.certs).toEqual([true, true]);
      expect(x.cns).toEqual(['CN=mpc-ot-0', 'CN=mpc-ot-1']);
      expect(c.recvTimeoutMs).toBe(T(777));
      expect(c.connectTimeoutMs).toBe(T(120_000));
      expect(existsSync(x.cfgPath)).toBe(false);
    }
    const d = await launchOtLocal({ kind: 'ec', count: 1, mainJs: echoJs });
    expect((d.outputs[0]!.json as Echo).cfg.recvTimeoutMs).toBe(T(30_000));
  });
  it('output parsing and the kill timer work as for launchLocal', async () => {
    const r = await launchOtLocal({ kind: 'ec', count: 1, mainJs: noisyJs });
    expect(r.outputs.map((o) => o.json)).toEqual([{ x: 2 }, { x: 2 }]);
    expect(r.outputs[0]!.stderr).toBe('e'.repeat(2000));
    expect(r.outputs[0]!.exitCode).toBe(5);
    const bad = join(dir, 'bad2.js');
    writeFileSync(bad, `process.stdout.write('nope');\n`);
    expect((await launchOtLocal({ kind: 'ec', count: 1, mainJs: bad })).outputs.map((o) => o.json)).toEqual([null, null]);
    const h = await launchOtLocal({ kind: 'ec', count: 1, mainJs: hangJs, killAfterMs: 1500 });
    expect(h.outputs.map((o) => o.exitCode)).toEqual([null, null]);
  });
});

function readCert(p: string): string | null {
  try {
    return readFileSync(p, 'utf8');
  } catch {
    return null;
  }
}

/** A scripted stand-in for a child process: the test says what it prints and when it exits, so no ordering depends on elapsed time. */
class FakeProc extends EventEmitter {
  stdout = new EventEmitter();
  stderr = new EventEmitter();
  /** What the launcher wrote to stdin (null until it did). */
  wrote: string | null = null;
  /** Resolves with what the launcher wrote to stdin once it has. */
  sent: Promise<string>;
  killedWith: string[] = [];
  private closed = false;
  private resolveSent!: (s: string) => void;
  stdin: EventEmitter & { end: (s: string) => void };
  constructor() {
    super();
    this.sent = new Promise((r) => (this.resolveSent = r));
    this.stdin = Object.assign(new EventEmitter(), {
      end: (s: string): void => {
        this.wrote = s;
        this.resolveSent(s);
      },
    });
  }
  say(s: string): void {
    this.stdout.emit('data', s);
  }
  exit(code: number | null): void {
    if (this.closed) return;
    this.closed = true;
    this.emit('close', code);
  }
  kill(sig: string): boolean {
    this.killedWith.push(sig);
    queueMicrotask(() => this.exit(null));
    return true;
  }
}

describe('launchNodes bookkeeping (scripted node programs, round 2)', () => {
  const script = (name: string, body: string): string => {
    const p = join(dir, name);
    writeFileSync(p, body);
    return p;
  };
  const CFG = `const cfg = JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'));\n`;
  const one = { n: 1, vectors: [V[0]], offline: 'no-dealer' as const };
  const two = { n: 2, vectors: [...V], offline: 'no-dealer' as const };

  it('a node whose only line is the status line has no verdict (json null) and its stage is reported as exited', async () => {
    const statusOnly = script('status-only.js', `process.stdout.write('{"listening":5}\\n');\n`);
    const r = await launchLocal({ ...one, mainJs: statusOnly, killAfterMs: 10_000 });
    expect(r.outputs[0]!.json).toBeNull();
    expect(r.outputs[0]!.stage).toBe('exited');
    expect(r.outputs[0]!.exitCode).toBe(0);
  });

  it('a node that exits without ever binding is left out of the port map the others receive', async () => {
    const lone = script(
      'lone.js',
      CFG +
        `if (cfg.id === 1) process.exit(0);
process.stdout.write('{"listening":41000}\\n');
let b = '';
process.stdin.on('data', (d) => { b += d; const i = b.indexOf('\\n'); if (i >= 0) { process.stdin.pause(); process.stdout.write(JSON.stringify({ map: JSON.parse(b.slice(0, i)).ports }) + '\\n'); } });\n`,
    );
    const r = await launchLocal({ ...two, mainJs: lone, killAfterMs: 8000 });
    expect(r.outputs[0]!.json).toEqual({ map: { '0': 41000 } });
    expect(r.outputs[1]!.json).toBeNull();
    expect(r.outputs[1]!.exitCode).toBe(0);
  }, T(30_000));

  it('the cap timer is cleared once the launch has finished', async () => {
    const CAP = 987_651;
    const quick = script('quick-cap.js', `process.stdout.write('{"done":true}\\n');\n`);
    const realSet = globalThis.setTimeout;
    const created: unknown[] = [];
    const setSpy = vi.spyOn(globalThis, 'setTimeout').mockImplementation(((fn: () => void, ms?: number, ...a: unknown[]) => {
      const h = Reflect.apply(realSet, globalThis, [fn, ms, ...a]) as ReturnType<typeof setTimeout>;
      if (ms === CAP) created.push(h);
      return h;
    }) as typeof setTimeout);
    const clearSpy = vi.spyOn(globalThis, 'clearTimeout');
    try {
      const r = await launchLocal({ ...one, mainJs: quick, capMs: CAP });
      expect(r.outputs[0]!.json).toEqual({ done: true });
      const cleared = new Set(clearSpy.mock.calls.map((c) => c[0]));
      expect(created.length).toBe(1);
      expect(cleared.has(created[0] as never)).toBe(true);
    } finally {
      for (const h of created) clearTimeout(h as never);
      setSpy.mockRestore();
      clearSpy.mockRestore();
    }
  }, T(30_000));


  describe('scripted children (virtual time)', () => {
    // ---- scripted (fake) children: virtual time only
    const spawned: FakeProc[] = [];
    let onSpawn: (() => void) | null = null;
    beforeEach(() => {
      spawned.length = 0;
      onSpawn = null;
      hook.proxies.length = 0;
      hook.spawn = () => {
        const p = new FakeProc();
        spawned.push(p);
        onSpawn?.();
        return p;
      };
    });
    afterEach(() => {
      hook.spawn = null;
      hook.scale = null;
      vi.useRealTimers();
    });
    const nodeRun = (id: number): NodeRun => ({ id, role: 'party', cfgPath: '-', ports: (rep) => Object.fromEntries(rep) });
    /** Start `n` fake nodes under a virtual-time cap; the promise resolves to the cap error's message. */
    const startCapped = (n: number, capMs: number): Promise<string> => {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      return launchNodes(Array.from({ length: n }, (_, i) => nodeRun(i)), 'main.js', { capMs }).then(
        () => 'the run finished without hitting its cap',
        (e: Error) => e.message,
      );
    };
    const hitCap = async (capMs: number): Promise<void> => void (await vi.advanceTimersByTimeAsync(capMs));

    it('a node that closes its stdin before the port map is written does not crash the launcher (stdin errors are absorbed)', async () => {
      const run = launchNodes([nodeRun(0)], 'main.js', {});
      const [p] = spawned;
      p!.say('{"listening":1}\n');
      await p!.sent;
      // an EventEmitter with no 'error' listener throws on emit, exactly as an unhandled stream error would crash the process
      expect(() => p!.stdin.emit('error', new Error('EPIPE'))).not.toThrow();
      p!.exit(0);
      const outs = await run;
      expect(outs[0]!.exitCode).toBe(0);
    });

    it('a node that printed some other JSON before ever binding is still "spawned"', async () => {
      const msg = startCapped(1, 2500);
      spawned[0]!.say('{"hello":1}\n');
      await hitCap(2500);
      const m = await msg;
      expect(m).toMatch(/exceeded its 2500ms cap/);
      expect(m).toMatch(/node 0 \(party\) stage=spawned\n/);
    });

    it('the cap report lists every node: its stage, events (null without a verdict), and the LAST 1500 characters of stdout and stderr', async () => {
      const msg = startCapped(2, 4000);
      spawned[0]!.say('{"listening":5}\n');
      spawned[1]!.stderr.emit('data', 'e'.repeat(3000));
      spawned[1]!.say('x'.repeat(3000));
      await hitCap(4000);
      const m = await msg;
      expect(m).toMatch(/node 0 \(party\) stage=listening\n {2}events: null\n {2}stdout: "\{\\"listening\\":5\}\\n"\n {2}stderr: ""\nnode 1 \(party\) stage=spawned\n {2}events: null\n/);
      expect(m).toContain(`stdout: ${JSON.stringify('x'.repeat(1500))}`);
      expect(m).not.toContain('x'.repeat(1501));
      expect(m).toContain(`stderr: ${JSON.stringify('e'.repeat(1500))}`);
      expect(m).not.toContain('e'.repeat(1501));
    });

    it('later output from a node that already has the port map does not move its stage back; its events are shown', async () => {
      const msg = startCapped(1, 3000);
      const p = spawned[0]!;
      p.say('{"listening":7}\n');
      expect(JSON.parse(await p.sent)).toEqual({ ports: { '0': 7 } });
      p.say('{"events":[1,2]}\n');
      await hitCap(3000);
      expect(await msg).toMatch(/node 0 \(party\) stage=ports-sent\n {2}events: \[1,2\]\n/);
    });

    it('a node that reported its port and then exited is not sent the map, and stays "exited"', async () => {
      const msg = startCapped(2, 5000);
      const [a, b] = spawned as [FakeProc, FakeProc];
      a.say('{"listening":1}\n');
      a.exit(0); // it reported, then left, before the other node reported
      b.say('{"listening":2}\n'); // now every node has spoken: the map goes out
      await b.sent;
      expect(a.wrote).toBeNull();
      await hitCap(5000);
      const m = await msg;
      expect(m).toMatch(/node 0 \(party\) stage=exited\n/);
      expect(m).toMatch(/node 1 \(party\) stage=ports-sent\n/);
    });

    it('a wire-fault delay given in ms is scaled by the timeout knob', async () => {
      hook.scale = 20;
      const both = new Promise<void>((res) => (onSpawn = () => spawned.length === 2 && res()));
      const run = launchLocal({ ...two, mainJs: 'main.js', wireFault: { dialer: 1, target: 0, fault: { kind: 'delay', dir: 'c2s', afterBytes: 0, ms: 100 } } });
      await both;
      const [a, b] = spawned as [FakeProc, FakeProc];
      a.say('{"listening":41000}\n');
      b.say('{"listening":1}\n');
      const map = JSON.parse(await b.sent) as { ports: Record<string, number> };
      expect(hook.proxies.length).toBe(1);
      expect(hook.proxies[0]!.args[2]).toEqual({ kind: 'delay', dir: 'c2s', afterBytes: 0, ms: 2000 }); // 100 ms x 20
      expect(map.ports['0']).toBe(hook.proxies[0]!.self.port); // the dialer is pointed at the proxy
      a.exit(0);
      b.exit(0);
      await run;
    });
  });
});
