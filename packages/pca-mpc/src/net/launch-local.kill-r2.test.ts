/**
 * launch-local.ts, the fault proxy's target: when a wire fault is requested, the proxy is told to forward to the loopback
 * address (the nodes bind 127.0.0.1) and never to whatever "localhost" happens to resolve to. `node:net`'s `connect` is wrapped
 * to record its arguments and then call through. The two nodes are scripted stand-ins (no child process, no sleeping): the test
 * says when each reports its port and then dials the proxy itself once the launcher has handed it the port map.
 */
import { EventEmitter } from 'node:events';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it, vi } from 'vitest';

const netHook = vi.hoisted(() => ({ calls: [] as unknown[][] }));
vi.mock('node:net', async (orig) => {
  const real = (await orig()) as typeof import('node:net');
  return {
    ...real,
    default: real,
    connect: ((...a: unknown[]) => {
      netHook.calls.push(a);
      return (real.connect as (...x: unknown[]) => unknown)(...a);
    }) as typeof real.connect,
  };
});
const spawnHook = vi.hoisted(() => ({ make: null as null | (() => unknown) }));
vi.mock('node:child_process', async (orig) => {
  const real = (await orig()) as typeof import('node:child_process');
  return { ...real, default: real, spawn: ((...a: unknown[]) => (spawnHook.make ? spawnHook.make() : (real.spawn as (...x: unknown[]) => unknown)(...a))) as typeof real.spawn };
});
import { createConnection, createServer } from 'node:net';
import { launchLocal } from './launch-local';

/** A scripted stand-in for a child process. */
class FakeProc extends EventEmitter {
  stdout = new EventEmitter();
  stderr = new EventEmitter();
  sent: Promise<string>;
  stdin: EventEmitter & { end: (s: string) => void };
  private closed = false;
  constructor() {
    super();
    let resolve!: (s: string) => void;
    this.sent = new Promise((r) => (resolve = r));
    this.stdin = Object.assign(new EventEmitter(), { end: (s: string): void => resolve(s) });
  }
  say(s: string): void {
    this.stdout.emit('data', s);
  }
  exit(code: number): void {
    if (this.closed) return;
    this.closed = true;
    this.emit('close', code);
  }
  kill(): boolean {
    queueMicrotask(() => this.exit(1));
    return true;
  }
}

afterEach(() => {
  spawnHook.make = null;
});

describe('the fault proxy forwards to the loopback address', () => {
  it('every upstream connection the proxy makes names 127.0.0.1 explicitly', async () => {
    const up = createServer((c) => c.on('data', () => c.end('ok')));
    await new Promise<void>((res) => up.listen(0, '127.0.0.1', () => res()));
    const kids: FakeProc[] = [];
    let bothSpawned!: () => void;
    const spawned = new Promise<void>((r) => (bothSpawned = r));
    spawnHook.make = () => {
      const p = new FakeProc();
      kids.push(p);
      if (kids.length === 2) bothSpawned();
      return p;
    };
    const v = { allow: 1, t: 1, rQuant: 0 };
    const run = launchLocal({ n: 2, vectors: [v, v], mainJs: 'main.js', offline: 'no-dealer', wireFault: { dialer: 1, target: 0, fault: { kind: 'none', dir: 'c2s', afterBytes: 0 } } });
    await spawned;
    kids[0]!.say(`{"listening":${(up.address() as AddressInfo).port}}\n`);
    kids[1]!.say('{"listening":1}\n');
    // node 1 is the dialer: the map it is handed names the proxy, which forwards to node 0's real port
    const proxyPort = (JSON.parse(await kids[1]!.sent) as { ports: Record<string, number> }).ports['0']!;
    const got = await new Promise<string>((res) => {
      const c = createConnection(proxyPort, '127.0.0.1');
      let g = '';
      c.on('connect', () => c.write('x'));
      c.on('data', (d) => (g += d));
      c.on('error', () => undefined);
      c.on('close', () => res(g));
    });
    expect(got).toBe('ok');
    for (const k of kids) k.exit(0);
    await run;
    up.close();
    expect(netHook.calls.length).toBeGreaterThanOrEqual(1);
    for (const c of netHook.calls) {
      expect(typeof c[0]).toBe('number');
      expect(c[1]).toBe('127.0.0.1');
    }
  });
});
