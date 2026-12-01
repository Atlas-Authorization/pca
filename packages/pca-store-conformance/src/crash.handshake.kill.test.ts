import { EventEmitter } from 'node:events';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { awaitRelease, WorkerNotReadyError, whenReady, type CrashOptions } from './crash';
import { inMemoryAdapter } from './reference';
import { runTest } from './runner';

const workerFile = (lines: string[]): string => {
  const dir = mkdtempSync(join(tmpdir(), 'pcasc-hs-'));
  const f = join(dir, 'w.js');
  writeFileSync(f, lines.join('\n'));
  return f;
};

describe('whenReady (parent side of the crash worker handshake)', () => {
  it('ignores every message that is not exactly { ready: true } (including null) and answers false when the child exits first', async () => {
    const ch = new EventEmitter();
    const p = whenReady(ch as never);
    for (const m of [null, undefined, {}, { ready: false }, { ready: 1 }, { ready: 'true' }]) expect(() => ch.emit('message', m)).not.toThrow();
    ch.emit('exit');
    expect(await p).toBe(false);
  });

  it('answers true on { ready: true } even after unrelated messages', async () => {
    const ch = new EventEmitter();
    const p = whenReady(ch as never);
    ch.emit('message', null);
    ch.emit('message', { ready: true });
    expect(await p).toBe(true);
  });
});

describe('awaitRelease (worker side of the handshake)', () => {
  const sendDesc = Object.getOwnPropertyDescriptor(process, 'send');
  afterEach(() => {
    vi.restoreAllMocks();
    if (sendDesc) Object.defineProperty(process, 'send', sendDesc);
    else delete (process as { send?: unknown }).send;
  });

  it('announces readiness and resolves with the parent message delivered on the "message" event', async () => {
    const handlers: Record<string, (m: unknown) => void> = {};
    vi.spyOn(process, 'once').mockImplementation(((ev: string, cb: (m: unknown) => void) => {
      handlers[ev] = cb;
      return process;
    }) as never);
    const send = vi.fn();
    Object.defineProperty(process, 'send', { value: send, configurable: true, writable: true });
    const p = awaitRelease<{ origin: number; deadline: number }>();
    expect(Object.keys(handlers)).toEqual(['message']);
    expect(send).toHaveBeenCalledWith({ ready: true });
    handlers.message!({ origin: 1, deadline: 2 });
    expect(await p).toEqual({ origin: 1, deadline: 2 });
  });
});

describe('WorkerNotReadyError', () => {
  it('is an Error named WorkerNotReadyError with the exit message', () => {
    const e = new WorkerNotReadyError();
    expect(e).toBeInstanceOf(Error);
    expect(e.name).toBe('WorkerNotReadyError');
    expect(e.message).toBe('a crash worker exited before it was ready');
    expect(String(e)).toBe('WorkerNotReadyError: a crash worker exited before it was ready');
  });
});

describe('runTest crash: worker start-up outcomes', () => {
  const crash = (workerPath: string, extra: Partial<CrashOptions> = {}) => ({
    crash: { module: 'builtin:in-memory', workerPath, processes: 1, killEveryMs: 0, backendCrash: false, durationMs: 50, namespace: 'ns', seed: 1, ...extra },
  });

  it('a worker that exits before it is ready is an unresolved report with an empty violation list', async () => {
    const r = await runTest(inMemoryAdapter(), 'crash', 'advance', crash(workerFile(['process.exit(0);'])));
    expect(r).toEqual({
      test: 'crash',
      kind: 'advance',
      status: 'unresolved',
      ops: 0,
      keys: 0,
      errors: 0,
      violations: [],
      unresolved: 0,
      note: 'a crash worker exited before it was ready',
    });
  });

  it('the crash options (here the worker path) reach the run, whose history is then judged', async () => {
    const worker = workerFile([
      "const fs = require('node:fs');",
      'const cfg = JSON.parse(process.argv[2]);',
      'const p = cfg.proc;',
      "process.once('message', () => { fs.writeFileSync(cfg.file, `[\"i\",\"${p}\",1,1,\"a-${p}\",\"advance\",\"k\",1,1]\\n[\"r\",\"${p}\",1,2,\"true\"]\\n`); process.exit(0); });",
      'process.send({ ready: true });',
    ]);
    const r = await runTest(inMemoryAdapter(), 'crash', 'advance', crash(worker));
    expect(r.ops).toBe(1);
    expect(r.note ?? '').not.toContain('exited before it was ready');
  });

  it('any other failure of the run is rethrown, not reported as an unready worker', async () => {
    const worker = workerFile(["process.once('message', () => process.exit(0));", 'process.send({ ready: true });']);
    const err = await runTest(inMemoryAdapter(), 'crash', 'advance', crash(worker, { module: 'builtin:no-such-adapter', backendCrash: true })).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).message).toContain("unknown built-in adapter 'no-such-adapter'");
  });
});
