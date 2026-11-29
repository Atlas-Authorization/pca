import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { runCrash } from './crash';
import { clock } from './recorder';

describe('runCrash reads the per-process history files', () => {
  it('reads only h-*.jsonl files and keeps a torn tail from swallowing the next file', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'pcasc-crash-'));
    const worker = join(dir, 'fake-worker.js');
    writeFileSync(
      worker,
      [
        "const fs = require('node:fs');",
        'const cfg = JSON.parse(process.argv[2]);',
        'const p = cfg.proc;',
        // a valid invocation and response, then a line cut off by a kill (no trailing newline)
        'const write = () => fs.writeFileSync(cfg.file, `["i","${p}",1,1,"a-${p}","advance","k",1,1]\\n["r","${p}",1,2,"true"]\\n["i","${p}",9,`);',
        // the worker side of the handshake: announce readiness, then run once the parent releases the clock
        "process.once('message', () => { write(); process.exit(0); });",
        'process.send({ ready: true });',
      ].join('\n'),
    );
    const stray = '["i","z",1,1,"stray","advance","k",1,1]\n';
    writeFileSync(join(dir, 'x-p0.jsonl'), stray);
    writeFileSync(join(dir, 'h-p7.txt'), stray);
    writeFileSync(join(dir, 'h-p8.jsonl.bak'), stray);
    const r = await runCrash('advance', { module: 'builtin:in-memory', dir, workerPath: worker, processes: 2, killEveryMs: 0, backendCrash: false, durationMs: 50, namespace: 'ns', seed: 1 });
    expect(r.ops.map((o) => o.client).sort()).toEqual(['a-p0', 'a-p1']);
    expect(r.torn).toBe(2);
    expect(r.pending).toBe(0);
    expect(r.errors).toBe(0);
    expect(r.processes).toBe(2);
    expect(r.kills).toBe(0);
  });

  it('a slow-starting worker does not eat durationMs: the clock starts when every worker is ready', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'pcasc-crash-'));
    const worker = join(dir, 'slow-worker.js');
    writeFileSync(
      worker,
      [
        "const fs = require('node:fs');",
        'const cfg = JSON.parse(process.argv[2]);',
        // a slow start (adapter load, client open), then the handshake; the release it receives is written out
        "process.once('message', (m) => { fs.writeFileSync(cfg.file + '.release', JSON.stringify(m)); process.exit(0); });",
        'setTimeout(() => process.send({ ready: true }), 400);',
      ].join('\n'),
    );
    const before = clock();
    await runCrash('advance', { module: 'builtin:in-memory', dir, workerPath: worker, processes: 1, killEveryMs: 0, backendCrash: false, durationMs: 100, namespace: 'ns', seed: 1 });
    const rel = JSON.parse(readFileSync(join(dir, 'h-p0.jsonl.release'), 'utf8')) as { origin: number; deadline: number };
    expect(rel.origin).toBeGreaterThanOrEqual(before + 400);
    expect(rel.deadline - rel.origin).toBe(100);
  });
});
