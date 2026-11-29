/** One client process of the crash harness (`crash.ts`): load the adapter, run the windowed workload, record to a file. */
import { awaitRelease, type Release, type WorkerConfig } from './crash';
import { closeClients, driveWindowed, openClients, prng } from './harness';
import { loadAdapter } from './load';
import { FileRecorder } from './recorder';

export async function workerMain(config: WorkerConfig): Promise<void> {
  const adapter = await loadAdapter(config.module, config.options);
  const rec = new FileRecorder(config.file, config.proc);
  const clients = await openClients(adapter, config.clients);
  const ctx = { rec, retentionMs: config.retentionMs, opTimeoutMs: config.opTimeoutMs };
  // a gated worker takes the run's clock from the parent once every worker is ready
  const cfg = { ...config, ...(config.gate ? await awaitRelease<Release>() : {}) } as WorkerConfig & Release;
  await Promise.all(clients.map((c, i) => driveWindowed(c, `${cfg.proc}c${i}`, cfg.kind, ctx, { ...cfg, rand: prng(cfg.seed + i) })));
  await closeClients(clients);
  rec.close();
  await adapter.teardown?.();
}

// Stryker disable next-line all: process entry glue (runs only as a forked child, outside the mutated test process)
if (require.main === module) workerMain(JSON.parse(process.argv[2]!) as WorkerConfig).then(() => process.exit(0), (e: unknown) => { process.stderr.write(`pca-store-conformance worker: ${String(e)}\n`); process.exit(1); });
