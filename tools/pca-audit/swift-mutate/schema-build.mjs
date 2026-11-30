#!/usr/bin/env node
// One schema group of the Swift mutation workflow: writes the group's mutants into the restored baseline tree behind the runtime switch
// (schema.mjs), builds the package and its tests ONCE, then runs every test class of the oracle targets in a process of its own with no
// mutant active (the baseline: every class must pass) while each process records which switches it reaches.
//   node schema-build.mjs --list=<group list: mutate.mjs schema-plan --group --list> --group=<g> --tree=<w0>/sdks/swift-pca
//                         --pkg=<pristine sdks/swift-pca> --out=<dir> --phase=build [--rounds=14] [--budget-s=1200]
//   node schema-build.mjs --meta=<build's meta.json> --group=<g> --tree=<w0>/sdks/swift-pca --adv=<adv.json> --out=<dir> --phase=trace --shard=<s>/<N> [--trace-workers=4]
// The two phases run in different jobs (the build is the same for every shard; the trace of ~600 classes took 45+ minutes in one job): build
// writes <out>/meta.json; each trace shard runs the classes whose sorted index is = s (mod N) and writes <out>/reach-<s>.json; schema-reach-merge.mjs
// joins the shards into reach.json and fails unless every class was traced exactly once.
// A mutant the generator cannot hold, or whose schema text the compiler rejects, is a FALLBACK. An error on a line that holds several
// alternatives is bisected over the next builds (schema.mjs bisectRound: the compiler names the line, not the alternative); an error on no
// held line maps to the innermost enclosing block that holds mutants, else the whole file; the build is retried without them. A FALLBACK is decided later by
// a real per-mutant build, never dropped. A build whose errors all lie in files the schema does not rewrite fails the job (errors there next to errors in rewritten files are a cascade).
// meta.json: every mutant: id, key, schema or fallback + why. reach.json (after the merge): classes [target, class, seconds], the classes
// reaching each mutant, `unattributed`: mutants reached by a process that names no class, which skip straight to the full suite.
import fs from 'node:fs';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { schemaFile, switchSource, blameIds, newBlame, bisectRound } from './schema.mjs';

const opt = (n, d) => process.argv.slice(2).find((a) => a.startsWith(`--${n}=`))?.slice(n.length + 3) ?? d;
const fail = (m) => { console.error(`::error::${m}`); process.exit(1); };
const phase = opt('phase', ''), g = Number(opt('group'));
if (phase !== 'build' && phase !== 'trace') fail('--phase=build or --phase=trace');
const meta0 = phase === 'trace' ? JSON.parse(fs.readFileSync(opt('meta'), 'utf8')) : null;
const list = phase === 'build' ? JSON.parse(fs.readFileSync(opt('list'), 'utf8')) : meta0.mutants;
const tree = path.resolve(opt('tree')), pkg = path.resolve(opt('pkg', '.')), out = path.resolve(opt('out')), adv = path.resolve(opt('adv', '.'));
const [SHARD, SHARDS] = (opt('shard', '0/1')).split('/').map(Number);
if (!(SHARDS >= 1 && SHARD >= 0 && SHARD < SHARDS)) fail(`bad --shard=${opt('shard')}`);
const TW = Number(opt('trace-workers', '4')), ROUNDS = Number(opt('rounds', '14')), BUDGET_MS = Number(opt('budget-s', '1200')) * 1000;
const t0 = Date.now(), el = () => `${Math.round((Date.now() - t0) / 1000)} s`;
fs.mkdirSync(out, { recursive: true });
const targetOfFile = (file) => file.includes('/AtlasPCASQLite/') ? 'AtlasPCASQLiteTests' : file.includes('/AtlasPCAStepUp/') ? 'AtlasPCAStepUpTests' : 'AtlasPCAVerifyTests';

// the switch travels in the environment: a child process started with an environment of its own would run unmutated
const ENV_OK = { 'Sources/AtlasPCAVerify/SandboxHost.swift': 'the child is the wasmtime host (Rust), which holds no switch' };
if (phase === 'build') for (const top of ['Sources', 'Tests']) for (const f of fs.readdirSync(path.join(pkg, top), { recursive: true }).map(String).filter((x) => x.endsWith('.swift'))) {
  const rel = `${top}/${f}`;
  if (/^Sources\/(AtlasPCA(VDF|Pairing|Fhe|LweOt|Mpc|MpcNet|FnDsa|Wasm|Ada|OpenSSL|Less|DkgNet|Zk)|pca-mpc-party)\//.test(rel) || /^Tests\/(?!AtlasPCA(Verify|SQLite|StepUp)Tests\/)/.test(rel)) continue;
  if (/\.environment\s*=\s*\[/.test(fs.readFileSync(path.join(pkg, rel), 'utf8')) && !ENV_OK[rel]) fail(`${rel} starts a child process with an environment of its own: the schema switch (PCA_MUTANT) would not reach it`);
}

const files = [...new Set(list.map((m) => m.file))];
const maxId = list.reduce((a, m) => Math.max(a, m.id), 0);
const fallback = new Map(); // id -> why
const blame = newBlame(); // alternatives verified / waiting while an error line is bisected
let held = new Map(); // file -> Map(id -> line)
const SWITCH = '_PcaMutSchema.swift';
const modOf = (f) => f.split('/').slice(0, 2).join('/');
function write() {
  held = new Map();
  const mods = new Set();
  for (const f of files) {
    const src = fs.readFileSync(path.join(pkg, f), 'utf8');
    const r = schemaFile(src, list.filter((m) => m.file === f && !fallback.has(m.id) && !blame.deferredIds.has(m.id)));
    for (const [id, why] of r.fallback) fallback.set(id, why);
    held.set(f, r.held);
    if (r.held.size) mods.add(modOf(f));
    fs.writeFileSync(path.join(tree, f), r.text);
  }
  for (const d of fs.readdirSync(path.join(tree, 'Sources'))) {
    const p = path.join(tree, 'Sources', d, SWITCH);
    if (mods.has(`Sources/${d}`)) fs.writeFileSync(p, switchSource(maxId)); else fs.rmSync(p, { force: true });
  }
}
const flags = process.env.SWIFT_TEST_FLAGS ? process.env.SWIFT_TEST_FLAGS.split(/\s+/) : [];
const hardMax = ROUNDS + 3;
if (phase === 'build') for (let round = 1; ; round++) {
  if (round > hardMax) fail(`the schema build still fails after ${hardMax} rounds`);
  // out of rounds or time: stop bisecting, every suspect of an error line goes to the per-mutant fallback (never dropped)
  const spent = round >= ROUNDS || Date.now() - t0 > BUDGET_MS;
  write();
  const b = spawnSync('nice', ['-n', '19', 'swift', 'build', '--build-tests', ...flags, '--scratch-path', path.join(tree, '.b'), '-Xswiftc', '-continue-building-after-errors'],
    { cwd: tree, encoding: 'utf8', maxBuffer: 1 << 30, stdio: ['ignore', 'pipe', 'pipe'] });
  const log = (b.stdout || '') + (b.stderr || '');
  fs.writeFileSync(path.join(out, `build-${round}.log`), log);
  const errs = [...log.matchAll(/^(\/[^:\n]+\.swift):(\d+):\d+: error: (.*)$/gm)].map((x) => ({ file: path.relative(tree, x[1]), line: +x[2], msg: x[3] }));
  const nHeld = [...held.values()].reduce((a, h) => a + h.size, 0);
  console.error(`round ${round}: build ${b.status === 0 ? 'ok' : `failed (${errs.length} error line(s))`} at ${el()}; ${nHeld} held, ${fallback.size} fallback, ${blame.deferredIds.size} waiting${spent ? ', bisect budget spent' : ''}`);
  // what the compiler says, by message shape (the log itself is never kept)
  const shapes = {}; for (const e of errs) { const k = e.msg.replace(/'[^']*'/g, "'_'").slice(0, 110); shapes[k] = (shapes[k] ?? 0) + 1; }
  for (const [k, n] of Object.entries(shapes).sort((x, y) => y[1] - x[1]).slice(0, 8)) console.error(`  ${n} x ${k}`);
  // the first errors in full (file:line: message), so a build that dies still names what broke; the full log is not kept
  for (const e of errs.slice(0, 6)) console.error(`  first errors: ${e.file}:${e.line}: ${e.msg.slice(0, 160)}`);
  // the held alternatives of every line, and the first error message of every error line
  const built = new Map(), msgOf = new Map();
  for (const [f, h] of held) for (const [id, line] of h) { const k = `${f}:${line}`; if (!built.has(k)) built.set(k, []); built.get(k).push(id); }
  for (const e of errs) if (!msgOf.has(`${e.file}:${e.line}`)) msgOf.set(`${e.file}:${e.line}`, e.msg);
  if (b.status === 0 && !blame.deferredIds.size) break;
  const unmapped = errs.filter((e) => !held.has(e.file));
  for (const e of unmapped.slice(0, 10)) console.error(`  ${e.file}:${e.line}: ${e.msg}`);
  // an error in a file the schema does not rewrite is a cascade while a rewritten file also fails (a mutant that breaks a declaration, e.g. a
  // default argument of the wrong type, makes every call of it in another file report "extra argument"); the rewritten files' errors are
  // blamed first and the next build shows whether the cascade is gone. Only a build whose errors ALL lie outside the rewritten files fails.
  if (unmapped.length && unmapped.length === errs.length) fail(`${unmapped.length} build error(s) outside the rewritten files (e.g. ${unmapped[0].file}:${unmapped[0].line}: ${unmapped[0].msg})`);
  if (unmapped.length) console.error(`  ${unmapped.length} error(s) outside the rewritten files, taken as a cascade of the ${errs.length - unmapped.length} in them`);
  if (b.status !== 0 && !errs.length) { console.error(log.slice(-6000)); fail(`the schema build failed (exit ${b.status}) and no error names a source line`); }
  // errors on a line that holds alternatives are bisected; the others map to their enclosing block (else the file)
  const lineErr = new Set(errs.map((e) => `${e.file}:${e.line}`).filter((k) => built.has(k)));
  let moved = bisectRound(blame, built, lineErr, fallback, (k) => `schema build (line): ${(msgOf.get(k) ?? '').slice(0, 80)}`, spent);
  const coarse = {};
  for (const e of errs) {
    if (built.has(`${e.file}:${e.line}`)) continue;
    const h = held.get(e.file);
    if (!h?.size) continue; // an error in a file the schema does not rewrite holds no mutants (the cascade counted above)
    const { ids, how } = blameIds(fs.readFileSync(path.join(pkg, e.file), 'utf8'), h, e.line);
    for (const id of ids) if (!fallback.has(id)) { fallback.set(id, `schema build (${how}): ${e.msg.slice(0, 80)}`); h.delete(id); blame.deferredIds.delete(id); moved++; coarse[how.split(' ')[0]] = (coarse[how.split(' ')[0]] ?? 0) + 1; }
  }
  console.error(`  line errors: ${lineErr.size} line(s) bisected or settled; errors on no held line moved ${JSON.stringify(coarse)} mutant(s) by scope`);
  if (!moved) fail('the schema build failed and its errors blame no held mutant');
}
// a waiting alternative is never left unbuilt: the loop above ends only when none waits
const schemaIds = new Set(phase === 'build' ? list.filter((m) => !fallback.has(m.id)).map((m) => m.id) : list.filter((m) => m.st === 'schema').map((m) => m.id));
if (phase === 'build') {
  const meta = { group: g, maxId, mutants: list.map((m) => ({ id: m.id, key: m.key, file: m.file, line: m.line, op: m.op, st: fallback.has(m.id) ? 'fallback' : 'schema', ...(fallback.has(m.id) ? { why: fallback.get(m.id) } : {}) })) };
  fs.writeFileSync(path.join(out, 'meta.json'), JSON.stringify(meta));
  const why = {}; for (const w of fallback.values()) { const k = w.replace(/: .*/, ''); why[k] = (why[k] ?? 0) + 1; }
  console.error(`group ${g}: ${schemaIds.size} mutant(s) in the schema, ${fallback.size} fallback ${JSON.stringify(why)}; built at ${el()}`);
  process.exit(0);
}

// ---- trace: every class of the oracle targets, one process each, no mutant active ----
const targets = [...new Set(files.map(targetOfFile))];
const ls = spawnSync('swift', ['test', 'list', '--skip-build', ...flags, '--scratch-path', path.join(tree, '.b')], { cwd: tree, encoding: 'utf8', maxBuffer: 1 << 28 });
if (ls.status !== 0) fail(`swift test list failed: ${(ls.stderr || '').slice(-2000)}`);
const allClasses = [...new Set(ls.stdout.split('\n').map((l) => /^(\w+)\.(\w+)\/\w+$/.exec(l.trim())).filter((x) => x && targets.includes(x[1])).map((x) => `${x[1]}.${x[2]}`))].sort();
if (!allClasses.length) fail(`no test class listed for ${targets.join(', ')}`);
// the global index of a class (its place in the sorted list) names it in every shard; this shard runs the indices = SHARD (mod SHARDS)
const mine = allClasses.map((c, i) => i).filter((i) => i % SHARDS === SHARD);
console.error(`trace shard ${SHARD}/${SHARDS}: ${mine.length} of ${allClasses.length} class(es) of ${targets.join(', ')}, ${TW} at a time, at ${el()}`);
const wroot = path.dirname(path.dirname(tree)), copies = [tree];
for (let k = 1; k < TW; k++) {
  const c = path.join(path.dirname(wroot), `trace${k}`);
  fs.rmSync(c, { recursive: true, force: true });
  if (spawnSync('cp', ['-al', wroot, c]).status !== 0) fail('copying the tree for the trace failed');
  copies.push(path.join(c, path.relative(wroot, tree)));
}
// cp -al shares every inode, and the build system's database (.b/build.db) is locked by inode: four test processes on four hard-linked
// copies fought over one lock ("database is locked", then "no tests found"). Each copy gets files of its own for the small mutable state.
const STATE = /\.(db|db-wal|db-shm|sqlite|yaml|json|txt)$/;
const own = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) {
  const p = path.join(d, e.name);
  if (e.isDirectory()) { if (!/\.(build|swiftmodule|dSYM)$|^(ModuleCache|index|checkouts)$/.test(e.name)) own(p); }
  else if (e.isFile() && STATE.test(e.name)) { fs.copyFileSync(p, `${p}.own`); fs.renameSync(`${p}.own`, p); }
} };
for (const c of copies.slice(1)) own(path.join(c, '.b'));
for (const c of copies) fs.rmSync(path.join(c, '.b', '.lock'), { force: true });
const traceDir = path.join(out, 'trace'); fs.mkdirSync(traceDir, { recursive: true });
const env = { ...process.env, PCA_CONFORMANCE_ADV: adv };
for (const k of ['PCA_MUTANT', 'SWIFTMUT_FILE', 'SWIFTMUT_FILTER']) delete env[k];
const runClass = (dir, cls, i) => new Promise((res) => {
  const tf = path.join(traceDir, `${i}.txt`);
  fs.writeFileSync(tf, '');
  const [t, c] = cls.split('.'), st = Date.now();
  const p = spawn('nice', ['-n', '19', 'swift', 'test', '--skip-build', ...flags, '--scratch-path', path.join(dir, '.b'), '--filter', `^${t}\\.${c}/`],
    { cwd: dir, env: { ...env, PCA_SCHEMA_TRACE: tf }, stdio: ['ignore', 'pipe', 'pipe'], detached: true });
  let o = ''; const add = (d) => { if (o.length < 8 << 20) o += d; };
  p.stdout.on('data', add); p.stderr.on('data', add);
  const to = setTimeout(() => { try { process.kill(-p.pid, 'SIGKILL'); } catch {} }, 1800_000);
  p.on('close', (code) => {
    clearTimeout(to);
    const passed = [...o.matchAll(/Test Case '([^']+)' passed \(([\d.]+) seconds\)/g)].reduce((a, x) => a + Number(x[2]), 0);
    const failed = /: error: (-\[[\w.]+ \w+\]|[\w.]+\.\w+) : /m.test(o);
    res({ cls, i, code, failed, s: passed, wall: (Date.now() - st) / 1000, tail: o.slice(-3000) });
  });
});
const results = [];
let next = 0;
await Promise.all(copies.map(async (dir) => { while (next < mine.length) { const i = mine[next++]; results.push(await runClass(dir, allClasses[i], i)); } }));
for (let k = 1; k < copies.length; k++) fs.rmSync(path.join(path.dirname(wroot), `trace${k}`), { recursive: true, force: true });
const bad = results.filter((r) => r.code !== 0 || r.failed);
for (const r of bad.slice(0, 5)) console.error(`baseline FAILED: ${r.cls} (exit ${r.code})\n${r.tail}`);
if (bad.length) fail(`${bad.length} class(es) fail with no mutant active: a schema form changed behaviour, or the baseline itself fails`);
results.sort((a, b) => a.i - b.i);
const sites = {};
for (const r of results) for (const l of fs.readFileSync(path.join(traceDir, `${r.i}.txt`), 'utf8').split('\n')) {
  const id = Number(l); if (!l || !schemaIds.has(id)) continue;
  (sites[id] ??= []).includes(r.i) || sites[id].push(r.i);
}
fs.rmSync(traceDir, { recursive: true, force: true });
fs.writeFileSync(path.join(out, `reach-${SHARD}.json`), JSON.stringify({ group: g, shard: SHARD, of: SHARDS, n: allClasses.length, classes: results.map((r) => [r.i, ...r.cls.split('.'), Math.max(r.s, 0.1), r.wall]), sites }));
console.error(`group ${g} shard ${SHARD}/${SHARDS}: ${results.length} class(es) traced; done at ${el()}`);
