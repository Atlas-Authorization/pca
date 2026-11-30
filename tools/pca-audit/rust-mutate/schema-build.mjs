#!/usr/bin/env node
// One schema group of the pca-rust mutation workflow (see schema-gen): writes the group's mutants into the checkout behind the
// runtime switch, builds the test binaries ONCE, runs the full suite with no mutant active (the baseline: it must pass) while
// recording which test reaches which mutant, and packs the binaries for the run shards.
//   node schema-build.mjs --list=<dir: cm.json, stmt.json, groups.json> --group=<g> --pkg=<crate> --crate=<lib name>
//                         --root=<crate>/src/lib.rs --gen=<schema-gen binary> --out=<dir> -- <extra nextest run args>
// A mutant the generator cannot hold, or whose schema text does not compile (rustc's errors are mapped back to the mutant through
// the generator's byte ranges; the build is retried without it), is a FALLBACK: it is decided later by a real per-mutant build
// (cargo-mutants / stmt-run), never dropped. Writes <out>/meta.json (every mutant: id, name, schema or fallback + why),
// <out>/reach.json (tests, their baseline seconds, the tests reaching each mutant; `all`: mutants reached from a process that names
// no test, which get the full suite), <out>/bins.tar.zst (nextest's archive), and <out>/dec.json (for the fallback plan).
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { Readable } from 'node:stream';
import { run, durations, fwdEnv, unshift, collectErrors, cargoJson, blocks, shapeOf, newBlame, bisectRound } from './schema-lib.mjs';

if (process.argv.includes('--self-test')) {
  const ok = (c, m) => { if (!c) { console.error(`self-test failed: ${m}`); process.exit(1); } };
  const src = 'let c = Command::new(x).env_clear().arg("é");\nlet d = Command::new(y).env_clear( ).spawn();\n';
  const r = fwdEnv(Buffer.from(src).toString('latin1'), 'k');
  const add = '.envs(::k::__pca_schema::fwd())';
  ok(r && r.ins.length === 2, 'both .env_clear() calls rewritten');
  ok(Buffer.from(r.text, 'latin1').toString() === src.replace('.env_clear()', `.env_clear()${add}`).replace('.env_clear( )', `.env_clear( )${add}`), 'the call is appended, nothing else changes');
  const at2 = Buffer.from(src).indexOf('.spawn'), out2 = Buffer.from(r.text, 'latin1').indexOf('.spawn');
  ok(unshift(r.ins, out2) === at2, 'an offset after both inserts maps back by bytes (the multibyte char counts as 2)');
  ok(unshift(r.ins, 3) === 3, 'an offset before every insert is unchanged');
  ok(unshift(r.ins, r.ins[0][0] + 5) === r.ins[0][0], 'an offset inside an insert maps to its call');
  ok(fwdEnv('Command::env_clear(&mut c);', 'k') === null, 'a clear in another form is refused');
  ok(fwdEnv('c.env_remove("PCA_MUTANT");', 'k') === null && fwdEnv('c.env_remove("PCA_SCHEMA_TRACE");', 'k') === null, 'removing the switch is refused');
  ok(fwdEnv('c.env_remove("HOME");', 'k').ins.length === 0, 'other variables are untouched');
  // the build output is streamed: a synthetic ~600 MB stream (more than a node string can hold) of warnings with errors between
  const warn = `{"reason":"compiler-message","message":{"level":"warning","message":"unused","rendered":"${'w'.repeat(1000)}","spans":[]}}\n`.repeat(1000);
  const err = (b, c) => `{"reason":"compiler-message","message":{"level":"error","message":"mismatched types: expected \`u8\`","code":{"code":"${c}"},"rendered":"${'é'.repeat(5000)}","spans":[{"file_name":"a.rs","byte_start":${b},"is_primary":true}]}}\n`;
  const big = (async function* () { for (let i = 0; i < 640; i++) { yield i % 200 === 0 ? err(i, 'E0308') + warn : warn; } yield err(7, 'E0599').slice(0, 40); yield err(7, 'E0599').slice(40).replace(/\n$/, ''); })();
  const ts = Date.now(), big1 = await collectErrors(Readable.from(big, { objectMode: false }));
  ok(big1.bytes > 0x1fffffe8, `the stream is larger than a string can be (${big1.bytes})`);
  ok(big1.errs.length === 5 && big1.errs[0].file === 'a.rs' && big1.errs[0].start === 0 && big1.errs[4].code === 'E0599' && big1.errs[4].start === 7, 'errors found in a huge stream, an unterminated last line included');
  ok(big1.errs[0].text.length === 3000 && big1.errs.filter((e) => e.text).length === 3 + 1 && big1.errs[0].shape === shapeOf('E0308', 'mismatched types: expected `u8`'), 'rendered text capped; full text only for the first errors of a shape');
  console.error(`streamed ${(big1.bytes / 1e6).toFixed(0)} MB in ${((Date.now() - ts) / 1000).toFixed(1)} s`);
  // a multibyte char split across chunks, a non-JSON line, a warning mentioning "level":"error" in its text
  const enc = Buffer.from(err(1, 'E1') + 'not json\n' + warn.slice(0, 100).replace('unused', '\\"level\\":\\"error\\"') + '\n');
  const r2 = await collectErrors(Readable.from([enc.subarray(0, 140), enc.subarray(140, 141), enc.subarray(141)], { objectMode: false }));
  ok(r2.errs.length === 1 && r2.errs[0].text.startsWith('éé'), 'split multibyte chars survive');
  // blocks: braces in strings, chars, comments and raw strings do not count
  const bt = 'fn f() { let a = "}{"; let b = \'{\'; // }\n let c = r#"}"#; /* { */ g(|x: &\'a u8| { 1 }); }';
  const bs = blocks(bt);
  ok(bs.length === 2 && bs.some((b) => bt.slice(b.open, b.close + 1).startsWith('{ let a') && bt.slice(b.open, b.close + 1).endsWith('); }')) && bs.some((b) => bt.slice(b.open, b.close + 1) === '{ 1 }'), 'block scanner');
  console.log('schema-build self-test ok');
  process.exit(0);
}

const argv = process.argv.slice(2);
const dd = argv.indexOf('--');
const mine = dd < 0 ? argv : argv.slice(0, dd), extra = dd < 0 ? [] : argv.slice(dd + 1);
const opt = (n) => mine.find((a) => a.startsWith(`--${n}=`))?.slice(n.length + 3);
const [L, g, pkg, krate, root, genBin, out] = [opt('list'), Number(opt('group')), opt('pkg'), opt('crate'), opt('root'), opt('gen'), path.resolve(opt('out'))];
const started = Date.now(), T = process.env.RUNNER_TEMP || '/tmp', ws = process.cwd();
const fail = (m) => { console.error(`::error::${m}`); process.exit(1); };
fs.rmSync(out, { recursive: true, force: true }); fs.mkdirSync(out, { recursive: true });

const cm = JSON.parse(fs.readFileSync(path.join(L, 'cm.json'), 'utf8')), stmt = JSON.parse(fs.readFileSync(path.join(L, 'stmt.json'), 'utf8'));
const G = JSON.parse(fs.readFileSync(path.join(L, 'groups.json'), 'utf8')).groups[g];
if (!G) fail(`no group ${g}`);
const files = new Set(G.files);
const muts = [];
for (const m of cm) if (files.has(m.file)) muts.push({ id: muts.length + 1, kind: 'cm', name: m.name, file: m.file, genre: m.genre, span: m.span, replacement: m.replacement, fn: m.fn, desc: m.name.replace(/^[^:]+:\d+:\d+: /, '') });
for (const m of stmt) if (files.has(m.file)) muts.push({ id: muts.length + 1, kind: 'stmt', name: m.name, file: m.file, genre: m.genre, start: m.start, end: m.end, repl: m.repl, fn: m.fn, desc: m.desc });
if (muts.length !== G.n) fail(`group ${g}: ${muts.length} mutant(s) found, the plan has ${G.n}`);
console.error(`group ${g}: ${files.size} file(s), ${muts.length} mutant(s)`);

// the switch travels in the environment (PCA_MUTANT): every `.env_clear()` of the crate forwards it in the schema build (fwdEnv);
// a clear or strip in any other form would leave a child running unmutated, so the build refuses it
const crateDir = path.dirname(path.dirname(root));
const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? walk(path.join(d, e.name)) : e.name.endsWith('.rs') ? [path.join(d, e.name)] : []);
const envFiles = [];
for (const f of [...walk(path.join(crateDir, 'src')), ...walk(path.join(crateDir, 'tests'))]) {
  const r = fwdEnv(fs.readFileSync(f, 'latin1'), krate);
  if (!r) fail(`${f} clears the environment of a child process other than by \`.env_clear()\`, or removes PCA_MUTANT / PCA_SCHEMA_TRACE: the schema switch would not reach it`);
  if (r.ins.length) envFiles.push(f);
}
if (envFiles.length) console.error(`the switch is forwarded through the cleared child environment in: ${envFiles.join(', ')}`);

// pristine copies (the generator reads them; restored after the build so the tests see the real sources)
const orig = path.join(T, 'schema-orig');
fs.rmSync(orig, { recursive: true, force: true });
for (const f of new Set([...files, root, ...envFiles])) { fs.mkdirSync(path.join(orig, path.dirname(f)), { recursive: true }); fs.copyFileSync(f, path.join(orig, f)); }
const modFile = path.join(path.dirname(root), '__pca_schema.rs');
const restore = () => { for (const f of new Set([...files, root, ...envFiles])) fs.copyFileSync(path.join(orig, f), f); fs.rmSync(modFile, { force: true }); };

const fallback = new Map(), unviable = new Set();
const LOCAL = /^(E0277|E0369|E0368|E0599|E0271|E0600|E0614|E0608|E0604|E0605|E0606|arithmetic_overflow|unconditional_panic)$/;
const strip = (m) => m.kind === 'cm' ? { id: m.id, kind: 'cm', file: m.file, genre: m.genre, span: m.span, replacement: m.replacement } : { id: m.id, kind: 'stmt', file: m.file, genre: m.genre, start: m.start, end: m.end, repl: m.repl };
const build = ['test', '--no-run', '-p', pkg, '--all-features', '--profile', 'mutants', '--message-format', 'json'];
let ranges;
const shifts = new Map(); // file -> fwdEnv's inserts this round (rustc's offsets are mapped back to schema-gen's text)
// the alternatives of one site build together, so a compiler error that names the site (not one alternative) is bisected over its
// alternatives (schema.mjs bisectRound, shared with the Swift build): half are held back and built next, a single suspect left on an
// error site is a fallback, with the rounds / time spent every suspect is. An error inside one alternative's own text is that mutant's.
const ROUNDS = Number(opt('rounds') ?? 12), BUDGET_MS = Number(opt('budget-s') ?? 1500) * 1000;
const blame = newBlame(), siteOf = new Map(); // siteOf: id -> its site (stable across rounds; the written offsets are not)
const sortedRanges = (rs) => [...rs].sort((x, y) => y[2].length - x[2].length);
for (let it = 1; ; it++) {
  if (it > ROUNDS + 3) fail(`the schema build still fails after ${ROUNDS + 3} rounds`);
  const spent = it >= ROUNDS || Date.now() - started > BUDGET_MS;
  restore();
  const inFile = path.join(T, 'schema-in.json'), outFile = path.join(T, 'schema-out.json');
  fs.writeFileSync(inFile, JSON.stringify({ root, crate: krate, orig, mutants: muts.filter((m) => !fallback.has(m.id) && !blame.deferredIds.has(m.id)).map(strip) }));
  const gr = spawnSync(genBin, [inFile, outFile], { stdio: 'inherit' });
  if (gr.status !== 0) fail('schema-gen failed');
  const go = JSON.parse(fs.readFileSync(outFile, 'utf8'));
  for (const [id, why] of Object.entries(go.fallback)) { fallback.set(Number(id), why); blame.deferredIds.delete(Number(id)); }
  ranges = go.ranges;
  const written = new Map(), built = new Map(); // written: file -> the generator's text (latin1); built: site -> ids held this round
  for (const [f, rs] of Object.entries(ranges)) {
    if (!rs.length) continue;
    written.set(f, fs.readFileSync(f, 'latin1'));
    for (const [, , ids] of sortedRanges(rs)) for (const id of ids) {
      if (!siteOf.has(id)) siteOf.set(id, `${f}:${ids[0]}`);
      const k = siteOf.get(id);
      if (!built.has(k)) built.set(k, new Set());
      built.get(k).add(id);
    }
  }
  for (const [k, v] of built) built.set(k, [...v]);
  shifts.clear();
  for (const f of envFiles) {
    const r = fwdEnv(fs.readFileSync(f, 'latin1'), krate);
    if (!r) fail(`${f}: the schema text clears the environment in a form the forwarding cannot rewrite`);
    fs.writeFileSync(f, r.text, 'latin1');
    shifts.set(f, r.ins);
  }
  const t1 = Date.now();
  const b = await cargoJson(build);
  const errs = b.errs.map((e) => { const ins = shifts.get(e.file); return { ...e, at: ins && e.start !== undefined ? unshift(ins, e.start) : e.start }; });
  const nHeld = [...built.values()].reduce((a, v) => a + v.length, 0);
  console.error(`round ${it}: build ${b.status === 0 ? 'ok' : `failed with ${errs.length} error(s)`} in ${((Date.now() - t1) / 1000).toFixed(0)}s (${(b.bytes / 1e6).toFixed(0)} MB of output); ${nHeld} held, ${fallback.size} fallback, ${blame.deferredIds.size} waiting${spent ? ', bisect budget spent' : ''}`);
  const shapes = new Map();
  for (const e of errs) { const x = shapes.get(e.shape) ?? { n: 0, text: e.text }; x.n++; shapes.set(e.shape, x); }
  const top = [...shapes].sort((x, y) => y[1].n - x[1].n).slice(0, 10);
  for (const [k, x] of top) console.error(`  ${x.n} x ${k}`);
  for (const [, x] of top.slice(0, 3)) console.error(x.text.split('\n').slice(0, 14).join('\n'));
  if (b.status === 0 && !blame.deferredIds.size) break;
  if (b.status !== 0 && !errs.length) fail(`the schema build failed (exit ${b.status}) and prints no compiler error`);
  const errKeys = new Set(), unmapped = [], how = {}, shapeOfSite = new Map();
  let moved = 0;
  // an error of a kind that depends only on the mutant's own text (an operator the operand types lack, a missing item, a deny-by-default
  // lint such as arithmetic_overflow) inside ONE alternative's text fails the real build the same way: that mutant is unviable, which
  // the real per-mutant build would report too (a sample of them is built for real and compared, see schema-collect)
  const direct = (ids, why, h, code) => { for (const id of ids) if (!fallback.has(id)) { fallback.set(id, why); blame.deferredIds.delete(id); if (LOCAL.test(code)) unviable.add(id); moved++; how[h] = (how[h] ?? 0) + 1; } };
  for (const e of errs) {
    const rs = e.file && ranges[e.file];
    if (!e.file) continue; // the "aborting due to N previous errors" summary
    if (!rs) { unmapped.push(e); continue; }
    let best = null;
    for (const r of rs) if (r[0] <= e.at && e.at <= r[1] && (!best || r[1] - r[0] < best[1] - best[0])) best = r;
    const why = `schema build: ${e.shape.slice(0, 80)}`;
    if (best) {
      const ids = best[2].filter((id) => !fallback.has(id));
      const k = siteOf.get(best[2][0]);
      if (ids.length === 1 && (built.get(k)?.length ?? 1) > 1) direct(ids, why, 'alternative', e.code); // one alternative's own text
      else if (ids.length === 1) direct(ids, why, 'single', e.code);
      else if (ids.length) { errKeys.add(k); if (!shapeOfSite.has(k)) shapeOfSite.set(k, e.shape); }
      continue;
    }
    // outside every mutated region: the innermost block that holds any (else the whole file) goes to the real build
    const text = written.get(e.file), all = rs.flatMap((r) => r[2]);
    let ids = all, h = 'file';
    if (text) {
      for (const bl of blocks(text).filter((x) => x.open <= e.at && e.at <= x.close).sort((x, y) => (x.close - x.open) - (y.close - y.open))) {
        const inside = rs.filter((r) => r[0] >= bl.open && r[1] <= bl.close).flatMap((r) => r[2]);
        if (inside.length) { ids = inside; h = 'block'; break; }
      }
    }
    direct(ids, `${why} (outside every mutated region; ${h})`, h);
  }
  if (unmapped.length) {
    for (const e of unmapped.slice(0, 5)) console.error(e.text);
    fail(`${unmapped.length} build error(s) in files the schema does not rewrite (e.g. ${unmapped[0].file}): a schema form that leaks out of its function`);
  }
  moved += bisectRound(blame, built, errKeys, fallback, (k) => `schema build (site): ${(shapeOfSite.get(k) ?? '').slice(0, 80)}`, spent);
  console.error(`  ${errKeys.size} site(s) bisected or settled; moved to the real build by scope: ${JSON.stringify(how)}`);
  if (!moved) fail('the schema build failed and its errors blame no held mutant');
}

// the run shards' binaries: nextest's archive (test binaries, the non-test binaries behind CARGO_BIN_EXE_*, linked paths, build
// metadata), taken while the schema sources are in place (its build is a no-op then: same profile, features and flags)
const arch = path.join(out, 'bins.tar.zst');
const ar = spawnSync('cargo', ['nextest', 'archive', '-p', pkg, '--all-features', '--cargo-profile', 'mutants', '--archive-file', arch], { stdio: 'inherit' });
if (ar.status !== 0) fail('cargo nextest archive failed');
console.error(`archive: ${(fs.statSync(arch).size / 1e6).toFixed(0)} MB`);
restore();
const fromArchive = ['--archive-file', arch, '--workspace-remap', ws];
const ls = spawnSync('cargo', ['nextest', 'list', ...fromArchive, '--list-type', 'binaries-only', '--message-format', 'json'], { encoding: 'utf8', maxBuffer: 1 << 28, stdio: ['ignore', 'pipe', 'inherit'] });
if (ls.status !== 0) fail('cargo nextest list (archive) failed');

// baseline: the schema binaries with no mutant active pass the full suite; every test process records the mutants it reaches
const trace = path.join(T, 'schema-trace');
fs.rmSync(trace, { recursive: true, force: true }); fs.mkdirSync(trace);
const reuse = ['nextest', 'run', ...fromArchive, ...extra];
const blog = path.join(out, 'baseline.log');
const bl = await run(reuse, { PCA_MUTANT: undefined, PCA_SCHEMA_TRACE: trace }, blog);
if (bl.code !== 0) { console.error(fs.readFileSync(blog, 'utf8').slice(-6000)); fail('the schema build with no mutant active fails the suite (a schema form changed behaviour, or the baseline itself fails)'); }
console.error(`baseline (no mutant active, tracing) passed in ${bl.s.toFixed(0)}s`);

const meta = JSON.parse(ls.stdout);
// by file name: the archive extracts to a temporary directory per run (the name carries cargo's hash, unique per binary)
const binOf = new Map(Object.values(meta['rust-binaries']).map((b) => [path.basename(b['binary-path']), b['binary-id']]));
const dur = durations(fs.readFileSync(blog, 'utf8'));
const tests = [...dur.keys()], tix = new Map(tests.map((k, i) => [k, i]));
// no parsed result line would silently send every mutant to the full suite: a format change must fail here instead
if (!tests.length) fail('no PASS lines parsed from the baseline log (nextest output format?)');
const sites = {}, all = new Set();
let unattributed = 0;
// a process is credited to the test nextest started it for (its parent is nextest). A process whose parent is itself a test process
// (a test re-running its binary for one probe test, as safe_regex's child groups do) is credited to THAT test; any other process, or
// one whose parent could not be read, names no test (its mutants run the full suite). A pid file may hold several processes (pid
// reuse): each header line starts a new one.
const testKey = (cmd) => { const a = cmd.split('\x1f'), x = a.indexOf('--exact'); return x >= 0 ? `${binOf.get(path.basename(a[0])) ?? '?'}\t${a[x + 1]}` : null; };
const creditOf = (head) => {
  const [own, parent = ''] = head.slice(1).split('\x1e');
  if (/nextest/.test(path.basename(parent.split('\x1f')[0]))) return testKey(own);
  return testKey(parent);
};
for (const f of fs.readdirSync(trace)) {
  let ti;
  for (const l of fs.readFileSync(path.join(trace, f), 'utf8').split('\n').filter(Boolean)) {
    if (l.startsWith('#')) { const k = creditOf(l); ti = k != null ? tix.get(k) : undefined; if (ti === undefined) unattributed++; continue; }
    const id = Number(l);
    if (ti === undefined) all.add(id);
    else (sites[id] ??= new Set()).add(ti);
  }
}
const reach = { tests: tests.map((k) => [...k.split('\t'), dur.get(k)]), sites: Object.fromEntries(Object.entries(sites).map(([k, v]) => [k, [...v]])), all: [...all] };
fs.writeFileSync(path.join(out, 'reach.json'), JSON.stringify(reach));
const schema = muts.filter((m) => !fallback.has(m.id));
const reached = schema.filter((m) => sites[m.id] || all.has(m.id)).length;
console.error(`reach: ${tests.length} test(s); ${reached} of ${schema.length} schema mutant(s) reached by some test (${all.size} from ${unattributed} process(es) naming no test: those get the full suite)`);

fs.writeFileSync(path.join(out, 'meta.json'), JSON.stringify({ group: g, baseline_s: bl.s, mutants: muts.map((m) => ({ id: m.id, kind: m.kind, name: m.name, file: m.file, fn: m.fn, desc: m.desc, st: unviable.has(m.id) ? 'unviable' : fallback.has(m.id) ? 'fallback' : 'schema', ...(fallback.has(m.id) ? { why: fallback.get(m.id) } : {}) })) }));
fs.writeFileSync(path.join(out, 'dec.json'), JSON.stringify({ group: g, runs: G.runs, fallback: muts.filter((m) => fallback.has(m.id) && !unviable.has(m.id)).map((m) => ({ name: m.name, kind: m.kind, why: fallback.get(m.id) })), unviable: muts.filter((m) => unviable.has(m.id)).map((m) => ({ name: m.name, kind: m.kind, why: fallback.get(m.id) })), schema: schema.map((m) => m.name) }));
const why = {}; for (const w of fallback.values()) why[w] = (why[w] ?? 0) + 1;
console.error(`group ${g}: ${schema.length} mutant(s) in the schema, ${fallback.size} fallback (real per-mutant build): ${JSON.stringify(why)}`);
