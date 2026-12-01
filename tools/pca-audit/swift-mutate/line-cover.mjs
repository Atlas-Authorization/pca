#!/usr/bin/env node
// The per-line reach map of the Swift mutation workflow (one shard per job; schema-jobs.mjs joins them): which test classes execute which source line.
//   node line-cover.mjs --tree=<w0>/sdks/swift-pca --adv=<adv.json> --shard=<s>/<N> --out=<dir> [--trace-workers=4]
// The restored baseline tree is rebuilt with coverage instrumentation (Swift only: the lines mutants sit on), then every oracle class of the
// three core targets whose sorted index is = s (mod N) is run in a process of its own with no mutant (it must pass), and llvm-cov's per-line
// counts of that run are kept. Writes <out>/linecov-<s>.json: { shard, of, n, classes: [[index, target, class]], files: { file: { line: [class index...] } } }.
// A line that appears under a file at all is MAPPED (the compiler gave it code); its list holds the classes of this shard that ran it (possibly none).
// A line that is absent is unknown to the planner, which then keeps the full oracle for the mutants on it.
import fs from 'node:fs';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';

const opt = (n, d) => process.argv.slice(2).find((a) => a.startsWith(`--${n}=`))?.slice(n.length + 3) ?? d;
const fail = (m) => { console.error(`::error::${m}`); process.exit(1); };
const tree = path.resolve(opt('tree', '.')), out = path.resolve(opt('out', '.')), adv = path.resolve(opt('adv', '.'));
const [SHARD, SHARDS] = opt('shard', '0/1').split('/').map(Number);
if (!(SHARDS >= 1 && SHARD >= 0 && SHARD < SHARDS)) fail(`bad --shard=${opt('shard')}`);
const TW = Number(opt('trace-workers', '4'));
const flags = process.env.SWIFT_TEST_FLAGS ? process.env.SWIFT_TEST_FLAGS.split(/\s+/) : [];
const targets = ['AtlasPCAVerifyTests', 'AtlasPCASQLiteTests', 'AtlasPCAStepUpTests'];
const t0 = Date.now(), el = () => `${Math.round((Date.now() - t0) / 1000)} s`;

// lcov text of one run -> Map(file -> Map(line -> count)); only the package's own Sources
export function parseLcov(text) {
  const files = new Map();
  let cur = null;
  for (const l of text.split('\n')) {
    if (l.startsWith('SF:')) { const p = l.slice(3), i = p.lastIndexOf('/sdks/swift-pca/'); cur = i >= 0 && p.slice(i + 16).startsWith('Sources/') ? new Map() : null; if (cur) files.set(p.slice(i + 16), cur); }
    else if (cur && l.startsWith('DA:')) { const [ln, c] = l.slice(3).split(','); cur.set(Number(ln), Math.max(cur.get(Number(ln)) ?? 0, Number(c))); }
  }
  return files;
}

if (process.argv.includes('--self-test')) {
  const m = parseLcov('SF:/w/sdks/swift-pca/Sources/A/x.swift\nDA:3,0\nDA:4,7\nDA:4,2\nend_of_record\nSF:/w/.b/checkouts/c/y.swift\nDA:1,1\nend_of_record\n');
  if (m.size !== 1 || m.get('Sources/A/x.swift').get(3) !== 0 || m.get('Sources/A/x.swift').get(4) !== 7) { console.error('parseLcov self-test failed'); process.exit(1); }
  console.log('line-cover self-test ok');
  process.exit(0);
}

fs.mkdirSync(out, { recursive: true });
const sh = (cmd, args, o = {}) => spawnSync(cmd, args, { cwd: tree, encoding: 'utf8', maxBuffer: 1 << 29, ...o });
const scratch = path.join(tree, '.b');
// the baseline build, again with coverage instrumentation (the flags change, so SwiftPM rebuilds what it must)
const b = sh('nice', ['-n', '19', 'swift', 'build', '--build-tests', '--enable-code-coverage', ...flags, '--scratch-path', scratch, '-Xswiftc', '-continue-building-after-errors']);
if (b.status !== 0) fail(`the instrumented build failed: ${(b.stdout + b.stderr).split('\n').filter((l) => /error:/.test(l)).slice(0, 12).join('\n')}`);
console.error(`instrumented build done at ${el()}`);
const ls = sh('swift', ['test', 'list', '--skip-build', '--enable-code-coverage', ...flags, '--scratch-path', scratch]);
if (ls.status !== 0) fail(`swift test list failed: ${(ls.stderr || '').slice(-2000)}`);
const allClasses = [...new Set(ls.stdout.split('\n').map((l) => /^(\w+)\.(\w+)\/\w+$/.exec(l.trim())).filter((x) => x && targets.includes(x[1])).map((x) => `${x[1]}.${x[2]}`))].sort();
if (!allClasses.length) fail('no test class listed');
const mine = allClasses.map((c, i) => i).filter((i) => i % SHARDS === SHARD);
const bin = sh('find', ['-L', scratch, '-maxdepth', '3', '-name', '*.xctest', '-type', 'f']).stdout.split('\n').filter(Boolean)[0];
if (!bin) fail('no .xctest test binary in the instrumented build');
const bins = (dir) => path.join(dir, path.relative(tree, bin));
const llvm = (n) => (spawnSync('which', [n], { encoding: 'utf8' }).stdout.trim() || fail(`${n} is not on PATH`));
const PROFDATA = llvm('llvm-profdata'), COV = llvm('llvm-cov');
console.error(`shard ${SHARD}/${SHARDS}: ${mine.length} of ${allClasses.length} class(es), ${TW} at a time, test binary ${path.relative(tree, bin)}, at ${el()}`);

const wroot = path.dirname(path.dirname(tree)), copies = [tree];
for (let k = 1; k < TW; k++) {
  const c = path.join(path.dirname(wroot), `cover${k}`);
  fs.rmSync(c, { recursive: true, force: true });
  if (spawnSync('cp', ['-al', wroot, c]).status !== 0) fail('copying the tree failed');
  copies.push(path.join(c, path.relative(wroot, tree)));
}
const env = { ...process.env, PCA_CONFORMANCE_ADV: adv };
for (const k of ['PCA_MUTANT', 'SWIFTMUT_FILE', 'SWIFTMUT_FILTER', 'PCA_SCHEMA_TRACE']) delete env[k];
const workDir = path.join(out, 'work'); fs.mkdirSync(workDir, { recursive: true });
const covered = new Map(); // file -> Map(line -> Set(class index))
const bad = [];
const runClass = (dir, i) => new Promise((res) => {
  const cls = allClasses[i], d = path.join(workDir, String(i)); fs.mkdirSync(d, { recursive: true });
  // the XCTest binary directly, from the package root, one class: what `swift test --skip-build --filter ^Target\.Class/` runs
  const p = spawn('nice', ['-n', '19', bins(dir), cls], { cwd: dir, env: { ...env, LLVM_PROFILE_FILE: path.join(d, '%p.profraw') }, stdio: ['ignore', 'pipe', 'pipe'], detached: true });
  let o = ''; const add = (x) => { if (o.length < 8 << 20) o += x; };
  p.stdout.on('data', add); p.stderr.on('data', add);
  const to = setTimeout(() => { try { process.kill(-p.pid, 'SIGKILL'); } catch {} }, 1800_000);
  p.on('close', (code) => {
    clearTimeout(to);
    const ran = /Executed ([1-9]\d*) tests?/.test(o);
    if (code !== 0 || !ran) { bad.push(`${cls}: exit ${code}, ${ran ? 'ran' : 'no test ran'}\n${o.slice(-1500)}`); res(); return; }
    const raws = fs.readdirSync(d).filter((f) => f.endsWith('.profraw')).map((f) => path.join(d, f));
    const prof = path.join(d, 'c.profdata');
    const m = spawnSync(PROFDATA, ['merge', '-sparse', ...raws, '-o', prof], { encoding: 'utf8' });
    if (m.status !== 0 || !raws.length) { bad.push(`${cls}: llvm-profdata merge failed (${raws.length} raw profile(s)): ${m.stderr}`); res(); return; }
    const e = spawnSync(COV, ['export', '-format=lcov', `-instr-profile=${prof}`, '-ignore-filename-regex=/(\\.b|\\.build|Tests|checkouts)/', bins(dir)], { encoding: 'utf8', maxBuffer: 1 << 30 });
    if (e.status !== 0) { bad.push(`${cls}: llvm-cov export failed: ${(e.stderr || '').slice(-500)}`); res(); return; }
    for (const [f, lines] of parseLcov(e.stdout)) {
      const fm = covered.get(f) ?? covered.set(f, new Map()).get(f);
      for (const [ln, c] of lines) { const s = fm.get(ln) ?? fm.set(ln, new Set()).get(ln); if (c > 0) s.add(i); }
    }
    fs.rmSync(d, { recursive: true, force: true });
    res();
  });
});
let next = 0;
await Promise.all(copies.map(async (dir) => { while (next < mine.length) await runClass(dir, mine[next++]); }));
for (let k = 1; k < copies.length; k++) fs.rmSync(path.join(path.dirname(wroot), `cover${k}`), { recursive: true, force: true });
fs.rmSync(workDir, { recursive: true, force: true });
if (bad.length) { for (const x of bad.slice(0, 5)) console.error(x); fail(`${bad.length} class(es) failed with no mutant active`); }
const files = {};
for (const [f, lines] of covered) { files[f] = {}; for (const [ln, s] of lines) files[f][ln] = [...s].sort((a, b) => a - b); }
fs.writeFileSync(path.join(out, `linecov-${SHARD}.json`), JSON.stringify({ shard: SHARD, of: SHARDS, n: allClasses.length, classes: mine.map((i) => [i, ...allClasses[i].split('.')]), files }));
console.error(`shard ${SHARD}/${SHARDS}: ${mine.length} class(es), ${covered.size} file(s) mapped; done at ${el()}`);
