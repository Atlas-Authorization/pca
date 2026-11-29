#!/usr/bin/env node
// Joins the trace shards of every schema group (schema-build.mjs --phase=trace) into the group's reach.json, next to its meta.json:
//   node schema-reach-merge.mjs --metas=<dir with meta.json per group> --shards=<dir with reach-<s>.json per group and shard> --of=<N> --out=<dir>
//   node schema-reach-merge.mjs --self-check
// Exactly once: every group must have all N shards, agreeing on the class count, and every class index 0..n-1 must be traced by exactly one
// shard (the shards partition the sorted class list by index mod N); anything else fails the merge.
import fs from 'node:fs';
import path from 'node:path';

const opt = (n, d) => process.argv.slice(2).find((a) => a.startsWith(`--${n}=`))?.slice(n.length + 3) ?? d;
const walk = (d, re) => { const o = []; const w = (x) => { if (!fs.existsSync(x)) return; for (const e of fs.readdirSync(x, { withFileTypes: true })) { const p = path.join(x, e.name); if (e.isDirectory()) w(p); else if (re.test(e.name)) o.push(p); } }; w(d); return o.sort(); };
const rdj = (f) => JSON.parse(fs.readFileSync(f, 'utf8'));

// shards: the parsed reach-<s>.json of one group; returns the reach.json and the summed wall seconds, or throws
export function mergeGroup(meta, shards, of) {
  const g = meta.group, errs = [];
  const seen = new Set(shards.map((s) => s.shard));
  for (let k = 0; k < of; k++) if (!seen.has(k)) errs.push(`shard ${k}/${of} missing`);
  if (shards.length !== seen.size) errs.push('a shard appears twice');
  const n = shards[0]?.n;
  const classes = new Array(n ?? 0).fill(null), sites = {};
  for (const s of shards) {
    if (s.group !== g || s.of !== of || s.n !== n) errs.push(`shard ${s.shard}: group/of/classes (${s.group}/${s.of}/${s.n}) disagree with ${g}/${of}/${n}`);
    for (const [i, t, c, sec] of s.classes) {
      if (i % of !== s.shard) errs.push(`class ${i} traced by shard ${s.shard}, not its own`);
      else if (classes[i]) errs.push(`class ${i} traced twice`);
      else classes[i] = [t, c, sec];
    }
    for (const [id, is] of Object.entries(s.sites)) sites[id] = [...(sites[id] ?? []), ...is];
  }
  classes.forEach((c, i) => { if (!c) errs.push(`class ${i} never traced`); });
  if (errs.length) throw new Error(`group ${g}: ${errs.slice(0, 8).join('; ')}`);
  for (const id of Object.keys(sites)) sites[id].sort((a, b) => a - b);
  return { reach: { classes, sites, unattributed: [] }, wall: shards.reduce((a, s) => a + s.classes.reduce((b, c) => b + c[4], 0), 0) };
}

if (process.argv.includes('--self-check')) {
  const sh = (shard, of, cls) => ({ group: 3, shard, of, n: 5, classes: cls.map((i) => [i, 'T', `C${i}`, 1.5, 2]), sites: { 7: cls.filter((i) => i % 2 === 0) } });
  const meta = { group: 3 };
  const ok = mergeGroup(meta, [sh(1, 2, [1, 3]), sh(0, 2, [0, 2, 4])], 2);
  if (ok.reach.classes.length !== 5 || ok.reach.classes[3][1] !== 'C3' || ok.reach.sites[7].join() !== '0,2,4' || ok.wall !== 10) throw new Error('merge of a full partition is wrong');
  const bad = (what, shards) => { let t = false; try { mergeGroup(meta, shards, 2); } catch { t = true; } if (!t) throw new Error(`merge accepted ${what}`); };
  bad('a missing shard', [sh(0, 2, [0, 2, 4])]);
  bad('a class traced twice', [sh(0, 2, [0, 2, 4]), { ...sh(1, 2, [1, 3]), classes: [[1, 'T', 'C1', 1, 1], [3, 'T', 'C3', 1, 1], [3, 'T', 'C3', 1, 1]] }]);
  bad('a class never traced', [sh(0, 2, [0, 2, 4]), sh(1, 2, [1])]);
  bad('a class in the wrong shard', [sh(0, 2, [0, 2, 4]), sh(1, 2, [1, 2])]);
  console.log('schema-reach-merge self-check ok');
  process.exit(0);
}

const of = Number(opt('of')), out = opt('out');
const metas = walk(opt('metas'), /^meta\.json$/).map(rdj);
if (!metas.length) { console.error('::error::no schema build meta'); process.exit(1); }
const all = walk(opt('shards'), /^reach-\d+\.json$/).map(rdj);
const groups = new Set(metas.map((m) => m.group));
for (const s of all) if (!groups.has(s.group)) { console.error(`::error::a trace shard of group ${s.group}, which has no build`); process.exit(1); }
for (const meta of metas) {
  try {
    const { reach, wall } = mergeGroup(meta, all.filter((s) => s.group === meta.group), of);
    const d = path.join(out, `g${meta.group}`); fs.mkdirSync(d, { recursive: true });
    fs.writeFileSync(path.join(d, 'meta.json'), JSON.stringify({ ...meta, trace_s: wall }));
    fs.writeFileSync(path.join(d, 'reach.json'), JSON.stringify(reach));
    console.error(`group ${meta.group}: ${reach.classes.length} classes from ${of} shards, ${Object.keys(reach.sites).length} reached mutants`);
  } catch (e) { console.error(`::error::${e.message}`); process.exit(1); }
}
