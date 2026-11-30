#!/usr/bin/env node
// PIT mutations.xml -> (1) the compact results JSON committed under results/<crate-lang>-pit.json and (2) a survivors list for
// native-check-equivalents.mjs ([{crate,file,mutant,line,occurrence,lineno,fn}], SURVIVED + NO_COVERAGE; `line` = the trimmed
// source line, `occurrence` = which copy of that text in the file (the site key), `fn` = PIT's mutated method). Committed as
// results/<java|kotlin>-survivors.json next to the compact results.
//   node pit-convert.mjs <java-pca|kotlin-pca> <mutations.xml> <results.json> <survivors.json> [killed.json]
// With killed.json the KILLED mutants are also keyed like survivors (same fields, status KILLED); a killed mutant whose site cannot be
// keyed is skipped there (the stale-equivalent excuse then simply does not apply to it).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const [crate, xmlPath, outResults, outSurv, outKilled] = process.argv.slice(2);
if (!outSurv) { console.error('usage: pit-convert.mjs <crate> <mutations.xml> <results.json> <survivors.json>'); process.exit(2); }
const xml = fs.readFileSync(xmlPath, 'utf8');
const tag = (blk, t) => { const m = new RegExp(`<${t}>([\\s\\S]*?)</${t}>`).exec(blk); return m ? m[1] : ''; };
const unesc = (s) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
const srcRoot = crate === 'kotlin-pca' ? 'src/main/kotlin' : 'src';
// Kotlin also ships framework modules and guard-common (a flat directory compiled into both of them)
const dirOf = (pkg, file) => {
  // guard-common/ is a flat source dir shared by the adapters (packages guard and fetch): a file there declaring this package wins
  if (crate === 'kotlin-pca' && fs.existsSync(path.join(root, 'sdks', crate, 'guard-common', file)) &&
      new RegExp(`^package ${pkg.replace(/\//g, '\\.')}\\s*$`, 'm').test(fs.readFileSync(path.join(root, 'sdks', crate, 'guard-common', file), 'utf8'))) return 'guard-common';
  if (crate === 'kotlin-pca') for (const m of ['ktor', 'spring']) if (pkg === `net/atlasauth/pca/${m}`) return `pca-${m}/${srcRoot}/${pkg}`;
  // Java opt-in adapters (adapters/<name>/src/main/java) keep their own packages; the core wins when it has the package too
  if (crate === 'java-pca' && !fs.existsSync(path.join(root, 'sdks', crate, srcRoot, pkg, file))) {
    const ad = path.join(root, 'sdks', crate, 'adapters');
    for (const a of fs.existsSync(ad) ? fs.readdirSync(ad).sort() : []) if (fs.existsSync(path.join(ad, a, 'src/main/java', pkg, file))) return `adapters/${a}/src/main/java/${pkg}`;
  }
  if (crate !== 'kotlin-pca') return `${srcRoot}/${pkg}`;
  // Kotlin opt-in modules (pca-<name>/src/main/kotlin, own pom): the core wins when it has the file too
  if (crate === 'kotlin-pca' && !fs.existsSync(path.join(root, 'sdks', crate, srcRoot, pkg, file))) {
    const sdk = path.join(root, 'sdks', crate);
    for (const a of fs.readdirSync(sdk).filter((n) => n.startsWith('pca-')).sort()) if (fs.existsSync(path.join(sdk, a, srcRoot, pkg, file))) return `${a}/${srcRoot}/${pkg}`;
  }
  return `${srcRoot}/${pkg}`;
};
const lines = new Map();
const srcLine = (rel, n) => {
  if (!lines.has(rel)) lines.set(rel, fs.readFileSync(path.join(root, 'sdks', crate, rel), 'utf8').split('\n'));
  return (lines.get(rel)[n - 1] ?? '').trim();
};
const results = [], surv = [], killed = [];
for (const m of xml.matchAll(/<mutation\b([^>]*)>([\s\S]*?)<\/mutation>/g)) {
  const st = /status='([A-Z_]+)'/.exec(m[1])?.[1] ?? /status="([A-Z_]+)"/.exec(m[1])?.[1];
  const b = m[2];
  const file = tag(b, 'sourceFile'), cls = tag(b, 'mutatedClass'), line = Number(tag(b, 'lineNumber'));
  const mut = tag(b, 'mutator').split('.').pop(), desc = unesc(tag(b, 'description')), method = unesc(tag(b, 'mutatedMethod'));
  results.push({ st, file, method, line, mut, desc });
  const wantK = Boolean(outKilled) && st === 'KILLED';
  if (st !== 'SURVIVED' && st !== 'NO_COVERAGE' && !wantK) continue;
  try {
  const outer = cls.replace(/\$.*$/, '');
  const pkg = outer.split('.').slice(0, -1).join('/');
  let rel = `${dirOf(pkg, file)}/${file}`;
  // Kotlin copies an object literal of an inline stdlib function (sortedBy -> compareBy's Comparator) into a synthetic class
  // <Outer>$<fn>$$inlined$<inlineFn>$<n> whose SourceFile is the STDLIB file (Comparisons.kt) and whose lines are that file's:
  // key such a mutant by the call site of <inlineFn> in <fn> of the outer class's own source file.
  const inl = /\$([^$]+)\$\$inlined\$([^$]+)\$/.exec(cls);
  let inlinedAt = 0;
  if (!fs.existsSync(path.join(root, 'sdks', crate, rel))) {
    const base = outer.split('.').pop().replace(/Kt$/, '');
    const ext = crate === 'kotlin-pca' ? 'kt' : 'java';
    let own = `${dirOf(pkg, `${base}.${ext}`)}/${base}.${ext}`;
    // a Kotlin file may hold several top-level declarations (object AttestNvidiaRim lives in AttestNvidiaApi.kt): find the one file of
    // the package that declares the outer class, and look for the inlined call from that declaration on
    const declRe = new RegExp(`^\\s*(?:(?:private|internal|public|data|sealed|abstract|open|enum|inner|value|fun)\\s+)*(?:class|object|interface)\\s+${base}\\b`, 'm');
    if (!fs.existsSync(path.join(root, 'sdks', crate, own)) && crate === 'kotlin-pca') {
      const d = path.dirname(own), abs = path.join(root, 'sdks', crate, d);
      const hits = fs.existsSync(abs) ? fs.readdirSync(abs).filter((n) => n.endsWith('.kt') && declRe.test(fs.readFileSync(path.join(abs, n), 'utf8'))) : [];
      if (hits.length === 1) own = `${d}/${hits[0]}`;
      else if (hits.length > 1) throw new Error(`${cls}: ${base} is declared in ${hits.length} files of ${d}: ${hits.join(', ')}`);
    }
    if (!fs.existsSync(path.join(root, 'sdks', crate, own))) throw new Error(`${cls}: source ${file} is not in the tree and neither is ${own}`);
    rel = own;
    srcLine(rel, 1);
    const all = lines.get(rel);
    const from = Math.max(0, all.findIndex((l) => declRe.test(l)));
    const decl = inl ? all.findIndex((l, i) => i >= from && new RegExp(`\\bfun ${inl[1]}\\(`).test(l)) : -1;
    const call = decl >= 0 ? all.findIndex((l, i) => i >= decl && new RegExp(`\\.${inl[2]}\\b`).test(l)) : -1;
    inlinedAt = call >= 0 ? call + 1 : decl + 1;
    if (!inlinedAt) throw new Error(`${cls}: cannot locate the inlined ${inl ? inl[2] : '?'} call site in ${own}`);
  }
  // Kotlin maps inlined stdlib bodies (any / all / map / firstOrNull) to line numbers past the end of the file (SMAP): key such a
  // mutant by the declaration line of its method, the only stable source text for it.
  let text = inlinedAt ? srcLine(rel, inlinedAt) : srcLine(rel, line);
  let at = inlinedAt || line;
  if (!text) {
    const name = method.replace(/\$.*$/, '');
    const all = lines.get(rel);
    at = all.findIndex((l) => new RegExp(`\\bfun ${name}\\(`).test(l)) + 1;
    // line 0 = compiler-synthesised code with no line table entry: a constructor (<init>: key by the declaration of the mutated
    // class) or a property accessor (getX / isX / setX: key by the declaration of property x)
    const esc = (s) => s.replace(/[$.*+?^()[\]{}|\\]/g, '\\$&');
    if (!at && name === '<init>') {
      const simple = cls.split('.').pop().split('$').filter((s) => s && !/^\d+$/.test(s)).pop();
      at = all.findIndex((l) => new RegExp(`\\b(class|object)\\s+${esc(simple)}\\b`).test(l)) + 1;
    }
    const acc = /^(?:get|set|is)([A-Z].*)$/.exec(name);
    if (!at && acc) {
      const prop = acc[1][0].toLowerCase() + acc[1].slice(1);
      at = all.findIndex((l) => new RegExp(`\\b(val|var)\\s+(${esc(prop)}|${esc(name)})\\b`).test(l)) + 1;
    }
    text = at ? all[at - 1].trim() : '';
  }
  const occurrence = lines.get(rel).slice(0, at).filter((l) => l.trim() === text).length;
  (wantK ? killed : surv).push({ crate, file: rel, mutant: `${mut}: ${desc}`, line: text, occurrence, lineno: at, fn: method, status: st });
  } catch (e) { if (!wantK) throw e; }
}
if (outKilled) fs.writeFileSync(outKilled, JSON.stringify(killed));
fs.writeFileSync(outResults, JSON.stringify(results));
fs.writeFileSync(outSurv, JSON.stringify(surv, null, 1));
const c = {};
for (const r of results) c[r.st] = (c[r.st] ?? 0) + 1;
console.log(crate, results.length, 'mutants', JSON.stringify(c), 'survivors(+no-coverage):', surv.length, 'distinct keys:', new Set(surv.map((s) => [s.file, s.mutant, s.line, s.occurrence].join('\0'))).size);
