// Shared by schema-build.mjs and schema-run.mjs: a command in its own process group under the per-process memory cap, and the
// outcome classification the cargo-mutants and statement shards use (stmt-run.mjs).
import fs from 'node:fs';
import { spawn } from 'node:child_process';
import { StringDecoder } from 'node:string_decoder';

// cargo <args> with extra env, output appended to `log`; a timeout kills the whole process group
export function run(args, env, log, limitS) {
  return new Promise((res) => {
    const fd = fs.openSync(log, 'a'), t0 = Date.now(), kb = process.env.CARRY_ULIMIT_KB;
    const e = { ...process.env, ...env };
    for (const [k, v] of Object.entries(env)) if (v === undefined) delete e[k];
    // oom_score_adj 1000 (an unprivileged process may raise its own, and its children inherit it): when the memory scope runs out, the
    // kernel takes a test, never this driver (run 46451499546, group 6 shard 4: the driver was killed and the runner starved)
    const c = spawn('bash', ['-c', `${kb ? `ulimit -v ${Number(kb)}; ` : ''}echo 1000 > /proc/self/oom_score_adj 2>/dev/null; exec "$@"`, 'bash', 'cargo', ...args], { detached: true, stdio: ['ignore', fd, fd], env: e });
    let timedOut = false;
    const kill = () => { try { process.kill(-c.pid, 'SIGKILL'); } catch {} };
    const timer = limitS ? setTimeout(() => { timedOut = true; kill(); }, limitS * 1000) : null;
    c.on('exit', (code, sig) => { if (timer) clearTimeout(timer); fs.closeSync(fd); kill(); res({ code: code ?? 128, sig, timedOut, s: (Date.now() - t0) / 1000 }); });
  });
}

export const plainFail = (txt) => /^\s*(?:TRY \d+ )?FAIL\s+\[/m.test(txt);
export const signals = (txt) => [...new Set([...txt.matchAll(/^\s*(?:TRY \d+ )?(SIG[A-Z0-9]+|ABORT)\s+\[/gm)].map((x) => x[1]))];
// a test nextest terminated at its slow-timeout (reported TIMEOUT): the cgroup OOM killer can take such a test after nextest has
// begun to terminate it, and then nextest reports the death as the timeout, not as SIGKILL
export const terminated = (txt) => /^\s*(?:TRY \d+ )?TIMEOUT\s+\[/m.test(txt);
export const evidence = (txt) => (txt.match(/memory allocation of \d+ bytes failed|has overflowed its stack/) || [''])[0];

// nextest's per-test result lines: "PASS [   0.123s] (12/2084) atlas-pca::all mod::test"
export function durations(txt) {
  const d = new Map();
  for (const m of txt.matchAll(/^\s*PASS \[\s*([\d.]+)s\]\s+(?:\(\s*\d+\/\s*\d+\)\s+)?(\S+)\s+(\S+)\s*$/gm)) d.set(`${m[2]}\t${m[3]}`, Number(m[1]));
  return d;
}

// a nextest filterset naming exactly these tests: [[binary-id, test name], ...]
export function filterOf(tests) {
  const by = new Map();
  for (const [b, t] of tests) { if (!by.has(b)) by.set(b, []); by.get(b).push(t); }
  return [...by].map(([b, ts]) => `(binary_id(=${b}) & (${ts.map((t) => `test(=${t})`).join(' | ')}))`).join(' | ');
}

const lines = new Map();
export function srcLine(file, n) {
  if (!lines.has(file)) lines.set(file, fs.existsSync(file) ? fs.readFileSync(file, 'utf8').split('\n') : []);
  return (lines.get(file)[n - 1] || '').trim();
}
export const parseName = (name) => { const p = /^(.+?):(\d+):(\d+): (.*)$/.exec(name); if (!p) throw new Error('unparsed: ' + name); return { file: p[1], line: +p[2], desc: p[4] }; };

// The switch travels in PCA_MUTANT (the reach trace in PCA_SCHEMA_TRACE). A child spawned with `.env_clear()` gets both back in
// the schema build only: `.envs(::<crate>::__pca_schema::fwd())` is appended to each call (the sources are restored after the
// build; shipped code never changes). Text is latin1 so offsets are bytes, as rustc's spans and schema-gen's ranges are.
// Returns null when the text clears or strips the environment any other way (that child would run unmutated: refuse the build).
export function fwdEnv(src, krate) {
  const add = `.envs(::${krate}::__pca_schema::fwd())`, ins = [];
  const text = src.replace(/\.env_clear\(\s*\)/g, (m, at) => { ins.push([at + m.length, add.length]); return m + add; });
  const clears = (src.match(/\benv_clear\s*\(/g) || []).length;
  if (clears !== ins.length || /env_remove\s*\(\s*"PCA_(?:MUTANT|SCHEMA_TRACE)"/.test(src)) return null;
  return { text, ins };
}

// a byte offset in fwdEnv's output back to its input (an offset inside an appended call maps to the end of its `.env_clear()`)
export function unshift(ins, b) {
  let d = 0;
  for (const [p, n] of ins) {
    if (b < p + d) break;
    if (b < p + d + n) return p;
    d += n;
  }
  return b - d;
}

// ---- cargo's JSON output, streamed ----
// A schema build prints thousands of warnings (hundreds of MB of JSON): never held as one string (node refuses past ~512 MB). The
// stream is split into lines as it arrives; only the compiler errors are parsed and kept, their rendered text capped, and the full text
// kept for the first few errors of each shape only. -> { errs: [{file, start, code, msg, shape, text}], lines, bytes }
export const shapeOf = (code, msg) => `${code || '-'} ${String(msg).replace(/`[^`]*`|'[^']*'/g, '`_`').slice(0, 110)}`;
export async function collectErrors(stream, { textCap = 3000, textPerShape = 3 } = {}) {
  const errs = [], seen = new Map(), dec = new StringDecoder('utf8');
  let lines = 0, bytes = 0, rest = '';
  const take = (l) => {
    lines++;
    if (!l.includes('"level":"error"') || !l.startsWith('{')) return;
    let j; try { j = JSON.parse(l); } catch { return; }
    if (j.reason !== 'compiler-message' || j.message?.level !== 'error') return;
    const sp = (j.message.spans || []).find((x) => x.is_primary), code = j.message.code?.code || '', msg = j.message.message || '';
    const shape = shapeOf(code, msg), n = seen.get(shape) ?? 0;
    seen.set(shape, n + 1);
    errs.push({ file: sp?.file_name, start: sp?.byte_start, code, msg, shape, text: n < textPerShape ? String(j.message.rendered || msg).slice(0, textCap) : '' });
  };
  for await (const c of stream) {
    bytes += c.length;
    const parts = (rest + (typeof c === 'string' ? c : dec.write(c))).split('\n');
    rest = parts.pop();
    for (const l of parts) take(l);
  }
  take(rest + dec.end());
  return { errs, lines, bytes };
}

// `cargo <args>` with stdout streamed through collectErrors (stderr passes through); a hard process, no shell
export function cargoJson(args) {
  const c = spawn('cargo', args, { stdio: ['ignore', 'pipe', 'inherit'] });
  const done = new Promise((res) => c.on('close', (code) => res(code ?? 128)));
  return Promise.all([collectErrors(c.stdout), done]).then(([r, status]) => ({ ...r, status }));
}

// the `{ ... }` blocks of Rust text (latin1: a char per byte), skipping comments, strings, raw strings and char literals:
// [{open, close}] byte offsets of the braces
export function blocks(t) {
  const out = [], st = [];
  for (let i = 0; i < t.length; i++) {
    const c = t[i], d = t[i + 1];
    if (c === '/' && d === '/') { while (i < t.length && t[i] !== '\n') i++; continue; }
    if (c === '/' && d === '*') { let n = 1; for (i += 2; i < t.length && n; i++) { if (t[i] === '/' && t[i + 1] === '*') { n++; i++; } else if (t[i] === '*' && t[i + 1] === '/') { n--; i++; } } i--; continue; }
    const raw = c === 'r' && /^r#*"/.exec(t.slice(i, i + 12));
    if (raw && !/\w/.test(t[i - 1] || '')) { const end = t.indexOf('"' + '#'.repeat(raw[0].length - 2), i + raw[0].length); i = end < 0 ? t.length : end + raw[0].length - 2; continue; }
    if (c === '"') { for (i++; i < t.length && t[i] !== '"'; i++) if (t[i] === '\\') i++; continue; }
    if (c === "'") { const m = /^'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^\\'])'/.exec(t.slice(i, i + 14)); if (m) i += m[0].length - 1; continue; }
    if (c === '{') st.push(i); else if (c === '}' && st.length) out.push({ open: st.pop(), close: i });
  }
  return out;
}

// ---- bisecting a site's alternatives (the same algorithm as swift-mutate/schema.mjs, kept here so this tool has no cross-tool import) ----
// One site holds several alternatives in one expression and the compiler's error names the site, not the alternative: the not-yet-verified
// alternatives of an error site are halved, one half is built and the other waits; a site that builds clean verifies what it held and
// brings the next waiting half in; a single suspect left is a fallback; with the budget spent every suspect is. Nothing is dropped.
export const newBlame = () => ({ verified: new Set(), deferred: new Map(), deferredIds: new Set() });
// built: Map(lineKey -> ids built this round); errKeys: lineKeys with a compiler error; fallback: Map(id -> why); whyOf(lineKey) -> text
// -> the number of changes made (0: nothing moved, the build would fail the same way)
export function bisectRound(st, built, errKeys, fallback, whyOf, spent = false) {
  let changed = 0;
  const toFallback = (id, why) => { if (!fallback.has(id)) { fallback.set(id, why); changed++; } st.deferredIds.delete(id); };
  for (const [key, ids] of built) {
    if (errKeys.has(key)) {
      const sus = ids.filter((id) => !st.verified.has(id));
      if (sus.length <= 1 || spent) {
        for (const id of sus.length ? sus : ids) toFallback(id, `${whyOf(key)}${spent ? ' (bisect budget spent)' : ''}`);
      } else {
        const rest = sus.slice(Math.ceil(sus.length / 2));
        if (!st.deferred.has(key)) st.deferred.set(key, []);
        st.deferred.get(key).push(rest); for (const id of rest) st.deferredIds.add(id);
        changed++;
      }
    } else {
      for (const id of ids) st.verified.add(id);
      const g = st.deferred.get(key)?.pop();
      if (g) { for (const id of g) st.deferredIds.delete(id); changed++; }
    }
  }
  for (const [key, gs] of st.deferred) { // a line none of whose alternatives was built this round (the generator held none): bring everything back
    if (built.has(key)) continue;
    for (const g of gs) for (const id of g) st.deferredIds.delete(id);
    gs.length = 0; changed++;
  }
  for (const [key, gs] of [...st.deferred]) if (!gs.length) st.deferred.delete(key);
  if (spent) { for (const gs of st.deferred.values()) for (const g of gs) for (const id of g) toFallback(id, 'schema build (bisect budget spent)'); st.deferred.clear(); }
  return changed;
}
