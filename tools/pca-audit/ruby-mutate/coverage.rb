# frozen_string_literal: true

# The coverage job of the Ruby mutation run: which library lines each unit of the oracle (kill test, replayed unit test, corpus
# stage) executes. A mutant inside a method body is then judged by the units that execute its line only (mutate.rb, MUT_COVERAGE);
# the others cannot observe it. One output file per library file, written to <out dir>/<path with / as __>:
#   { "coverable": [lines], "load": [lines], "lines": { "<line>": "<hex bitset over units.json (the recorded unit names, in order)>" } }
# "load" = lines the library executes while it is loaded (a constant, a class body, a call made at load time): every unit sees those,
# so mutate.rb never selects for them. A unit that fails on the unmutated source gets no record (it is then always run).
#   ruby coverage.rb <out dir>
require 'coverage'
Coverage.start(lines: true) # (counters, cleared between units: Coverage.result(clear: true) zeroes them, so every unit is attributed ALL the lines it executes, shared ones included) before the library is loaded: only files loaded afterwards are tracked
require 'json'
require 'fileutils'
out = ARGV.fetch(0)
require_relative 'oracle'

root = "#{Oracle::ROOT}/"
snap = lambda do
  Coverage.result(stop: false, clear: true).each_with_object({}) do |(path, cov), h|
    next unless path.start_with?("#{root}lib/")

    # a file no line of which ran since the last clear is skipped at C speed (compact + sum): most files, per unit
    next if cov[:lines].compact.sum.zero?

    h[path.delete_prefix(root)] = cov[:lines].each_with_index.filter_map { |c, idx| idx + 1 if c&.positive? }
  end
end

load_cov = snap.call # the library, the middleware and the oracle's own top level
Oracle.prepare(File.join(root, 'lib', 'atlas_pca.rb'))
snap.call # prepare: corpus warm-up, kill-test loading (not run per mutant)
# a file only a kill test requires is loaded during prepare: its load-time lines were not seen above, so it is never selected for
opt_in = Oracle.instance_variable_get(:@opt_in).map { |f| f.delete_prefix(root) }

$mn_verbose = true # an unmutated unit that fails says why

# A unit that starts a process (a crash child, fork, exec, system, spawn, popen, Open3 over spawn) can run library lines Coverage cannot
# see in this process. It is recorded as covering EVERY line of every loaded lib file, so a mutant always runs it (exact enough: it
# is only ever selected too often).
$cov_spawned = false
module SpawnWatch
  %i[spawn system exec fork `].each do |m|
    define_method(m) { |*a, **k, &b| $cov_spawned = true; k.empty? ? super(*a, &b) : super(*a, **k, &b) }
  end
end
module PopenWatch
  def popen(*a, **k, &b)
    $cov_spawned = true
    k.empty? ? super(*a, &b) : super(*a, **k, &b)
  end
end
Kernel.prepend(SpawnWatch)
Kernel.singleton_class.prepend(SpawnWatch)
Process.singleton_class.prepend(SpawnWatch)
IO.singleton_class.prepend(PopenWatch)
spawners = []
stack = 0
tp = TracePoint.new(:raise) { |t| stack += 1 if t.raised_exception.is_a?(SystemStackError) }
units = Oracle.units
timings = {}
names = []
bits = Hash.new { |h, f| h[f] = Hash.new(0) }
coverable = {}
failed = []
tp.enable
units.each do |name, fn|
  $cov_spawned = false
  t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  ok = begin
    fn.call ? true : false
  rescue Exception => e # rubocop:disable Lint/RescueException
    warn "  #{name}: #{e.class}: #{e.message.to_s[0, 300]}"
    false
  end
  timings[name] = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
  cov = snap.call
  unless ok
    failed << name
    next
  end
  i = names.size
  names << name
  spawners << i if $cov_spawned
  cov.each { |f, lines| lines.each { |l| bits[f][l] |= (1 << i) } }
end
tp.disable
# the lines that can execute at all (not blank, comment or `end`): from the compiler, once per file
(bits.keys | load_cov.keys).each do |f|
  coverable[f] = Coverage.line_stub(File.join(root, f)).each_with_index.filter_map { |c, idx| [idx + 1, true] unless c.nil? }.to_h
end
spawners.each do |i|
  coverable.each { |f, ls| ls.each_key { |l| bits[f][l] |= (1 << i) } }
end
warn "coverage: #{spawners.size} unit(s) start a process and cover every line: #{spawners.first(20).map { |i| names[i] }.join(', ')}"
vm_peak = (File.read('/proc/self/status')[/^VmPeak:\s+(\d+) kB/, 1].to_i * 1024 rescue 0) # Linux only (the CI)
warn "coverage: #{names.size} unit(s) recorded, #{failed.size} failed on the unmutated source (never selected away): #{failed.first(20).join(', ')}"

FileUtils.mkdir_p(out)
files = (load_cov.keys | coverable.keys).sort
files.each do |f|
  load_lines = load_cov[f] || []
  rec = { 'optin' => opt_in.include?(f), 'coverable' => (coverable[f] || {}).keys.sort, 'load' => load_lines,
          'lines' => bits[f].to_h { |l, b| [l.to_s, b.to_s(16)] } }
  File.write(File.join(out, f.gsub('/', '__')), JSON.generate(rec))
end
File.write(File.join(out, 'units.json'), JSON.generate(names))
warn "coverage: #{files.size} file record(s) written to #{out}"

# The clean baseline, once for the whole run: every unit passed on the unmutated source, in the registry's order and in the exact
# reverse one (the order probe). A shard that has this file does not repeat either (mutate.rb), and takes the per-unit clean
# times (the per-test deadlines), the address-space peak and the stack-overflow count from it. Absent when any unit failed: the
# shards then run their own baseline, which names the failing unit.
if failed.empty?
  Oracle.hint = Oracle.test_names.reverse
  if Oracle.fresh_baseline_ok? && Oracle.run
    File.write(File.join(out, 'baseline.json'), JSON.generate('seconds' => timings.values.sum, 'stack' => stack, 'vm_peak' => vm_peak, 'timings' => timings))
    warn 'coverage: the baseline (registry order and reverse order) passed; baseline.json written'
  else
    warn "coverage: the unmutated suite FAILED in reverse order, in #{Oracle.killer.inspect}: no baseline.json (the shards run their own)"
  end
else
  warn 'coverage: no baseline.json (a unit failed on the unmutated source)'
end
