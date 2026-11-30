# frozen_string_literal: true

# One PART of the coverage job of the Ruby mutation run: which library lines each oracle unit (kill test, replayed unit test, corpus
# stage) executes. The units are numbered by their position in Oracle.units (the same in every part); part K of N runs the units
# with index % N == K - 1 and writes <out>/part.json. coverage_merge.rb unions the parts into the per-file records mutate.rb reads
# (MUT_COVERAGE) and refuses unless every unit ran in exactly one part. A unit that fails on the unmutated source gets no record
# (mutate.rb then always runs it). A unit that starts a process (spawn, system, fork, popen...) can run library lines Coverage cannot
# see here: it is recorded as covering every executable line of every loaded lib file (the merge expands it: the file set is the
# union over the parts).
#   ruby coverage.rb <out dir> [<part> <of>]
require 'coverage'
Coverage.start(lines: true) # counters, cleared per unit (Coverage.result(clear: true) zeroes them): every unit is attributed ALL the lines it executes, shared ones included. Before the library is loaded: only files loaded afterwards are tracked
require 'json'
require 'fileutils'
out = ARGV.fetch(0)
part = (ARGV[1] || 1).to_i
of = (ARGV[2] || 1).to_i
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
units = Oracle.units
mine = (0...units.size).select { |i| i % of == part - 1 }
bits = Hash.new { |h, f| h[f] = Hash.new(0) }
recorded = []
failed = []
spawned = []
mine.each do |i|
  name, fn = units[i]
  $cov_spawned = false
  ok = begin
    fn.call ? true : false
  rescue Exception => e # rubocop:disable Lint/RescueException
    warn "  #{name}: #{e.class}: #{e.message.to_s[0, 300]}"
    false
  end
  cov = snap.call
  unless ok
    failed << i
    next
  end
  recorded << i
  spawned << i if $cov_spawned
  cov.each { |f, lines| lines.each { |l| bits[f][l] |= (1 << i) } }
end
files = (bits.keys | load_cov.keys).sort
coverable = files.to_h do |f|
  [f, Coverage.line_stub(File.join(root, f)).each_with_index.filter_map { |c, idx| idx + 1 unless c.nil? }]
end
FileUtils.mkdir_p(out)
File.write(File.join(out, 'part.json'), JSON.generate(
  'part' => part, 'of' => of, 'units' => units.map(&:first), 'mine' => mine, 'recorded' => recorded, 'failed' => failed, 'spawned' => spawned,
  'optin' => opt_in, 'load' => load_cov, 'coverable' => coverable,
  'bits' => bits.transform_values { |h| h.to_h { |l, b| [l.to_s, b.to_s(16)] } }
))
warn "coverage part #{part}/#{of}: #{recorded.size} unit(s) recorded, #{failed.size} failed (#{failed.first(10).map { |i| units[i][0] }.join(', ')}), #{spawned.size} start a process"
