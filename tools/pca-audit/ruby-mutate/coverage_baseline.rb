# frozen_string_literal: true

# The clean baseline, once for the whole run (the coverage job's last step; no Coverage here): every oracle unit green in the registry's
# order and in the exact reverse one, the fresh-load probe, per-unit clean times, the address-space peak and the stack-overflow count.
# Writes <out>/baseline.json (mutate.rb then skips its own baseline); writes nothing when anything fails (the shards run their own, which
# names the failing unit).
#   ruby coverage_baseline.rb <out dir>
require 'json'
require 'fileutils'
out = ARGV.fetch(0)
require_relative 'oracle'
Oracle.prepare(File.join(Oracle::ROOT, 'lib', 'atlas_pca.rb'))
$mn_verbose = true
stack = 0
tp = TracePoint.new(:raise) { |t| stack += 1 if t.raised_exception.is_a?(SystemStackError) }
Oracle.record_timings = true
tp.enable
ok = Oracle.run
tp.disable
abort "baseline: the unmutated suite FAILED in #{Oracle.killer.inspect}: no baseline.json" unless ok
timings = Oracle.timings || {}
Oracle.record_timings = false
abort 'baseline: the fresh-load probe fails on the unmutated source: no baseline.json' unless Oracle.fresh_baseline_ok?(err: $stderr)
Oracle.hint = Oracle.test_names.reverse
abort "baseline: the unmutated suite FAILED in reverse order, in #{Oracle.killer.inspect}: no baseline.json" unless Oracle.run
vm_peak = (File.read('/proc/self/status')[/^VmPeak:\s+(\d+) kB/, 1].to_i * 1024 rescue 0) # Linux only (the CI)
FileUtils.mkdir_p(out)
File.write(File.join(out, 'baseline.json'), JSON.generate('seconds' => timings.values.sum, 'stack' => stack, 'vm_peak' => vm_peak, 'timings' => timings))
warn 'baseline: registry order and reverse order passed; baseline.json written'
