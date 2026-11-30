# frozen_string_literal: true

# Unions the parts of the coverage job (coverage.rb part.json files under <parts dir>, any depth) into the records mutate.rb reads
# (MUT_COVERAGE), one file per library file (<path with / as __>) plus units.json. REFUSES (exit 1) unless the parts are exactly 1..N of
# one N, they all name the same units in the same order, and every unit was assigned to exactly one part and recorded or failed there
# exactly once. The output is canonical (files, lines and bits sorted; the union is order-free), so the merge of one part (an unsplit run)
# and the merge of N parts of the same units are byte for byte the same.
#   ruby coverage_merge.rb <parts dir> <out dir>
require 'json'
require 'fileutils'
dir, out = ARGV.fetch(0), ARGV.fetch(1)
parts = Dir.glob(File.join(dir, '**', 'part.json')).sort.map { |f| JSON.parse(File.read(f)) }
abort 'coverage merge: no part.json found' if parts.empty?
of = parts.first['of']
problems = []
problems << "parts #{parts.map { |p| p['part'] }.sort.inspect} are not exactly 1..#{of}" unless parts.map { |p| p['part'] }.sort == (1..of).to_a && parts.all? { |p| p['of'] == of }
names = parts.first['units']
problems << 'the parts name different units' unless parts.all? { |p| p['units'] == names }
count = Hash.new(0)
parts.each do |p|
  problems << "part #{p['part']} dealt the units by a different plan than part #{parts.first['part']}" unless p['plan'] == parts.first['plan']
  (p['recorded'] + p['failed']).each { |i| count[i] += 1 }
  problems << "part #{p['part']}: recorded + failed is not exactly its assigned units" unless (p['recorded'] + p['failed']).sort == p['mine'].sort
end
names.each_index { |i| problems << "unit #{i} (#{names[i]}) ran #{count[i]} time(s), not once" unless count[i] == 1 }
abort "coverage merge REFUSED:\n  #{problems.first(20).join("\n  ")}" unless problems.empty?

optin = parts.flat_map { |p| p['optin'] }.uniq
files = parts.flat_map { |p| p['bits'].keys + p['load'].keys + p['coverable'].keys }.uniq.sort
bits = Hash.new { |h, f| h[f] = Hash.new(0) }
parts.each { |p| p['bits'].each { |f, ls| ls.each { |l, h| bits[f][l.to_i] |= h.to_i(16) } } }
cover = files.to_h { |f| [f, parts.flat_map { |p| p['coverable'][f] || [] }.uniq.sort] }
# a static unit (a differential that does nothing outside its libs) covers every executable line of those files
parts.each do |p|
  p['static'].each do |i, libs|
    cover.each { |f, ls| ls.each { |l| bits[f][l] |= (1 << i.to_i) } if libs.include?(File.basename(f)) }
  end
end
# a unit that started a process covers every executable line of every file
mask = parts.flat_map { |p| p['spawned'] }.sum(0) { |i| 1 << i }
unless mask.zero?
  cover.each { |f, ls| ls.each { |l| bits[f][l] |= mask } }
end
FileUtils.mkdir_p(out)
files.each do |f|
  rec = { 'optin' => optin.include?(f), 'coverable' => cover[f], 'load' => parts.flat_map { |p| p['load'][f] || [] }.uniq.sort,
          'lines' => bits[f].sort.to_h { |l, b| [l.to_s, b.to_s(16)] } }
  File.write(File.join(out, f.gsub('/', '__')), JSON.generate(rec))
end
failed = parts.flat_map { |p| p['failed'] }.sort
File.write(File.join(out, 'units.json'), JSON.generate('all' => names, 'failed' => failed.map { |i| names[i] }))
warn "coverage merge: #{of} part(s), #{names.size} unit(s) each in exactly one, #{failed.size} failed on the unmutated source (#{failed.first(10).map { |i| names[i] }.join(', ')}), #{files.size} file record(s)"
