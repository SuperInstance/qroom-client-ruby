#!/usr/bin/env ruby
# frozen_string_literal: true

# The Ruby side of the cross-language KAT dump.
#
#   ruby test/kat/dump.rb [FIXTURE_DIR]
#
# Prints the same canonical JSON as test/kat/dump.mjs, so the two can be
# diffed byte for byte.

$LOAD_PATH.unshift(File.expand_path("../../lib", __dir__))
require "qroom-client"
require "json"

root = ARGV[0] || File.expand_path("../fixtures/l2-golden", __dir__)

dirs = Dir.children(root).sort.filter_map do |name|
  dir = File.join(root, name)
  next unless File.directory?(dir)
  next unless File.exist?(File.join(dir, "manifest.json"))

  dir
end

print Qroom::Chain::Kat.canonical_json(Qroom::Chain::Kat.dump(dirs))