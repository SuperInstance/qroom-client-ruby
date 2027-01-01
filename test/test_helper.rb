# frozen_string_literal: true

require "minitest/autorun"
require "json"
require "digest"

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "qroom-client"

# The L2 golden fixtures, copied read-only from the qroom repository.
# See test/fixtures/l2-golden/PROVENANCE.md.
FIXTURE_ROOT = File.expand_path("fixtures/l2-golden", __dir__)

# The vendored copy of the proven JS walker, byte-identical to
# qroom web/qroom-chain.js (sha256 44685ee03412603ecf71b7ccab8ecc885e6a6f222c03d3e89792c726d71060b9).
VENDORED_WALKER = File.expand_path("vendor/qroom-chain.js", __dir__)

# Every fixture directory, sorted.
def fixture_dirs
  Dir.children(FIXTURE_ROOT).sort.filter_map do |name|
    dir = File.join(FIXTURE_ROOT, name)
    next unless File.directory?(dir)
    next unless File.exist?(File.join(dir, "manifest.json"))

    dir
  end
end

def fixture_manifest(dir)
  JSON.parse(File.read(File.join(dir, "manifest.json")))
end