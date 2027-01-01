# frozen_string_literal: true

require_relative "test_helper"

require "open3"

# The cross-language parity KAT.
#
# The Ruby fold-verify must agree with the proven JS walker
# (web/qroom-chain.js, vendored byte-identically) on every L2 golden fixture:
# the same verdict, the same records, the same reason strings, the same head.
#
# The node versions used are every node on PATH plus the ones under
# ~/.nvm/versions/node, so the matrix covers both 22.23.4 and 24.22.2 when
# they are installed. Without node the test SKIPS -- loudly -- because the
# parity claim is the product's credibility and must not be silently unproven.
class TestCrossLanguage < Minitest::Test
  def node_binaries
    found = []
    Dir.glob(File.expand_path("~/.nvm/versions/node/*/bin/node")).each { |path| found << path }
    which = `which node 2>/dev/null`.strip
    found << which unless which.empty?
    found.uniq.select { |path| File.executable?(path) }
  end

  def ruby_dump
    Qroom::Chain::Kat.dump(fixture_dirs)
  end

  def test_the_vendored_walker_is_byte_identical_to_the_qroom_one
    # The copy in the qroom repository, at the commit this SDK was written
    # against (main bfd56f3). If the upstream walker changes, the vendored copy
    # must be refreshed deliberately -- never silently.
    source = ENV["QROOM_WALKER_SOURCE"] || File.expand_path("~/qroom-build/web/qroom-chain.js")
    skip("the qroom checkout is not available on this machine") unless File.exist?(source)

    assert_equal Digest::SHA256.file(source).hexdigest,
                 Digest::SHA256.file(VENDORED_WALKER).hexdigest,
                 "the vendored walker is not byte-identical to the qroom one"
  end

  def test_ruby_and_javascript_agree_on_every_fixture
    binaries = node_binaries
    skip("no node on this machine; the cross-language parity claim stays unproven") if binaries.empty?

    mine = ruby_dump
    binaries.each do |node|
      out, status = Open3.capture2e(node, File.expand_path("kat/dump.mjs", __dir__))
      assert status.success?, "#{node} failed: #{out}"
      theirs = JSON.parse(out)
      assert_equal theirs, mine, "#{node} disagrees with the Ruby fold-verify"
    end
  end

  def test_the_float_table_agrees_across_languages
    binaries = node_binaries
    skip("no node on this machine") if binaries.empty?

    binaries.each do |node|
      out, status = Open3.capture2e(node, File.expand_path("kat/dump.mjs", __dir__))
      assert status.success?, "#{node} failed: #{out}"
      theirs = JSON.parse(out)["floats"]
      mine = Qroom::Chain::Kat.float_rows(File.join(FIXTURE_ROOT, "float-parity.json"))
      assert_equal theirs, mine, "#{node} disagrees on the float table"
      theirs.each { |row| assert_equal row["expected"], row["value"], "#{node}: float #{row["expected"]}" }
    end
  end

  def test_the_adversarial_edges_agree_across_languages
    binaries = node_binaries
    skip("no node on this machine") if binaries.empty?

    binaries.each do |node|
      out, status = Open3.capture2e(node, File.expand_path("kat/dump.mjs", __dir__))
      assert status.success?, "#{node} failed: #{out}"
      assert_equal JSON.parse(out)["edges"], Qroom::Chain::Kat.edge_rows,
                   "#{node} disagrees on the adversarial edges"
    end
  end
end