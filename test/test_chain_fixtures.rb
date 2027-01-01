# frozen_string_literal: true

require_relative "test_helper"

# The chain walker against the qroom L2 golden fixtures.
#
# Each fixture's manifest.json holds the expectations of an INDEPENDENT
# implementation (tools/l2-goldens/gen/mutate.mjs, a node:crypto re-implementation
# of decode_line's rules), recorded when the fixtures were cut from a real
# room. The kernel itself agreed (crates/qroom-core/tests/l2_golden_agreement.rs).
# Those expectations are the authority here; the committed Ruby dump is only
# the tripwire.
class TestChainFixtures < Minitest::Test
  def test_the_fixture_set_is_complete
    names = fixture_dirs.map { |dir| File.basename(dir) }
    assert_equal 13, names.length, "the L2 fixture set has 13 directories"
    %w[intact-live-ticks intact-rollback-arc deny-approval-arc unicode-crlf-intact
       byte-flip-hashdigit hash-mismatch-valid-json body-seq-offbyone-rehashed
       noncanonical-body-rehashed stale-suffix-replay truncated-midline
       truncated-lineboundary empty-file wire-flip].each do |name|
      assert_includes names, name
    end
  end

  def test_every_fixture_matches_the_manifest_expectations
    fixture_dirs.each do |dir|
      name = File.basename(dir)
      log = File.join(dir, "events.log")
      next unless File.exist?(log)

      manifest = fixture_manifest(dir)
      expected = manifest["expected"]
      next if expected.nil?

      result = Qroom::Chain.walk_file_path(log)
      assert_equal expected["verdict"], result.verdict, "#{name}: verdict"
      assert_equal expected["records"], result.records, "#{name}: records"
      assert_equal expected["headHex"], result.head_hex, "#{name}: head"
      next unless expected["verdict"] == "BROKEN"

      assert_equal expected["kept"], result.kept, "#{name}: kept"
      assert_equal expected["dropped"], result.dropped, "#{name}: dropped"
      assert_equal expected["reason"], result.reason, "#{name}: reason"
      break_expectation = expected["firstBreak"]
      assert_equal break_expectation["seq"], result.first_break.seq, "#{name}: break seq"
      assert_equal break_expectation["line"], result.first_break.line, "#{name}: break line"
      assert_equal break_expectation["byteOffset"], result.first_break.byte_offset, "#{name}: break byte"
      assert_equal break_expectation["reason"], result.first_break.reason, "#{name}: break reason"
      assert_equal break_expectation["recorded"], result.first_break.recorded, "#{name}: recorded"
      assert_equal break_expectation["expected"], result.first_break.expected, "#{name}: expected"
      assert_equal break_expectation["bodySeq"], result.first_break.body_seq, "#{name}: body seq"
    end
  end

  # The golden verdict TEXT: the same string the JS walker prints, pinned per
  # fixture by the L2 lane.
  def test_every_fixture_matches_its_golden_verdict_text
    fixture_dirs.each do |dir|
      name = File.basename(dir)
      log = File.join(dir, "events.log")
      golden = File.join(dir, "verdict.txt")
      next unless File.exist?(log) && File.exist?(golden)

      result = Qroom::Chain.walk_file_path(log)
      assert_equal File.read(golden).chomp, Qroom::Chain.format_verdict(result), "#{name}: verdict text"
    end
  end

  def test_the_wire_walk_matches_the_manifest
    fixture_dirs.each do |dir|
      name = File.basename(dir)
      manifest = fixture_manifest(dir)
      wire = manifest["wire"]
      next unless wire && File.exist?(File.join(dir, wire["file"]))

      payload = File.read(File.join(dir, wire["file"]))
      result = Qroom::Chain.walk_wire(payload)
      assert_equal wire["verdict"], result.verdict, "#{name}: wire verdict"
      if wire["verdict"] == "VERIFIED"
        assert_equal wire["records"], result.records, "#{name}: wire records"
        assert_equal wire["headHex"], result.head_hex, "#{name}: wire head"
      else
        assert_equal wire["seq"], result.first_break.seq, "#{name}: wire break seq"
        assert_equal wire["reason"], result.first_break.reason, "#{name}: wire break reason"
      end
    end
  end

  # The anchored window: chain from a known head, as a live WS follower does.
  def test_the_anchored_window_walks_from_a_known_head
    dir = File.join(FIXTURE_ROOT, "intact-live-ticks")
    file_result = Qroom::Chain.walk_file_path(File.join(dir, "events.log"))
    payload = File.read(File.join(dir, "wire-live.json"))
    anchored = Qroom::Chain.walk_wire(payload, head: file_result.events[0][:hash], from_seq: 2)
    assert_equal "VERIFIED", anchored.verdict
    wire_records = Qroom::Chain.walk_wire(payload).records
    assert_equal wire_records - 1, anchored.records

    wrong = Qroom::Chain.walk_wire(payload, head: "0" * 64, from_seq: 2)
    assert_equal "BROKEN", wrong.verdict
    assert_equal 2, wrong.first_break.seq
  end

  # The committed Ruby-side dump: a tripwire for a silent behaviour change.
  DUMP = File.join(FIXTURE_ROOT, "ruby-verdicts.json")
  DUMP_SHA256 = "628b9d8f690ab97c1d62944496d0b0a794940cd8da2d199a2ed1942c7672db2c"

  def test_the_committed_ruby_dump_is_unchanged
    assert_equal DUMP_SHA256, Digest::SHA256.file(DUMP).hexdigest,
                 "the committed Ruby verdict dump changed; re-bless it deliberately"
  end

  def test_the_committed_ruby_dump_matches_what_this_gem_computes
    committed = JSON.parse(File.read(DUMP))
    computed = Qroom::Chain::Kat.dump(fixture_dirs)
    assert_equal committed, computed
  end
end