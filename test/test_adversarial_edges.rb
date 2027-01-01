# frozen_string_literal: true

require_relative "test_helper"

# The re-hashed adversarial edges: bodies whose chain hash is computed
# CORRECTLY, so the walker must reach the deep checks and refuse them with the
# kernel's verbatim reason strings. Ported from tools/l2-goldens/kat.mjs.
class TestAdversarialEdges < Minitest::Test
  TAG = "qroom-event-v1"
  GENESIS = ("\x00" * 32).b

  def hash_line(prev, body)
    buffer = +"".b
    [prev, TAG, body].each { |part| buffer << part.b << "\x00".b }
    Digest::SHA256.digest(buffer)
  end

  def line(body_text)
    hash = Qroom::Codec.hex_encode(hash_line(GENESIS, body_text))
    "#{body_text} #{hash}\n".b
  end

  OK_BODY = '{"seq":1,"ms":5,"t":"2027-01-01T00:00:00.005Z","kind":"note","actor":"system","data":{}}'

  EDGES = [
    ["no-hash", "#{OK_BODY}\n", "line has no hash"],
    ["odd-hex", nil, "hash is not hex"],
    ["non-hex", nil, "hash is not hex"],
    ["short-hex", nil, "hash has the wrong length"],
    ["dup-key", nil, "seq"],
    ["raw-cr-in-string", nil, "json:"],
    ["bad-number-01", nil, "json:"],
    ["missing-data", nil, "data"],
    ["seq-is-string", nil, "seq"],
    ["depth-65", nil, "json:"],
    ["trailing-bytes", nil, "json:"],
    ["seq-lie", nil, "seq 2 out of order, expected 1"],
    ["noncanonical-space", nil, "body is not canonical (it did not round-trip)"],
    ["noncanonical-1.50", nil, "body is not canonical (it did not round-trip)"]
  ].freeze

  def edge_bytes(name)
    case name
    when "no-hash" then "#{OK_BODY}\n".b
    when "odd-hex" then with_hash(OK_BODY, "abc")
    when "non-hex" then with_hash(OK_BODY, "zz" * 32)
    when "short-hex" then with_hash(OK_BODY, "ab" * 31)
    when "dup-key" then line('{"seq":1,"seq":1,"ms":5,"t":"x","kind":"k","actor":"a","data":{}}')
    when "raw-cr-in-string" then line("{\"seq\":1,\"ms\":5,\"t\":\"x\",\"kind\":\"a\rb\",\"actor\":\"a\",\"data\":{}}")
    when "bad-number-01" then line('{"seq":01,"ms":5,"t":"x","kind":"k","actor":"a","data":{}}')
    when "missing-data" then line('{"seq":1,"ms":5,"t":"x","kind":"k","actor":"a"}')
    when "seq-is-string" then line('{"seq":"1","ms":5,"t":"x","kind":"k","actor":"a","data":{}}')
    when "depth-65" then line('{"seq":1,"ms":5,"t":"x","kind":"k","actor":"a","data":"' + ("[" * 65) + ("]" * 65) + "}")
    when "trailing-bytes" then line("#{OK_BODY}x")
    when "seq-lie" then line('{"seq":2,"ms":5,"t":"2027-01-01T00:00:00.005Z","kind":"note","actor":"system","data":{}}')
    when "noncanonical-space" then line('{"seq": 1,"ms":5,"t":"2027-01-01T00:00:00.005Z","kind":"note","actor":"system","data":{}}')
    when "noncanonical-1.50" then line('{"seq":1,"ms":5,"t":"2027-01-01T00:00:00.005Z","kind":"note","actor":"system","data":{"n":1.50}}')
    end
  end

  def with_hash(body, hex)
    "#{body} #{hex}\n".b
  end

  def test_every_adversarial_edge_is_cut_with_the_kernels_reason
    EDGES.each do |name, _bytes, why|
      result = Qroom::Chain.walk_file(edge_bytes(name))
      assert_equal "BROKEN", result.verdict, "edge #{name}"
      refute_nil result.first_break, "edge #{name}"
      assert_includes result.first_break.reason, why, "edge #{name}: reason"
      assert_equal 0, result.kept, "edge #{name}: kept"
    end
  end

  def test_the_deep_edges_keep_the_kernel_order
    # The hash check comes first, so a body with a bad schema but a WRONG hash
    # is a hash mismatch, not a schema error.
    broken = "#{OK_BODY} #{'0' * 64}\n".b
    result = Qroom::Chain.walk_file(broken)
    assert_equal "hash mismatch: the line or an earlier one was changed", result.reason

    # And a missing "data" is reached only after the hash checks pass.
    result = Qroom::Chain.walk_file(edge_bytes("missing-data"))
    assert_equal "data", result.reason
  end

  def test_a_well_formed_line_is_kept
    result = Qroom::Chain.walk_file(line(OK_BODY))
    assert_equal "VERIFIED", result.verdict
    assert_equal 1, result.records
  end
end