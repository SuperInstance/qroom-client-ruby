# frozen_string_literal: true

require_relative "test_helper"

# The strict parser and the one canonical writer (qroom json.rs).
#
# The expected strings here are the ones the PROVEN JS walker produces
# (web/qroom-chain.js), so this file is a cross-language check of the dialect
# and not a restatement of the implementation.
class TestJson < Minitest::Test
  def test_parses_a_body_into_the_kernels_shape
    value = Qroom::Json.parse('{"seq":1,"ms":5,"t":"x","kind":"k","actor":"a","data":{"n":1.5}}')
    assert_equal ["seq", "ms", "t", "kind", "actor", "data"], value.keys
    assert_equal 1.0, value["seq"]
    assert_equal 1.5, value["data"]["n"]
  end

  def test_keys_keep_insertion_order_and_are_never_sorted
    value = Qroom::Json.parse('{"z":1,"a":2,"m":3}')
    assert_equal %w[z a m], value.keys
    assert_equal '{"z":1,"a":2,"m":3}', Qroom::Json.canonical(value)
  end

  def test_canonical_writer_escapes_like_json_rs
    value = { "a" => "q\"b\\c\nd\re\tf\bg\fhi" }
    expected = <<~'JSON'.chomp
      {"a":"q\"b\\c\nd\re\tf\bg\fh\u0001i"}
    JSON
    assert_equal expected, Qroom::Json.canonical(value)
  end

  def test_canonical_writer_passes_non_ascii_through_raw
    value = { "a" => "é😀<img src=x onerror=alert(1)>" }
    expected = <<~'JSON'.chomp
      {"a":"é😀<img src=x onerror=alert(1)>"}
    JSON
    assert_equal expected, Qroom::Json.canonical(value)
  end

  def test_integral_numbers_print_without_a_fraction
    assert_equal "1", Qroom::Json.write_num(1.0)
    assert_equal "0", Qroom::Json.write_num(-0.0)
    assert_equal "0", Qroom::Json.write_num(0.0)
    assert_equal "9007199254740992", Qroom::Json.write_num(9_007_199_254_740_992.0)
  end

  def test_non_finite_numbers_become_null
    assert_equal "null", Qroom::Json.write_num(Float::NAN)
    assert_equal "null", Qroom::Json.write_num(Float::INFINITY)
  end

  def test_duplicate_keys_are_refused_with_the_kernels_string
    error = assert_raises(Qroom::Json::ParseError) { Qroom::Json.parse('{"seq":1,"seq":1}') }
    assert_equal 'json: duplicate key "seq" at byte 9', error.message
  end

  def test_trailing_content_is_refused
    error = assert_raises(Qroom::Json::ParseError) { Qroom::Json.parse("{} x") }
    assert_equal "json: trailing content at byte 3", error.message
  end

  # "01" is a valid "0" followed by a stray byte: the grammar refuses it at
  # the comma, not as a number.
  def test_leading_zero_numbers_are_refused
    error = assert_raises(Qroom::Json::ParseError) { Qroom::Json.parse("01") }
    assert_equal "json: trailing content at byte 1", error.message
  end

  def test_raw_control_characters_in_strings_are_refused
    error = assert_raises(Qroom::Json::ParseError) { Qroom::Json.parse(%({"a":"x\ry"})) }
    assert_equal "json: expected no raw control character in a string at byte 7", error.message
  end

  def test_bad_escapes_are_refused
    error = assert_raises(Qroom::Json::ParseError) { Qroom::Json.parse('{"a":"\\q"}') }
    assert_equal "json: bad escape sequence at byte 6", error.message
  end

  def test_lone_surrogates_are_refused
    assert_raises(Qroom::Json::ParseError) { Qroom::Json.parse('{"a":"\\ud800"}') }
  end

  def test_nesting_deeper_than_64_is_refused
    deep = "[" * 65 + "]" * 65
    error = assert_raises(Qroom::Json::ParseError) { Qroom::Json.parse(deep) }
    assert_equal "json: nesting deeper than 64 at byte 64", error.message
  end

  def test_nesting_of_exactly_64_is_accepted
    ok = "[" * 64 + "]" * 64
    parsed = Qroom::Json.parse(ok)
    depth = 0
    node = parsed
    while node.is_a?(Array)
      depth += 1
      node = node.first
    end
    assert_equal 64, depth
  end

  def test_surrogate_pairs_decode
    assert_equal "\u{1F600}", Qroom::Json.parse('"\\ud83d\\ude00"')
  end

  def test_canonical_round_trip_is_stable
    body = '{"seq":1,"ms":5,"t":"2027-01-01T00:00:00.005Z","kind":"note","actor":"system","data":{"b":2,"a":[1,2,{"z":null}]}}'
    once = Qroom::Json.canonical(Qroom::Json.parse(body))
    assert_equal body, once
    assert_equal once, Qroom::Json.canonical(Qroom::Json.parse(once))
  end
end