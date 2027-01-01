# frozen_string_literal: true

require_relative "test_helper"

# Rust's f64 Display, in Ruby.
#
# The shared table (tools/l2-goldens/float-parity.json in the qroom repository,
# generated from the kernel's own Json::n(v).to_string()) is the authority: 27
# vectors. The KAT adds NaN and the two infinities, so the float section runs
# 30 checks -- the same 30 the JS KAT runs.
class TestFloatParity < Minitest::Test
  TABLE = File.join(FIXTURE_ROOT, "float-parity.json")

  def test_the_shared_table_is_the_expected_size
    vectors = JSON.parse(File.read(TABLE))
    assert_equal 27, vectors.length, "the shared float table ships 27 vectors"
  end

  def test_every_shared_vector_matches_rusts_display
    JSON.parse(File.read(TABLE)).each do |row|
      assert_equal row["s"], Qroom::FloatFormat.rust_display(row["v"].to_f),
                   "float #{row["v"].inspect} must print as #{row["s"]}"
    end
  end

  def test_non_finite_numbers_print_as_null
    assert_equal "null", Qroom::FloatFormat.rust_display(Float::NAN)
    assert_equal "null", Qroom::FloatFormat.rust_display(Float::INFINITY)
    assert_equal "null", Qroom::FloatFormat.rust_display(-Float::INFINITY)
  end

  # Ruby's Float#to_s is NOT Rust's Display: this is the trap the port exists
  # to avoid, and the reason the formatter is not a one-liner.
  def test_ruby_to_s_alone_would_be_wrong
    assert_equal "1.0e+21", 1e21.to_s
    assert_equal "1000000000000000000000", Qroom::FloatFormat.rust_display(1e21)
    assert_equal "0.00000025", Qroom::FloatFormat.rust_display(2.5e-7)
  end

  def test_the_write_num_path_uses_the_same_formatter
    assert_equal "1000000000000000000000", Qroom::Json.write_num(1e21)
    assert_equal "0.00000025", Qroom::Json.write_num(2.5e-7)
    assert_equal "1000000000000000000000", Qroom::Json.write_num(1.0e21)
  end

  # The oracle: a Rust program built from a COPY of the kernel's json.rs
  # (crates/qroom-core/src/json.rs, qroom main bfd56f3), so the expected
  # strings come from Rust's own Display and not from a table.
  # Build it with: ruby tools/build_float_oracle.rb (or the rake-less recipe
  # in the README). It is skipped when the oracle is not built.
  ORACLE = ENV["QROOM_FLOAT_ORACLE"] || File.expand_path("../tmp/float-oracle/float-oracle", __dir__)

  def test_the_rust_oracle_agrees_on_a_wide_sample
    skip("the Rust float oracle is not built; see tools/build_float_oracle.rb") unless File.executable?(ORACLE)

    sample = JSON.parse(File.read(TABLE)).map { |row| row["v"] }
    sample += [
      0.1, 1.0 / 3.0, Math::PI, 1e-300, 1e300, 1.7976931348623157e308,
      5e-324, 2.2250738585072014e-308, 1e16, 1e17, 123_456_789.123_456_789,
      -0.0000001, 9.999_999_999_999_999e22, 1.5e-10, 6.02e23
    ]
    # A deterministic pseudo-random sample of doubles (no RNG dependency).
    seed = 12_345
    200.times do
      seed = (seed * 1_103_515_245 + 12_345) & 0x7fff_ffff
      bits = (seed << 32) | (seed * 2_654_435_761 & 0xffff_ffff)
      value = [bits].pack("Q").unpack1("G")
      sample << value unless value.nan? || value.infinite?
    end

    expected = IO.popen([ORACLE], "r+") do |io|
      io.write(sample.map { |v| format("%.17e", v) }.join("\n"))
      io.close_write
      io.read
    end.split("\n")

    assert_equal sample.length, expected.length
    sample.each_with_index do |value, index|
      assert_equal expected[index], Qroom::FloatFormat.rust_display(value),
                   "float #{value.inspect} must match Rust's Display"
    end
  end
end