# frozen_string_literal: true

module Qroom
  # Rust's f64 Display, in Ruby.
  #
  # The kernel writes numbers with Rust's f64 Display (json.rs "fn write_num"):
  # the shortest round-trip digits, rendered POSITIONALLY -- Rust never prints an
  # exponent. Ruby's Float#to_s is NOT Rust's Display: it prints exponents
  # (1e21 becomes "1.0e+21", 2.5e-7 becomes "2.5e-07") and it always keeps one
  # fraction digit. So the digits are taken from Ruby (whose shortest
  # round-trip selection matches) and re-rendered positionally here.
  #
  # The same rule is implemented in web/qroom-chain.js (rustFloat) and the two
  # are pinned against the kernel by the shared float-parity table
  # (tools/l2-goldens/float-parity.json) and by a Rust oracle built from a
  # copy of json.rs. See test/test_float_parity.rb.
  module FloatFormat
    module_function

    # The positional rendering of a finite f64, as Rust's Display writes it.
    def rust_display(n)
      return "null" unless n.finite?

      negative = n < 0
      s = n.abs.to_s
      digits, decpt = split_digits(s)

      # Ruby always prints one fraction digit ("1.0"), so the digit string can
      # carry a trailing zero that Rust would not print. Dropping trailing
      # zeros keeps the value (digits x 10^(decpt - len)).
      digits = digits.sub(/0+\z/, "")
      digits = "0" if digits.empty?

      # Parity with the JS mirror: drop leading zeros and move the point with them.
      stripped = 0
      while digits.length > 1 && digits.getbyte(0) == 0x30
        digits = digits[1..]
        stripped += 1
      end
      if digits == "0"
        digits = "0"
        decpt = 1
        stripped = 0
      end
      decpt -= stripped

      out = +""
      if decpt <= 0
        out << "0." << ("0" * -decpt) << digits
      elsif decpt >= digits.length
        out << digits << ("0" * (decpt - digits.length))
      else
        out << digits[0, decpt] << "." << digits[decpt..]
      end
      negative ? "-#{out}" : out
    end

    # Split a Ruby Float#to_s into its shortest digits and the decimal point
    # position, such that the value is 0.digits x 10^decpt.
    def split_digits(s)
      if (m = /\A(\d+)(?:\.(\d+))?e([+-]?\d+)\z/.match(s))
        int_part = m[1]
        frac_part = m[2] || ""
        exponent = m[3].to_i
        [int_part + frac_part, int_part.length + exponent]
      else
        dot = s.index(".")
        if dot.nil?
          [s, s.length]
        else
          [s[0, dot] + s[(dot + 1)..], dot]
        end
      end
    end
  end
end