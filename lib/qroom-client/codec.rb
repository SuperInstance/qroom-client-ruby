# frozen_string_literal: true

require "digest"

module Qroom
  # The kernel's byte primitives.
  #
  # Source of truth: qroom crates/qroom-core/src/codec.rs
  #   * sha256_parts -- SHA-256 over the concatenation of parts with a 0x00 byte
  #     after EVERY part, so no two different part lists can produce the same
  #     byte stream;
  #   * hex_encode -- lower-case hex;
  #   * hex_decode -- strict hex: even length, hex digits only, UPPERCASE
  #     accepted.
  module Codec
    module_function

    # codec.rs "pub fn sha256_parts".
    def sha256_parts(parts)
      buffer = +"".b
      parts.each { |part| buffer << part.b << "\x00".b }
      Digest::SHA256.digest(buffer)
    end

    # codec.rs "pub fn sha256".
    def sha256(data)
      Digest::SHA256.digest(data)
    end

    # codec.rs "pub fn hex_encode" -- lower-case hex.
    def hex_encode(data)
      data.unpack1("H*")
    end

    # codec.rs "pub fn hex_decode" -- strict hex, upper case accepted.
    # Returns nil where the kernel would refuse (odd length or a non-hex byte).
    def hex_decode(text)
      bytes = text.b
      return nil if bytes.length.odd?

      out = +"".b
      index = 0
      while index < bytes.length
        hi = hex_digit(bytes.getbyte(index))
        lo = hex_digit(bytes.getbyte(index + 1))
        return nil if hi.nil? || lo.nil?

        out << ((hi << 4) | lo)
        index += 2
      end
      out
    end

    def hex_digit(byte)
      case byte
      when 0x30..0x39 then byte - 0x30
      when 0x61..0x66 then byte - 0x61 + 10
      when 0x41..0x46 then byte - 0x41 + 10
      end
    end
  end
end