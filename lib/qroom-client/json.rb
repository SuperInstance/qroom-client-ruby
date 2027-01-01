# frozen_string_literal: true

module Qroom
  # A byte-parity port of the qroom kernel's strict JSON layer.
  #
  # Source of truth:
  #   qroom crates/qroom-core/src/json.rs   (the parser and the ONE canonical writer)
  #   qroom web/qroom-chain.js               (the proven JS mirror of the same rules)
  #
  # Rules ported here, verbatim from json.rs:
  #   * nesting is bounded (MAX_DEPTH = 64) and the bound counts CONTAINER nesting;
  #   * duplicate object keys are refused;
  #   * raw control characters are refused inside strings;
  #   * every number is finite; the grammar is strict (no leading zeros);
  #   * every value has exactly one serialization: object keys keep INSERTION order
  #     (keys are NOT sorted), integral numbers print without a fraction, and
  #     non-ASCII text passes through as raw UTF-8.
  #
  # Values are plain Ruby objects: nil (null), true/false, Float (every number is
  # an f64, exactly as the kernel's Json::Num), String, Array and Hash (insertion
  # ordered). The one thing Ruby's Hash cannot do that Json::Obj does -- keep a
  # duplicate key -- is refused by the parser instead.
  module Json
    # json.rs MAX_DEPTH.
    MAX_DEPTH = 64

    # The kernel's escape table: named escapes plus \u00xx (lowercase) for the
    # remaining control characters. json.rs "fn escape".
    ESCAPES = {
      '"' => '\\"',
      "\\" => "\\\\",
      "\n" => '\\n',
      "\r" => '\\r',
      "\t" => '\\t',
      "\b" => '\\b',
      "\f" => '\\f'
    }.freeze

    # A refused document. The message IS the kernel's reason string
    # (json.rs "impl fmt::Display for JsonError").
    class ParseError < StandardError
      attr_reader :kind, :pos, :what, :key

      def initialize(kind, pos, what = nil, key = nil)
        @kind = kind
        @pos = pos
        @what = what
        @key = key
        super(display)
      end

      def display
        case @kind
        when :unexpected     then "json: expected #{@what} at byte #{@pos}"
        when :trailing      then "json: trailing content at byte #{@pos}"
        when :depth         then "json: nesting deeper than #{MAX_DEPTH} at byte #{@pos}"
        when :escape        then "json: bad escape sequence at byte #{@pos}"
        when :number        then "json: bad number at byte #{@pos}"
        when :duplicate_key then "json: duplicate key \"#{Json.rust_debug(@key)}\" at byte #{@pos}"
        else "json: #{@kind}"
        end
      end
    end

    # Rust's {:?} on a &str, as the kernel prints a duplicate key.
    # The JS mirror (web/qroom-chain.js rustDebugStr) approximates it the same way.
    def self.rust_debug(s)
      out = +""
      s.each_char do |ch|
        c = ch.ord
        case ch
        when '"'  then out << '\\"'
        when "\\" then out << '\\\\'
        when "\n" then out << '\\n'
        when "\r" then out << '\\r'
        when "\t" then out << '\\t'
        else
          if c < 0x20
            out << format("\\u{%x}", c)
          else
            out << ch
          end
        end
      end
      out
    end

    # Parse a complete document. Raises ParseError.
    def self.parse(text)
      parser = Parser.new(text.b)
      value = parser.value
      parser.skip_ws
      raise ParseError.new(:trailing, parser.pos) unless parser.pos == parser.bytes.length

      value
    end

    # The ONE canonical serialization. json.rs "impl fmt::Display for Json".
    def self.canonical(value)
      out = +""
      write_value(value, out)
      out
    end

    # json.rs "fn write_num".
    def self.write_num(n)
      return "null" unless n.finite?

      if (n - n.truncate) == 0.0 && n.abs <= 9_007_199_254_740_992.0
        i = n.to_i
        return "0" if i.zero?

        i.to_s
      else
        FloatFormat.rust_display(n)
      end
    end

    # json.rs "fn escape".
    def self.escape(string)
      out = +""
      string.each_char do |ch|
        if (esc = ESCAPES[ch])
          out << esc
        elsif ch.ord < 0x20
          out << format("\\u%04x", ch.ord)
        else
          out << ch
        end
      end
      out
    end

    def self.write_value(value, out)
      case value
      when nil     then out << "null"
      when true    then out << "true"
      when false   then out << "false"
      when Float   then out << write_num(value)
      when Integer then out << write_num(value.to_f)
      when String  then out << '"' << escape(value) << '"'
      when Array
        out << "["
        value.each_with_index do |item, i|
          out << "," if i.positive?
          write_value(item, out)
        end
        out << "]"
      when Hash
        out << "{"
        value.each_with_index do |(key, val), i|
          out << "," if i.positive?
          out << '"' << escape(key) << '"' << ":"
          write_value(val, out)
        end
        out << "}"
      else
        raise ArgumentError, "not JSON: #{value.class}"
      end
      out
    end
    private_class_method :write_value

    # The byte-level parser. A mirror of json.rs "struct P".
    class Parser
      attr_reader :bytes, :pos

      def initialize(bytes)
        @bytes = bytes
        @pos = 0
        @depth = 0
      end

      def skip_ws
        while (c = peek) && (c == 0x20 || c == 0x09 || c == 0x0a || c == 0x0d)
          @pos += 1
        end
      end

      def peek
        @pos < @bytes.length ? @bytes.getbyte(@pos) : nil
      end

      def err(what)
        ParseError.new(:unexpected, @pos, what)
      end

      def value
        skip_ws
        case peek
        when nil        then raise err("a value, not the end of input")
        when 0x7b       then object
        when 0x5b       then array
        when 0x22       then string
        when 0x74       then lit("true", true)
        when 0x66       then lit("false", false)
        when 0x6e       then lit("null", nil)
        when 0x2d       then number
        when 0x30..0x39 then number
        else raise err("a value")
        end
      end

      def lit(word, v)
        word.each_byte.with_index do |wb, k|
          at = @pos + k
          got = at < @bytes.length ? @bytes.getbyte(at) : nil
          if got != wb
            raise ParseError.new(:unexpected, at < @bytes.length ? at : @bytes.length, "a valid literal")
          end
        end
        @pos += word.bytesize
        v
      end

      def number
        start = @pos
        @pos += 1 if peek == 0x2d # -
        c = peek
        if c == 0x30 # 0 -- no leading-zero runs
          @pos += 1
        elsif c && c >= 0x31 && c <= 0x39
          @pos += 1 while (c = peek) && c >= 0x30 && c <= 0x39
        else
          raise ParseError.new(:number, @pos)
        end
        if peek == 0x2e # .
          @pos += 1
          unless (c = peek) && c >= 0x30 && c <= 0x39
            raise ParseError.new(:number, @pos)
          end
          @pos += 1 while (c = peek) && c >= 0x30 && c <= 0x39
        end
        c = peek
        if c == 0x65 || c == 0x45 # e E
          @pos += 1
          c = peek
          @pos += 1 if c == 0x2b || c == 0x2d
          unless (c = peek) && c >= 0x30 && c <= 0x39
            raise ParseError.new(:number, @pos)
          end
          @pos += 1 while (c = peek) && c >= 0x30 && c <= 0x39
        end
        text = @bytes.byteslice(start, @pos - start)
        v = begin
          Float(text)
        rescue ArgumentError, TypeError
          raise ParseError.new(:number, start)
        end
        raise ParseError.new(:number, start) unless v.finite?

        v
      end

      def hex4
        v = 0
        4.times do
          c = peek
          d = case c
              when 0x30..0x39 then c - 0x30
              when 0x61..0x66 then c - 0x61 + 10
              when 0x41..0x46 then c - 0x41 + 10
              else raise ParseError.new(:escape, @pos)
              end
          v = v * 16 + d
          @pos += 1
        end
        v
      end

      def string
        @pos += 1 # opening quote
        out = +""
        run_start = @pos
        loop do
          c = peek
          raise err("a closing quote, not the end of input") if c.nil?

          if c == 0x22 # "
            out << run(run_start)
            @pos += 1
            return out
          elsif c == 0x5c # backslash
            out << run(run_start)
            esc_at = @pos
            @pos += 1
            e = peek
            raise err("an escape character") if e.nil?

            @pos += 1
            case e
            when 0x22 then out << '"'
            when 0x5c then out << "\\\\"
            when 0x2f then out << "/"
            when 0x62 then out << "\b"
            when 0x66 then out << "\f"
            when 0x6e then out << "\n"
            when 0x72 then out << "\r"
            when 0x74 then out << "\t"
            when 0x75
              hi = hex4
              if hi >= 0xd800 && hi <= 0xdbff
                if @bytes.getbyte(@pos) == 0x5c && @bytes.getbyte(@pos + 1) == 0x75
                  @pos += 2
                  lo = hex4
                  raise ParseError.new(:escape, esc_at) unless lo >= 0xdc00 && lo <= 0xdfff

                  out << (0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00)).chr(Encoding::UTF_8)
                else
                  raise ParseError.new(:escape, esc_at)
                end
              elsif hi >= 0xdc00 && hi <= 0xdfff
                raise ParseError.new(:escape, esc_at)
              else
                out << hi.chr(Encoding::UTF_8)
              end
            else
              raise ParseError.new(:escape, esc_at)
            end
            run_start = @pos
          elsif c <= 0x1f
            raise err("no raw control character in a string")
          else
            @pos += 1
          end
        end
      end

      # The raw byte run [run_start, pos) as UTF-8. Runs end on ASCII bytes, so
      # the run is valid UTF-8 whenever the whole input is (json.rs push_run).
      def run(run_start)
        return "" if @pos <= run_start

        @bytes.byteslice(run_start, @pos - run_start).force_encoding(Encoding::UTF_8)
      end

      def object
        @depth += 1
        raise ParseError.new(:depth, @pos) if @depth > MAX_DEPTH

        begin
          object_body
        ensure
          @depth -= 1
        end
      end

      def object_body
        @pos += 1 # {
        out = {}
        skip_ws
        if peek == 0x7d # }
          @pos += 1
          return out
        end
        loop do
          skip_ws
          key_at = @pos
          raise err("an object key") unless peek == 0x22

          key = string
          raise ParseError.new(:duplicate_key, key_at, nil, key) if out.key?(key)

          skip_ws
          raise err("':' after an object key") unless peek == 0x3a # :

          @pos += 1
          out[key] = value
          skip_ws
          c = peek
          if c == 0x2c # ,
            @pos += 1
          elsif c == 0x7d # }
            @pos += 1
            break
          else
            raise err("',' or '}'")
          end
        end
        out
      end

      def array
        @depth += 1
        raise ParseError.new(:depth, @pos) if @depth > MAX_DEPTH

        begin
          array_body
        ensure
          @depth -= 1
        end
      end

      def array_body
        @pos += 1 # [
        out = []
        skip_ws
        if peek == 0x5d # ]
          @pos += 1
          return out
        end
        loop do
          out << value
          skip_ws
          c = peek
          if c == 0x2c # ,
            @pos += 1
          elsif c == 0x5d # ]
            @pos += 1
            break
          else
            raise err("',' or ']'")
          end
        end
        out
      end
    end
  end
end