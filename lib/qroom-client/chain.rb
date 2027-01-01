# frozen_string_literal: true

require_relative "codec"
require_relative "json"

module Qroom
  # The qroom event-log chain walker in Ruby -- the Ruby analogue of
  # web/qroom-chain.js and the fold-verify half of the SDK.
  #
  # The canon dialect is a CONTRACT. Every rule below is ported from a source
  # of truth; the source line is named in the comment above it.
  #
  #   crates/qroom-core/src/log.rs    -- the line format and the check order
  #   crates/qroom-core/src/codec.rs  -- sha256_parts and strict hex
  #   crates/qroom-core/src/json.rs   -- the strict parser and the one writer
  #   web/qroom-chain.js              -- the proven JS mirror of the same rules
  #
  # Rules:
  #   * a line is <json body> <hex sha-256>\n;
  #   * hash_n = sha256(prev || 0x00 || "qroom-event-v1" || 0x00 || body || 0x00),
  #     with one 0x00 after EVERY part (codec.rs sha256_parts);
  #   * the genesis head is 32 zero bytes;
  #   * the line is split on the LAST space (log.rs rposition);
  #   * the stored hash is decoded strictly (upper-case hex is accepted) and
  #     must be 32 bytes;
  #   * the checks run in this order, with the kernel's verbatim reasons:
  #       1. a space exists            -> "line has no hash"
  #       2. the hash is hex          -> "hash is not hex"
  #       3. the hash is 32 bytes      -> "hash has the wrong length"
  #       4. the chain hash matches    -> "hash mismatch: the line or an earlier one was changed"
  #       5. the body is utf-8         -> "body is not utf-8"
  #       6. the body parses          -> the json.rs error, with byte offsets
  #       7. the body has the schema   -> the bare field name ("seq", "ms", ...)
  #       8. the body seq is the position -> "seq N out of order, expected M"
  #       9. the body is canonical     -> "body is not canonical (it did not round-trip)"
  #   * only \n-terminated lines are decoded; an unterminated tail is
  #     "partial trailing line";
  #   * dropped = the newlines in the rest of the file, plus one if it does not
  #     end in a newline (log.rs EventLog::open).
  module Chain
    SCHEMA = "qroom-chain-verify/v1"
    TAG = "qroom-event-v1"
    GENESIS = ("\x00" * 32).b
    GENESIS_HEX = "0" * 64

    # A break in the chain: the kernel's reason string plus whatever hash
    # halves were known when it was found.
    class Break < StandardError
      attr_reader :reason, :recorded, :expected, :body_seq

      def initialize(reason, recorded: nil, expected: nil, body_seq: nil)
        @reason = reason
        @recorded = recorded
        @expected = expected
        @body_seq = body_seq
        super(reason)
      end
    end

    # Where the chain broke.
    class FirstBreak
      attr_reader :seq, :line, :byte_offset, :reason, :recorded, :expected, :body_seq

      def initialize(seq:, line:, byte_offset:, reason:, recorded: nil, expected: nil, body_seq: nil)
        @seq = seq
        @line = line
        @byte_offset = byte_offset
        @reason = reason
        @recorded = recorded
        @expected = expected
        @body_seq = body_seq
      end

      def to_h
        {
          "seq" => seq,
          "line" => line,
          "byteOffset" => byte_offset,
          "reason" => reason,
          "recorded" => recorded,
          "expected" => expected,
          "bodySeq" => body_seq
        }
      end
    end

    # The verdict of a walk.
    class Result
      attr_reader :verdict, :mode, :records, :kept, :dropped, :reason, :head_hex, :first_break, :events

      def initialize(verdict:, mode:, records:, kept: nil, dropped: nil, reason: nil,
                     head_hex:, first_break: nil, events: [])
        @verdict = verdict
        @mode = mode
        @records = records
        @kept = kept
        @dropped = dropped
        @reason = reason
        @head_hex = head_hex
        @first_break = first_break
        @events = events
      end

      def verified?
        @verdict == "VERIFIED"
      end

      def broken?
        @verdict == "BROKEN"
      end

      def rejected?
        @verdict == "REJECT"
      end

      # A stable, byte-exact dump: the tripwire for a silent behaviour change.
      def dump
        out = +""
        out << "verdict=#{verdict} mode=#{mode} records=#{records}"
        out << " kept=#{kept}" unless kept.nil?
        out << " dropped=#{dropped}" unless dropped.nil?
        out << " reason=#{reason}" unless reason.nil?
        out << " head=#{head_hex}"
        if first_break
          out << " break_seq=#{first_break.seq} break_line=#{first_break.line}"
          out << " break_byte=#{first_break.byte_offset.nil? ? '-' : first_break.byte_offset}"
          out << " break_reason=#{first_break.reason}"
          out << " recorded=#{first_break.recorded}" unless first_break.recorded.nil?
          out << " expected=#{first_break.expected}" unless first_break.expected.nil?
          out << " body_seq=#{first_break.body_seq}" unless first_break.body_seq.nil?
        end
        out
      end

      def to_h
        {
          "verdict" => verdict,
          "mode" => mode,
          "records" => records,
          "kept" => kept,
          "dropped" => dropped,
          "reason" => reason,
          "headHex" => head_hex,
          "firstBreak" => first_break&.to_h
        }
      end
    end

    module_function

    # log.rs "pub fn hash_line".
    def hash_line(prev, body)
      Codec.sha256_parts([prev, TAG, body])
    end

    # The body an event must have: Event::body() (log.rs) -- the field order is
    # fixed, and the keys are NOT sorted.
    def body_value(event)
      {
        "seq" => event[:seq].to_f,
        "ms" => event[:ms].to_f,
        "t" => event[:t],
        "kind" => event[:kind],
        "actor" => event[:actor],
        "data" => event[:data]
      }
    end

    # json.rs as_u32: integral, |n| <= 2^53, then 0..=u32::MAX.
    def as_uint(value)
      return nil unless value.is_a?(Float)
      return nil unless value.finite?
      return nil unless (value - value.truncate) == 0.0 && value.abs <= 9_007_199_254_740_992.0

      integer = value.to_i
      return nil unless integer >= 0 && integer <= 4_294_967_295

      integer
    end

    # log.rs Event::from_body -- the types are checked in field order and a
    # missing or mistyped field yields the bare field name.
    def from_body(value)
      raise Break.new("seq") unless value.is_a?(Hash)

      seq = as_uint(value["seq"])
      raise Break.new("seq") if seq.nil?

      ms = as_uint(value["ms"])
      raise Break.new("ms") if ms.nil?

      t = value["t"]
      raise Break.new("t") unless t.is_a?(String)

      kind = value["kind"]
      raise Break.new("kind") unless kind.is_a?(String)

      actor = value["actor"]
      raise Break.new("actor") unless actor.is_a?(String)

      raise Break.new("data") unless value.key?("data")

      { seq: seq, ms: ms, t: t, kind: kind, actor: actor, data: value["data"] }
    end

    # log.rs "fn decode_line" -- the kernel's exact check order.
    def decode_line(line, prev, expect_seq)
      space = line.rindex(" ")
      raise Break.new("line has no hash") if space.nil?

      body = line[0...space]
      hash_text = line[(space + 1)..]
      hash_text = hash_text.dup.force_encoding(Encoding::UTF_8)
      raise Break.new("hash is not hex") unless hash_text.valid_encoding?

      stored = Codec.hex_decode(hash_text)
      raise Break.new("hash is not hex") if stored.nil?
      raise Break.new("hash has the wrong length") unless stored.bytesize == 32

      computed = hash_line(prev, body)
      computed_hex = Codec.hex_encode(computed)
      recorded_hex = hash_text.downcase
      if computed_hex != recorded_hex
        raise Break.new("hash mismatch: the line or an earlier one was changed",
                        recorded: recorded_hex, expected: computed_hex)
      end

      body_text = body.dup.force_encoding(Encoding::UTF_8)
      raise Break.new("body is not utf-8") unless body_text.valid_encoding?

      parsed = begin
        Json.parse(body_text)
      rescue Json::ParseError => e
        raise Break.new(e.message)
      end

      event = from_body(parsed)
      if event[:seq] != expect_seq
        raise Break.new("seq #{event[:seq]} out of order, expected #{expect_seq}",
                        recorded: recorded_hex, expected: computed_hex, body_seq: event[:seq])
      end

      canonical = Json.canonical(body_value(event)).b
      if canonical != body
        raise Break.new("body is not canonical (it did not round-trip)",
                        recorded: recorded_hex, expected: computed_hex, body_seq: event[:seq])
      end

      { event: event, hash: computed, hash_hex: computed_hex }
    end

    # Walk a whole events.log. Cut and report on the first break, exactly like
    # EventLog::open.
    def walk_file(bytes)
      bytes = bytes.b
      lines = split_lines(bytes)
      prev = GENESIS
      prev_hex = GENESIS_HEX
      events = []
      reason = nil
      break_info = nil
      cut_index = -1

      lines.each_with_index do |line, index|
        if line[:partial]
          reason = "partial trailing line"
          cut_index = index
          break
        end
        begin
          decoded = decode_line(bytes[line[:start]...line[:end]], prev, events.length + 1)
        rescue Break => e
          reason = e.reason
          break_info = FirstBreak.new(seq: events.length + 1, line: index + 1,
                                      byte_offset: line[:start], reason: e.reason,
                                      recorded: e.recorded, expected: e.expected,
                                      body_seq: e.body_seq)
          cut_index = index
          break
        end
        prev = decoded[:hash]
        prev_hex = decoded[:hash_hex]
        events << decoded[:event].merge(hash: decoded[:hash_hex], byte_offset: line[:start])
      end

      if reason.nil?
        return Result.new(verdict: "VERIFIED", mode: "file", records: events.length,
                          kept: events.length, dropped: 0, head_hex: prev_hex, events: events)
      end

      rest = bytes[lines[cut_index][:start]..]
      dropped = rest.count("\n")
      dropped += 1 if !rest.empty? && rest.getbyte(rest.length - 1) != 0x0a

      break_info ||= FirstBreak.new(seq: events.length + 1, line: cut_index + 1,
                                    byte_offset: lines[cut_index][:start],
                                    reason: "partial trailing line")
      Result.new(verdict: "BROKEN", mode: "file", records: events.length,
                 kept: events.length, dropped: dropped, reason: reason,
                 head_hex: prev_hex, first_break: break_info, events: events)
    end

    # Walk an events.log on disk.
    def walk_file_path(path)
      walk_file(File.binread(path))
    end

    # Split into complete (\n-terminated) lines and, if there is one, the
    # unterminated tail. Only complete lines are decoded.
    def split_lines(bytes)
      out = []
      start = 0
      index = 0
      while index < bytes.length
        if bytes.getbyte(index) == 0x0a
          out << { start: start, end: index, partial: false }
          start = index + 1
        end
        index += 1
      end
      out << { start: start, end: bytes.length, partial: true } if start < bytes.length
      out
    end

    # Walk wire events (the log.read / GET /logs / WS payload): the body fields
    # plus "hash". A window can be anchored at a known head with
    # head:/from_seq:.
    def walk_wire(input, head: nil, from_seq: nil)
      items = begin
        normalize_wire(input)
      rescue StandardError => e
        return Result.new(verdict: "REJECT", mode: "wire", records: 0,
                          reason: "parse: #{e.message}", head_hex: GENESIS_HEX)
      end

      prev = GENESIS
      prev_hex = GENESIS_HEX
      base_seq = 1
      if head.is_a?(String) && head.match?(/\A[0-9a-fA-F]{64}\z/) && from_seq.is_a?(Integer) && from_seq >= 1
        prev = [head].pack("H*")
        prev_hex = head.downcase
        base_seq = from_seq
      end

      events = []
      reason = nil
      break_info = nil
      tail_count = 0

      items.each_with_index do |item, index|
        expect_seq = base_seq + events.length
        if item.is_a?(Hash) && item["seq"].is_a?(Numeric) && item["seq"] < expect_seq
          next
        end
        begin
          decoded = decode_wire_event(item, prev, expect_seq)
        rescue Break => e
          reason = e.reason
          break_info = FirstBreak.new(seq: expect_seq, line: index + 1, byte_offset: nil,
                                      reason: e.reason, recorded: e.recorded,
                                      expected: e.expected, body_seq: e.body_seq)
          tail_count = items.length - index
          break
        end
        prev = decoded[:hash]
        prev_hex = decoded[:hash_hex]
        events << decoded[:event].merge(hash: decoded[:hash_hex], byte_offset: nil)
      end

      if reason.nil?
        return Result.new(verdict: "VERIFIED", mode: "wire", records: events.length,
                          kept: events.length, dropped: 0, head_hex: prev_hex, events: events)
      end

      Result.new(verdict: "BROKEN", mode: "wire", records: events.length,
                 kept: events.length, dropped: tail_count, reason: reason,
                 head_hex: prev_hex, first_break: break_info, events: events)
    end

    def decode_wire_event(item, prev, expect_seq)
      raise Break.new("not an object") unless item.is_a?(Hash)

      hash_text = item["hash"]
      raise Break.new("wire event has no hash") unless hash_text.is_a?(String)
      raise Break.new("hash is not hex") unless hash_text.match?(/\A(?:[0-9a-fA-F]{2}){32}\z/)

      event = from_body(item)
      canonical = Json.canonical(body_value(event)).b
      computed = hash_line(prev, canonical)
      computed_hex = Codec.hex_encode(computed)
      recorded_hex = hash_text.downcase
      if computed_hex != recorded_hex
        raise Break.new("hash mismatch: the line or an earlier one was changed",
                        recorded: recorded_hex, expected: computed_hex)
      end
      if event[:seq] != expect_seq
        raise Break.new("seq #{event[:seq]} out of order, expected #{expect_seq}",
                        recorded: recorded_hex, expected: computed_hex, body_seq: event[:seq])
      end

      { event: event, hash: computed, hash_hex: computed_hex }
    end

    # Every JSON number is an f64 in the kernel. Ruby hands us Integers for
    # whole numbers, so the wire path coerces them before the schema check.
    def coerce_numbers(value)
      case value
      when Integer then value.to_f
      when Float then value
      when Array then value.map { |item| coerce_numbers(item) }
      when Hash
        value.each_with_object({}) { |(key, val), out| out[key] = coerce_numbers(val) }
      else value
      end
    end

    # Accept an array of events, a {events: [...]} (or {result: {events: [...]}}
    # or {logs: [...]}) receipt, or a JSON / JSONL text.
    def normalize_wire(input)
      case input
      when Array
        input.map { |item| coerce_numbers(item) }
      when Hash
        events = input["events"]
        return events.map { |item| coerce_numbers(item) } if events.is_a?(Array)

        result = input["result"]
        if result.is_a?(Hash) && result["events"].is_a?(Array)
          return result["events"].map { |item| coerce_numbers(item) }
        end

        logs = input["logs"]
        return logs.map { |item| coerce_numbers(item) } if logs.is_a?(Array)

        raise ArgumentError, "wire input is not an event array or {events:[...]}"
      when String
        text = input.strip
        if text.start_with?("[") || text.start_with?("{")
          require "json"
          document = JSON.parse(text)
          return normalize_wire(document)
        end

        text.split("\n").reject { |line| line.strip.empty? }.map { |line| JSON.parse(line) }
      else
        raise ArgumentError, "no wire events"
      end
    end

    # The stable verdict text, the same shape the JS walker prints.
    def format_verdict(result)
      return "REJECT #{result.reason}" if result.rejected?
      return "VERIFIED mode=#{result.mode} records=#{result.records} head=#{result.head_hex}" if result.verified?

      b = result.first_break
      out = +"BROKEN mode=#{result.mode} seq=#{b.seq} line=#{b.line}"
      out << " byte=#{b.byte_offset.nil? ? '-' : b.byte_offset}"
      out << " kept=#{result.kept} dropped=#{result.dropped} reason=#{b.reason}"
      out << " recorded=#{b.recorded}" unless b.recorded.nil?
      out << " expected=#{b.expected}" unless b.expected.nil?
      out << " body_seq=#{b.body_seq}" unless b.body_seq.nil?
      out
    end
  end
end