# frozen_string_literal: true

require "json"

require_relative "chain"
require_relative "codec"

module Qroom
  module Chain
    # The cross-language KAT harness.
    #
    # This produces the SAME dump that test/kat/dump.mjs produces with the
    # proven JS walker (web/qroom-chain.js), so the two can be diffed byte for
    # byte. The dump covers:
    #
    #   * every L2 golden fixture, walked as a FILE (verdict, records, kept,
    #     dropped, reason, head, the first break, and the stable verdict text);
    #   * the wire walk of the fixtures that carry one, plus the ANCHORED
    #     window walk (chain from a known head, the live-follower case);
    #   * the shared float-parity table (Rust's f64 Display);
    #   * the re-hashed adversarial edges (the kernel's deep reason strings).
    #
    # It ships in the gem on purpose: an SDK that claims byte-parity with the
    # kernel should be able to prove it from the installed copy.
    module Kat
      TAG = "qroom-event-v1"
      GENESIS = ("\x00" * 32).b

      # The bodies the L2 KAT re-hashes (tools/l2-goldens/kat.mjs).
      EDGE_BODIES = {
        "no-hash" => nil,
        "odd-hex" => "abc",
        "non-hex" => "zz" * 32,
        "short-hex" => "ab" * 31,
        "dup-key" => '{"seq":1,"seq":1,"ms":5,"t":"x","kind":"k","actor":"a","data":{}}',
        "raw-cr-in-string" => "{\"seq\":1,\"ms\":5,\"t\":\"x\",\"kind\":\"a\rb\",\"actor\":\"a\",\"data\":{}}",
        "bad-number-01" => '{"seq":01,"ms":5,"t":"x","kind":"k","actor":"a","data":{}}',
        "missing-data" => '{"seq":1,"ms":5,"t":"x","kind":"k","actor":"a"}',
        "seq-is-string" => '{"seq":"1","ms":5,"t":"x","kind":"k","actor":"a","data":{}}',
        "depth-65" => '{"seq":1,"ms":5,"t":"x","kind":"k","actor":"a","data":' + ("[" * 65) + ("]" * 65) + "}",
        "trailing-bytes" => nil,
        "seq-lie" => '{"seq":2,"ms":5,"t":"2027-01-01T00:00:00.005Z","kind":"note","actor":"system","data":{}}',
        "noncanonical-space" => '{"seq": 1,"ms":5,"t":"2027-01-01T00:00:00.005Z","kind":"note","actor":"system","data":{}}',
        "noncanonical-1.50" => '{"seq":1,"ms":5,"t":"2027-01-01T00:00:00.005Z","kind":"note","actor":"system","data":{"n":1.50}}'
      }.freeze

      OK_BODY = '{"seq":1,"ms":5,"t":"2027-01-01T00:00:00.005Z","kind":"note","actor":"system","data":{}}'

      module_function

      # The whole dump.
      def dump(dirs, float_table = nil)
        {
          "fixtures" => dirs.sort.map { |dir| fixture(dir) },
          "floats" => float_rows(float_table || default_float_table(dirs)),
          "edges" => edge_rows
        }
      end

      def default_float_table(dirs)
        first = dirs.sort.first
        return nil if first.nil?

        candidate = File.join(File.dirname(first), "float-parity.json")
        File.exist?(candidate) ? candidate : nil
      end

      # One fixture: the file walk, the wire walk, and the anchored window.
      def fixture(dir)
        name = File.basename(dir)
        manifest = JSON.parse(File.read(File.join(dir, "manifest.json")))
        out = { "name" => name, "file" => nil, "wire" => nil, "anchored" => nil }

        log = File.join(dir, "events.log")
        file_result = nil
        if File.exist?(log)
          file_result = Chain.walk_file_path(log)
          out["file"] = walk(file_result)
        end

        wire = manifest["wire"]
        if wire && File.exist?(File.join(dir, wire["file"]))
          payload = File.read(File.join(dir, wire["file"]))
          out["wire"] = walk(Chain.walk_wire(payload))
          if file_result && file_result.events.length > 1
            anchored = Chain.walk_wire(payload, head: file_result.events[0][:hash], from_seq: 2)
            out["anchored"] = walk(anchored)
          end
        end
        out
      end

      # The comparable shape of a walk.
      def walk(result)
        broken = result.verdict == "BROKEN"
        {
          "verdict" => result.verdict,
          "mode" => result.mode,
          "records" => result.records,
          "kept" => broken ? result.kept : nil,
          "dropped" => broken ? result.dropped : nil,
          "reason" => result.reason,
          "headHex" => result.head_hex,
          "firstBreak" => result.first_break&.to_h,
          "verdictText" => Chain.format_verdict(result)
        }
      end

      # The shared float table: what Rust's Display says, and what we say.
      def float_rows(table_path)
        return [] if table_path.nil? || !File.exist?(table_path)

        JSON.parse(File.read(table_path)).map do |row|
          { "expected" => row["s"], "value" => FloatFormat.rust_display(row["v"].to_f) }
        end
      end

      # The re-hashed adversarial edges: the chain hash is computed correctly,
      # so the walk must reach the deep checks.
      def edge_rows
        EDGE_BODIES.map do |name, body|
          result = Chain.walk_file(edge_bytes(name, body))
          {
            "name" => name,
            "verdict" => result.verdict,
            "kept" => result.kept,
            "reason" => result.reason,
            "verdictText" => Chain.format_verdict(result)
          }
        end
      end

      # The forged bytes of one edge.
      def edge_bytes(name, body = EDGE_BODIES[name])
        case name
        when "no-hash" then "#{OK_BODY}\n".b
        when "odd-hex" then "#{OK_BODY} abc\n".b
        when "non-hex" then "#{OK_BODY} #{'zz' * 32}\n".b
        when "short-hex" then "#{OK_BODY} #{'ab' * 31}\n".b
        when "trailing-bytes" then "#{hashed(OK_BODY + "x")}\n".b
        else "#{hashed(body)}\n".b
        end
      end

      # A body with a CORRECT chain hash, so the deep checks are reached.
      def hashed(body)
        hash = Codec.hex_encode(Codec.sha256_parts([GENESIS, TAG, body]))
        "#{body} #{hash}"
      end

      # A canonical JSON rendering (sorted keys) so two languages can be diffed
      # byte for byte.
      def canonical_json(value)
        JSON.pretty_generate(deep_sort(value)) + "\n"
      end

      def deep_sort(value)
        case value
        when Hash
          value.keys.sort.each_with_object({}) { |key, out| out[key] = deep_sort(value[key]) }
        when Array
          value.map { |item| deep_sort(item) }
        else value
        end
      end
    end
  end
end