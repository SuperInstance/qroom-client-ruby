#!/usr/bin/env ruby
# frozen_string_literal: true

# Build the Rust float oracle: a program that prints Rust's own f64 Display
# for a list of doubles.
#
# The oracle is built from a COPY of the kernel's own json.rs (the canonical
# writer), so the expected strings come from Rust's Display and not from a
# table someone typed. Nothing in the qroom repository is modified.
#
#   ruby tools/build_float_oracle.rb [PATH_TO_qroom_json_rs]
#
# The binary lands in tmp/float-oracle/float-oracle (git-ignored), where
# test/test_float_parity.rb picks it up.

require "digest"
require "fileutils"

source = ARGV[0] || File.expand_path("~/qroom-build/crates/qroom-core/src/json.rs")
unless File.exist?(source)
  warn "no kernel json.rs at #{source}; pass the path as the first argument"
  exit 1
end

here = File.expand_path("..", __dir__)
out_dir = File.join(here, "tmp", "float-oracle")
FileUtils.mkdir_p(out_dir)
FileUtils.cp(source, File.join(out_dir, "json.rs"))

main = <<~'RUST'
  mod json;
  use std::io::{self, Read, Write};

  fn main() {
      let mut input = String::new();
      io::stdin().read_to_string(&mut input).unwrap();
      let stdout = io::stdout();
      let mut out = stdout.lock();
      for line in input.lines() {
          if line.trim().is_empty() { continue; }
          let v: f64 = line.trim().parse().unwrap();
          writeln!(out, "{}", json::Json::n(v).to_string()).unwrap();
      }
  }
RUST
File.write(File.join(out_dir, "main.rs"), main)

binary = File.join(out_dir, "float-oracle")
puts "source: #{source}"
puts "source sha256: #{Digest::SHA256.file(source).hexdigest}"
# The kernel's crate is edition 2021 (TryFrom is in the prelude there).
edition = if File.exist?(File.join(File.dirname(source), "..", "..", "..", "Cargo.toml"))
              File.read(File.join(File.dirname(source), "..", "..", "..", "Cargo.toml"))[/edition\s*=\s*"(\d+)"/, 1]
            else
              "2021"
            end
puts "building with: #{`rustc --version`.strip} (edition #{edition})"
ok = system("rustc", "--edition", edition.to_s, "-O", "-o", binary, "main.rs", chdir: out_dir)
exit(1) unless ok
puts "oracle: #{binary}"
puts "oracle sha256: #{Digest::SHA256.file(binary).hexdigest}"