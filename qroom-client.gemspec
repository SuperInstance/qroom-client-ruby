require_relative "lib/qroom-client/version"

Gem::Specification.new do |spec|
  spec.name = "qroom-client"
  spec.version = Qroom::Client::VERSION
  spec.authors = ["SuperInstance"]
  spec.email = ["casey@superinstance.dev"]

  spec.summary = "Zero-dependency Ruby SDK for the qroom room kernel: pair, call, follow, and fold-verify the hash-chained event log."
  spec.description = <<~TEXT
    qroom-client lets an agent be a guest in a qroom. It pairs a session with a
    room, calls room actions with the right capability, surfaces approval
    requests instead of silently granting them, follows the room's event log,
    and fold-verifies the log itself with the SAME canonical dialect the Rust
    kernel uses (byte-parity ported from crates/qroom-core and proven against
    web/qroom-chain.js on the qroom L2 golden fixtures).

    Zero runtime dependencies: the standard library only.
  TEXT

  spec.homepage = "https://github.com/SuperInstance/qroom-client-ruby"
  spec.source_code_uri = "https://github.com/SuperInstance/qroom-client-ruby"
  spec.changelog_uri = "https://github.com/SuperInstance/qroom-client-ruby/blob/main/CHANGELOG.md"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.0.0"

  spec.metadata = {
    "homepage_uri" => spec.homepage,
    "source_code_uri" => spec.source_code_uri,
    "changelog_uri" => spec.changelog_uri,
    "bug_tracker_uri" => "#{spec.source_code_uri}/issues",
    "rubygems_mfa_required" => "true",
  }

  # The payload is explicit and comma-separated (the house "gemspec glob
  # concatenation" trap). The tests, the golden fixtures and the vendored JS
  # walker ship WITH the gem on purpose: the parity claim must be provable
  # from the installed copy, not only from a checkout.
  spec.files = Dir[
    "lib/**/*.rb",
    "test/**/*.rb",
    "test/**/*.mjs",
    "test/fixtures/l2-golden/**/*",
    "test/vendor/*.js",
    "tools/*.rb",
    "examples/*.rb",
    "README.md",
    "CHANGELOG.md",
    "LICENSE",
    "qroom-client.gemspec"
  ].select { |path| File.file?(path) }.sort
  spec.require_paths = ["lib"]

  # Zero runtime dependencies, by contract.
  spec.add_development_dependency "minitest", "~> 5.0"
end
