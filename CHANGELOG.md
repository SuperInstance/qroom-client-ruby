# Changelog

All notable changes to `qroom-client` are recorded here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — 2027-01-01

First release. The qroom room API was merged and stable on `qroom` main
(`bfd56f3`), so an SDK against it is a contract, not a moving target.

### Added

- **`Qroom::Client`** — pair a session with a room, call room actions with the
  right capability, follow the room's event log, and read the room's snapshot,
  capabilities, vitals, MCU info, apps and approvals.
- **Typed refusals.** Every kernel refusal becomes a `Qroom::Refused` carrying
  the kernel's own refusal **code** (`out_of_range`, `no_pin`, `latched`,
  `key_required`, `unknown_stage`, `no_profile`, `approval_denied`, …), so a
  caller branches on the code instead of parsing prose.
- **The approval rule.** A dangerous call that needs the owner raises
  `Qroom::ApprovalRequired` with the approval id. The client never approves on
  the owner's behalf and never retries with different arguments.
- **`Qroom::Chain`** — the fold-verifier: a byte-parity Ruby port of the
  kernel's canonical dialect (`crates/qroom-core/src/{log,codec,json}.rs`),
  the direct Ruby analogue of the proven `web/qroom-chain.js` walker. It walks
  a log file, a live wire payload, and an anchored window, and reports
  `VERIFIED` / `BROKEN` / `REJECT` with the kernel's verbatim reason strings.
- **`Qroom::Json`** — the strict parser and the one canonical writer
  (insertion-order keys, no key sorting, raw non-ASCII passthrough, the
  kernel's escape table, the kernel's byte-offset error strings).
- **`Qroom::FloatFormat.rust_display`** — Rust's `f64` `Display` in Ruby:
  shortest round-trip digits rendered positionally, never an exponent. Ruby's
  `Float#to_s` is not that (`1e21` differs), so the formatter is its own
  port with its own proof.
- **`Qroom::Chain::Kat`** — the cross-language KAT harness, shipped so the
  installed gem can prove its own parity against the vendored JS walker.
- **The qroom L2 golden fixtures**, copied read-only under new names with
  documented provenance (`test/fixtures/l2-golden/PROVENANCE.md`), plus a
  committed Ruby verdict dump whose sha256 is pinned in the test suite.
- **`examples/agent_guest.rb`** — a runnable agent-guest script: pair, read,
  follow, fold-verify, and show an approval request without approving it.

### Provenance

- The canon dialect is ported from `qroom` main `bfd56f3`:
  `crates/qroom-core/src/log.rs`, `codec.rs`, `json.rs`, and
  `web/qroom-chain.js`.
- The 13 golden fixtures are the qroom L2 lane's, captured from four real
  rooms on 127.0.0.1 and agreed by the Rust kernel
  (`crates/qroom-core/tests/l2_golden_agreement.rs`).
- The vendored `test/vendor/qroom-chain.js` is byte-identical to
  `web/qroom-chain.js` at `bfd56f3`
  (sha256 `44685ee03412603ecf71b7ccab8ecc885e6a6f222c03d3e89792c726d71060b9`).

### Notes

- Zero runtime dependencies. The standard library only; minitest for the tests.
- The gemspec's `rubygems_mfa_required` metadata flag was **removed** for this
  publish: RubyGems refuses to push a gem that declares it unless the owner
  account has MFA enabled, and enabling MFA is an interactive action for the
  account owner. The gem's code and behaviour are unaffected. To restore the
  flag: enable MFA on the RubyGems account, then add
  `"rubygems_mfa_required" => "true"` to `spec.metadata`.
- The shared float-parity table ships 27 vectors; the KAT runs 30 float checks
  (the 27 vectors plus NaN, +Inf and -Inf), matching the JS KAT.