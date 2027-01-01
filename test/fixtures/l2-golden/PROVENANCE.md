# The qroom L2 golden fixtures — provenance

These are **data**, copied read-only from the qroom repository. Nothing in the
qroom repository was modified, and no file here was edited by hand: the
directories were copied verbatim with `cp -a` from

    ~/qroom-build/tools/l2-goldens/fixtures/     (qroom main bfd56f3)

and the float table from

    ~/qroom-build/tools/l2-goldens/float-parity.json

The original tree is the qroom L2 lane's; its own README
(`tools/l2-goldens/README.md`) documents how the fixtures were captured and
mutated, and `tools/l2-goldens/fixtures/README.md` documents each one.

## What each fixture is

| Fixture | Class | Expected verdict |
| --- | --- | --- |
| `intact-live-ticks` | intact (real kernel output) | VERIFIED, 13 records |
| `intact-rollback-arc` | intact | VERIFIED, 17 records |
| `deny-approval-arc` | intact | VERIFIED, 18 records |
| `unicode-crlf-intact` | intact (CRLF, é/😀, an XSS string as DATA) | VERIFIED, 11 records |
| `byte-flip-hashdigit` | broken | BROKEN at seq 5, hash mismatch |
| `hash-mismatch-valid-json` | broken | BROKEN at seq 6, hash mismatch |
| `body-seq-offbyone-rehashed` | broken (re-hashed) | BROKEN, "seq 9 out of order, expected 8" |
| `noncanonical-body-rehashed` | broken (re-hashed) | BROKEN, "body is not canonical (it did not round-trip)" |
| `stale-suffix-replay` | broken | BROKEN at seq 14 |
| `truncated-midline` | broken | BROKEN, "partial trailing line" |
| `truncated-lineboundary` | intact (honest limitation) | VERIFIED, 12 records |
| `empty-file` | synthetic | VERIFIED, 0 records |
| `wire-flip` | broken (wire mode) | BROKEN at seq 1 |

## The authority

Each fixture's `manifest.json` holds the expectations of an **independent**
implementation (`tools/l2-goldens/gen/mutate.mjs`, a `node:crypto`
re-implementation of `decode_line`'s rules), recorded when the fixtures were
cut. The Rust kernel agreed with them
(`crates/qroom-core/tests/l2_golden_agreement.rs`). Those manifest
expectations — not this gem's output — are what `test/test_chain_fixtures.rb`
asserts.

`verdict.txt` is the golden **verdict text** (the stable one-line rendering),
also pinned by the L2 lane.

## The Ruby-side dump

`ruby-verdicts.json` is this gem's own verdict dump for every fixture, the
wire walks, the float table and the adversarial edges. Its sha256 is pinned in
`test/test_chain_fixtures.rb`: a silent behaviour change breaks the pin.

## The vendored walker

`../vendor/qroom-chain.js` is a byte-identical copy of `web/qroom-chain.js` at
qroom main `bfd56f3`:

    sha256 44685ee03412603ecf71b7ccab8ecc885e6a6f222c03d3e89792c726d71060b9

`test/test_cross_language.rb` checks that identity against the live qroom
checkout when one is present.