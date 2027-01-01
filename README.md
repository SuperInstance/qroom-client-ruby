# qroom-client

A zero-runtime-dependency Ruby SDK for the [qroom](https://github.com/SuperInstance/qroom)
room kernel: **be a guest in a room**.

```ruby
require "qroom-client"

room  = Qroom::Client.new("http://127.0.0.1:8787")
room.pair(code: ENV.fetch("QROOM_CODE"), role: "agent", name: "forge")

room.call("board.profile")                 # -> a receipt
room.logs(since: 1)                        # -> the room's event log
Qroom::Chain.walk_file_path("events.log")  # -> VERIFIED / BROKEN, with the reason
```

The gem depends on nothing but the Ruby standard library. The test framework is
minitest, which ships with Ruby.

## Why this exists

A qroom is a room where an agent can be a guest: it pairs with a room, calls
room actions, and reads the room's event log. The log is the only truth — it is
hash-chained, and the kernel never reasons past a break in the chain.

So an SDK that cannot *verify* that chain is a decoration. This one can: the
`Qroom::Chain` module is a byte-parity port of the kernel's own canonical
dialect, proven against the proven JS walker on the qroom L2 golden fixtures
(below).

**The SDK's contract doubles as executable documentation.** Every rule the
dialect obeys is stated here *and* asserted by a test that compares against the
kernel's own recorded expectations. If the two ever disagree, the test fails
loudly.

## Install

```sh
gem install qroom-client
```

or in a Gemfile:

```ruby
gem "qroom-client"
```

## The surface

### 1. Pair

```ruby
room.pair(code: "123456", role: "agent", name: "forge", want: ["read", "stage"])
```

* `code` is the room's six-digit pairing code. It is the room's trust root:
  whoever can read it can pair as owner. **The code rotates after every
  successful pairing.**
* `role` is `owner`, `client` or `agent`. `want` narrows the role's
  permissions and can never widen them.
* A refused pairing raises `Qroom::Refused` with the kernel's refusal code
  (`bad_code`, `locked`, `bad_name`, `perms_too_wide`, `too_many`).

### 2. Call

```ruby
receipt = room.call("hal.read", { "pin" => "D2" })
receipt.ok?     # => true
receipt.seq     # => the log sequence number AFTER the call
receipt.result  # => the action's result
```

Any action the kernel exposes can be called through `POST /rpc`. The typed
helpers (`capabilities`, `snapshot`, `apps`, `approvals`, `vitals`, `mcu_info`,
`action_table`, `logs`, `health`) wrap the named endpoints.

**Refusals become typed errors, carrying the kernel's refusal code:**

```ruby
begin
  room.call("hal.pwm", { "pin" => "D2", "duty" => 300 })
rescue Qroom::Refused => e
  e.code        # => "out_of_range"
  e.message     # => the kernel's own message
  e.status      # => 400
end
```

Use `room.call_receipt(action, args)` when you want the receipt instead of the
exception.

### 3. The approval rule — the client never approves for you

Four actions are dangerous (`app.trial`, `app.promote`, `app.rollback`,
`shell.exec`), and on a zoo profile a gated `hal.write`/`hal.pwm` is dangerous
too. The kernel's gate is one grant, one call, and the grant is bound to the
exact arguments.

```ruby
begin
  room.call("app.trial")
rescue Qroom::ApprovalRequired => e
  e.approval_id   # => 4 -- show this to a human
  e.code          # => "approval_required"
end
```

This gem **never** approves on the owner's behalf and **never** retries a
dangerous call with different arguments behind your back. If you want the
approval decided, an owner decides it:

```ruby
owner = Qroom::Client.new(url)
owner.pair(code: owner_code, role: "owner")
owner.decide_approval(4, true)      # approve
# now the original call, with the SAME arguments, succeeds
```

### 4. Follow the log

```ruby
room.follow(since: nil, interval: 0.25) do |event|
  puts "#{event['seq']} #{event['kind']} #{event['actor']}"
end
```

`follow` polls the room's `log.read` endpoint and yields each new event. The
events carry their chain hash, so a follower can verify the chain as it goes
(see below). The room also serves the same events over `GET /room/ws`; the
verifier below walks a WS window the same way.

### 5. Fold-verify — the part that makes this SDK trustworthy

```ruby
result = Qroom::Chain.walk_file_path("state/events.log")
result.verdict    # => "VERIFIED" | "BROKEN" | "REJECT"
result.records    # => the events that verified
result.head_hex   # => the head hash
result.reason     # => the kernel's reason string, when BROKEN
result.first_break.reason

puts Qroom::Chain.format_verdict(result)
# BROKEN mode=file seq=5 line=5 byte=902 kept=4 dropped=9 reason=hash mismatch: ...
```

A live tail works the same way:

```ruby
events = room.logs(since: 1)["result"]["events"]
Qroom::Chain.walk_wire(events).verdict   # => "VERIFIED"
```

And an anchored window — chain from a head you already trust, which is what a
live follower does:

```ruby
Qroom::Chain.walk_wire(events, head: known_head, from_seq: 2)
```

## The canon dialect (a contract, not a convention)

Ported from the kernel's sources of truth. Every rule below is asserted by a
test.

| Rule | Source |
| --- | --- |
| A line is `<json body> <hex sha-256>\n` | `crates/qroom-core/src/log.rs` |
| `hash_n = sha256(prev ‖ 0x00 ‖ "qroom-event-v1" ‖ 0x00 ‖ body ‖ 0x00)` — one `0x00` after **every** part | `codec.rs` `sha256_parts` |
| The genesis head is 32 zero bytes | `log.rs` `head()` |
| The line is split on the **last** space | `log.rs` `decode_line` (`rposition`) |
| The stored hash is strict hex (even length, hex digits only); **upper case is accepted** | `codec.rs` `hex_decode` |
| The check order is hash → schema → body-seq → canonical | `log.rs` `decode_line` |
| The reason strings are the kernel's, verbatim | `log.rs`, `json.rs` |
| Object keys keep **insertion order**; keys are never sorted | `json.rs` `Json::Obj` |
| Non-ASCII text passes through raw (this is *not* the Receipt Rail canon) | `json.rs` `fn escape` |
| Escapes: `\" \\ \n \r \t \b \f` plus `\u00xx` in **lower case** for the rest below 0x20 | `json.rs` `fn escape` |
| Duplicate object keys are refused | `json.rs` `JsonError::DuplicateKey` |
| Nesting is bounded at 64 containers | `json.rs` `MAX_DEPTH` |
| Every number is finite; integral numbers print without a fraction | `json.rs` `fn write_num` |
| Non-integral numbers print as **Rust's `f64` Display**: shortest round-trip digits, rendered **positionally** — Rust never prints an exponent | `json.rs` `fn write_num` |
| Only `\n`-terminated lines decode; an unterminated tail is `partial trailing line` | `log.rs` `EventLog::open` |
| `dropped` = the newlines in the rest of the file, plus one if it does not end in a newline | `log.rs` `EventLog::open` |

### The float trap

Ruby's `Float#to_s` is **not** Rust's `Display`:

```ruby
1e21.to_s       # => "1.0e+21"     <- Rust prints "1000000000000000000000"
2.5e-7.to_s     # => "2.5e-07"     <- Rust prints "0.00000025"
```

`Qroom::FloatFormat.rust_display` is the port: it takes Ruby's shortest
round-trip digits and renders them positionally. It is proven three ways —
against the shared 27-vector table, against the JS walker, and against a Rust
oracle built from a copy of the kernel's own `json.rs` (see below).

## The parity proof

The qroom L2 lane shipped 13 golden fixtures and a proven JS walker
(`web/qroom-chain.js`) that the Rust kernel agrees with. This gem ships a
byte-identical copy of that walker and the same fixtures (read-only, copied
under new names — see `test/fixtures/l2-golden/PROVENANCE.md`).

Run the cross-language KAT:

```sh
ruby test/kat/dump.rb > /tmp/ruby.json
node  test/kat/dump.mjs > /tmp/js.json
diff /tmp/ruby.json /tmp/js.json && echo "0 disagreements"
```

The dump covers every fixture (file walk, wire walk and anchored window), the
float table, and the re-hashed adversarial edges. The test suite runs it
against **every** node on the machine.

The float proof against Rust itself:

```sh
ruby tools/build_float_oracle.rb    # builds tmp/float-oracle/float-oracle
ruby -Ilib -Itest test/test_float_parity.rb
```

The oracle is `rustc`-built from a copy of the kernel's `json.rs`; nothing in
the qroom repository is modified.

## Development

```sh
ruby -Ilib -Itest test/test_json.rb
ruby -Ilib -Itest test/test_chain_fixtures.rb
ruby -Ilib -Itest test/test_adversarial_edges.rb
ruby -Ilib -Itest test/test_client.rb
ruby -Ilib -Itest test/test_cross_language.rb
ruby -Ilib -Itest test/test_float_parity.rb
```

## Honest limits

1. **A broken chain is a verdict, not an exception.** `walk_file` reports
   BROKEN with the reason and keeps the events before the break; it does not
   raise. Read `verdict`.
2. **Chain integrity is not length.** A log that was cleanly shortened at a
   line boundary verifies — there is no root of trust in the file. Anchor a
   window with `head:`/`from_seq:` when you know a head.
3. **No WebSocket client.** `follow` polls `log.read`. The verifier can walk a
   WS payload, but this gem does not open a socket to `/room/ws`.
4. **The pairing code is the trust root.** The gem does not manage it, rotate
   it, or keep it.
5. **The approval gate needs an owner.** A client can surface an approval
   request and an owner can decide it; nothing in between is automatic.
6. **`log.read`'s `since` is a SKIP COUNT, not a sequence number** (a kernel
   quirk reported by the L2 lane). `room.logs(since: n)` passes it through
   unchanged — read the kernel's `docs/PROTOCOL.md` before relying on it.

## License

MIT. See `LICENSE`.

The qroom kernel and the L2 golden fixtures are the work of the qroom project
(MIT); they are used here as the reference dialect and as test data.