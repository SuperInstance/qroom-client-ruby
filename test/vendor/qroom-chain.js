/* qroom-chain.js — the qroom event-log chain walker (JS).
 *
 * Byte-parity port of the Rust kernel verifier:
 *   crates/qroom-core/src/log.rs   — line format, decode_line, check order
 *   crates/qroom-core/src/codec.rs — sha256_parts (a 0x00 byte after EVERY part),
 *                                    strict hex
 *   crates/qroom-core/src/json.rs  — the strict parser and the ONE canonical
 *                                    serialization a body must round-trip
 *   docs/PROTOCOL.md §8/§8.1       — the format contract
 *
 * File line:  <json body> <hex sha-256>\n
 * Hash:       hash_n = sha256(prev ‖ 0x00 ‖ "qroom-event-v1" ‖ 0x00 ‖ body ‖ 0x00)
 *             hash_0 = 32 zero bytes (genesis)
 * Wire event: the body fields plus "hash" (log.read / GET /logs / WS frames).
 *
 * Verdicts (kernel-aligned, cut-and-report on the first break):
 *   VERIFIED — every complete line verified; head = last hash.
 *   BROKEN   — first break at seq/line/byte offset, kernel's own reason string,
 *              expected-vs-recorded hashes, and kept/dropped exactly as
 *              EventLog::open's `log.repaired` reports them.
 *   REJECT   — the input itself could not be read (io/parse, not chain).
 *
 * Zero dependencies. Runs in the browser (global QroomChain; needs a secure
 * context for Web Crypto) and in Node >= 19 (module.exports; Web Crypto is a
 * global there, with a node:crypto fallback). KAT-locked against the real
 * kernel — see tools/l2-goldens/ (fixtures, kat.mjs, node 22 + 24, and the
 * cargo test crates/qroom-core/tests/l2_golden_agreement.rs).
 *
 * Honest limits: pin state is NOT in the room log (the observation tape is,
 * per QB9/P1 §6); a clean line-boundary shortening is indistinguishable from
 * a room that ended there without an external head anchor; this walker proves
 * chain integrity, not length.
 */
(function (root, factory) {
  var mod = factory();
  if (typeof module !== "undefined" && module.exports) { module.exports = mod; }
  else { root.QroomChain = mod; }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  var VERSION = "qroom-chain.js/v1";
  var TAG = "qroom-event-v1";
  var GENESIS = new Uint8Array(32); // hash_0 = 32 zero bytes
  var GENESIS_HEX = "0000000000000000000000000000000000000000000000000000000000000000";
  var MAX_DEPTH = 64; // json.rs MAX_DEPTH

  /* ---------------------------------------------------------------- sha256 */

  var nodeCreateHash = null; // resolved lazily, only where subtle is absent
  async function sha256(bytes) {
    var c = typeof globalThis !== "undefined" ? globalThis.crypto : null;
    if (c && c.subtle) {
      var buf = await c.subtle.digest("SHA-256", bytes);
      return new Uint8Array(buf);
    }
    if (nodeCreateHash) return new Uint8Array(nodeCreateHash("sha256").update(bytes).digest());
    try {
      var m = await import("node:crypto");
      nodeCreateHash = m.createHash;
      return new Uint8Array(nodeCreateHash("sha256").update(bytes).digest());
    } catch (e) {
      throw new Error("no-sha256-backend");
    }
  }

  /* sha256_parts(&[prev, TAG, body]): one 0x00 after EVERY part. */
  async function hashLine(prev, bodyBytes) {
    var tagBytes = new TextEncoder().encode(TAG);
    var buf = new Uint8Array(32 + 1 + tagBytes.length + 1 + bodyBytes.length + 1);
    var o = 0;
    buf.set(prev, o); o += 32; buf[o++] = 0;
    buf.set(tagBytes, o); o += tagBytes.length; buf[o++] = 0;
    buf.set(bodyBytes, o); o += bodyBytes.length; buf[o] = 0;
    return sha256(buf);
  }

  function hexBytes(b) {
    var s = "";
    for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? "0" : "") + b[i].toString(16);
    return s;
  }

  function bytesEqual(a, b) {
    if (a.length !== b.length) return false;
    for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
  }

  /* ------------------------------------------------------------ value tree */
  /* {k:"Z"} null · {k:"B",b} · {k:"N",v} f64 · {k:"S",s} · {k:"A",a} · {k:"O",m:[[k,v]]} */

  /* --------------------------------------------- strict JSON parser (bytes) */
  /* Mirrors json.rs P: byte-offset errors, insertion-order objects, duplicate
     keys refused, raw control chars in strings refused, depth = container
     nesting (<= 64), strict number grammar, finite numbers only, canonical
     error strings for decode_line-parity of REJECT/BROKEN reasons. */

  function jsonErrDisplay(e) {
    switch (e.kind) {
      case "Unexpected": return "json: expected " + e.what + " at byte " + e.pos;
      case "Trailing": return "json: trailing content at byte " + e.pos;
      case "Depth": return "json: nesting deeper than " + MAX_DEPTH + " at byte " + e.pos;
      case "Escape": return "json: bad escape sequence at byte " + e.pos;
      case "Number": return "json: bad number at byte " + e.pos;
      case "DuplicateKey": return "json: duplicate key \"" + rustDebugStr(e.key) + "\" at byte " + e.pos;
      default: return "json: " + e.kind;
    }
  }

  /* Approximate of Rust {:?} on a &str: escape quotes/backslash and the
     classic controls; other <0x20 print as \u{X} (no leading zeros). */
  function rustDebugStr(s) {
    var out = "";
    var cps = Array.from(s);
    for (var i = 0; i < cps.length; i++) {
      var ch = cps[i], c = ch.codePointAt(0);
      if (ch === '"') out += "\\\"";
      else if (ch === "\\") out += "\\\\";
      else if (ch === "\n") out += "\\n";
      else if (ch === "\r") out += "\\r";
      else if (ch === "\t") out += "\\t";
      else if (c < 0x20) out += "\\u{" + c.toString(16) + "}";
      else out += ch;
    }
    return out;
  }

  function parseJsonBytes(bytes) {
    var p = { b: bytes, i: 0, depth: 0 };
    var v = pValue(p);
    pWs(p);
    if (p.i !== p.b.length) throw { kind: "Trailing", pos: p.i };
    return v;
  }

  function pWs(p) {
    while (p.i < p.b.length) {
      var c = p.b[p.i];
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) p.i += 1;
      else break;
    }
  }

  function peek(p) { return p.i < p.b.length ? p.b[p.i] : null; }
  function unexpected(p, what) { return { kind: "Unexpected", pos: p.i, what: what }; }

  function pValue(p) {
    pWs(p);
    var c = peek(p);
    if (c === null) throw unexpected(p, "a value, not the end of input");
    if (c === 0x7b) return pObject(p);   // {
    if (c === 0x5b) return pArray(p);    // [
    if (c === 0x22) return { k: "S", s: pString(p) };   // "
    if (c === 0x74) return pLit(p, "true", { k: "B", b: true });
    if (c === 0x66) return pLit(p, "false", { k: "B", b: false });
    if (c === 0x6e) return pLit(p, "null", { k: "Z" });
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) return pNumber(p);
    throw unexpected(p, "a value");
  }

  function pLit(p, word, v) {
    for (var k = 0; k < word.length; k++) {
      var at = p.i + k;
      var got = at < p.b.length ? p.b[at] : null;
      if (got !== word.charCodeAt(k)) {
        throw { kind: "Unexpected", pos: Math.min(at, p.b.length), what: "a valid literal" };
      }
    }
    p.i += word.length;
    return v;
  }

  function isDigit(c) { return c >= 0x30 && c <= 0x39; }

  function pNumber(p) {
    var start = p.i;
    if (peek(p) === 0x2d) p.i += 1; // -
    var c = peek(p);
    if (c === 0x30) p.i += 1; // 0 — no leading-zero runs
    else if (c !== null && c >= 0x31 && c <= 0x39) { while (isDigit(peek(p))) p.i += 1; }
    else throw { kind: "Number", pos: p.i };
    if (peek(p) === 0x2e) { // .
      p.i += 1;
      if (!isDigit(peek(p))) throw { kind: "Number", pos: p.i };
      while (isDigit(peek(p))) p.i += 1;
    }
    c = peek(p);
    if (c === 0x65 || c === 0x45) { // e E
      p.i += 1;
      c = peek(p);
      if (c === 0x2b || c === 0x2d) p.i += 1;
      if (!isDigit(peek(p))) throw { kind: "Number", pos: p.i };
      while (isDigit(peek(p))) p.i += 1;
    }
    var text = new TextDecoder().decode(p.b.subarray(start, p.i));
    var x = Number(text);
    if (!isFinite(x)) throw { kind: "Number", pos: start };
    return { k: "N", v: x };
  }

  function pHex4(p) {
    var v = 0;
    for (var k = 0; k < 4; k++) {
      var c = peek(p);
      var d;
      if (c !== null && c >= 0x30 && c <= 0x39) d = c - 0x30;
      else if (c !== null && c >= 0x61 && c <= 0x66) d = c - 0x61 + 10;
      else if (c !== null && c >= 0x41 && c <= 0x46) d = c - 0x41 + 10;
      else throw { kind: "Escape", pos: p.i };
      v = v * 16 + d;
      p.i += 1;
    }
    return v;
  }

  function pString(p) {
    p.i += 1; // opening quote
    var out = "";
    var runStart = p.i;
    while (true) {
      var c = peek(p);
      if (c === null) throw unexpected(p, "a closing quote, not the end of input");
      if (c === 0x22) { // "
        out += pRun(p, runStart);
        p.i += 1;
        return out;
      }
      if (c === 0x5c) { // \
        out += pRun(p, runStart);
        var escAt = p.i;
        p.i += 1;
        var e = peek(p);
        if (e === null) throw unexpected(p, "an escape character");
        p.i += 1;
        if (e === 0x22) out += '"';
        else if (e === 0x5c) out += "\\";
        else if (e === 0x2f) out += "/";
        else if (e === 0x62) out += "\b";
        else if (e === 0x66) out += "\f";
        else if (e === 0x6e) out += "\n";
        else if (e === 0x72) out += "\r";
        else if (e === 0x74) out += "\t";
        else if (e === 0x75) { // u
          var hi = pHex4(p);
          if (hi >= 0xd800 && hi <= 0xdbff) {
            if (p.b[p.i] === 0x5c && p.b[p.i + 1] === 0x75) {
              p.i += 2;
              var lo = pHex4(p);
              if (!(lo >= 0xdc00 && lo <= 0xdfff)) throw { kind: "Escape", pos: escAt };
              out += String.fromCodePoint(0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00));
            } else {
              throw { kind: "Escape", pos: escAt };
            }
          } else if (hi >= 0xdc00 && hi <= 0xdfff) {
            throw { kind: "Escape", pos: escAt };
          } else {
            out += String.fromCharCode(hi);
          }
        } else {
          throw { kind: "Escape", pos: escAt };
        }
        runStart = p.i;
        continue;
      }
      if (c <= 0x1f) throw unexpected(p, "no raw control character in a string");
      p.i += 1;
    }
  }

  /* The raw byte run [runStart, p.i) appended as-is (valid UTF-8 follows from
     the caller's whole-line utf-8 decode, exactly as json.rs push_run assumes). */
  function pRun(p, runStart) {
    if (p.i > runStart) return new TextDecoder("utf-8", { fatal: true }).decode(p.b.subarray(runStart, p.i));
    return "";
  }

  function pObject(p) {
    p.depth += 1;
    if (p.depth > MAX_DEPTH) { p.depth -= 1; throw { kind: "Depth", pos: p.i }; }
    try { return pObjectBody(p); }
    finally { p.depth -= 1; }
  }

  function pObjectBody(p) {
    p.i += 1; // {
    var m = [];
    pWs(p);
    if (peek(p) === 0x7d) { p.i += 1; return { k: "O", m: m }; } // }
    while (true) {
      pWs(p);
      var keyAt = p.i;
      if (peek(p) !== 0x22) throw unexpected(p, "an object key");
      var key = pString(p);
      for (var q = 0; q < m.length; q++) if (m[q][0] === key) throw { kind: "DuplicateKey", pos: keyAt, key: key };
      pWs(p);
      if (peek(p) !== 0x3a) throw unexpected(p, "':' after an object key"); // :
      p.i += 1;
      m.push([key, pValue(p)]);
      pWs(p);
      var nc = peek(p);
      if (nc === 0x2c) { p.i += 1; continue; } // ,
      if (nc === 0x7d) { p.i += 1; return { k: "O", m: m }; }
      throw unexpected(p, "',' or '}'");
    }
  }

  function pArray(p) {
    p.depth += 1;
    if (p.depth > MAX_DEPTH) { p.depth -= 1; throw { kind: "Depth", pos: p.i }; }
    try { return pArrayBody(p); }
    finally { p.depth -= 1; }
  }

  function pArrayBody(p) {
    p.i += 1; // [
    var a = [];
    pWs(p);
    if (peek(p) === 0x5d) { p.i += 1; return { k: "A", a: a }; } // ]
    while (true) {
      a.push(pValue(p));
      pWs(p);
      var nc = peek(p);
      if (nc === 0x2c) { p.i += 1; continue; }
      if (nc === 0x5d) { p.i += 1; return { k: "A", a: a }; }
      throw unexpected(p, "',' or ']'");
    }
  }

  /* ------------------------------------------------- canonical writer (Rust) */
  /* json.rs Json::write with indent=None: keys in insertion order, no
     whitespace except inside strings, the one canonical spelling. */

  /* Rust f64 Display: shortest round-trip digits rendered POSITIONAL — Rust
     never prints an exponent. Digits come from ECMAScript Number::toString
     (same shortest-round-trip selection). See tools/l2-goldens float-parity
     KAT for the cross-checked vector table. */
  function rustFloat(n) {
    if (!isFinite(n)) return "null";
    if (Number.isInteger(n) && Math.abs(n) <= 9007199254740992) {
      if (n === 0) return "0"; // covers -0: write_num maps i==0 to "0"
      return n.toFixed(0);
    }
    var neg = n < 0;
    var s = String(Math.abs(n));
    var digits, decpt; // value == 0.digits × 10^decpt
    var em = /^(\d+)(?:\.(\d+))?e([+-]\d+)$/.exec(s);
    if (em) {
      var intP = em[1], fracP = em[2] || "", ex = parseInt(em[3], 10);
      digits = intP + fracP;
      decpt = intP.length + ex;
    } else {
      var dot = s.indexOf(".");
      if (dot < 0) { digits = s; decpt = s.length; }
      else { digits = s.slice(0, dot) + s.slice(dot + 1); decpt = dot; }
    }
    var stripped = 0;
    while (digits.length > 1 && digits.charCodeAt(0) === 0x30) { digits = digits.slice(1); stripped += 1; }
    if (digits === "0") { digits = "0"; decpt = 1; stripped = 0; } // 0 handled above; belt
    decpt -= stripped;
    var out;
    if (decpt <= 0) {
      out = "0." + zeros(-decpt) + digits;
    } else if (decpt >= digits.length) {
      out = digits + zeros(decpt - digits.length);
    } else {
      out = digits.slice(0, decpt) + "." + digits.slice(decpt);
    }
    return neg ? "-" + out : out;
  }

  function zeros(n) { var s = ""; while (n-- > 0) s += "0"; return s; }

  /* json.rs escape(): named escapes + \u00xx (lowercase hex) for <0x20;
     everything else — including non-ASCII — passes through as UTF-8. */
  function escStr(s, out) {
    out.push('"');
    var cps = Array.from(s);
    for (var i = 0; i < cps.length; i++) {
      var ch = cps[i], c = ch.codePointAt(0);
      if (ch === '"') out.push('\\"');
      else if (ch === "\\") out.push("\\\\");
      else if (c === 0x0a) out.push("\\n");
      else if (c === 0x0d) out.push("\\r");
      else if (c === 0x09) out.push("\\t");
      else if (c === 0x08) out.push("\\b");
      else if (c === 0x0c) out.push("\\f");
      else if (c < 0x20) out.push("\\u" + ("000" + c.toString(16)).slice(-4));
      else out.push(ch);
    }
    out.push('"');
  }

  function writeVal(v, out) {
    switch (v.k) {
      case "Z": out.push("null"); break;
      case "B": out.push(v.b ? "true" : "false"); break;
      case "N": out.push(rustFloat(v.v)); break;
      case "S": escStr(v.s, out); break;
      case "A":
        out.push("[");
        for (var i = 0; i < v.a.length; i++) { if (i) out.push(","); writeVal(v.a[i], out); }
        out.push("]");
        break;
      case "O":
        out.push("{");
        for (var j = 0; j < v.m.length; j++) {
          if (j) out.push(",");
          escStr(v.m[j][0], out);
          out.push(":");
          writeVal(v.m[j][1], out);
        }
        out.push("}");
        break;
      default: out.push("null");
    }
  }

  function canonical(v) { var out = []; writeVal(v, out); return out.join(""); }

  /* ------------------------------------------------------------- accessors */
  function objGet(v, key) {
    if (v && v.k === "O") for (var i = 0; i < v.m.length; i++) if (v.m[i][0] === key) return v.m[i][1];
    return null;
  }
  function asStr(v) { return v && v.k === "S" ? v.s : null; }
  /* as_i64 + as_u32 of json.rs: integral, |n| <= 2^53, then 0..=u32::MAX. */
  function asUint(v) {
    if (v && v.k === "N" && Number.isInteger(v.v) && Math.abs(v.v) <= 9007199254740992
        && v.v >= 0 && v.v <= 4294967295) return v.v;
    return null;
  }

  /* Body order fixed by Event::body(): seq, ms, t, kind, actor, data. */
  function bodyValue(ev) {
    return { k: "O", m: [
      ["seq", { k: "N", v: ev.seq }],
      ["ms", { k: "N", v: ev.ms }],
      ["t", { k: "S", s: ev.t }],
      ["kind", { k: "S", s: ev.kind }],
      ["actor", { k: "S", s: ev.actor }],
      ["data", ev.data]
    ] };
  }

  /* Event::from_body: types are checked in field order; missing/mistyped
     yields the bare field name as the error string. */
  function fromBody(v) {
    if (v.k !== "O") return { err: "json: expected a value" };
    var seq = asUint(objGet(v, "seq")); if (seq === null) return { err: "seq" };
    var ms = asUint(objGet(v, "ms")); if (ms === null) return { err: "ms" };
    var t = asStr(objGet(v, "t")); if (t === null) return { err: "t" };
    var kind = asStr(objGet(v, "kind")); if (kind === null) return { err: "kind" };
    var actor = asStr(objGet(v, "actor")); if (actor === null) return { err: "actor" };
    var data = objGet(v, "data"); if (data === null) return { err: "data" };
    return { ev: { seq: seq, ms: ms, t: t, kind: kind, actor: actor, data: data } };
  }

  /* ------------------------------------------------------------ line decode */
  /* decode_line, with the kernel's exact check order: split on the LAST
     space; hash utf-8/hex/length; chain hash; body utf-8; body schema;
     body seq vs position; canonical round-trip. Returns {ev, hash} or
     {err, expected, recorded} where the hash parts are known. */
  async function decodeLine(lineBytes, prev, expectSeq) {
    var sp = -1;
    for (var i = lineBytes.length - 1; i >= 0; i--) if (lineBytes[i] === 0x20) { sp = i; break; }
    if (sp < 0) return { err: "line has no hash" };
    var body = lineBytes.subarray(0, sp);
    var hashHex = lineBytes.subarray(sp + 1);
    var hashText;
    try { hashText = new TextDecoder("utf-8", { fatal: true }).decode(hashHex); }
    catch (e) { return { err: "hash is not hex" }; }
    if (!/^(?:[0-9a-fA-F]{2})+$/.test(hashText)) return { err: "hash is not hex" };
    var stored = new Uint8Array(hashText.length / 2);
    for (var h = 0; h < stored.length; h++) stored[h] = parseInt(hashText.substr(h * 2, 2), 16);
    if (stored.length !== 32) return { err: "hash has the wrong length" };
    var computed = await hashLine(prev, body);
    var recordedHex = hashText.toLowerCase();
    var computedHex = hexBytes(computed);
    if (computedHex !== recordedHex) {
      return { err: "hash mismatch: the line or an earlier one was changed",
               expected: computedHex, recorded: recordedHex };
    }
    var bodyText;
    try { bodyText = new TextDecoder("utf-8", { fatal: true }).decode(body); }
    catch (e) { return { err: "body is not utf-8" }; }
    var v;
    try { v = parseJsonBytes(body); }
    catch (e) { return { err: jsonErrDisplay(e) }; }
    var fb = fromBody(v);
    if (fb.err) return { err: fb.err };
    var ev = fb.ev;
    if (ev.seq !== expectSeq) {
      return { err: "seq " + ev.seq + " out of order, expected " + expectSeq,
               expected: computedHex, recorded: recordedHex, bodySeq: ev.seq };
    }
    var canonBytes = new TextEncoder().encode(canonical(bodyValue(ev)));
    if (canonBytes.length !== body.length || !bytesEqual(canonBytes, body)) {
      return { err: "body is not canonical (it did not round-trip)",
               expected: computedHex, recorded: recordedHex, bodySeq: ev.seq };
    }
    return { ev: ev, hash: computed, hashHex: computedHex };
  }

  /* --------------------------------------------------------------- walking */
  function splitLines(bytes) {
    /* complete (\n-terminated) lines first; the unterminated tail, if any,
       stays as {partial:true} — mirroring EventLog::open, which only feeds
       \n-terminated slices to decode_line. */
    var out = [], start = 0;
    for (var i = 0; i < bytes.length; i++) {
      if (bytes[i] === 0x0a) { out.push({ start: start, end: i, partial: false }); start = i + 1; }
    }
    if (start < bytes.length) out.push({ start: start, end: bytes.length, partial: true });
    return out;
  }

  function toBytes(input) {
    if (input === null || input === undefined) return null;
    if (input instanceof Uint8Array) return input;
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    if (Array.isArray(input)) return Uint8Array.from(input);
    if (typeof input === "string") return new TextEncoder().encode(input);
    return null;
  }

  /* Walk a whole events.log: bytes preferred (utf-8 string accepted for
     well-formed logs). Cut-and-report on the first break, exactly like
     EventLog::open; kept/dropped/reason match log.repaired. */
  async function walkFile(input) {
    var bytes = toBytes(input);
    if (bytes === null) return { schema: SCHEMA, verdict: "REJECT", reason: "io: no log bytes", records: 0 };
    var lines = splitLines(bytes);
    var prev = GENESIS, prevHex = GENESIS_HEX;
    var events = [], reason = null, breakInfo = null, cutIndex = -1;
    for (var li = 0; li < lines.length; li++) {
      var ln = lines[li];
      if (ln.partial) { reason = "partial trailing line"; cutIndex = li; break; }
      var res = await decodeLine(bytes.subarray(ln.start, ln.end), prev, events.length + 1);
      if (res.err) {
        reason = res.err;
        breakInfo = {
          seq: events.length + 1, line: li + 1, byteOffset: ln.start,
          reason: res.err,
          recorded: res.recorded || null, expected: res.expected || null,
          bodySeq: typeof res.bodySeq === "number" ? res.bodySeq : null
        };
        cutIndex = li;
        break;
      }
      prev = res.hash; prevHex = res.hashHex;
      events.push({ seq: res.ev.seq, ms: res.ev.ms, t: res.ev.t, kind: res.ev.kind,
                    actor: res.ev.actor, data: res.ev.data, hash: res.hashHex,
                    byteOffset: ln.start });
    }
    var head = new Uint8Array(prev);
    var out = { schema: SCHEMA, mode: "file", records: events.length, events: events,
                head: head, headHex: prevHex };
    if (reason === null) { out.verdict = "VERIFIED"; return out; }
    var rest = bytes.subarray(lines[cutIndex].start);
    var dropped = 0;
    for (var r = 0; r < rest.length; r++) if (rest[r] === 0x0a) dropped += 1;
    if (rest.length > 0 && rest[rest.length - 1] !== 0x0a) dropped += 1;
    out.verdict = "BROKEN";
    out.kept = events.length;
    out.dropped = dropped;
    out.repairReason = reason;
    out.firstBreak = breakInfo || {
      seq: events.length + 1, line: cutIndex + 1, byteOffset: lines[cutIndex].start,
      reason: "partial trailing line", recorded: null, expected: null, bodySeq: null
    };
    return out;
  }

  /* Walk wire events (log.read / GET /logs / WS frames): objects with the
     body fields plus "hash". Same chain, same canonical body, same checks —
     minus the file-line split. Accepts an array of objects, an array of JSON
     texts, a JSONL string, or a receipt document ({ok, result:{events}}). */
  /* opts (optional): { head: hexOfPrev, fromSeq: n } — walk a WINDOW of the
     chain (live WS frames, log.read since>0) anchored at an externally known
     head; without an anchor the walk starts at genesis and expects seq 1. */
  async function walkWire(input, opts) {
    var items;
    try { items = normalizeWire(input); }
    catch (e) { return { schema: SCHEMA, verdict: "REJECT", mode: "wire", reason: "parse: " + e.message, records: 0 }; }
    var prev = GENESIS, prevHex = GENESIS_HEX, baseSeq = 1;
    if (opts && typeof opts.head === "string" && /^[0-9a-fA-F]{64}$/.test(opts.head) &&
        opts.fromSeq >= 1) {
      prev = new Uint8Array(32);
      for (var wI = 0; wI < 32; wI++) prev[wI] = parseInt(opts.head.substr(wI * 2, 2), 16);
      prevHex = opts.head.toLowerCase();
      baseSeq = Math.floor(opts.fromSeq);
    }
    var events = [], reason = null, breakInfo = null, tailCount = 0;
    for (var li = 0; li < items.length; li++) {
      var it = items[li];
      var expectSeq = baseSeq + events.length;
      if (it && typeof it === "object" && typeof it.seq === "number" && it.seq < expectSeq) continue; // window start
      var one = await decodeWireEvent(it, prev, expectSeq);
      if (one.err) {
        reason = one.err;
        breakInfo = { seq: expectSeq, line: li + 1, byteOffset: null, reason: one.err,
                      recorded: one.recorded || null, expected: one.expected || null,
                      bodySeq: typeof one.bodySeq === "number" ? one.bodySeq : null };
        tailCount = items.length - li; // the untrusted remainder, kernel-style "dropped"
        break;
      }
      prev = one.hash; prevHex = one.hashHex;
      events.push({ seq: one.ev.seq, ms: one.ev.ms, t: one.ev.t, kind: one.ev.kind,
                    actor: one.ev.actor, data: one.ev.data, hash: one.hashHex, byteOffset: null });
    }
    var out = { schema: SCHEMA, mode: "wire", records: events.length, events: events,
                head: new Uint8Array(prev), headHex: prevHex };
    if (reason === null) { out.verdict = "VERIFIED"; return out; }
    out.verdict = "BROKEN";
    out.kept = events.length;
    out.dropped = tailCount;
    out.repairReason = reason;
    out.firstBreak = breakInfo;
    return out;
  }

  function normalizeWire(input) {
    var arr = [];
    if (input === null || input === undefined) throw new Error("no wire events");
    var raw = input;
    if (typeof raw === "string") {
      var s = raw.trim();
      var doc = null;
      if (s.charAt(0) === "[" || s.charAt(0) === "{") {
        doc = JSON.parse(s);
      } else {
        var parts = s.split("\n");
        for (var i = 0; i < parts.length; i++) if (parts[i].trim() !== "") arr.push(JSON.parse(parts[i]));
        return arr;
      }
      raw = doc;
    }
    if (Array.isArray(raw)) return raw.slice();
    if (raw && typeof raw === "object") {
      if (Array.isArray(raw.events)) return raw.events.slice();
      if (raw.result && Array.isArray(raw.result.events)) return raw.result.events.slice();
      if (Array.isArray(raw.logs)) return raw.logs.slice();
    }
    throw new Error("wire input is not an event array or {events:[...]}");
  }

  function nativeToValue(x) {
    /* JS natives (from JSON.parse or hand-built) to the tagged tree. */
    if (x === null) return { k: "Z" };
    if (Array.isArray(x)) return { k: "A", a: x.map(nativeToValue) };
    var t = typeof x;
    if (t === "boolean") return { k: "B", b: x };
    if (t === "number") return { k: "N", v: x };
    if (t === "string") return { k: "S", s: x };
    if (t === "object") {
      var m = [];
      var keys = Object.keys(x);
      for (var i = 0; i < keys.length; i++) m.push([keys[i], nativeToValue(x[keys[i]])]);
      return { k: "O", m: m };
    }
    throw new Error("not JSON: " + t);
  }

  async function decodeWireEvent(item, prev, expectSeq) {
    if (typeof item === "string") {
      try { item = JSON.parse(item); }
      catch (e) { return { err: "parse: " + e.message }; }
    }
    if (item === null || typeof item !== "object" || Array.isArray(item)) return { err: "not an object" };
    var v = nativeToValue(item);
    var hashText = asStr(objGet(v, "hash"));
    if (hashText === null) return { err: "wire event has no hash" };
    if (!/^(?:[0-9a-fA-F]{2}){32}$/.test(hashText)) return { err: "hash is not hex" };
    var fb = fromBody(v);
    if (fb.err) return { err: fb.err };
    var ev = fb.ev;
    var canonBytes = new TextEncoder().encode(canonical(bodyValue(ev)));
    var computed = await hashLine(prev, canonBytes);
    var computedHex = hexBytes(computed), recordedHex = hashText.toLowerCase();
    if (computedHex !== recordedHex) {
      return { err: "hash mismatch: the line or an earlier one was changed",
               expected: computedHex, recorded: recordedHex };
    }
    if (ev.seq !== expectSeq) {
      return { err: "seq " + ev.seq + " out of order, expected " + expectSeq,
               expected: computedHex, recorded: recordedHex, bodySeq: ev.seq };
    }
    return { ev: ev, hash: computed, hashHex: computedHex };
  }

  /* -------------------------------------------------- stable verdict text */
  function formatVerdict(res) {
    if (res.verdict === "REJECT") return "REJECT " + res.reason;
    if (res.verdict === "VERIFIED")
      return "VERIFIED mode=" + res.mode + " records=" + res.records + " head=" + res.headHex;
    var b = res.firstBreak;
    var s = "BROKEN mode=" + res.mode + " seq=" + b.seq + " line=" + b.line +
            " byte=" + (b.byteOffset === null ? "-" : b.byteOffset) +
            " kept=" + res.kept + " dropped=" + res.dropped +
            " reason=" + b.reason;
    if (b.recorded !== null) s += " recorded=" + b.recorded;
    if (b.expected !== null) s += " expected=" + b.expected;
    if (b.bodySeq !== null) s += " body_seq=" + b.bodySeq;
    return s;
  }

  var SCHEMA = "qroom-chain-verify/v1";

  return {
    VERSION: VERSION, SCHEMA: SCHEMA, TAG: TAG,
    GENESIS: GENESIS, GENESIS_HEX: GENESIS_HEX,
    sha256: sha256, hashLine: hashLine, hexBytes: hexBytes,
    parseJsonBytes: parseJsonBytes, jsonErrDisplay: jsonErrDisplay,
    canonical: canonical, rustFloat: rustFloat,
    walkFile: walkFile, walkWire: walkWire, formatVerdict: formatVerdict
  };
});
