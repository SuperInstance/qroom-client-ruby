#!/usr/bin/env node
/* The JS side of the cross-language KAT dump.
 *
 *   node test/kat/dump.mjs [FIXTURE_DIR]
 *
 * Prints the same canonical JSON as test/kat/dump.rb, so the two can be
 * diffed byte for byte. The walker is the VENDORED copy of
 * web/qroom-chain.js (byte-identical to qroom main bfd56f3).
 */
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const HERE = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const Q = require(join(HERE, "..", "vendor", "qroom-chain.js"));
const root = process.argv[2] || join(HERE, "..", "fixtures", "l2-golden");

function walk(res) {
  const broken = res.verdict === "BROKEN";
  return {
    verdict: res.verdict,
    mode: res.mode,
    records: res.records,
    kept: broken ? (res.kept ?? null) : null,
    dropped: broken ? (res.dropped ?? null) : null,
    reason: res.repairReason ?? null,
    headHex: res.headHex,
    firstBreak: res.firstBreak ? {
      seq: res.firstBreak.seq,
      line: res.firstBreak.line,
      byteOffset: res.firstBreak.byteOffset,
      reason: res.firstBreak.reason,
      recorded: res.firstBreak.recorded ?? null,
      expected: res.firstBreak.expected ?? null,
      bodySeq: res.firstBreak.bodySeq ?? null
    } : null,
    verdictText: Q.formatVerdict(res)
  };
}

const fixtures = [];
for (const name of readdirSync(root).sort()) {
  const dir = join(root, name);
  if (!existsSync(join(dir, "manifest.json"))) continue;
  const man = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
  const entry = { name, file: null, wire: null, anchored: null };

  const log = join(dir, "events.log");
  let fileRes = null;
  if (existsSync(log)) {
    fileRes = await Q.walkFile(new Uint8Array(readFileSync(log)));
    entry.file = walk(fileRes);
  }

  if (man.wire && existsSync(join(dir, man.wire.file))) {
    const payload = readFileSync(join(dir, man.wire.file), "utf8");
    entry.wire = walk(await Q.walkWire(payload));
    if (fileRes && fileRes.events && fileRes.events.length > 1) {
      const anchored = await Q.walkWire(payload, { head: fileRes.events[0].hash, fromSeq: 2 });
      entry.anchored = walk(anchored);
    }
  }
  fixtures.push(entry);
}

/* the shared float-parity table */
const floats = JSON.parse(readFileSync(join(root, "float-parity.json"), "utf8"))
  .map((row) => ({ expected: row.s, value: Q.rustFloat(row.v) }));

/* the re-hashed adversarial edges */
const enc = new TextEncoder();
const TAGB = enc.encode("qroom-event-v1");
const { createHash } = await import("node:crypto");
function hl(prev, body) {
  const b = new Uint8Array(32 + 1 + TAGB.length + 1 + body.length + 1);
  b.set(prev, 0); b[32] = 0; b.set(TAGB, 33); b[33 + TAGB.length] = 0;
  b.set(body, 34 + TAGB.length); b[b.length - 1] = 0;
  return new Uint8Array(createHash("sha256").update(b).digest());
}
const hx = (b) => Buffer.from(b).toString("hex");
const OK_BODY = '{"seq":1,"ms":5,"t":"2027-01-01T00:00:00.005Z","kind":"note","actor":"system","data":{}}';
function hashed(body) {
  return body + " " + hx(hl(new Uint8Array(32), enc.encode(body))) + "\n";
}
const edges = [
  ["no-hash", enc.encode(OK_BODY + "\n")],
  ["odd-hex", enc.encode(OK_BODY + " abc\n")],
  ["non-hex", enc.encode(OK_BODY + " " + "zz".repeat(32) + "\n")],
  ["short-hex", enc.encode(OK_BODY + " " + "ab".repeat(31) + "\n")],
  ["dup-key", enc.encode(hashed('{"seq":1,"seq":1,"ms":5,"t":"x","kind":"k","actor":"a","data":{}}'))],
  ["raw-cr-in-string", enc.encode(hashed('{"seq":1,"ms":5,"t":"x","kind":"a\rb","actor":"a","data":{}}'))],
  ["bad-number-01", enc.encode(hashed('{"seq":01,"ms":5,"t":"x","kind":"k","actor":"a","data":{}}'))],
  ["missing-data", enc.encode(hashed('{"seq":1,"ms":5,"t":"x","kind":"k","actor":"a"}'))],
  ["seq-is-string", enc.encode(hashed('{"seq":"1","ms":5,"t":"x","kind":"k","actor":"a","data":{}}'))],
  ["depth-65", enc.encode(hashed('{"seq":1,"ms":5,"t":"x","kind":"k","actor":"a","data":' + "[".repeat(65) + "]".repeat(65) + "}"))],
  ["trailing-bytes", enc.encode(hashed(OK_BODY + "x"))],
  ["seq-lie", enc.encode(hashed('{"seq":2,"ms":5,"t":"2027-01-01T00:00:00.005Z","kind":"note","actor":"system","data":{}}'))],
  ["noncanonical-space", enc.encode(hashed('{"seq": 1,"ms":5,"t":"2027-01-01T00:00:00.005Z","kind":"note","actor":"system","data":{}}'))],
  ["noncanonical-1.50", enc.encode(hashed('{"seq":1,"ms":5,"t":"2027-01-01T00:00:00.005Z","kind":"note","actor":"system","data":{"n":1.50}}'))]
];
const edgeRows = [];
for (const [name, bytes] of edges) {
  const res = await Q.walkFile(bytes);
  edgeRows.push({
    name,
    verdict: res.verdict,
    kept: res.kept ?? null,
    reason: res.repairReason ?? null,
    verdictText: Q.formatVerdict(res)
  });
}

function deepSort(value) {
  if (Array.isArray(value)) return value.map(deepSort);
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) out[key] = deepSort(value[key]);
    return out;
  }
  return value;
}
process.stdout.write(JSON.stringify(deepSort({ fixtures, floats, edges: edgeRows }), null, 2) + "\n");