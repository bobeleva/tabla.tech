// A second reader of the files tabla exports, which shares no code with tools/*.py:
// the same file must give the same verdict in both. Needs Node 20 or later and no packages.
//
//   node verify/verify.mjs FILE              check an exported file
//   node verify/verify.mjs --vectors FILE    check the test vectors of the format
//
// It reads the shapes from schema/*.json, as the document tells every reader to. The format is
// docs/event-format.md. What it leaves to the other reader: whether an authority signed the RFC 3161 token,
// whether the log that holds a point is the one it says it is, and which Bitcoin block has which merkle root
// (here each is only read, to see that it is of this point); and comparing a file with an earlier one.

import { createHash, createPublicKey, verify as check } from "node:crypto";
import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { fileURLToPath } from "node:url";

class Refused extends Error {}
const refuse = (why) => { throw new Refused(why); };

// Bytes.

const { later } = JSON.parse(readFileSync(new URL("../schema/unicode.json", import.meta.url), "utf8"));
const UNKNOWN = new RegExp(`[\\p{Cn}${later.split(" ").map((r) => r.split("-").map((c) => `\\u{${c}}`).join("-")).join("")}]`, "u");

function text(s) {
  if (!s.isWellFormed()) refuse("half of a surrogate pair");
  if (UNKNOWN.test(s)) refuse("a character Unicode 15.1 does not assign");
  if (s.normalize("NFC") !== s) refuse("not in NFC");
  return JSON.stringify(s);
}

export function write(v, depth = 0) {
  if (depth > 64) refuse("nested deeper than 64");
  if (typeof v === "string") return text(v);
  if (typeof v === "boolean") return String(v);
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v) || Object.is(v, -0)) refuse("not an integer within 2^53-1");
    return String(v);
  }
  if (Array.isArray(v)) return `[${v.map((x) => write(x, depth + 1)).join(",")}]`;
  if (v === null || typeof v !== "object") refuse("null, or not a JSON value");
  return `{${Object.keys(v).sort().map((k) => `${text(k)}:${write(v[k], depth + 1)}`).join(",")}}`;
}

export function read(bytes) {
  let value;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
  } catch { refuse("not JSON in UTF-8"); }
  if (!Buffer.from(write(value)).equals(Buffer.from(bytes))) refuse("not canonical");
  return value;
}

// Hashes.

const sha = (...parts) => { const d = createHash("sha256"); parts.forEach((p) => d.update(p)); return d.digest(); };
const labelled = (label, ...parts) => sha(`tabla/v1/${label}\0`, ...parts);
const named = (digest) => `sha256:${digest.toString("hex")}`;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const HEX16 = /^[0-9a-f]{32}$/;
const raw = (s) => (typeof s === "string" && DIGEST.test(s) ? Buffer.from(s.slice(7), "hex") : refuse(`not a digest: ${s}`));
const base = (s) => {
  if (typeof s !== "string") refuse("not base64url");
  const b = Buffer.from(s, "base64url");
  return b.toString("base64url") === s ? b : refuse("not base64url");
};
const same = (a, b) => write(a) === write(b);
const eventId = (header) => named(labelled("event", write(header)));
const commitment = (salt, body) => (salt.length === 32 ? named(labelled("body", salt, write(body))) : refuse("a salt is 32 bytes"));
const journalId = (c, branch, stream) => labelled("journal", write({ case: c, branch, stream }));
const size64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const headLeaf = (salt, journal, root, size) => labelled("head", salt, journal, root, size64(size));

// Trees (RFC 9162, 2.1), by the definition: split at the largest power of two below n.

const leaf = (data) => sha(Buffer.of(0), data);
const node = (l, r) => sha(Buffer.of(1), l, r);
function rootOf(leaves, from = 0, to = leaves.length) {
  const n = to - from;
  if (n === 0) return sha("");
  if (n === 1) return leaves[from];
  let k = 1;
  while (k * 2 < n) k *= 2;
  return node(rootOf(leaves, from, from + k), rootOf(leaves, from + k, to));
}
function rootFromProof(index, size, hash, proof) {
  if (size === 1) return proof.length === 0 ? hash : null;
  if (proof.length === 0) return null;
  let k = 1;
  while (k * 2 < size) k *= 2;
  const rest = proof.slice(0, -1), last = proof[proof.length - 1];
  const below = index < k ? rootFromProof(index, k, hash, rest) : rootFromProof(index - k, size - k, hash, rest);
  return below && (index < k ? node(below, last) : node(last, below));
}
const included = (index, size, hash, proof, root) =>
  Number.isSafeInteger(index) && index >= 0 && index < size && (rootFromProof(index, size, hash, proof)?.equals(root) ?? false);

// Keys.

function keyOf(spki) {
  const der = base(spki);
  let key;
  try { key = createPublicKey({ key: der, format: "der", type: "spki" }); } catch { refuse("not a public key"); }
  if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails.namedCurve !== "prime256v1" ||
      !key.export({ format: "der", type: "spki" }).equals(der)) refuse("not a P-256 key in its one DER form");
  return { key, id: named(labelled("key", der)) };
}
const ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
function highS(signature) {
  const sig = base(signature.sig);
  return sig.length === 64 && BigInt(`0x${sig.subarray(32).toString("hex")}`) > ORDER / 2n;
}
function holds(key, digest, signature) {
  if (signature?.alg !== "ES256" || Object.keys(signature).length !== 3) return false;
  const sig = base(signature.sig);
  return sig.length === 64 && check("sha256", raw(digest), { key, dsaEncoding: "ieee-p1363" }, sig);
}

// Who reads what: team, client, counsel, expert, other_side, court. y yes, n no, d by decision.

const READERS = ["team", "client", "counsel", "expert", "other_side", "court"];
const READS = {
  open: "yyyyyy", "lpp-advice": "yyynnn", "lpp-lit": "yyynnn", wp: "yyynyn", conf: "yyyddd", pd: "ydyddd",
  "expert-draft": "yyyynn", court: "dddddy", "view-only": "ydddyd", "clean-team": "dnydyd", "buyer-draft": "yndnnn", log: "ynnnnd",
};
const reads = (who, stream) => READS[stream][READERS.indexOf(who)] ?? refuse(`no such recipient: ${who}`);
const nested = (stream, target) => READERS.every((who) => reads(who, stream) !== "y" || reads(who, target) === "y");

// Headers. Their shape is in the schema; what it cannot say is here.

const NEVER_ERASED = ["case.create", "key.add", "key.revoke", "number.assign", "export", "check.run", "hold.set", "hold.release", "erase", "case.conclude"];
const LETTER = { actor: /^P/, request: /^R/, carrier: /^C/, source: /^E/, act: /^T/, excerpt: /^X/, claim: /^K/, finding: /^[A-JL-Z]/, use: /^U/, custody: /^V/ };
const liesIn = (kind, stream) => (!["case.create", "key.add", "key.revoke"].includes(kind) || stream === "open") &&
  (kind === "erase" || ["import", "check.run", "export"].includes(kind) === (stream === "log"));
const SIGNS = { person: (kind) => kind !== "ai.propose", orchestrator: (kind) => ["ai.propose", "access"].includes(kind),
  core: (kind) => ["check.run", "export", "import", "access", "number.assign"].includes(kind) };

function* refs(v) {
  if (Array.isArray(v)) for (const x of v) yield* refs(x);
  else if (v && typeof v === "object") {
    const keys = Object.keys(v);
    if (keys.includes("ref") && keys.every((k) => k === "ref" || k === "stream")) {
      if (typeof v.ref !== "string" || !HEX16.test(v.ref)) refuse("a reference names a record by its 16 bytes in hex");
      if (keys.includes("stream") && !(typeof v.stream === "string" && Object.hasOwn(READS, v.stream))) refuse("a reference names no such stream");
      yield v;
    } else if (keys.length === 1 && keys[0] === "decimal") {
      if (typeof v.decimal !== "string" || !/^-?(0|[1-9]\d*)\.\d+$/.test(v.decimal)) refuse("a decimal is text like 1234.50");
    } else for (const k of keys) yield* refs(v[k]);
  }
}

// Shapes: the part of JSON Schema that schema/*.json use. A keyword this reader does not know is an error,
// not a pass.

const schemas = new Map();
function schemaOf(file) {
  if (!schemas.has(file)) schemas.set(file, JSON.parse(readFileSync(new URL(`../schema/${file}`, import.meta.url), "utf8")));
  return schemas.get(file);
}
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const TYPES = { object: isObject, array: Array.isArray, string: (v) => typeof v === "string", boolean: (v) => typeof v === "boolean",
  integer: Number.isInteger, number: (v) => typeof v === "number", null: (v) => v === null };
const KEYWORDS = {
  $ref(v, ref, _, file) {
    const [other, path] = ref.split("#"), at = other || file;
    return fits(v, path.split("/").slice(1).reduce((s, step) => s[step], schemaOf(at)), at);
  },
  type: (v, t) => [t].flat().some((one) => TYPES[one](v)),
  enum: (v, list) => list.some((x) => isDeepStrictEqual(x, v)),
  const: (v, x) => isDeepStrictEqual(x, v),
  pattern: (v, p) => typeof v !== "string" || new RegExp(p, "u").test(v),
  minLength: (v, n) => typeof v !== "string" || [...v].length >= n,
  minimum: (v, n) => typeof v !== "number" || v >= n,
  required: (v, keys) => !isObject(v) || keys.every((k) => Object.hasOwn(v, k)),
  propertyNames: (v, p, _, file) => !isObject(v) || Object.keys(v).every((k) => fits(k, p, file)),
  minProperties: (v, n) => !isObject(v) || Object.keys(v).length >= n,
  dependentRequired: (v, d) => !isObject(v) || Object.entries(d).every(([k, need]) => !Object.hasOwn(v, k) || need.every((x) => Object.hasOwn(v, x))),
  properties: (v, p, _, file) => !isObject(v) || Object.keys(p).every((k) => !Object.hasOwn(v, k) || fits(v[k], p[k], file)),
  additionalProperties: (v, p, s, file) => !isObject(v) || Object.keys(v).every((k) => Object.hasOwn(s.properties ?? {}, k) || (typeof p === "boolean" ? p : fits(v[k], p, file))),
  items: (v, p, _, file) => !Array.isArray(v) || v.every((x) => fits(x, p, file)),
  contains: (v, p, _, file) => !Array.isArray(v) || v.some((x) => fits(x, p, file)),
  minItems: (v, n) => !Array.isArray(v) || v.length >= n,
  uniqueItems: (v, on) => !on || !Array.isArray(v) || v.every((x, i) => v.findIndex((y) => isDeepStrictEqual(x, y)) === i),
  oneOf: (v, list, _, file) => list.filter((s) => fits(v, s, file)).length === 1,
  anyOf: (v, list, _, file) => list.some((s) => fits(v, s, file)),
  allOf: (v, list, _, file) => list.every((s) => fits(v, s, file)),
  not: (v, s, _, file) => !fits(v, s, file),
  if: (v, s, whole, file) => fits(v, fits(v, s, file) ? whole.then ?? {} : whole.else ?? {}, file),
  then: () => true, else: () => true, description: () => true, title: () => true,
};
function fits(value, schema, file) {
  return Object.keys(schema).every((k) => (KEYWORDS[k] ?? (() => { throw new Error(`schema keyword ${k} is not known here`); }))(value, schema[k], schema, file));
}

const shaped = (value, name, where) => {
  if (!fits(value, { $ref: `journal.schema.json#/$defs/${name}` }, "journal.schema.json")) refuse(`${where}: not the shape of ${name}`);
};

const moment = (s) => { const t = new Date(s); if (Number.isNaN(+t) || t.toISOString() !== s) refuse(`the calendar has no ${s}`); return +t; };

// What an RFC 3161 response is over, and its time: down the DER by the place of each part, and not by search.

function stamped(token) {
  const bad = () => refuse("not an RFC 3161 response in DER, granted and signed");
  const take = (data, tag) => {
    if (data.length < 2 || data[0] !== tag || data[1] === 0x80 || data[1] === 0xff) bad();
    let length = data[1], start = 2;
    if (length > 127) {
      start += length & 127;
      if (start > 6 || start > data.length) bad();
      length = data.readUIntBE(2, start - 2);
    }
    if (start + length > data.length) bad();
    return [data.subarray(start, start + length), data.subarray(start + length)];
  };
  const past = (data, ...tags) => tags.reduce((rest, tag) => take(rest, tag)[1], data);
  const hex = (b) => b.toString("hex");
  const [response, more] = take(token, 0x30);
  const [status, content] = take(response, 0x30);
  if (more.length || !["00", "01"].includes(hex(take(status, 0x02)[0]))) bad();
  const [outer, after] = take(content, 0x30);
  const [kind, wrapped] = take(outer, 0x06);
  let [info, parts] = take(past(take(take(wrapped, 0xa0)[0], 0x30)[0], 0x02, 0x31), 0x30);
  while (parts.length && (parts[0] === 0xa0 || parts[0] === 0xa1)) parts = take(parts, parts[0])[1];
  const [signers, end] = take(parts, 0x31);
  const [what, inner] = take(info, 0x06);
  if (after.length || end.length || !signers.length || hex(kind) !== "2a864886f70d010702" || hex(what) !== "2a864886f70d0109100104") bad();
  const [over, rest] = take(past(take(take(take(inner, 0xa0)[0], 0x04)[0], 0x30)[0], 0x02, 0x06), 0x30);
  const [how, digest] = take(over, 0x30);
  if (hex(take(how, 0x06)[0]) !== "608648016503040201") refuse("the time-stamp is not over SHA-256");
  const time = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.(\d+))?Z$/.exec(take(past(rest, 0x02), 0x18)[0].toString("latin1"));
  if (!time) bad();
  const [, y, m, d, hh, mm, ss, part = ""] = time;
  return { digest: take(digest, 0x04)[0], when: `${y}-${m}-${d}T${hh}:${mm}:${ss}.${`${part}000`.slice(0, 3)}Z` };
}

// Anchors (edition 1.3): an OpenTimestamps proof over the point's bytes, and an entry of a Rekor log that holds
// the deployment's signature of the point. Read here only far enough to see that each is of this point.

const OTS = Buffer.from("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294", "hex");
const PENDING = "83dfe30d2ef90c8e", BITCOIN = "0588960d73d71901";

function opentimestamps(proof) {
  let at = 0;
  const take = (n) => (at + n <= proof.length ? proof.subarray((at += n) - n, at) : refuse("the OpenTimestamps proof is cut short"));
  const count = (most = 2 ** 32 - 1) => {
    for (let value = 0, scale = 1; ; scale *= 128) {
      const b = take(1)[0];
      value += (b & 0x7f) * scale;
      if (value > most) refuse("a number in the OpenTimestamps proof is too large");
      if (!(b & 0x80)) return value;
    }
  };
  const blob = (most, least = 0) => { const n = count(most); return n >= least ? take(n) : refuse("a value in the OpenTimestamps proof is too short"); };
  const apply = (tag, arg, message) => {
    if (message.length > (tag === 0xf3 ? 2048 : 4096)) refuse("a step of the OpenTimestamps proof is given too long a message");
    const hash = (name) => { try { return createHash(name).update(message).digest(); } catch { return refuse(`the proof takes a ${name} step, which this reader cannot compute`); } };
    const result = { 0xf0: () => Buffer.concat([message, arg]), 0xf1: () => Buffer.concat([arg, message]),
      0xf2: () => Buffer.from(message).reverse(), 0xf3: () => Buffer.from(message.toString("hex")),
      0x08: () => hash("sha256"), 0x02: () => hash("sha1"), 0x03: () => hash("ripemd160"),
      0x67: () => refuse("the proof takes a Keccak step, an Ethereum path this reader does not follow") }[tag];
    if (!result) refuse(`the OpenTimestamps proof takes an unknown step, ${tag}`);
    const out = result();
    return out.length && out.length <= 4096 ? out : refuse("a step of the OpenTimestamps proof gives too long a result");
  };
  const found = [];
  const walk = (message, depth) => {
    if (depth > 256) refuse("the OpenTimestamps proof is nested too deep");
    const seen = new Set();
    const item = (tag) => {
      if (tag === 0) {
        const kind = take(8).toString("hex"), payload = blob(8192), key = `a ${kind} ${payload.toString("hex")}`;
        if (seen.has(key)) refuse("an attestation in the OpenTimestamps proof is repeated");
        seen.add(key);
        found.push({ message, kind, payload });
        return;
      }
      const arg = tag === 0xf0 || tag === 0xf1 ? blob(4096, 1) : Buffer.alloc(0), key = `s ${tag} ${arg.toString("hex")}`;
      if (seen.has(key)) refuse("a step in the OpenTimestamps proof is repeated");
      seen.add(key);
      walk(apply(tag, arg, message), depth + 1);
    };
    let tag = take(1)[0];
    for (; tag === 0xff; tag = take(1)[0]) item(take(1)[0]);
    item(tag);
  };
  if (!take(OTS.length).equals(OTS)) refuse("not an OpenTimestamps proof");
  if (take(1)[0] !== 1) refuse("an OpenTimestamps proof of a version other than 1");
  if (take(1)[0] !== 0x08) refuse("the OpenTimestamps proof is not over a SHA-256");
  const digest = take(32);
  walk(digest, 0);
  if (at !== proof.length) refuse("something follows the OpenTimestamps proof");
  const said = found.map(({ message, kind, payload }) => {
    let inner = 0;
    const more = () => (inner < payload.length ? payload[inner++] : refuse("an attestation in the OpenTimestamps proof is cut short"));
    const number = () => { for (let value = 0, scale = 1; ; scale *= 128) { const b = more(); value += (b & 0x7f) * scale; if (value > 2 ** 32 - 1) refuse("a block height is too large"); if (!(b & 0x80)) return value; } };
    if (kind === PENDING) {
      const n = number(), uri = payload.subarray(inner, inner + n);
      if (uri.length !== n || inner + n !== payload.length || n > 1000) refuse("a calendar's address in the OpenTimestamps proof is cut short or too long");
      if (!/^[A-Za-z0-9._/:-]*$/.test(uri.toString("latin1"))) refuse("a calendar's address in the OpenTimestamps proof has characters it may not have");
      return { kind: "pending", value: uri.toString("latin1") };
    }
    if (kind === BITCOIN) {
      const height = number();
      if (inner !== payload.length) refuse("something follows a block height in the OpenTimestamps proof");
      return { kind: "bitcoin", value: height, root: message };
    }
    return { kind: "unknown", value: kind };
  });
  return { digest, said };
}

function rekor(entry, id, spki) {
  const wrong = [];
  let spec, body, given, proof;
  try {
    body = Buffer.from(entry.body, "base64");
    if (body.toString("base64") !== entry.body) refuse("not base64");
    spec = JSON.parse(body.toString("utf8"));
    const signed = spec.spec.signature;
    given = createPublicKey(Buffer.from(signed.publicKey.content, "base64").toString("latin1"));
    proof = { ...entry.inclusionProof, signature: Buffer.from(signed.content, "base64") };
  } catch (error) {
    return [`the log entry cannot be read (${error instanceof Refused ? error.message : error.name})`];
  }
  const digest = raw(id);
  if (spec.kind !== "hashedrekord" || spec.apiVersion !== "0.0.1") wrong.push("the log entry is not a hashedrekord of version 0.0.1");
  if (!isDeepStrictEqual(spec.spec.data?.hash, { algorithm: "sha256", value: sha(digest).toString("hex") })) wrong.push("the log entry is not over this point");
  if (given.asymmetricKeyType !== "ec" || !given.export({ format: "der", type: "spki" }).equals(spki)) wrong.push("the log entry is under another key than the deployment's");
  else if (!check("sha256", digest, { key: given, dsaEncoding: "der" }, proof.signature)) wrong.push("the deployment's signature in the log entry does not hold");
  if (!included(proof.logIndex, proof.treeSize, leaf(body), proof.hashes.map((h) => Buffer.from(h, "hex")), Buffer.from(proof.rootHash, "hex"))) wrong.push("the log entry is not in the tree its proof names");
  const note = proof.checkpoint, split = note.lastIndexOf("\n\n"), lines = note.slice(0, split + 1).split("\n");
  if (split < 0 || lines.length < 4 || Number(lines[1]) !== proof.treeSize || Buffer.from(lines[2], "base64").toString("hex") !== proof.rootHash) wrong.push("the checkpoint is of another tree than the proof");
  return wrong;
}

function anchored(pointed, spki) {
  const wrong = [], said = [], { ots, rekor: entry } = pointed.anchors ?? {};
  if (ots !== undefined) {
    try {
      const { digest, said: attested } = opentimestamps(base(ots));
      if (!digest.equals(sha(write(pointed.point)))) wrong.push("the OpenTimestamps proof is not over this point");
      else {
        const blocks = attested.filter((a) => a.kind === "bitcoin"), waiting = attested.filter((a) => a.kind === "pending");
        for (const b of blocks) if (b.root.length !== 32) wrong.push(`the OpenTimestamps proof names Bitcoin block ${b.value} for something that is not a merkle root`);
        if (!blocks.length && !waiting.length) wrong.push("the OpenTimestamps proof attests nothing this reader knows");
        said.push(blocks.length ? `OpenTimestamps names Bitcoin block${blocks.length > 1 ? "s" : ""} ${blocks.map((b) => b.value).join(", ")}; which block has which merkle root, this reader does not check`
          : `the point waits at ${waiting.length} OpenTimestamps calendars to go into Bitcoin`);
      }
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      wrong.push(`the OpenTimestamps proof cannot be read: ${error.message}`);
    }
  }
  if (entry !== undefined) {
    const found = rekor(entry, named(labelled("point", write(pointed.point))), spki);
    wrong.push(...found);
    if (!found.length) said.push(`the point stands as entry ${entry.logIndex} of what reads as a log at ${entry.log}; who keeps that log, this reader does not check`);
  }
  return { wrong, said };
}

// A file.

export function verifyFile(bytes) {
  const wrong = [], say = (ok, why) => { if (!ok) wrong.push(why); };
  if (bytes[bytes.length - 1] !== 10) refuse("the file is cut short");
  const ends = [];
  for (let i = bytes.indexOf(10); i !== -1; i = bytes.indexOf(10, i + 1)) ends.push(i);
  const lines = ends.map((end, i) => read(bytes.subarray(i ? ends[i - 1] + 1 : 0, end)));
  if (lines.length < 5) refuse("the file is cut short");
  const [pack, pointed] = lines, last = lines[lines.length - 1];
  shaped(pack, "pack.first", "line 1");
  shaped(pointed, "pack.point", "line 2");
  shaped(last, "pack.seal", "the last line");

  const home = keyOf(pack.deployment.spki), point = pointed.point;
  const before = bytes.subarray(0, ends[ends.length - 2] + 1);
  say(last.seal.key === home.id && holds(home.key, named(labelled("pack", before)), last.seal), "the seal of the file does not hold");
  const resealed = highS(last.seal);
  moment(point.at);
  say(point.deployment === pack.deployment.id, "the point is of another deployment");
  say("prev" in point === point.seq > 0, "the point names the one before it from 1 on, and only then");
  say(pointed.signature.key === home.id && holds(home.key, named(labelled("point", write(point))), pointed.signature), "the signature of the point does not hold");
  const stamp = "token" in pointed ? stamped(base(pointed.token)) : undefined;
  if (stamp) {
    say(stamp.digest.equals(sha(write(point))), "the time-stamp is not over this point");
    say(moment(point.at) <= moment(stamp.when) + 300000, "the point is dated more than five minutes after its own time-stamp");
  }
  const anchors = anchored(pointed, base(pack.deployment.spki));
  wrong.push(...anchors.wrong);
  for (const s of pack.streams) say(reads(pack.recipient, s) !== "n", `${s} is never given to ${pack.recipient}`);
  const absent = Object.keys(READS).filter((s) => reads(pack.recipient, s) === "y" && !pack.streams.includes(s));
  say(same(absent, pack.absent), "the file does not say which of this recipient's journals it leaves out");

  // The bytes: each journal under the point, each event in its place.
  const events = new Map(), journals = [];
  for (let at = 2; at < lines.length - 1;) {
    shaped(lines[at], "pack.journal", `line ${at + 1}`);
    const { journal: { stream }, head, proof } = lines[at], ids = [];
    if (head.size > lines.length - 2 - at) refuse(`${stream}: fewer events than the head counts`);
    for (let i = 0; i < head.size; i++) {
      const line = lines[at + 1 + i], where = `${stream} ${i}`;
      shaped(line, "pack.event", where);
      const h = line.event, id = eventId(h);
      moment(h.recorded_at);
      if (h.case !== pack.case || h.stream !== stream || h.seq !== i) refuse(`${where}: an event of another journal, or out of its place`);
      say(i === 0 || h.prev === ids[i - 1], `${where}: the chain is broken`);
      say(h.recorded_at <= point.at, `${where}: is dated after the point it lies under`);
      if (line.body) {
        shaped(line.body, h.kind, where);
        say(commitment(base(line.salt), line.body) === h.body, `${where}: the content is not what the header committed to`);
      }
      ids.push(id);
      events.set(id, { h, body: line.body, signature: line.signature, where, id });
    }
    const root = rootOf(ids.map((x) => leaf(raw(x))));
    say(named(root) === head.root, `${stream}: the events do not make the root of their journal`);
    const mine = leaf(headLeaf(base(head.salt), journalId(pack.case, "main", stream), root, head.size));
    say(included(head.place, point.size, mine, proof.map(raw), raw(point.root)), `${stream}: the journal is not under the point`);
    journals.push(stream);
    at += 1 + head.size;
  }
  say(same(journals, pack.streams), "the journals in the file are not the ones it names");

  // The case: every event in the one order of their times, each allowed by what came before it.
  const all = [...events.values()].sort((a, b) => (a.h.recorded_at < b.h.recorded_at ? -1 : a.h.recorded_at > b.h.recorded_at ? 1 : 0));
  const keys = new Map(), records = new Map(), numbers = new Set(), held = new Map(), lists = new Map(), seen = new Map();
  const erased = new Set(), forgotten = new Map(), doubtful = [], opening = all[0];
  const blank = (id, stream) => seen.has(id) && !seen.get(id).body && seen.get(id).h.stream === stream;
  const stub = (rid, type, stream) => { const r = { type, stream, given: false }; records.set(rid, r); return r; };
  const stands = (r, prior, stream) => prior !== undefined && (prior === r.event || (!r.event && blank(prior, stream)));
  let clock = "";

  for (const one of all) {
    const { h, body, where, id, signature } = one, stream = h.stream, kind = h.kind, first = one === opening;
    say(h.recorded_at > clock, `${where}: recorded_at does not grow`);
    clock = h.recorded_at;
    say((kind === "case.create") === (stream === "open" && h.seq === 0) && (!first || kind === "case.create"), `${where}: a case is opened by its first open event, and only by it`);
    say(liesIn(kind, stream), `${where}: ${kind} does not lie in ${stream}`);
    const ids = lists.get(stream) ?? lists.set(stream, []).get(stream);
    say(h.seq === ids.length, `${where}: out of its place in the order of times`);
    if (!body) say(!NEVER_ERASED.includes(kind), `${where}: a ${kind} is never erased`);

    const declares = kind === "key.add" && !keys.size && h.author === opening.h.author; // the one key that vouches for itself
    if (!first && !declares) {
      const by = keys.get(h.author);
      if (!by) wrong.push(`${where}: the author's key was never added`);
      else {
        say(signature.key === h.author && holds(by.key, id, signature), `${where}: the signature does not hold`);
        say(SIGNS[by.holder](kind), `${where}: a ${kind} is not signed by a key of ${by.holder}`);
        say(!by.revoked || h.recorded_at <= by.revoked, `${where}: signed after its key was revoked`);
      }
    }
    if (kind === "key.add" && body) {
      const { key, id: name } = keyOf(body.spki);
      say(!keys.has(name), `${where}: the key is there already`);
      if (!keys.size) say(name === h.author && name === opening.h.author && body.holder === "person", `${where}: the first key declared is the one that opened the case, and a person holds it`);
      if (!keys.has(name)) keys.set(name, { key, holder: body.holder, added: h.recorded_at });
      if (declares) for (const x of [opening, one]) say(x.signature.key === name && holds(key, x.id, x.signature), `${x.where}: the signature does not hold`);
    }
    if (kind === "key.revoke" && body) {
      const key = keys.get(body.key);
      say(key && !key.revoked, `${where}: revokes a key that was never added, or is revoked already`);
      say(body.from <= h.recorded_at, `${where}: revokes from a time that has not come`);
      say(key?.holder !== "person" || [...keys.values()].some((k) => k !== key && k.holder === "person" && !k.revoked), `${where}: no other key of a person would be left`);
      if (key) key.revoked = h.recorded_at;
      for (const x of seen.values()) if (x.h.author === body.key && x.h.recorded_at >= body.from) doubtful.push(x.where);
    }

    if (body) {
      const type = { "record.put": body.type, "ai.accept": body.type, "custody.receive": "carrier", "custody.event": "custody" }[kind];
      let r = records.get(body.record);
      if (kind === "ai.accept") {
        const offer = seen.get(body.proposal);
        say(offer?.h.kind === "ai.propose" && offer.h.stream === stream, `${where}: no such proposal in this stream before it`);
        if (offer?.body) {
          say(offer.body.record === body.record && offer.body.type === body.type, `${where}: another record than the proposal's`);
          say(same(offer.body.content, body.content) !== body.changed, `${where}: changed does not say whether the person changed the proposal`);
        }
      }
      if (type) {
        if (!r) {
          say(body.prior === undefined || blank(body.prior, stream), `${where}: a first version replaces nothing`);
          r = stub(body.record, type, stream);
        } else {
          say(kind !== "custody.event", `${where}: what happened is not rewritten`);
          say(stands(r, body.prior, stream), `${where}: the version it replaces is not the one that stands`);
          say(r.type === type && r.stream === stream, `${where}: a record keeps its type and its stream`);
          const changes = (f) => (f in r.content) !== (f in body.content) || (f in r.content && !same(r.content[f], body.content[f]));
          const watched = { excerpt: ["text"], act: ["at"], use: ["polarity", "disposition"] }[type] ?? [];
          if (!("reason" in body)) {
            say(!r.given, `${where}: replaces a version already given out, and needs a reason`);
            say(!r.content || !watched.some(changes), `${where}: this change needs a reason`);
          }
        }
        Object.assign(r, { event: id, content: body.content, given: false });
      }
      if (kind === "record.retract") {
        if (!r && blank(body.prior, stream)) r = stub(body.record, "record", stream);
        say(r && r.stream === stream && stands(r, body.prior, stream), `${where}: the version it withdraws is not the one that stands`);
        if (r) Object.assign(r, { event: id, content: undefined, given: false });
      }
      if (kind === "number.assign") {
        if (!r && ids.some((x) => blank(x, stream))) r = stub(body.record, Object.keys(LETTER).find((t) => t !== "finding" && LETTER[t].test(body.number)) ?? "finding", stream);
        if (!r || r.stream !== stream) wrong.push(`${where}: no such record in this stream before it`);
        else {
          say(!r.number && !numbers.has(body.number), `${where}: ${body.number} is taken, or the record has its number`);
          say(r.type === "record" || (LETTER[r.type]?.test(body.number) ?? false), `${where}: ${body.number} is not a number for ${r.type}`);
          r.number = body.number;
          numbers.add(body.number);
        }
      }
      if (kind === "hold.set") held.set(id, stream);
      if (kind === "hold.release") say(held.get(body.hold) === stream && held.delete(body.hold), `${where}: no such hold in force in this stream`);
      if (kind === "erase") {
        say(held.size === 0, `${where}: the case is under a hold`);
        for (const x of body.events) {
          say(ids.includes(x) && !NEVER_ERASED.includes(seen.get(x).h.kind), `${where}: erases what it may not`);
          erased.add(x);
        }
        for (const rid of body.records) {
          const left = records.get(rid);
          say(left ? left.stream === stream && (!left.event || body.events.includes(left.event)) : body.events.some((x) => blank(x, stream)),
            `${where}: says nothing is left of a record of which something is, or which never was`);
          forgotten.set(rid, stream);
        }
      }
      if (kind === "export") {
        for (const s of body.streams) {
          say(reads(body.recipient, s) === "y" || (reads(body.recipient, s) === "d" && Object.hasOwn(body.opened ?? {}, s)), `${where}: gives ${s} to ${body.recipient} without a decision`);
          for (const x of records.values()) if (x.stream === s) x.given = true;
        }
        say(!body.check || seen.get(body.check)?.body?.passed === true, `${where}: names a check that did not pass`);
      }
      if (kind === "check.run") {
        for (const [s, over] of Object.entries(body.over)) {
          if (!journals.includes(s)) continue;
          const then = (lists.get(s) ?? []).map((x) => leaf(raw(x)));
          say(over.size <= then.length && named(rootOf(then.slice(0, over.size))) === over.root, `${where}: ran over a ${s} journal that is not this one`);
        }
      }
      if (kind === "declassify") {
        const shown = body.event, by = keys.get(shown.author), shownId = eventId(shown);
        moment(shown.recorded_at);
        if (shown.kind === "declassify") refuse(`${where}: opens an event that opens another`);
        shaped(body.body, shown.kind, where);
        say(shown.case === h.case && shown.recorded_at < h.recorded_at, `${where}: opens an event of another case, or of a later time`);
        say(liesIn(shown.kind, shown.stream) && shown.recorded_at >= opening.h.recorded_at, `${where}: opens an event that cannot lie there, or is older than the case`);
        say(by && shown.recorded_at >= by.added && SIGNS[by.holder](shown.kind) && (!by.revoked || shown.recorded_at <= by.revoked), `${where}: opens an event its key could not sign then`);
        say(commitment(base(body.salt), body.body) === shown.body, `${where}: the content shown is not what the event committed to`);
        say(by && body.signature.key === shown.author && holds(by.key, shownId, body.signature), `${where}: the event shown is not signed by a key of this case`);
        say(!nested(stream, shown.stream), `${where}: opens nothing: its readers read that stream already`);
        say(!journals.includes(shown.stream) || seen.has(shownId), `${where}: the event shown is not in its journal`);
      }
    }
    ids.push(id);
    seen.set(id, one);
  }
  say(keys.size > 0, "the key that opened the case was never declared");
  for (const { body, id, where } of all) say(!body === erased.has(id), `${where}: ${body ? "was erased, and its content is here" : "the content is missing, and no erase says so"}`);
  say(opening.body && same(opening.body.home, { id: pack.deployment.id, key: home.id }), "the case has another home than the deployment that made this file");

  // References: to a record that is here and open to every reader of this one, or said to be closed. Reasons
  // said to lie elsewhere. What the file says it withholds.
  const nowhere = [], blanks = all.filter((x) => x.h.kind === "reason" && !x.body).map((x) => x.h.stream);
  const closed = new Map(), here = new Set(all.filter((x) => x.body && "record" in x.body).map((x) => x.body.record));
  for (const { h, body, where, id } of all) {
    if (!body) continue;
    const opened = h.kind === "declassify";
    for (const ref of refs(opened ? body.body : body)) {
      const under = ref.stream ?? (opened ? body.event.stream : undefined);
      if (under && !journals.includes(under) && !here.has(ref.ref)) closed.set(`${ref.ref} ${under}`, { record: ref.ref, stream: under });
      if (opened) continue;
      const target = records.get(ref.ref)?.stream ?? forgotten.get(ref.ref);
      if (!target) say(ref.stream && !journals.includes(ref.stream), `${where}: names the record ${ref.ref}, which is not there`);
      else if (!ref.stream) say(nested(h.stream, target), `${where}: names a record of ${target}, closed to a reader of ${h.stream}, and does not say so`);
      else say(ref.stream === target, `${where}: says the record lies in ${ref.stream}, and it lies in ${target}`);
    }
    const aside = isObject(body.reason) ? body.reason.stream : undefined;
    if (aside && journals.includes(aside) && !all.some((x) => x.h.kind === "reason" && x.h.stream === aside && x.body?.of === id)) nowhere.push([where, aside]);
  }
  const count = (list, s) => list.filter((x) => x === s).length; // an erased reason says no more of what it was the reason
  for (const [where, s] of nowhere) say(count(nowhere.map((x) => x[1]), s) <= count(blanks, s), `${where}: says its reason lies in ${s}, and it does not`);
  say(same([...closed.keys()].sort().map((k) => closed.get(k)), pack.withheld), "the list of what is withheld is not true to the events");
  return { pack, point, stamp: stamp?.when, events: all.length, journals, wrong, doubtful, key: home.id, resealed, anchors: anchors.said };
}

// The vectors.

export function verifyVectors(v) {
  const wrong = [], alike = (what, a, b) => { if (a !== b) wrong.push(`${what}: ${a} is not ${b}`); };
  for (const c of v.canonical) alike(`canonical: ${c.what}`, Buffer.from(write(JSON.parse(c.json))).toString("hex"), c.hex);
  for (const c of v.refused) {
    let taken = true;
    try { read(Buffer.from(c.hex, "hex")); } catch (error) { if (!(error instanceof Refused)) throw error; taken = false; }
    if (taken) wrong.push(`refused: ${c.what} was taken`);
  }
  for (const c of v.events) {
    alike(`event ${c.what}: commitment`, commitment(base(c.salt), c.body), c.header.body);
    alike(`event ${c.what}: bytes`, Buffer.from(write(c.header)).toString("hex"), c.hex);
    alike(`event ${c.what}: id`, eventId(c.header), c.id);
    const { key, id } = keyOf(c.spki);
    alike(`event ${c.what}: author`, id, c.header.author);
    if (!holds(key, c.id, c.signature)) wrong.push(`event ${c.what}: the signature does not hold`);
    if (holds(key, named(sha("another")), c.signature)) wrong.push(`event ${c.what}: the signature holds over anything`);
  }
  for (const t of v.trees) {
    const leaves = Array.from({ length: t.size }, (_, i) => leaf(Buffer.from(`leaf ${i}`)));
    alike(`tree of ${t.size}`, named(rootOf(leaves)), t.root);
    for (const p of t.inclusion) if (!included(p.index, t.size, leaves[p.index], p.proof.map(raw), raw(t.root))) wrong.push(`tree of ${t.size}: leaf ${p.index}`);
  }
  for (const c of v.heads) alike(`head ${c.what}`, named(headLeaf(base(c.salt), journalId(c.journal.case, c.journal.branch, c.journal.stream), raw(c.root), c.size)), c.leaf);
  for (const c of v.points) alike(`point ${c.point.seq}`, named(labelled("point", write(c.point))), c.id);
  for (const [stream, cells] of Object.entries(v.audience)) {
    READERS.forEach((who, i) => alike(`${stream} to ${who}`, { y: "yes", n: "no", d: "decision" }[reads(who, stream)], cells[i]));
  }
  for (const c of v.files) {
    let why = "nothing";
    try { why = verifyFile(Buffer.from(c.lines.map((line) => `${line}\n`).join(""))).wrong[0] ?? why; } catch (error) {
      if (!(error instanceof Refused)) throw error;
      why = error.message;
    }
    if (c.sound !== (why === "nothing")) wrong.push(`file, ${c.what}: wrong in it is ${why}`);
  }
  alike("streams", Object.keys(READS).sort().join(), Object.keys(v.audience).sort().join());
  return wrong;
}

// Words from a file, on one line and with nothing in them that moves the cursor or turns the writing.
const printable = (s) => s.replace(/[^\P{C}]|[\u2028\u2029]/gu, (c) => `\\u{${c.codePointAt(0).toString(16)}}`);

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [first, second] = process.argv.slice(2);
  try {
    if (first === "--vectors") {
      const wrong = verifyVectors(JSON.parse(readFileSync(second, "utf8")));
      console.log(`vectors: ${wrong.length} wrong`);
      wrong.forEach((line) => console.log(`  WRONG  ${line}`));
      process.exitCode = wrong.length ? 1 : 0;
    } else {
      const r = verifyFile(readFileSync(first));
      console.log(`${first}: ${r.events} events in ${r.journals.length} journals for ${r.pack.recipient}, ${r.wrong.length} wrong`);
      r.wrong.forEach((line) => console.log(`  WRONG  ${printable(line)}`));
      console.log(`  NOTE   made at point ${r.point.seq}, ${r.point.at}; whether there is a later one, or another history of the case under this one, no file can say`);
      console.log(`  NOTE   ${r.stamp ? `the point carries what reads as a time-stamp of ${r.stamp}; this reader does not check who gave it` : "the point carries no time-stamp: nothing here proves when it was made"}`);
      r.anchors.forEach((line) => console.log(`  NOTE   ${printable(line)}`));
      if (r.pack.absent.length) console.log(`  NOTE   the sender says there is nothing for you in: ${r.pack.absent.join(", ")}`);
      if (r.pack.withheld.length) console.log(`  NOTE   ${r.pack.withheld.length} records named here are withheld`);
      if (r.doubtful.length) console.log(`  NOTE   signed with a key after it was lost, before that was known: ${r.doubtful.join(", ")}`);
      if (r.resealed) console.log("  NOTE   the seal is in its high-S form, which the writer never makes: the file may have been sealed again without the key; compare files by their contents, not by their sha256");
      console.log(`  NOTE   compare with what the sender told you another way: deployment key ${r.key}`);
      process.exitCode = r.wrong.length ? 1 : 0;
    }
  } catch (error) {
    console.log(`refused: ${printable(error instanceof Refused ? error.message : `the file is malformed (${error.message})`)}`);
    process.exitCode = 1;
  }
}
