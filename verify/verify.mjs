// A second reader of the files tabla exports, which shares no code with tools/*.py:
// the same file must give the same verdict in both. Needs Node 20 or later and no packages.
//
//   node verify/verify.mjs FILE              check an exported file
//   node verify/verify.mjs --vectors FILE    check the test vectors of the format
//
// It reads the shapes of the bodies from schema/journal.schema.json, as the document tells every reader to.
// The format is docs/event-format.md. What this reader does not do: the RFC 3161 token is only reported;
// check it with openssl, as the document says.

import { createHash, createPublicKey, verify as check } from "node:crypto";
import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { fileURLToPath } from "node:url";

class Refused extends Error {}
const refuse = (why) => { throw new Refused(why); };

// Bytes.

function text(s) {
  if (!s.isWellFormed()) refuse("half of a surrogate pair");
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
function holds(key, digest, signature) {
  if (signature?.alg !== "ES256" || Object.keys(signature).length !== 3) return false;
  const sig = base(signature.sig);
  return sig.length === 64 && check("sha256", raw(digest), { key, dsaEncoding: "ieee-p1363" }, sig);
}

// Who reads what: team, client, counsel, expert, other_side, court. y yes, n no, d by decision.

const READERS = ["team", "client", "counsel", "expert", "other_side", "court"];
const READS = {
  open: "yyyyyy", "lpp-advice": "yyynnn", "lpp-lit": "yyynnn", wp: "yyynyn", conf: "yyyddd", pd: "ydyddd",
  "expert-draft": "yyyynn", court: "dddddy", "view-only": "ydddyd", "clean-team": "dnydyd", "buyer-draft": "yndnnn",
};
const reads = (who, stream) => READS[stream][READERS.indexOf(who)] ?? refuse(`no such recipient: ${who}`);
const nested = (stream, target) => READERS.every((who) => reads(who, stream) !== "y" || reads(who, target) === "y");

// Headers.

const FIELDS = ["v", "case", "branch", "stream", "seq", "kind", "author", "recorded_at", "clock", "core", "schema", "body"];
const KINDS = ["case.create", "key.add", "key.revoke", "custody.receive", "custody.event", "record.put", "record.retract",
  "reason", "number.assign", "check.run", "export", "case.conclude", "hold.set", "hold.release", "erase", "declassify",
  "access", "ai.propose", "ai.accept", "import"];
const NEVER_ERASED = ["case.create", "key.add", "key.revoke", "number.assign", "export", "hold.set", "hold.release", "erase", "case.conclude"];
const LETTER = { actor: /^P/, request: /^R/, carrier: /^C/, source: /^E/, act: /^T/, excerpt: /^X/, claim: /^K/, finding: /^[A-JL-Z]/, use: /^U/, custody: /^V/ };

function checkHeader(h) {
  const extra = Object.keys(h).filter((k) => !FIELDS.includes(k) && k !== "prev" && k !== "merged");
  if (extra.length || FIELDS.some((k) => !(k in h))) refuse("a header has the wrong fields");
  if (h.v !== "tabla-event/1") refuse(`version ${h.v}`);
  if (!HEX16.test(h.case)) refuse("case is 16 bytes in hex");
  if (h.branch !== "main" && !HEX16.test(h.branch)) refuse("branch is main or 16 bytes in hex");
  if (!Object.hasOwn(READS, h.stream)) refuse(`no such stream: ${h.stream}`);
  if (!Number.isSafeInteger(h.seq) || h.seq < 0 || !Number.isSafeInteger(h.schema) || h.schema < 1) refuse("seq or schema");
  if ("prev" in h !== h.seq > 0) refuse("prev is there from seq 1 on, and only then");
  [h.author, h.core, h.body, ...("prev" in h ? [h.prev] : []), ...(h.merged ?? [])].forEach(raw);
  if (typeof h.recorded_at !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(h.recorded_at)) refuse("recorded_at");
  if (typeof h.kind !== "string" || !h.kind || typeof h.clock !== "string" || !h.clock) refuse("kind or clock");
}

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

// A file.

export function verifyFile(bytes) {
  const wrong = [], say = (ok, why) => { if (!ok) wrong.push(why); };
  if (bytes[bytes.length - 1] !== 10) refuse("the file is cut short");
  const ends = [];
  for (let i = bytes.indexOf(10); i !== -1; i = bytes.indexOf(10, i + 1)) ends.push(i);
  const lines = ends.map((end, i) => read(bytes.subarray(i ? ends[i - 1] + 1 : 0, end)));
  const [pack, pointed] = lines, last = lines[lines.length - 1];
  if (lines.length < 5 || !last.seal || Object.keys(last).length !== 1) refuse("the file is cut short");
  if (pack.pack !== "tabla-pack/1" || Object.keys(pack).sort().join() !== "case,deployment,pack,recipient,streams,withheld") refuse("not a tabla-pack/1");

  const home = keyOf(pack.deployment.spki), point = pointed.point;
  const before = bytes.subarray(0, ends[ends.length - 2] + 1);
  say(last.seal.key === home.id && holds(home.key, named(labelled("pack", before)), last.seal), "the seal of the file does not hold");
  say(point.v === "tabla-point/1" && point.deployment === pack.deployment.id, "the point is of another deployment");
  say(pointed.signature.key === home.id && holds(home.key, named(labelled("point", write(point))), pointed.signature), "the signature of the point does not hold");
  for (const s of pack.streams) say(reads(pack.recipient, s) !== "n", `${s} is never given to ${pack.recipient}`);

  const events = new Map(), order = [], journals = [], erased = new Set(), forgotten = new Map();
  for (let at = 2; at < lines.length - 1;) {
    const { journal, head, proof } = lines[at];
    if (!journal || !head || !proof) refuse(`line ${at + 1}: expected the head of a journal`);
    const ids = [], stream = journal.stream;
    for (let i = 0; i < head.size; i++) {
      const line = lines[at + 1 + i], h = line?.event;
      if (!h) refuse(`${stream}: fewer events than the head counts`);
      checkHeader(h);
      const id = eventId(h), where = `${stream} ${i}`;
      if (h.case !== pack.case || h.branch !== journal.branch || h.stream !== stream) refuse(`${where}: an event of another journal`);
      say(h.seq === i && (i === 0 || h.prev === ids[i - 1]), `${where}: the chain is broken`);
      say(KINDS.includes(h.kind), `${where}: no such kind of event`);
      if ("body" in line !== "salt" in line) refuse(`${where}: content without its salt`);
      if (line.body !== undefined) {
        if (KINDS.includes(h.kind) && !fits(line.body, { $ref: `journal.schema.json#/$defs/${h.kind}` }, "journal.schema.json")) refuse(`${where}: not the shape of a ${h.kind}`);
        say(commitment(base(line.salt), line.body) === h.body, `${where}: the content is not what the header committed to`);
        if (h.kind === "erase") {
          for (const x of line.body.events) {
            say(ids.includes(x) && !NEVER_ERASED.includes(events.get(x)?.h.kind), `${where}: erases what it may not`);
            erased.add(x);
          }
          for (const r of line.body.records) forgotten.set(r, stream);
        }
      }
      ids.push(id);
      events.set(id, { h, body: line.body, signature: line.signature, where, id });
      order.push(id);
    }
    const root = rootOf(ids.map((x) => leaf(raw(x))));
    say(named(root) === head.root, `${stream}: the events do not make the root of their journal`);
    const mine = leaf(headLeaf(base(head.salt), journalId(pack.case, journal.branch, stream), root, head.size));
    say(included(head.place, point.size, mine, proof.map(raw), raw(point.root)), `${stream}: the journal is not under the point`);
    journals.push(stream);
    at += 1 + head.size;
  }
  say(isDeepStrictEqual(journals, pack.streams), "the journals in the file are not the ones it names");

  // Keys first: they lie in the open journal. Then the signatures.
  const keys = new Map(), all = order.map((id) => events.get(id));
  for (const { h, body, where } of all) {
    if (["case.create", "key.add", "key.revoke"].includes(h.kind)) say(h.stream === "open", `${where}: ${h.kind} lies in the open stream`);
    say((h.kind === "case.create") === (h.stream === "open" && h.seq === 0), `${where}: a case is opened by its first open event`);
    if (h.kind === "key.add" && body) {
      const { key, id } = keyOf(body.spki);
      say(!keys.has(id), `${where}: the key is added twice`);
      keys.set(id, { key, holder: body.holder, at: h.recorded_at });
    }
    if (h.kind === "key.revoke" && body) {
      if (keys.has(body.key)) keys.get(body.key).revoked = body.from;
      else wrong.push(`${where}: revokes a key that was never added`);
    }
  }
  for (const { h, signature, where, id } of all) {
    const by = keys.get(h.author);
    if (!by || signature.key !== h.author) { wrong.push(`${where}: the author's key was never added`); continue; }
    say(holds(by.key, id, signature), `${where}: the signature does not hold`);
    say(h.recorded_at >= by.at || (h.stream === "open" && h.seq === 0), `${where}: signed before its key was added`);
    say(!by.revoked || h.recorded_at < by.revoked, `${where}: signed after its key was revoked`);
    say(h.kind !== "ai.accept" || by.holder === "person", `${where}: a proposal is accepted by a person`);
    say(h.kind !== "ai.propose" || by.holder === "orchestrator", `${where}: a proposal is signed by the orchestrator`);
  }

  // Records: each version over the one that stands, in one stream, under one number.
  const records = new Map(), numbers = new Set(), holdsNow = new Set(), exports = [], late = [];
  const blank = (id, stream) => events.has(id) && !events.get(id).body && events.get(id).h.stream === stream;
  for (const { h, body, where, id } of all) {
    if (!body) { say(erased.has(id) && !NEVER_ERASED.includes(h.kind), `${where}: the content is missing, and no erase says so`); continue; }
    const type = { "record.put": body.type, "ai.accept": body.type, "custody.receive": "carrier", "custody.event": "custody" }[h.kind];
    let r = records.get(body.record);
    if (type) {
      if (!r) {
        say(!body.prior || blank(body.prior, h.stream), `${where}: a first version replaces nothing`);
        records.set(body.record, (r = { type, stream: h.stream, first: h.recorded_at }));
      } else {
        say(h.kind !== "custody.event", `${where}: what happened is not rewritten`);
        say(body.prior && (body.prior === r.event || (!r.event && blank(body.prior, h.stream))), `${where}: the version it replaces is not the one that stands`);
        say(r.type === type && r.stream === h.stream, `${where}: a record keeps its type and its stream`);
        const watched = { excerpt: ["text"], act: ["at"], use: ["polarity", "disposition"] }[type] ?? [];
        if (!body.reason) {
          say(!r.content || watched.every((f) => r.content[f] === body.content[f]), `${where}: this change needs a reason`);
          late.push([where, h.stream, r.first, h.recorded_at]);
        }
      }
      Object.assign(r, { event: id, content: body.content });
    }
    if (h.kind === "ai.accept") {
      const offer = events.get(body.proposal);
      say(offer?.h.kind === "ai.propose" && offer.h.stream === h.stream && offer.h.seq < h.seq, `${where}: no such proposal before it`);
      if (offer?.body) {
        say(offer.body.record === body.record && offer.body.type === body.type, `${where}: another record than the proposal's`);
        say(!isDeepStrictEqual(offer.body.content, body.content) === body.changed, `${where}: changed is not true to the proposal`);
      }
    }
    if (h.kind === "record.retract") {
      if (!r && blank(body.prior, h.stream)) forgotten.set(body.record, h.stream);
      else if (!r || r.stream !== h.stream || !(r.event === body.prior || (!r.event && blank(body.prior, h.stream)))) wrong.push(`${where}: withdraws a version that does not stand`);
      else Object.assign(r, { event: id, content: undefined });
    }
    if (h.kind === "number.assign") {
      if (!r && all.some((x) => x.h.stream === h.stream && x.h.seq < h.seq && !x.body)) {
        const guess = Object.keys(LETTER).find((t) => LETTER[t].test(body.number) && t !== "finding") ?? "finding";
        records.set(body.record, (r = { type: guess, stream: h.stream, first: h.recorded_at }));
      }
      if (!r || r.stream !== h.stream) { wrong.push(`${where}: no such record in this stream before it`); continue; }
      say(!r.number && !numbers.has(body.number) && (LETTER[r.type]?.test(body.number) ?? false), `${where}: ${body.number} is taken or is not for a ${r.type}`);
      r.number = body.number;
      numbers.add(body.number);
    }
    if (h.kind === "hold.set") holdsNow.add(id);
    if (h.kind === "hold.release") say(holdsNow.delete(body.hold), `${where}: no such hold in force`);
    if (h.kind === "erase") say(holdsNow.size === 0, `${where}: the case is under a hold`);
    if (h.kind === "export") {
      exports.push([h.recorded_at, body.streams]);
      for (const s of body.streams) say(reads(body.recipient, s) === "y" || (reads(body.recipient, s) === "d" && body.opened?.[s]), `${where}: gives ${s} to ${body.recipient} without a decision`);
    }
    if (h.kind === "declassify") {
      checkHeader(body.event);
      say(body.event.case === h.case && commitment(base(body.salt), body.body) === body.event.body, `${where}: the content shown is not what the event committed to`);
      say(!nested(h.stream, body.event.stream), `${where}: opens nothing`);
    }
    if (h.kind === "check.run") {
      for (const [s, over] of Object.entries(body.over)) {
        if (!journals.includes(s)) continue;
        const ids = all.filter((x) => x.h.stream === s).map((x) => leaf(raw(x.id)));
        say(over.size <= ids.length && named(rootOf(ids.slice(0, over.size))) === over.root, `${where}: ran over a ${s} journal that is not this one`);
      }
    }
  }
  for (const [where, stream, first, then] of late) {
    say(!exports.some(([when, given]) => first <= when && when < then && given.includes(stream)), `${where}: replaces a version already given out, and needs a reason`);
  }

  // References: to a record that is here and open to every reader of this one, or said to be closed.
  for (const { h, body, where } of all) {
    for (const ref of refs(body ?? {})) {
      const target = records.get(ref.ref) ?? (forgotten.has(ref.ref) ? { stream: forgotten.get(ref.ref) } : undefined);
      if (!target) say(ref.stream && !journals.includes(ref.stream), `${where}: names the record ${ref.ref}, which is not there`);
      else if (!ref.stream) say(nested(h.stream, target.stream), `${where}: names a record of ${target.stream}, closed to a reader of ${h.stream}, and does not say so`);
      else say(ref.stream === target.stream, `${where}: says the record lies in ${ref.stream}, and it lies in ${target.stream}`);
    }
  }
  return { pack, point, token: "token" in pointed, events: all.length, journals, wrong, key: home.id };
}

// The vectors.

export function verifyVectors(v) {
  const wrong = [], same = (what, a, b) => { if (a !== b) wrong.push(`${what}: ${a} is not ${b}`); };
  for (const c of v.canonical) same(`canonical: ${c.what}`, Buffer.from(write(JSON.parse(c.json))).toString("hex"), c.hex);
  for (const c of v.refused) {
    let taken = true;
    try { read(Buffer.from(c.hex, "hex")); } catch (error) { if (!(error instanceof Refused)) throw error; taken = false; }
    if (taken) wrong.push(`refused: ${c.what} was taken`);
  }
  for (const c of v.events) {
    same(`event ${c.what}: commitment`, commitment(base(c.salt), c.body), c.header.body);
    same(`event ${c.what}: bytes`, Buffer.from(write(c.header)).toString("hex"), c.hex);
    same(`event ${c.what}: id`, eventId(c.header), c.id);
    const { key, id } = keyOf(c.spki);
    same(`event ${c.what}: author`, id, c.header.author);
    if (!holds(key, c.id, c.signature)) wrong.push(`event ${c.what}: the signature does not hold`);
    if (holds(key, named(sha("another")), c.signature)) wrong.push(`event ${c.what}: the signature holds over anything`);
  }
  for (const t of v.trees) {
    const leaves = Array.from({ length: t.size }, (_, i) => leaf(Buffer.from(`leaf ${i}`)));
    same(`tree of ${t.size}`, named(rootOf(leaves)), t.root);
    for (const p of t.inclusion) if (!included(p.index, t.size, leaves[p.index], p.proof.map(raw), raw(t.root))) wrong.push(`tree of ${t.size}: leaf ${p.index}`);
  }
  for (const c of v.heads) same(`head ${c.what}`, named(headLeaf(base(c.salt), journalId(c.journal.case, c.journal.branch, c.journal.stream), raw(c.root), c.size)), c.leaf);
  for (const c of v.points) same(`point ${c.point.seq}`, named(labelled("point", write(c.point))), c.id);
  for (const [stream, cells] of Object.entries(v.audience)) {
    READERS.forEach((who, i) => same(`${stream} to ${who}`, { y: "yes", n: "no", d: "decision" }[reads(who, stream)], cells[i]));
  }
  same("streams", Object.keys(READS).sort().join(), Object.keys(v.audience).sort().join());
  return wrong;
}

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
      r.wrong.forEach((line) => console.log(`  WRONG  ${line}`));
      console.log(`  NOTE   ${r.token ? "the point carries a time-stamp, not verified by this reader" : "the point carries no time-stamp: nothing here proves when it was made"}`);
      console.log(`  NOTE   compare with what the sender told you another way: deployment key ${r.key}`);
      process.exitCode = r.wrong.length ? 1 : 0;
    }
  } catch (error) {
    console.log(`refused: ${error instanceof Refused ? error.message : `the file is malformed (${error.message})`}`);
    process.exitCode = 1;
  }
}
