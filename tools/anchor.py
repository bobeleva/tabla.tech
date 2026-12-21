"""Anchors of a point outside the deployment that made it: OpenTimestamps, and a public transparency log.

After docs/event-format.md, edition 1.3. An authority's token (RFC 3161) says when a point existed, on the
authority's word. OpenTimestamps puts the point's hash into Bitcoin through calendars that see only a blinded
hash; once it is there, the point existed before a block that anyone can look up, and nobody's word is taken
for it. A transparency log (Rekor, of Sigstore) keeps the deployment's signature of the point where the
deployment cannot take it back: every point it anchors stands in a public log, under its key, for anyone to
count.

Nothing here reads a case or a database. The formats are those of python-opentimestamps (DetachedTimestampFile,
major version 1) and of Rekor's API v1 (hashedrekord 0.0.1, signed notes, signed entry timestamps).
"""

import base64
import hashlib
import json
import secrets
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

import event as e

CALENDARS = ("https://a.pool.opentimestamps.org", "https://b.pool.opentimestamps.org",
             "https://a.pool.eternitywall.com", "https://ots.btc.catallaxy.com")
# A pending proof names the calendar to ask later; only these are asked, as the OpenTimestamps client does.
UPGRADES_FROM = (".calendar.opentimestamps.org", ".calendar.eternitywall.com", ".calendar.catallaxy.com")
REKOR = "https://rekor.sigstore.dev"

MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
PENDING, BITCOIN = bytes.fromhex("83dfe30d2ef90c8e"), bytes.fromhex("0588960d73d71901")
APPEND, PREPEND, REVERSE, HEXLIFY, SHA1, RIPEMD160, SHA256, KECCAK = 0xF0, 0xF1, 0xF2, 0xF3, 0x02, 0x03, 0x08, 0x67
BINARY = (APPEND, PREPEND)
URI_CHARS = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._/:")
MAX_MESSAGE, MAX_ANSWER, MAX_DEPTH = 4096, 10000, 256
HEADERS = {"Accept": "application/vnd.opentimestamps.v1", "User-Agent": "tabla"}


class AnchorError(ValueError):
    """A service did not give what an anchor needs."""


# OpenTimestamps. A proof is a tree of steps from the point's hash to what a calendar or Bitcoin attests.

class _Bytes:
    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, n):
        if self.at + n > len(self.data):
            raise e.FormatError("the OpenTimestamps proof is cut short")
        part, self.at = self.data[self.at:self.at + n], self.at + n
        return part

    def byte(self):
        return self.take(1)[0]

    def number(self, largest=2**32 - 1):
        value, shift = 0, 0
        while True:
            b = self.byte()
            value |= (b & 0x7F) << shift
            if value > largest:
                raise e.FormatError("a number in the OpenTimestamps proof is too large")
            if not b & 0x80:
                return value
            shift += 7

    def blob(self, longest, shortest=0):
        n = self.number(longest)
        if n < shortest:
            raise e.FormatError("a value in the OpenTimestamps proof is too short")
        return self.take(n)

    def end(self):
        if self.at != len(self.data):
            raise e.FormatError("something follows the OpenTimestamps proof")


def _number(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | 0x80 if n else b)
        if not n:
            return bytes(out)


def _blob(data):
    return _number(len(data)) + data


def _step(tag, arg, message):
    if len(message) > (MAX_MESSAGE // 2 if tag == HEXLIFY else MAX_MESSAGE):
        raise e.FormatError("a step of the OpenTimestamps proof is given too long a message")
    if tag == APPEND:
        result = message + arg
    elif tag == PREPEND:
        result = arg + message
    elif tag == REVERSE:
        result = message[::-1]
    elif tag == HEXLIFY:
        result = message.hex().encode()
    elif tag == SHA256:
        result = hashlib.sha256(message).digest()
    elif tag == SHA1:
        result = hashlib.sha1(message).digest()
    elif tag == RIPEMD160:
        try:
            result = hashlib.new("ripemd160", message).digest()
        except ValueError:
            raise e.FormatError("the proof takes a RIPEMD-160 step, which the openssl here cannot compute") from None
    elif tag == KECCAK:
        raise e.FormatError("the proof takes a Keccak step, an Ethereum path this reader does not follow")
    else:
        raise e.FormatError(f"the OpenTimestamps proof takes an unknown step, {tag:#04x}")
    if not result or len(result) > MAX_MESSAGE:
        raise e.FormatError("a step of the OpenTimestamps proof gives too long a result")
    return result


class _Node:
    """What is attested of one message, and the steps that lead on from it."""

    def __init__(self, message):
        self.message, self.attested, self.steps = message, set(), {}

    def merge(self, other):
        self.attested |= other.attested
        for key, node in other.steps.items():
            if key in self.steps:
                self.steps[key].merge(node)
            else:
                self.steps[key] = node

    def all(self):
        for kind, payload in sorted(self.attested):
            yield self.message, kind, payload
        for _, node in sorted(self.steps.items(), key=lambda item: item[0]):
            yield from node.all()

    def write(self):
        items = [(0, kind, payload) for kind, payload in sorted(self.attested)]
        items += [(1, key, node) for key, node in sorted(self.steps.items(), key=lambda item: item[0])]
        if not items:
            raise e.FormatError("an empty OpenTimestamps proof")
        out = b""
        for i, (is_step, key, value) in enumerate(items):
            out += b"\xff" if i < len(items) - 1 else b""
            if is_step:
                tag, arg = key
                out += bytes([tag]) + (_blob(arg) if tag in BINARY else b"") + value.write()
            else:
                out += b"\x00" + key + _blob(value)
        return out


def _tree(source, message, depth=0):
    if depth > MAX_DEPTH:
        raise e.FormatError("the OpenTimestamps proof is nested too deep")
    node = _Node(message)

    def item(tag):
        if tag == 0x00:
            kind, payload = source.take(8), source.blob(8192)
            if (kind, payload) in node.attested:
                raise e.FormatError("an attestation in the OpenTimestamps proof is repeated")
            node.attested.add((kind, payload))
            return
        arg = source.blob(MAX_MESSAGE, 1) if tag in BINARY else b""
        if (tag, arg) in node.steps:
            raise e.FormatError("a step in the OpenTimestamps proof is repeated")
        node.steps[(tag, arg)] = _tree(source, _step(tag, arg, message), depth + 1)

    tag = source.byte()
    while tag == 0xFF:
        item(source.byte())
        tag = source.byte()
    item(tag)
    return node


def _read(proof):
    source = _Bytes(proof)
    if source.take(len(MAGIC)) != MAGIC:
        raise e.FormatError("not an OpenTimestamps proof")
    if source.byte() != 1:
        raise e.FormatError("an OpenTimestamps proof of a version other than 1")
    if source.byte() != SHA256:
        raise e.FormatError("the OpenTimestamps proof is not over a SHA-256")
    node = _tree(source, source.take(32))
    source.end()
    return node


def _attestation(kind, payload):
    """What one attestation says: ("pending", calendar), ("bitcoin", height), or ("unknown", its tag)."""
    inner = _Bytes(payload)
    if kind == PENDING:
        uri = inner.blob(1000)
        inner.end()
        if not set(uri) <= URI_CHARS:
            raise e.FormatError("a calendar's address in the OpenTimestamps proof has characters it may not have")
        return "pending", uri.decode()
    if kind == BITCOIN:
        height = inner.number()
        inner.end()
        return "bitcoin", height
    return "unknown", kind.hex()


def ots_read(proof):
    """The SHA-256 a proof is over, and what it attests: (message, kind, value) for each attestation."""
    node = _read(proof)
    return node.message, [(message, *_attestation(kind, payload)) for message, kind, payload in node.all()]


def _ask(url, data=None, timeout=20):
    request = urllib.request.Request(url, data=data, headers=HEADERS)
    with urllib.request.urlopen(request, timeout=timeout) as answer:
        body = answer.read(MAX_ANSWER + 1)
    if len(body) > MAX_ANSWER:
        raise AnchorError(f"{url} answered with more than {MAX_ANSWER} bytes")
    return body


def ots_stamp(data, calendars=CALENDARS, need=2, timeout=20):
    """A proof that these bytes were handed to the calendars, as OpenTimestamps writes it. The calendars see
    the hash only after a random nonce is added to it, so they learn nothing of what is stamped. A calendar
    sends the hash on into Bitcoin in a few hours; `ots_upgrade` fetches that path."""
    digest = hashlib.sha256(data).digest()
    top = _Node(digest)
    nonce = secrets.token_bytes(16)
    blinded = _step(SHA256, b"", _step(APPEND, nonce, digest))
    under = _Node(blinded)
    failed = []
    for url in calendars:
        try:
            answer = _ask(url.rstrip("/") + "/digest", blinded, timeout)
            source = _Bytes(answer)
            under.merge(_tree(source, blinded))
            source.end()
        except (OSError, ValueError) as error:
            failed.append(f"{url} ({error})")
    answered = len(calendars) - len(failed)
    if answered < min(need, len(calendars)) or not under.attested and not under.steps:
        raise AnchorError(f"{answered} of {len(calendars)} calendars answered: " + "; ".join(failed))
    top.steps[(APPEND, nonce)] = _Node(_step(APPEND, nonce, digest))
    top.steps[(APPEND, nonce)].steps[(SHA256, b"")] = under
    return MAGIC + bytes([1, SHA256]) + digest + top.write()


def _may_upgrade(uri, allowed):
    """A calendar is asked only at an address of its own: an origin given in full, or a host under a domain
    given with its leading dot, over https."""
    parts = urllib.parse.urlsplit(uri)
    if parts.path not in ("", "/") or parts.query or parts.fragment or parts.username:
        return False
    origin, host = f"{parts.scheme}://{parts.netloc}", parts.hostname or ""
    return any(origin == a if a.startswith(("http://", "https://")) else parts.scheme == "https" and host.endswith(a)
               for a in allowed)


def ots_upgrade(proof, timeout=20, allowed=UPGRADES_FROM):
    """The proof with what its calendars have since put into Bitcoin, or None when there is nothing new."""
    node = _read(proof)
    changed = False

    def walk(n):
        nonlocal changed
        for kind, payload in sorted(n.attested):
            if kind != PENDING:
                continue
            uri = _attestation(kind, payload)[1]
            if not _may_upgrade(uri, allowed):
                continue
            try:
                answer = _ask(uri.rstrip("/") + "/timestamp/" + n.message.hex(), None, timeout)
            except urllib.error.HTTPError as error:
                if error.code == 404:
                    continue
                raise AnchorError(f"{uri} answered {error.code}") from None
            except OSError as error:
                raise AnchorError(f"{uri} did not answer ({error})") from None
            source = _Bytes(answer)
            more = _tree(source, n.message)
            source.end()
            if any(k == BITCOIN for _, k, _ in more.all()):
                n.merge(more)
                changed = True
        for child in list(n.steps.values()):
            walk(child)

    walk(node)
    return MAGIC + bytes([1, SHA256]) + node.message + node.write() if changed else None


def ots_notes(found):
    """What the attestations of a proof say, in the reader's words, and what in them is wrong."""
    notes, errors = [], []
    bitcoin = [(m, v) for m, kind, v in found if kind == "bitcoin"]
    for message, height in sorted(bitcoin, key=lambda b: b[1]):
        if len(message) != 32:
            errors.append(f"the OpenTimestamps proof names Bitcoin block {height} for something that is not a merkle root")
            continue
        notes.append(f"the point existed before Bitcoin block {height} was mined, if that block's merkle root is "
                     f"{message[::-1].hex()} (OpenTimestamps); look it up in any Bitcoin node or block explorer")
    pending = sorted({v for _, kind, v in found if kind == "pending"})
    if pending and not bitcoin:
        notes.append(f"the point waits at {len(pending)} OpenTimestamps calendars to go into Bitcoin "
                     f"({', '.join(pending)}); `journal.py anchor --upgrade` fetches the path once it is there")
    unknown = sorted({v for _, kind, v in found if kind == "unknown"})
    if unknown:
        notes.append(f"the OpenTimestamps proof also names attestations this reader does not know: {', '.join(unknown)}")
    if not bitcoin and not pending:
        errors.append("the OpenTimestamps proof attests nothing this reader knows")
    return errors, notes


# A transparency log: Rekor's hashedrekord. The deployment's signature of a point is over its 32-byte id, and
# a hashedrekord holds a signature over the SHA-256 of what is signed: here, of those 32 bytes.

def _der_signature(signature):
    data = e.unb64(signature["sig"])
    return encode_dss_signature(int.from_bytes(data[:32], "big"), int.from_bytes(data[32:], "big"))


def _json(url, data=None, timeout=20):
    headers = {"Accept": "application/json", "User-Agent": "tabla"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as answer:
            return json.loads(answer.read(1 << 20))
    except urllib.error.HTTPError as error:
        if error.code == 409 and error.headers.get("Location"):
            return _json(urllib.parse.urljoin(url, error.headers["Location"]), None, timeout)
        raise AnchorError(f"{url} answered {error.code}") from None


def _entry(answer, url):
    """Our record of one log entry, from the log's answer: the fields a reader needs, and no more."""
    if not isinstance(answer, dict) or len(answer) != 1:
        raise AnchorError(f"{url} did not answer with one entry")
    (uuid, entry), = answer.items()
    try:
        proof, sct = entry["verification"]["inclusionProof"], entry["verification"]["signedEntryTimestamp"]
        record = {"log": url, "uuid": uuid, "body": entry["body"], "integratedTime": entry["integratedTime"],
                  "logID": entry["logID"], "logIndex": entry["logIndex"], "signedEntryTimestamp": sct,
                  "inclusionProof": {k: proof[k] for k in ("checkpoint", "hashes", "logIndex", "rootHash", "treeSize")}}
        e.canonical(record)
    except (KeyError, TypeError, e.FormatError) as error:
        raise AnchorError(f"{url} answered with an entry this program cannot keep ({error})") from None
    return record


def rekor_entry(point, signature, spki, url=REKOR, log_key=None, timeout=20):
    """Put the deployment's signature of a point into the log, and keep the log's entry, once it holds."""
    public = serialization.load_der_public_key(spki)
    pem = public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    proposed = {"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": {
        "data": {"hash": {"algorithm": "sha256", "value": hashlib.sha256(e.raw(e.point_id(point))).hexdigest()}},
        "signature": {"content": base64.b64encode(_der_signature(signature)).decode(),
                      "publicKey": {"content": base64.b64encode(pem).decode()}}}}
    try:
        answer = _json(url.rstrip("/") + "/api/v1/log/entries", json.dumps(proposed).encode(), timeout)
    except (OSError, ValueError) as error:
        if isinstance(error, AnchorError):
            raise
        raise AnchorError(f"{url} did not answer ({error})") from None
    record = _entry(answer, url.rstrip("/"))
    errors, _, _ = rekor_check(record, point, spki, log_key)
    if errors:
        raise AnchorError(f"the log's entry does not hold: {errors[0]}")
    return record


def _note(text):
    """A signed note (C2SP signed-note): its signed text, origin, size, root, and its signature lines."""
    split = text.rfind("\n\n")
    if split < 0 or not text.endswith("\n"):
        raise e.FormatError("the checkpoint is not a signed note")
    body, lines = text[:split + 1], text[split + 2:-1].split("\n")
    head = body.split("\n")
    if len(head) < 4:
        raise e.FormatError("the checkpoint has too few lines")
    try:
        size, root = int(head[1]), base64.b64decode(head[2], validate=True)
    except ValueError:
        raise e.FormatError("the checkpoint's size or root cannot be read") from None
    signatures = []
    for line in lines:
        name, _, sig = line.removeprefix("\u2014 ").partition(" ")
        if not line.startswith("\u2014 ") or not name or not sig:
            raise e.FormatError("a signature line of the checkpoint cannot be read")
        try:
            signatures.append((name, base64.b64decode(sig, validate=True)))
        except ValueError:
            raise e.FormatError("a signature of the checkpoint is not base64") from None
    return body.encode(), head[0], size, root, signatures


def moment(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _verifies(key, signature, data):
    try:
        key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, UnsupportedAlgorithm):
        return False
    return True


def rekor_check(entry, point, spki, log_key=None):
    """What is wrong with a log entry of a point, what it says, and the time the log took it in, once the
    log's key vouches for that. Without the key, only that the entry is of this point and sits under the root
    its proof names is checked."""
    errors, notes = [], []
    try:
        body = base64.b64decode(entry["body"], validate=True)
        spec = json.loads(body)
        hashed = spec["spec"]["data"]["hash"]
        signed = spec["spec"]["signature"]
        given = serialization.load_pem_public_key(base64.b64decode(signed["publicKey"]["content"], validate=True))
        signature = base64.b64decode(signed["content"], validate=True)
        proof = entry["inclusionProof"]
        hashes_ = [bytes.fromhex(h) for h in proof["hashes"]]
        root = bytes.fromhex(proof["rootHash"])
        text, origin, size, checkpoint_root, signatures = _note(proof["checkpoint"])
    except (KeyError, TypeError, ValueError, UnsupportedAlgorithm) as error:
        return [f"the log entry cannot be read ({type(error).__name__})"], notes, None
    digest = e.raw(e.point_id(point))
    if spec.get("kind") != "hashedrekord" or spec.get("apiVersion") != "0.0.1":
        errors.append("the log entry is not a hashedrekord of version 0.0.1")
    if hashed != {"algorithm": "sha256", "value": hashlib.sha256(digest).hexdigest()}:
        errors.append("the log entry is not over this point")
    if not isinstance(given, ec.EllipticCurvePublicKey) or e.spki(given) != spki:
        errors.append("the log entry is under another key than the deployment's")
    elif not _verifies(given, signature, digest):
        errors.append("the deployment's signature in the log entry does not hold")
    if not e.included(proof["logIndex"], proof["treeSize"], e.leaf(body), hashes_, root):
        errors.append("the log entry is not in the tree its proof names")
    if size != proof["treeSize"] or checkpoint_root != root:
        errors.append("the checkpoint is of another tree than the proof")
    if errors:
        return errors, notes, None
    when = moment(entry["integratedTime"])
    if log_key is None:
        notes.append(f"the point stands as entry {entry['logIndex']} of what reads as the log {origin}, taken in at "
                     f"{when}; nobody has vouched for that log yet: name its public key with --rekor-key")
        return errors, notes, None
    der = e.spki(log_key)
    if entry["logID"] != hashlib.sha256(der).hexdigest():
        errors.append("the entry names another log than the key given")
    hint = hashlib.sha256(der).digest()[:4]
    if not any(sig[:4] == hint and _verifies(log_key, sig[4:], text) for _, sig in signatures):
        errors.append("the checkpoint is not signed by the log's key")
    promise = json.dumps({"body": entry["body"], "integratedTime": entry["integratedTime"], "logID": entry["logID"],
                          "logIndex": entry["logIndex"]}, sort_keys=True, separators=(",", ":")).encode()
    try:
        promised = _verifies(log_key, base64.b64decode(entry["signedEntryTimestamp"], validate=True), promise)
    except ValueError:
        promised = False
    if not promised:
        errors.append("the log's signed promise of the entry (its signed entry timestamp) does not hold")
    if errors:
        return errors, notes, None
    notes.append(f"the point stands as entry {entry['logIndex']} of the log {origin}, taken in at {when}, says the log's "
                 "signature: the deployment cannot take it back, and anyone can count the points it put there")
    return errors, notes, when


def log_key(path):
    """A log's public key from a PEM file, from a source you trust."""
    try:
        key = serialization.load_pem_public_key(open(path, "rb").read())
    except (ValueError, UnsupportedAlgorithm):
        raise e.FormatError("the log's key is not a public key in PEM") from None
    if not isinstance(key, ec.EllipticCurvePublicKey):
        raise e.FormatError("the log's key is not an elliptic-curve key; this reader checks ECDSA logs only")
    return key
