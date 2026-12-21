"""The bytes of the journal: canonical JSON, hashes, ids, commitments, signatures, trees, streams.

After docs/event-format.md, edition 1.2. Nothing here reads a case or a database. verify/verify.mjs is a
second implementation of the same rules that shares no code with this one; tests hold the two to the same bytes.
"""

import base64
import hashlib
import json
import re
import subprocess
import tempfile
import unicodedata
from datetime import datetime, timedelta
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

EVENT, POINT, PACK = "tabla-event/1", "tabla-point/1", "tabla-pack/1"
MAX_INT = 2**53 - 1
MAX_DEPTH = 64
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
HEX16 = re.compile(r"[0-9a-f]{32}")
STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z")
HEADER = {"v", "case", "branch", "stream", "seq", "kind", "author", "recorded_at", "clock", "core", "schema", "body"}
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


# NFC is settled only for characters a version of Unicode assigns; readers with other versions would disagree.
LATER = re.compile("[" + "".join("-".join(chr(int(c, 16)) for c in part.split("-")) for part in json.loads(
    (Path(__file__).resolve().parent.parent / "schema" / "unicode.json").read_text(encoding="utf-8"))["later"].split()) + "]")


class FormatError(ValueError):
    """The bytes or the values are not what the format allows."""


# Canonical bytes (RFC 8785), over a narrower set of values than JSON: no null, no fractions, NFC strings.

def check_text(text):
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise FormatError("a string holds half of a surrogate pair") from None
    if text.isascii():
        return
    if LATER.search(text) or any(unicodedata.category(c) == "Cn" for c in text):
        raise FormatError(f"a string holds a character Unicode 15.1 does not assign: {text[:40]!r}")
    if not unicodedata.is_normalized("NFC", text):
        raise FormatError(f"a string is not in NFC: {text[:40]!r}")


def check_value(value, depth=0):
    if depth > MAX_DEPTH:
        raise FormatError(f"nested deeper than {MAX_DEPTH}")
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        if abs(value) > MAX_INT:
            raise FormatError(f"an integer beyond 2^53-1: {value}")
    elif isinstance(value, str):
        check_text(value)
    elif isinstance(value, list):
        for item in value:
            check_value(item, depth + 1)
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise FormatError(f"a key is not a string: {key!r}")
            check_text(key)
            check_value(item, depth + 1)
    elif value is None:
        raise FormatError("null: leave the field out")
    elif isinstance(value, float):
        raise FormatError(f"a number with a fraction: {value}; write it as {{\"decimal\": \"…\"}}")
    else:
        raise FormatError(f"not a JSON value: {type(value).__name__}")


def canonical(value):
    """The bytes a value is hashed as."""
    check_value(value)
    return _write(value).encode("utf-8")


def _write(value):
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(f"{_write(k)}:{_write(value[k])}" for k in keys) + "}"
    if isinstance(value, list):
        return "[" + ",".join(map(_write, value)) + "]"
    if isinstance(value, bool):
        return "true" if value else "false"
    return json.dumps(value, ensure_ascii=False)


def parse(data):
    """A value from its canonical bytes. Bytes that are not the canonical form of what they say are refused,
    which refuses a repeated key, an exponent, -0, stray spaces and any other order of keys with them."""
    def fraction(text):
        raise FormatError(f"a number with a fraction or an exponent: {text}")

    try:
        value = json.loads(data.decode("utf-8"), parse_float=fraction, parse_constant=fraction)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise FormatError(f"not JSON in UTF-8: {error}") from None
    except ValueError as error:
        raise FormatError(str(error)) from None
    if canonical(value) != data:
        raise FormatError("not the canonical form of what it says (RFC 8785)")
    return value


# Hashes.

def h(label, data):
    return hashlib.sha256(b"tabla/v1/" + label.encode() + b"\x00" + data).digest()


def name(digest):
    return "sha256:" + digest.hex()


def raw(text):
    if not isinstance(text, str) or not DIGEST.fullmatch(text):
        raise FormatError(f"not a digest: {text!r}")
    return bytes.fromhex(text[7:])


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text):
    try:
        data = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except (ValueError, TypeError):
        raise FormatError("not base64url") from None
    if b64(data) != text:
        raise FormatError("not base64url without padding")
    return data


def event_id(header):
    return name(h("event", canonical(header)))


def commitment(salt, body):
    if len(salt) != 32:
        raise FormatError("a salt is 32 bytes")
    return name(h("body", salt + canonical(body)))


def point_id(point):
    return name(h("point", canonical(point)))


def journal_id(case, branch, stream):
    return h("journal", canonical({"case": case, "branch": branch, "stream": stream}))


def head_leaf(salt, journal, root, size):
    """A journal's head as the deployment's tree holds it: fresh salt at each point, so a leaf says nothing."""
    if len(salt) != 32 or len(journal) != 32 or len(root) != 32:
        raise FormatError("a head is made of 32-byte parts")
    return h("head", salt + journal + root + size.to_bytes(8, "big"))


# Trees, exactly as RFC 9162, section 2.1. Leaves go in as their hashes.

def leaf(data):
    return hashlib.sha256(b"\x00" + data).digest()


def node(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n):
    return 1 << ((n - 1).bit_length() - 1)


def root(leaves):
    if not leaves:
        return hashlib.sha256(b"").digest()
    level = list(leaves)
    while len(level) > 1:
        pairs = [node(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        level = pairs + level[len(level) & ~1:]
    return level[0]


def inclusion(index, leaves):
    if not 0 <= index < len(leaves):
        raise FormatError(f"no leaf {index} in a tree of {len(leaves)}")
    proof = []
    while len(leaves) > 1:
        k = _split(len(leaves))
        if index < k:
            proof.append(root(leaves[k:]))
            leaves = leaves[:k]
        else:
            proof.append(root(leaves[:k]))
            index, leaves = index - k, leaves[k:]
    return proof[::-1]


def included(index, size, leaf_hash, proof, expected):
    """RFC 9162, section 2.1.3.2."""
    if type(index) is not int or type(size) is not int or not 0 <= index < size:
        return False
    fn, sn, r = index, size - 1, leaf_hash
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node(p, r)
            while not fn & 1 and fn:
                fn, sn = fn >> 1, sn >> 1
        else:
            r = node(r, p)
        fn, sn = fn >> 1, sn >> 1
    return sn == 0 and r == expected


def consistency(old, leaves):
    """RFC 9162, section 2.1.4.1: what shows that the first `old` leaves are still there, in place."""
    if not 0 < old <= len(leaves):
        raise FormatError(f"no tree of {old} inside a tree of {len(leaves)}")

    def subproof(m, d, whole):
        if m == len(d):
            return [] if whole else [root(d)]
        k = _split(len(d))
        if m <= k:
            return subproof(m, d[:k], whole) + [root(d[k:])]
        return subproof(m - k, d[k:], False) + [root(d[:k])]

    return subproof(old, leaves, True)


def consistent(old, new, old_root, new_root, proof):
    """RFC 9162, section 2.1.4.2."""
    if not 0 < old <= new:
        return False
    if old == new:
        return not proof and old_root == new_root
    proof = list(proof)
    if old & (old - 1) == 0:
        proof.insert(0, old_root)
    if not proof:
        return False
    fn, sn = old - 1, new - 1
    while fn & 1:
        fn, sn = fn >> 1, sn >> 1
    fr = sr = proof[0]
    for c in proof[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = node(c, fr), node(c, sr)
            while not fn & 1 and fn:
                fn, sn = fn >> 1, sn >> 1
        else:
            sr = node(sr, c)
        fn, sn = fn >> 1, sn >> 1
    return sn == 0 and fr == old_root and sr == new_root


# Keys and signatures: ES256 over the 32 bytes of an id, kept as R || S.

def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def spki(public):
    return public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def public_key(der):
    try:
        key = serialization.load_der_public_key(der)
    except ValueError:
        raise FormatError("not a public key") from None
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1" or spki(key) != der:
        raise FormatError("not a P-256 public key in its one DER form")
    return key


def key_id(der):
    return name(h("key", der))


def sign(private, digest):
    """Always the low S of the two that hold: a signature written here has one form. Readers of edition 1.2 still
    take the high S of journals written before, which is safe because trees and points are over ids, never over
    signatures: the other form of a signature changes no event and no root."""
    r, s = decode_dss_signature(private.sign(raw(digest), ec.ECDSA(hashes.SHA256())))
    s = min(s, P256_ORDER - s)
    return {"alg": "ES256", "key": key_id(spki(private.public_key())),
            "sig": b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))}


def signed(public, digest, signature):
    if signature.get("alg") != "ES256" or set(signature) != {"alg", "key", "sig"}:
        return False
    data = unb64(signature["sig"])
    if len(data) != 64:
        return False
    r, s = int.from_bytes(data[:32], "big"), int.from_bytes(data[32:], "big")
    if not (0 < r < P256_ORDER and 0 < s < P256_ORDER):
        return False
    try:
        public.verify(encode_dss_signature(r, s), raw(digest), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


# Headers.

def check_header(header):
    """The fields of a header and their shapes; what they refer to is checked with the journal."""
    if not isinstance(header, dict) or set(header) - {"prev"} != HEADER:
        raise FormatError("a header has the wrong fields")
    if header["v"] != EVENT:
        raise FormatError(f"version {header['v']!r} is not {EVENT}")
    if not isinstance(header["case"], str) or not HEX16.fullmatch(header["case"]):
        raise FormatError("case is 16 bytes in hex")
    if header["branch"] != "main":
        raise FormatError("branches are not written in this stage")
    if not isinstance(header["stream"], str) or header["stream"] not in AUDIENCE:
        raise FormatError(f"no such stream: {header['stream']!r}")
    if type(header["seq"]) is not int or header["seq"] < 0 or type(header["schema"]) is not int or header["schema"] != 1:
        raise FormatError("seq is an integer from 0, and schema is 1")
    if ("prev" in header) != (header["seq"] > 0):
        raise FormatError("prev is there from seq 1 on, and only then")
    for field in ("author", "core", "body") + (("prev",) if "prev" in header else ()):
        raw(header[field])
    check_moment(header["recorded_at"])
    for field in ("kind", "clock"):
        if not isinstance(header[field], str) or not header[field]:
            raise FormatError(f"{field} is missing")


# Streams: the ground on which an event is closed decides the journal it lies in, and who may read it.
# yes, no, or decision: opened by an event of its own, never by default. A lawyer has yet to check every cell.

RECIPIENTS = ("team", "client", "counsel", "expert", "other_side", "court")
YES, NO, ASK = "yes", "no", "decision"
AUDIENCE = {
    #               team client counsel expert other court
    "open":         (YES, YES, YES, YES, YES, YES),
    "lpp-advice":   (YES, YES, YES, NO, NO, NO),
    "lpp-lit":      (YES, YES, YES, NO, NO, NO),
    "wp":           (YES, YES, YES, NO, YES, NO),
    "conf":         (YES, YES, YES, ASK, ASK, ASK),
    "pd":           (YES, ASK, YES, ASK, ASK, ASK),
    "expert-draft": (YES, YES, YES, YES, NO, NO),
    "court":        (ASK, ASK, ASK, ASK, ASK, YES),
    "view-only":    (YES, ASK, ASK, ASK, YES, ASK),
    "clean-team":   (ASK, NO, YES, ASK, YES, ASK),
    "buyer-draft":  (YES, NO, ASK, NO, NO, NO),
    "log":          (YES, NO, NO, NO, NO, ASK),
}


def may_read(recipient, stream):
    if recipient not in RECIPIENTS:
        raise FormatError(f"no such recipient: {recipient!r}")
    return AUDIENCE[stream][RECIPIENTS.index(recipient)]


def open_to_readers_of(stream, target):
    """Everyone who reads `stream` by default also reads `target` by default."""
    return all(may_read(r, target) == YES for r in RECIPIENTS if may_read(r, stream) == YES)


# References and decimals inside a body. Both are objects of a reserved shape, and an object of that shape
# is nothing else: text is never taken for one.

DECIMAL = re.compile(r"-?(0|[1-9][0-9]*)\.[0-9]+")


def references(value):
    """Every reference in a body: {"ref": record id}, with the stream named when the target is closed to a
    reader of this event. A reference or a decimal of the wrong shape is refused."""
    if isinstance(value, dict):
        if "ref" in value and set(value) <= {"ref", "stream"}:
            if not isinstance(value["ref"], str) or not HEX16.fullmatch(value["ref"]):
                raise FormatError("a reference names a record by its 16 bytes in hex")
            if "stream" in value and (not isinstance(value["stream"], str) or value["stream"] not in AUDIENCE):
                raise FormatError("a reference names no such stream")
            yield value
        elif set(value) == {"decimal"}:
            if not isinstance(value["decimal"], str) or not DECIMAL.fullmatch(value["decimal"]):
                raise FormatError("a decimal is text like 1234.50")
        else:
            for item in value.values():
                yield from references(item)
    elif isinstance(value, list):
        for item in value:
            yield from references(item)


def check_moment(text):
    """A time of the journal, and one that the calendar has."""
    try:
        if STAMP.fullmatch(text) and datetime.fromisoformat(text.replace("Z", "+00:00")):
            return
    except (TypeError, ValueError):
        pass
    raise FormatError(f"a time is UTC with milliseconds, 2026-12-19T10:58:03.605Z, and not {text!r}")


# An RFC 3161 response, read by the place of each part in its DER and not by search. This says what a token is
# over and what time it names; who signed it only openssl can tell, with a certificate the reader trusts.

SIGNED_DATA, TST_INFO, SHA256 = "2a864886f70d010702", "2a864886f70d0109100104", "608648016503040201"


def _der(data, tag):
    """The content of the value that stands first, and what comes after it."""
    if len(data) < 2 or data[0] != tag or data[1] in (0x80, 0xFF):
        raise FormatError("not an RFC 3161 response in DER")
    length, start = data[1], 2
    if length > 127:
        start += length & 127
        if start > 6 or start > len(data):
            raise FormatError("not an RFC 3161 response in DER")
        length = int.from_bytes(data[2:start], "big")
    if start + length > len(data):
        raise FormatError("not an RFC 3161 response in DER")
    return data[start:start + length], data[start + length:]


def _last(data, *tags):
    for tag in tags:
        _, data = _der(data, tag)
    return data


def stamped(token):
    """The SHA-256 a token is over, and its time as the journal writes times."""
    response, rest = _der(token, 0x30)
    status, content = _der(response, 0x30)
    granted, _ = _der(status, 0x02)
    if rest or granted not in (b"\0", b"\1"):
        raise FormatError("the time-stamp was not granted, or something follows it")
    content, rest = _der(content, 0x30)
    kind, signed = _der(content, 0x06)
    signed = _der(_der(signed, 0xA0)[0], 0x30)[0]
    parts = _last(signed, 0x02, 0x31)
    info, parts = _der(parts, 0x30)
    while parts and parts[0] in (0xA0, 0xA1):  # certificates, revocation lists
        parts = _der(parts, parts[0])[1]
    signers, after = _der(parts, 0x31)
    what, info = _der(info, 0x06)
    if rest or after or not signers or kind.hex() != SIGNED_DATA or what.hex() != TST_INFO:
        raise FormatError("not a time-stamp that somebody signed")
    stamp = _der(_der(_der(info, 0xA0)[0], 0x04)[0], 0x30)[0]
    over, stamp = _der(_last(stamp, 0x02, 0x06), 0x30)
    how, digest = _der(over, 0x30)
    if _der(how, 0x06)[0].hex() != SHA256:
        raise FormatError("the time-stamp is not over SHA-256")
    when = _der(_last(stamp, 0x02), 0x18)[0]
    if not re.fullmatch(rb"[0-9]{14}(\.[0-9]+)?Z", when):
        raise FormatError("the time-stamp names no time in UTC")
    t = when.decode()
    when = f"{t[:4]}-{t[4:6]}-{t[6:8]}T{t[8:10]}:{t[10:12]}:{t[12:14]}.{(t[15:-1] + '000')[:3]}Z"
    check_moment(when)
    return _der(digest, 0x04)[0], when


# How far a point may be dated after its own time-stamp before its clock is taken to be wrong: the skew of an
# honest clock, not a day in which a history could be written again.
SKEW = timedelta(minutes=5)


def skew_after(moment):
    """The latest time a point stamped at this moment may carry."""
    later = datetime.fromisoformat(moment.replace("Z", "+00:00")) + SKEW
    return later.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class NoAttime(RuntimeError):
    """This openssl cannot check a token as at its own time."""


def vouched(data, token, ca, when=None):
    """Whether the token over these bytes was signed by the authority whose certificate this is. With the
    token's own time, the chain is checked as at that time, so that a stamp outlives the expiry of its
    authority's certificate. Revocation is not checked. An openssl that cannot check as at a time is refused,
    never quietly asked about the present instead."""
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / "p").write_bytes(data)
        (Path(folder) / "t").write_bytes(token)
        command = ["openssl", "ts", "-verify", "-data", f"{folder}/p", "-in", f"{folder}/t", "-CAfile", str(ca)]
        if when is not None:
            at = int(datetime.fromisoformat(when.replace("Z", "+00:00")).timestamp())
            command += ["-attime", str(at)]
        run = subprocess.run(command, capture_output=True, text=True)
        if when is not None and "Verification: OK" not in run.stdout and "attime" in run.stderr.lower():
            raise NoAttime("this openssl cannot check a time-stamp as at its own time (-attime); use OpenSSL 1.1 or later")
    return "Verification: OK" in run.stdout


def high_s(signature):
    """Whether a signature is in the high-S form, which this program never writes."""
    data = unb64(signature["sig"])
    return len(data) == 64 and int.from_bytes(data[32:], "big") > P256_ORDER // 2
