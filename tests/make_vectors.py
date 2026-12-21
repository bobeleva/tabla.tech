"""Write vectors/format-1.json. Run it only when the format changes: the file is the format's own proof.

    python tests/make_vectors.py
"""

import hashlib
import json
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import event as e  # noqa: E402
from forge import ME, Forge, rid  # noqa: E402
from test_check import tsa  # noqa: E402

KEY = ec.derive_private_key(int.from_bytes(b"tabla test vectors: not a secret", "big") % e.P256_ORDER, ec.SECP256R1())
CASE = "9f2c" * 8


def canonical():
    for what, value in {
        "the empty object": {}, "keys in UTF-16 order: U+FEFB comes after a pair beyond the BMP": {"\ufefb": 1, "\U0001f600": 2, "a": 3},
        "keys in Cyrillic, Greek and Arabic": {"имя": 1, "όνομα": 2, "اسم": 3, "Z": 4},
        "integers to the edge": [0, 1000, -1, 2**53 - 1, -(2**53 - 1)], "true and false": {"a": True, "b": False},
        "money as text": {"amount": {"decimal": "1234.50"}, "currency": "EUR"},
        "text a spreadsheet would run": ['=HYPERLINK("http://example.invalid")', "+1", "-1", "@SUM(A1)", "\t=1"],
        "control characters and escapes": "\x00\x01\x08\t\n\x0b\x0c\r\x1f \"\\/\x7f\u2028\u2029",
        "an Arabic quotation with tashkeel and presentation forms": "الشَّاهِدُ \ufefb",
        "marks that turn the direction of writing": "a\u202eb\u2066c\u2069\u200f",
        "nested": {"a": [{"b": [[]]}, {}]}}.items():
        yield {"what": what, "json": json.dumps(value), "hex": e.canonical(value).hex()}


def refused():
    for what, data in {
        "an exponent": b"1e3", "a fraction": b"100.0", "minus zero": b"-0", "2^53": b"9007199254740992", "null": b"null",
        "null in an object": b'{"a":null}', "a key twice": b'{"a":1,"a":1}', "keys out of order": b'{"b":1,"a":2}',
        "keys in the order of code points": '{"\ufefb":1,"\U0001f600":2}'.encode(), "a space": b'{"a": 1}', "a line end": b"{}\n",
        "text in NFD": '"e\u0301"'.encode(), "U+FB33, which has no NFC form of its own": '"\ufb33"'.encode(), "a key in NFD": '{"e\u0301":1}'.encode(), "half of a surrogate pair": b'"\\ud800"',
        "an escape where none is due": b'"\\u0061"', "an escaped slash": b'"\\/"', "bytes that are not UTF-8": b'"\xff"',
        "a character Unicode 15.1 does not assign": '"\U000105d2\u0307"'.encode(), "a code point no version assigns": '"\ufffe"'.encode(),
        "a byte order mark": b"\xef\xbb\xbf{}", "not a number": b"NaN", "nothing": b"", "two values": b"{}{}",
        "too deep": b"[" * 66 + b"]" * 66}.items():
        yield {"what": what, "hex": data.hex()}


def event(what, salt, body, **more):
    author = e.key_id(e.spki(KEY.public_key()))
    header = {"v": e.EVENT, "case": CASE, "branch": "main", "stream": "open", "seq": 0, "kind": "case.create", "author": author,
              "recorded_at": "2026-12-19T10:58:03.605Z", "clock": "device", "core": e.name(e.h("core", b"")), "schema": 1,
              "body": e.commitment(salt, body), **more}
    digest = e.event_id(header)
    return {"what": what, "spki": e.b64(e.spki(KEY.public_key())), "salt": e.b64(salt), "body": body, "header": header,
            "hex": e.canonical(header).hex(), "id": digest, "signature": e.sign(KEY, digest)}


def der(tag, *parts):
    content = b"".join(parts)
    length = bytes([len(content)]) if len(content) < 128 else bytes([0x82]) + len(content).to_bytes(2, "big")
    return bytes([tag]) + length + content


def token(point, status=0, kind=e.SIGNED_DATA, what=e.TST_INFO, time=b"20261219110001Z", signers=der(0x30), more=b"", hash_=e.SHA256):
    """What reads as an RFC 3161 response, signed by nobody: the readers say what it is over and when, and leave
    the signature to openssl."""
    oid = lambda text: der(0x06, bytes.fromhex(text))  # noqa: E731
    stamp = der(0x30, der(0x02, b"\x01"), oid("2a03"), der(0x30, der(0x30, oid(hash_)), der(0x04, hashlib.sha256(e.canonical(point)).digest())),
                der(0x02, b"\x01"), der(0x18, time) if time else b"")
    signed = der(0x30, der(0x02, b"\x03"), der(0x31), der(0x30, oid(what), der(0xA0, der(0x04, stamp))), der(0x31, signers))
    return der(0x30, der(0x30, der(0x02, bytes([status]))), der(0x30, oid(kind), der(0xA0, signed))) + more


def files():
    """Whole exports, sound and not: one line of each is where two readers once disagreed, or could."""
    def stamped(lines):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "point"
            path.write_bytes(e.canonical(lines[1]["point"]))
            lines[1]["token"] = e.b64(tsa(Path(folder), path).read_bytes())

    def with_token(**more):
        return lambda lines: lines[1].update(token=e.b64(token(lines[1]["point"], **more)))

    def endless(lines):
        whole = token(lines[1]["point"])
        lines[1]["token"] = e.b64(b"\x30\x80" + whole[4:] + b"\0\0")

    def put_back(f):
        gone = f.put(1, "use", {"shows": "one"})
        f.add("conf", "number.assign", {"record": rid(1), "number": "U1"})
        f.add("conf", "erase", {"events": [gone], "records": [rid(1)], "ground": "the NDA"})
        f.forget(gone)
        f.put(1, "use", {"shows": "another"}, prior=gone)

    def small(f):
        f.put(1, "act", {"kind": "said", "at": {"on": "2026-12-19"}})

    def same_act(f, **more):
        first = f.put(1, "act", {"kind": "said", "at": {"on": "2026-12-19"}})
        f.put(1, "act", {"kind": "said", "at": {"on": "2026-12-19"}, "note": "more"}, prior=first)

    def proposal(f, content, changed):
        models = e.new_key()
        f.add("open", "key.add", Forge.key_body(models, "orchestrator"))
        f.put(9, "actor", {"name": "A model"})
        offer = {"record": rid(1), "type": "input"}
        digest = f.add("conf", "ai.propose", {**offer, "content": {"data": 1}, "model": {"ref": rid(9)}, "prompt": "sha256:" + "1" * 64,
                                              "input": "sha256:" + "2" * 64}, key=models)
        f.add("conf", "ai.accept", {**offer, "content": content, "proposal": digest, "changed": changed})

    def opened(f):
        f.put(1, "actor", {"name": "A witness", "met": {"ref": ME}, "file": {"ref": rid(2), "stream": "lpp-lit"}}, stream="pd")
        f.show("conf", f.streams["pd"][0])

    def opened_with(**more):
        def make(f):
            f.put(1, "actor", {"name": "A witness"}, stream="pd")
            line = f.streams["pd"][0]
            f.show("conf", line, event={**line["event"], **more})
        return make

    def headed(**more):
        return lambda f: f.add("conf", "record.put", {"record": rid(1), "type": "claim", "content": {}}, **more)

    def line(n, **more):
        return lambda lines: lines[n].update(more)

    def head(**more):
        return lambda lines: next(x for x in lines if "head" in x)["head"].update(more)

    for what, sound, make, change in (
            ("a small one", True, small, None), ("under a time-stamp", True, small, stamped),
            ("a date that is an object, and has not changed", True, same_act, None),
            ("a proposal of 1 accepted as 1", True, lambda f: proposal(f, {"data": 1}, False), None),
            ("a proposal of 1 accepted as true, and said to be changed", True, lambda f: proposal(f, {"data": True}, True), None),
            ("a proposal of 1 accepted as true, and said to be unchanged", False, lambda f: proposal(f, {"data": True}, False), None),
            ("an event opened to others, which names a closed record", True, opened, None),
            ("an opened event whose stream is a list", False, opened_with(stream=["pd"]), None),
            ("a line end after a digest", False, headed(core="sha256:" + "0" * 64 + "\n"), None),
            ("a line end after an id", False, lambda f: f.put(1, "act", {"by": {"ref": ME + "\n"}}), None),
            ("a line end after a decimal", False, lambda f: f.put(1, "input", {"data": {"decimal": "1.5\n"}}), None),
            ("a line end after a time", False, headed(recorded_at="2026-12-19T10:30:00.000Z\n"), None),
            ("a line end in a body, where the schema has a pattern", False, lambda f: f.add("conf", "record.retract", {
                "record": rid(1) + "\n", "prior": f.put(1, "claim", {}), "reason": "wrong"}), None),
            ("a year in Arabic digits", False, headed(recorded_at="\u0662\u0660\u0662\u0666-12-19T10:30:00.000Z"), None),
            ("a month and an hour no calendar has", False, headed(recorded_at="2026-00-19T25:30:00.000Z"), None),
            ("the thirtieth of February", False, headed(recorded_at="2026-02-30T10:30:00.000Z"), None),
            ("a decimal in Arabic digits", False, lambda f: f.put(1, "input", {"data": {"decimal": "\u0661.\u0665"}}), None),
            ("merged, in an event that merges nothing", False, headed(merged={}), None), ("another branch", False, headed(branch="4" * 32), None),
            ("a schema of another version", False, headed(schema=999), None), ("seq is true", False, small, lambda x: x[4]["event"].update(seq=True)),
            ("a kind from a later stage", False, lambda f: f.add("conf", "merge", {}), None),
            ("the place under the point is true", False, small, head(place=True)), ("the size of a journal is text", False, small, head(size="3")),
            ("another field in the head of a journal", False, small, head(note="x")), ("another field in an event's line", False, small, line(-1, note="x")),
            ("another field in the point's line", False, small, line(1, note="x")), ("withheld is a number", False, small, line(0, withheld=0)),
            ("a use erased, with its number, and written again", True, put_back, None),
            ("what reads as a time-stamp", True, small, with_token()), ("a time-stamp that was refused", False, small, with_token(status=2)),
            ("a time-stamp nobody signed", False, small, with_token(signers=b"")), ("a time-stamp without a time", False, small, with_token(time=b"")),
            ("a time-stamp in local time", False, small, with_token(time=b"20261219110001")),
            ("a time-stamp that is something else signed", False, small, with_token(what="2a864886f70d010701")),
            ("a time-stamp that is not signed data", False, small, with_token(kind="2a864886f70d010701")),
            ("a time-stamp over SHA-1", False, small, with_token(hash_="2b0e03021a")),
            ("a time-stamp with a byte after it", False, small, with_token(more=b"\0")), ("a time-stamp without its length", False, small, endless),
            ("a point dated more than five minutes after its time-stamp", False, small, with_token(time=b"20261218105959Z")),
            ("a point dated ten minutes after its time-stamp", False, small, with_token(time=b"20261219105000Z")),
            ("a point dated four minutes after its time-stamp", True, small, with_token(time=b"20261219105600Z")),
            ("rubbish for a time-stamp", False, small, line(1, token="AAAA")), ("a salt without its content", False, small, lambda x: x[-1].pop("body")),
            ("a point that names one before it, and is the first", False, small, lambda x: x[1]["point"].update(prev="sha256:" + "0" * 64))):
        f = Forge()
        make(f)
        with tempfile.TemporaryDirectory() as folder:
            data = Path(f.write(Path(folder) / "pack", change=change)).read_bytes()
        yield {"what": what, "sound": sound, "lines": data.decode().split("\n")[:-1]}


def main():
    trees = []
    for size in (1, 2, 3, 7, 8, 1000):
        leaves = [e.leaf(f"leaf {i}".encode()) for i in range(size)]
        picks = sorted({0, size // 2, size - 1})
        trees.append({"size": size, "leaves": "leaf 0, leaf 1, … as UTF-8", "root": e.name(e.root(leaves)),
                      "inclusion": [{"index": i, "proof": [e.name(p) for p in e.inclusion(i, leaves)]} for i in picks],
                      "consistency": [{"old": o, "proof": [e.name(p) for p in e.consistency(o, leaves)]}
                                      for o in sorted({1, max(1, size // 2), size})]})
    heads, tree = [], e.root([e.leaf(b"leaf 0")])
    for what, salt in (("at one point", bytes(range(32))), ("the same head at the next point", bytes(range(32, 64)))):
        journal = {"case": CASE, "branch": "main", "stream": "conf"}
        heads.append({"what": what, "journal": journal, "salt": e.b64(salt), "root": e.name(tree), "size": 1,
                      "leaf": e.name(e.head_leaf(salt, e.journal_id(**journal), tree, 1))})
    points, last = [], None
    for seq in (0, 1):
        point = {"v": e.POINT, "deployment": "1a2b" * 8, "seq": seq, "at": f"2026-12-19T1{seq}:00:00.000Z", "root": heads[seq]["leaf"], "size": 1}
        if last:
            point["prev"] = last
        last = e.point_id(point)
        points.append({"point": point, "id": last})
    first = event("the smallest", bytes(32), {})
    vectors = {
        "format": e.EVENT, "edition": "1.2", "canonical": list(canonical()), "refused": list(refused()),
        "events": [first, event("with a reference, a decimal and a predecessor", bytes(range(32)), {
            "record": "0" * 31 + "1", "type": "finding", "content": {"title": "Ключи в коде", "by": {"ref": "0" * 31 + "2"},
            "source": {"ref": "0" * 31 + "3", "stream": "pd"}, "cost": {"decimal": "0.50"}}}, seq=1, kind="record.put", stream="conf", prev=first["id"])],
        "trees": trees, "heads": heads, "points": points, "files": list(files()), "audience": {s: list(c) for s, c in e.AUDIENCE.items()}}
    path = ROOT / "vectors" / "format-1.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(vectors, ensure_ascii=True, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
