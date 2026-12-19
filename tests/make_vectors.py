"""Write vectors/format-1.json. Run it only when the format changes: the file is the format's own proof.

    python tests/make_vectors.py
"""

import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import event as e  # noqa: E402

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
        "trees": trees, "heads": heads, "points": points, "audience": {s: list(c) for s, c in e.AUDIENCE.items()}}
    path = ROOT / "vectors" / "format-1.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(vectors, ensure_ascii=True, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
