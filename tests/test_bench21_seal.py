"""The sealing tool of the Vint 2.1 bench (eval/bench21/seal.py) and the wall around the reserved part.

A test passphrase is given directly here; the real one is only ever typed in the owner's terminal."""
import json
import os
import pathlib
import re
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "eval" / "bench21"))
import schema  # noqa: E402
import seal  # noqa: E402

PASS = "une phrase de test assez longue"


def item(i, family="toy", **kw):
    x = {"id": f"t-{i}", "lang": "fr", "axis": "reasoning", "family": family,
         "turns": [f"Combien font {i} et {i + 1} ensemble, en tout ?"], "expect": {"num": 2 * i + 1}}
    x.update(kw)
    return x


def write_generator(tmp_path, family="toy"):
    p = tmp_path / "gen.py"
    p.write_text(f"""
import random
def generate(seed, n):
    r = random.Random(seed)
    out = []
    for i in range(n):
        a = r.randrange(10 ** 6)
        out.append({{"id": f"g-{{i}}", "lang": "en", "axis": "generalisation", "family": "{family}",
                    "turns": [f"Reserved toy {{a}}: how much is {{a}} plus one?"], "expect": {{"num": a + 1}}}})
    return out
""")
    return p


def test_parts_grade_each_sub_question():
    ok = item(1, expect={"parts": [{"num": 3}, {"any": ["oui", "yes"]}], "none": ["port 30/tcp"]})
    assert schema.check(ok) is ok
    with pytest.raises(schema.Invalid, match="at least two"):
        schema.check(item(1, expect={"parts": [{"num": 3}]}))
    with pytest.raises(schema.Invalid, match="do not nest"):
        schema.check(item(1, expect={"parts": [{"num": 3}, {"parts": [{"num": 1}, {"num": 2}]}]}))
    with pytest.raises(schema.Invalid, match="part 2: expect needs"):
        schema.check(item(1, expect={"parts": [{"num": 3}, {"first": True}]}))
    with pytest.raises(schema.Invalid, match="part 1: unknown"):
        schema.check(item(1, expect={"parts": [{"nmu": 3}, {"num": 2}]}))
    with pytest.raises(schema.Invalid, match="none must be"):
        schema.check(item(1, expect={"parts": [{"num": 3}, {"num": 2}], "none": []}))


def test_round_trip():
    plain = json.dumps({"items": [item(1)]}).encode()
    blob, salt, mac = seal.encrypt(plain, PASS)
    assert plain not in blob and b"Combien" not in blob
    assert seal.decrypt(blob, PASS, salt, mac) == plain


def test_wrong_passphrase_is_refused_before_decrypting():
    blob, salt, mac = seal.encrypt(b"secret scenarios", PASS)
    with pytest.raises(seal.SealError, match="phrase secrète fausse"):
        seal.decrypt(blob, PASS + "x", salt, mac)


def test_changed_file_is_refused():
    blob, salt, mac = seal.encrypt(b"secret scenarios", PASS)
    bad = blob[:-1] + bytes([blob[-1] ^ 1])
    with pytest.raises(seal.SealError):
        seal.decrypt(bad, PASS, salt, mac)


def test_schema_refuses_malformed():
    with pytest.raises(schema.Invalid, match="lang"):
        schema.check(item(1, lang="de"))
    with pytest.raises(schema.Invalid, match="expect needs"):
        schema.check(item(1, expect={"first": True}))
    with pytest.raises(schema.Invalid, match="abstention"):
        schema.check(item(1, expect={"abstain": True, "num": 3}))
    with pytest.raises(schema.Invalid, match="twice"):
        schema.check_all([item(1), item(1)])


def test_signature_ignores_values():
    assert schema.signature(item(3)) == schema.signature(item(41))
    assert schema.signature(item(3)) != schema.signature(item(3, turns=["Une autre question sur 3 ?"]))


def test_seal_and_verify(tmp_path, monkeypatch):
    gen = write_generator(tmp_path)
    human = tmp_path / "human.yaml"
    human.write_text("- lang: fr\n  question: \"Mon PC n'a qu'une adresse 169.254.10.3 : que se passe-t-il ?\"\n"
                     "  expect:\n    any: [dhcp]\n")
    monkeypatch.setattr(seal, "DEV", str(tmp_path / "no-dev.jsonl"))
    monkeypatch.setattr(seal, "ask_passphrase", lambda confirm=True: PASS)
    monkeypatch.setattr("builtins.input", lambda prompt="": "o")
    out = tmp_path / "sealed"
    assert seal.main(["seal", "--generator", str(gen), "--human", str(human), "--out", str(out)]) == 0
    assert not gen.exists()  # the plain generator is gone, a copy is sealed
    m = json.loads((out / "MANIFEST.json").read_text())
    assert m["items"] == 2000 and m["counts"]["source:human"] == 1 and m["counts"]["source:generated"] == 1999
    blob = (out / "reserved.enc").read_bytes()
    assert b"Reserved toy" not in blob and b"169.254" not in blob
    assert seal.main(["verify", "--dir", str(out), "--full"]) == 0
    bundle = json.loads(seal.decrypt(blob, PASS, bytes.fromhex(m["hmac_salt"]), m["hmac_sha256"]))
    assert len(bundle["items"]) == 2000 and "def generate" in bundle["generator"]["source"]
    # a second seal never overwrites the first
    assert seal.main(["seal", "--generator", str(write_generator(tmp_path)), "--out", str(out)]) == 1


def test_overlap_with_development_is_refused(tmp_path, monkeypatch):
    dev = tmp_path / "dev.jsonl"
    dev.write_text(schema.dumps([item(1, family="toy")]))
    monkeypatch.setattr(seal, "DEV", str(dev))
    with pytest.raises(seal.SealError, match="1 familles communes"):
        seal.build(str(write_generator(tmp_path, family="toy")), [], b"s" * 32)
    items, _, _ = seal.build(str(write_generator(tmp_path, family="other")), [], b"s" * 32)
    assert len(items) == 2000


def test_vint_never_touches_the_reserved_part():
    """No module of Vint, and no bench runner but the sealing tool, names the sealed files or imports the tool."""
    pat = re.compile(r"reserved\.enc|runs/vint21/sealed|bench21[./]seal|import seal\b")
    hits = []
    for base in ("vint", "training"):
        for p in (ROOT / base).rglob("*.py"):
            if pat.search(p.read_text(encoding="utf-8", errors="ignore")):
                hits.append(str(p.relative_to(ROOT)))
    assert hits == []
