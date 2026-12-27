"""Familiar writing (vint/informal.py): an informal question gets the same computed answer as its standard form, the
reading is said, pasted data is never rewritten, and a real word or a protocol name is never "corrected". The
informal variants are generated from standard questions with a seed."""
import random
import zlib

import pytest

from vint import informal
from vint.solve import solve

SEEDS = [zlib.crc32(f"informal-{i}".encode()) for i in range(8)]
SHORT = [("combien", "cb"), ("pour", "pr"), ("d'hôtes", "dhotes"), ("c'est quoi", "c koi"), ("temps", "tps"), ("télécharger", "dl")]


def slip(word, rnd):
    i = rnd.randrange(1, len(word) - 1)
    k = rnd.choice(["drop", "swap", "double"])
    return word[:i] + word[i + 1:] if k == "drop" else word[:i] + word[i + 1] + word[i] + word[i + 2:] if k == "swap" and i + 2 <= len(word) else word[:i] + word[i] + word[i:]


def standard(rnd):
    p = rnd.randint(8, 30)
    a = f"10.{rnd.randint(0, 255)}.{rnd.randint(0, 255)}.{rnd.randint(1, 254)}"
    xs = [rnd.randint(1, 99) for _ in range(rnd.randint(3, 7))]
    size, rate = rnd.choice([1, 2, 5, 10, 50]), rnd.choice([10, 100, 1000])
    return [f"combien d'hôtes utilisables dans un /{p} ?", f"c'est quoi le masque d'un /{p} ?", f"quelle est l'adresse de broadcast de {a}/{p} ?",
            f"calcule la moyenne de {', '.join(map(str, xs))} ?", f"temps pour télécharger {size} Go à {rate} Mbit/s ?"]


@pytest.mark.parametrize("seed", SEEDS)
def test_an_informal_question_gets_the_standard_answer(seed):
    rnd = random.Random(seed)
    for q in standard(rnd):
        want = solve(q, lang="fr")
        assert want is not None, q
        variant = q
        for a, b in SHORT:
            if a in variant and rnd.random() < 0.8:
                variant = variant.replace(a, b)
        if "moyenne" in variant and rnd.random() < 0.5:
            variant = variant.replace("moyenne", slip("moyenne", rnd)).replace(", ", " ")
        if rnd.random() < 0.5:
            variant = variant.rstrip(" ?")
        got = solve(variant, lang="fr")
        assert got is not None and got.value == want.value, (q, variant)
        if variant != q and got.data.get("read_as"):
            assert got.statements[0].text.startswith("Lu comme : «")


def test_a_question_solved_as_written_is_not_rewritten():
    r = solve("combien d'hôtes utilisables dans un /26 ?", lang="fr")
    assert "read_as" not in r.data and not r.text.startswith("Lu comme")


@pytest.mark.parametrize("text", [
    "c koi le stp ?",
    "c'est quoi la porte de la salle serveur ?",
    "Nmap scan report for cb (10.0.0.1)\n22/tcp open ssh",
    "12:00:01.100 IP 192.168.1.20.51514 > 10.0.0.5.22: Flags [S], seq 1",
    "default via 192.168.1.1 dev eth0 proto dhcp metric 100",
])
def test_words_that_are_not_slips_and_data_stay(text):
    out, _ = informal.normalize(text)
    for line_in, line_out in zip(text.split("\n"), out.split("\n")):
        if informal._data_line(line_in):
            assert line_in == line_out
    assert "stp" in out.lower() or "stp" not in text.lower()
    assert "porte" in out or "porte" not in text


def test_a_slip_is_corrected_only_towards_one_word():
    assert informal._slip("moyene") == "moyenne"
    assert informal._slip("porte") is None and informal._slip("formes") is None
    assert informal._slip("xyzxyzxyz") is None


def test_command_options_are_left_as_typed():
    from vint.informal import normalize
    assert "ping -c 3 8.8.8.8" in normalize("j ai fait ping -c 3 8.8.8.8 et rien")[0]
    assert normalize("tcpdump -c 10 -i eth0 c normal ?")[0] == "tcpdump -c 10 -i eth0 c'est normal ?"
