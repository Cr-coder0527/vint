"""Levels of explanation (vint/audience.py) on answers the engine computes: what each level adds, that the result,
the assumptions and the limits stay at every level, and that the administrator's commands only read."""
import ipaddress
import random
import zlib

import pytest

from vint import audience
from vint.solve import solve

SEEDS = [zlib.crc32(f"audience-{i}".encode()) for i in range(8)]
WRITES = r"\b(?:rm|kill|reboot|shutdown|systemctl (?:stop|restart|disable)|iptables -[ADIF]|ufw (?:deny|allow|delete|reset)|ip (?:addr|route|link) (?:add|del|set|flush)|ifdown|chmod|chown|mv|dd|mkfs|sysctl -w|tc qdisc (?:add|del))\b"


def subnet(rnd):
    p = rnd.randint(8, 30)
    a = f"10.{rnd.randint(0, 255)}.{rnd.randint(0, 255)}.{rnd.randint(1, 254)}"
    return a, p


@pytest.mark.parametrize("seed", SEEDS)
def test_every_level_keeps_the_answer(seed):
    rnd = random.Random(seed)
    a, p = subnet(rnd)
    q = f"Quelle est l'adresse réseau de {a}/{p} ?"
    r = solve(q, [], "fr")
    want = str(ipaddress.ip_network(f"{a}/{p}", strict=False).network_address)
    for lv in audience.LEVELS:
        out = audience.adapt_text(r.text, lv, "fr", r.reader, q)
        assert out.startswith(r.text.rstrip()) and want in out
    assert audience.adapt_text(r.text, "technicien", "fr", r.reader, q) == r.text


@pytest.mark.parametrize("seed", SEEDS)
def test_the_expert_binary_view_is_right(seed):
    rnd = random.Random(seed)
    a, p = subnet(rnd)
    q = f"Quelle est l'adresse réseau de {a}/{p} ?"
    r = solve(q, [], "fr")
    out = audience.adapt_text(r.text, "expert", "fr", r.reader, q)
    rows = out.split("```")[1].strip().split("\n")
    net = ipaddress.ip_network(f"{a}/{p}", strict=False)
    for row, value in zip(rows, (ipaddress.ip_address(a), net.netmask, net.network_address)):
        shown, bits = row.split()[0], row.split()[1]
        assert shown == str(value)
        assert int(bits.replace(".", "").replace("|", ""), 2) == int(value)
        assert bits.replace(".", "").index("|") == p


def test_the_beginner_gets_the_terms_used_and_only_those():
    q = "Ma MTU est de 1500. Si je la passe à 1400, quelle sera la MSS TCP ?"
    r = solve(q, [], "fr")
    out = audience.adapt_text(r.text, "debutant", "fr", r.reader, q)
    assert "En clair :" in out and "La MTU est" in out and "La MSS est" in out
    assert "broadcast" not in out.split("En clair :")[1]
    en = audience.adapt_text(solve("What is the broadcast address of 10.1.2.3/24?", [], "en").text, "debutant", "en")
    assert "In plain words:" in en and "broadcast address reaches" in en


@pytest.mark.parametrize("q", ["Quelle est l'adresse réseau de 10.0.0.9/24 ?", "Ma MTU est de 1500. Si je la passe à 1400, quelle sera la MSS TCP ?",
                               "Routeurs A, B et C : A-B coût 10, B-C coût 10, A-C coût 30. Quel chemin de A vers C ?"])
def test_the_administrator_commands_only_read(q):
    import re
    r = solve(q, [], "fr")
    out = audience.adapt_text(r.text, "administrateur", "fr", r.reader, q)
    assert "lecture seule" in out
    cmds = re.findall(r"`([^`]+)`", out.split("lecture seule")[1])
    assert cmds and not any(re.search(WRITES, c) for c in cmds)
    for cmds in audience.CHECKS.values():
        assert not any(re.search(WRITES, c) for c in cmds)


def test_limits_and_assumptions_stay_at_every_level():
    q = "Mon lien de 100 Mbit/s transporte 60 Mbit/s. Si le trafic augmente de 50 %, le lien sera-t-il saturé ?"
    r = solve(q, [], "fr")
    for lv in audience.LEVELS:
        out = audience.adapt_text(r.text, lv, "fr", r.reader, q)
        for line in r.text.split("\n"):
            assert line in out


def test_unknown_levels_fall_back_to_the_technician():
    assert audience.level_of("n'importe quoi") == "technicien"
    assert audience.level_of("Beginner") == "debutant"
    segs = [{"text": "x"}, {"topology": {}}]
    assert audience.adapt(segs, None) is segs
