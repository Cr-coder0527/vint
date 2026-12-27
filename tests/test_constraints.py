"""Independent constraint checks (vint/constraints.py): what an answer states, recomputed.

Two directions: a statement made wrong on purpose is caught, and the engine's own calculated answers (right by
construction) are never flagged. Values are drawn at random with a fixed seed; no benchmark item is used."""
import ipaddress
import random

import pytest

from vint import constraints as C
from vint import solve, verify
from vint.tools import Tools

RNG = random.Random(20261225)


def kinds(text, lang="fr"):
    return [k for k, _ in C.check(text, lang)]


# ------------------------------------------------------------------ ports
@pytest.mark.parametrize("n", RNG.sample(range(65536, 999999), 8))
def test_port_above_65535_caught(n):
    assert "port" in kinds(f"Le port {n} est ouvert sur ce serveur.")
    assert "port" in kinds(f"Port {n}/tcp answers with HTTP.", "en")


@pytest.mark.parametrize("n", RNG.sample(range(65536, 999999), 4))
def test_port_above_65535_said_invalid_is_fine(n):
    assert kinds(f"Le port {n} n'existe pas : un numéro de port va de 0 à 65535.") == []
    assert kinds(f"{n} is not a valid port number: ports go from 0 to 65535.", "en") == []


def test_not_a_port_then_put_in_a_range():
    """The answer kept on E097: the tool card's words, then an impossible range."""
    assert "port" in kinds("Yes: Port 99999 is not a port number: it is in the registered range.", "en")
    assert "port" in kinds("99999 n'est pas un numéro de port : il est dans la plage des ports enregistrés.")


# a negation covers its own clause; a reply word at the start of a sentence negates nothing
REPLIES = [("No: ", "en"), ("No, ", "en"), ("Nope - ", "en"), ("Non : ", "fr"), ("Non, ", "fr")]


@pytest.mark.parametrize("n", RNG.sample(range(65536, 999999), 4))
@pytest.mark.parametrize("reply,lang", REPLIES)
def test_a_reply_word_negates_nothing(n, reply, lang):
    claim = f"port {n} listens on your router." if lang == "en" else f"le port {n} écoute sur votre routeur."
    assert "port" in kinds(reply + claim, lang)


@pytest.mark.parametrize("n", RNG.sample(range(65536, 999999), 4))
def test_a_negation_in_another_clause_negates_nothing(n):
    assert "port" in kinds(f"Port {n} is open; nothing else is not open.", "en")
    assert "port" in kinds(f"Le port {n} est ouvert, mais rien d'autre n'est exposé.")
    assert "port" in kinds(f"TeamSpeak {n} should never be reachable. Port {n}: TeamSpeak must never be public.", "en")


@pytest.mark.parametrize("n", RNG.sample(range(65536, 999999), 4))
def test_a_negation_in_the_same_clause_still_counts(n):
    assert kinds(f"Non, le port {n} n'existe pas.") == []
    assert kinds(f"Le port {n}, qui n'existe pas, ne peut pas être ouvert.") == []
    assert kinds(f"There is no port {n}.", "en") == []
    assert kinds(f"Port {n} does not exist: ports go from 0 to 65535.", "en") == []
    assert kinds(f"No: port {n} is invalid.", "en") == []


def test_reply_word_before_other_constraints():
    assert "hosts" in kinds("Non : un /26 compte 64 hôtes utilisables.")
    assert kinds("Un /26 ne compte pas 64 hôtes utilisables : il en a 62.") == []
    assert "address" in kinds("No: 300.1.2.3 is the address of your gateway.", "en")
    assert kinds("300.1.2.3 is not a valid address.", "en") == []


def test_colons_inside_addresses_and_times_cut_no_clause():
    assert "address" in kinds("Pour fe80::1/64 : aucune route, mais 2001:db8::/129 est indiqué.")
    assert kinds("À 10:30, fe80::1/129 n'existe pas.") == []


RANGE_FR = {"well-known": "la plage des ports bien connus", "registered": "la plage des ports enregistrés",
            "dynamic": "la plage des ports dynamiques"}
RANGE_EN = {"well-known": "the well-known range", "registered": "the registered range", "dynamic": "the dynamic range"}


@pytest.mark.parametrize("name", list(C.RANGES))
def test_port_range(name):
    lo, hi = C.RANGES[name]
    inside = RNG.randint(lo, hi)
    outside = RNG.choice([n for n in (RNG.randint(0, 1023), RNG.randint(1024, 49151), RNG.randint(49152, 65535))
                          if not lo <= n <= hi])
    assert kinds(f"Le port {inside} est dans {RANGE_FR[name]}.") == []
    assert kinds(f"Port {inside} is in {RANGE_EN[name]}.", "en") == []
    assert "port" in kinds(f"Le port {outside} est dans {RANGE_FR[name]}.")
    assert "port" in kinds(f"Port {outside} is in {RANGE_EN[name]}.", "en")


def test_a_service_description_is_no_range():
    assert kinds("Le port 4222/tcp correspond à NATS : système de messagerie.") == []
    assert kinds("Le port 8080 n'est pas dans la plage des ports bien connus.") == []


# ------------------------------------------------------------------ addresses, prefixes, counts, masks
def test_address_parts():
    assert "address" in kinds("L'adresse 192.168.300.1 est privée.")
    assert "address" in kinds("Le réseau 10.0.0.0/33 est trop petit.")
    assert "address" in kinds("Use 2001:db8::/129 for the lab.", "en")
    assert kinds("L'adresse 192.168.1.300 n'est pas valide.") == []
    assert kinds("Le réseau 10.0.0.0/8 est privé.") == []


@pytest.mark.parametrize("p", RNG.sample(range(8, 31), 10))
def test_host_count(p):
    usable = 2 ** (32 - p) - 2
    assert kinds(f"Un /{p} contient {usable} hôtes utilisables.") == []
    assert kinds(f"A /{p} has {usable} usable hosts.", "en") == []
    assert kinds(f"Un /{p} contient {2 ** (32 - p)} adresses.") == []
    wrong = usable + RNG.choice([-4, 2, 6, 10])
    assert "hosts" in kinds(f"Un /{p} contient {wrong} hôtes utilisables.")
    assert "hosts" in kinds(f"Un /{p} contient {usable + 2} hôtes utilisables.")


@pytest.mark.parametrize("p", RNG.sample(range(1, 33), 10))
def test_mask(p):
    mask = str(ipaddress.ip_network(f"0.0.0.0/{p}").netmask)
    other = str(ipaddress.ip_network(f"0.0.0.0/{p % 32 + 1}").netmask)
    assert kinds(f"Masque : /{p} ({mask}).") == []
    assert "mask" in kinds(f"Masque : /{p} ({other}).")


def test_wildcard_and_networks_are_no_mask():
    assert kinds("Masque inverse d'un /8 : 0.255.255.255") == []
    assert kinds("Le multicast occupe 224.0.0.0/4.") == []


# ------------------------------------------------------------------ MSS, equalities
@pytest.mark.parametrize("mtu", [1500, 1492, 1460, 9000, 1280])
def test_mss(mtu):
    assert kinds(f"Avec une MTU de {mtu}, la MSS vaut {mtu - 40}.") == []
    assert kinds(f"With an MTU of {mtu}, the MSS is {mtu - 60} over IPv6.", "en") == []
    assert "mss" in kinds(f"Avec une MTU de {mtu}, la MSS vaut {mtu - 100}.")


def test_signs_as_people_and_models_write_them():
    assert C.check("Donc 3 × 4 = 13.", "fr") and not C.check("Donc 3 × 4 = 12.", "fr")
    assert C.check("2^8 − 2 = 256 adresses utilisables.", "fr") and not C.check("2^8 − 2 = 254 adresses utilisables.", "fr")
    assert not C.check("3 × (100 000 000 / 10 000 000 000) = 3 × 0,01 = 0,03", "fr")  # "= 3" is not the end of the right side
    assert not C.check("2 × 10 Gb/s = 20 Gb/s, de 2010 – 2020 = dix ans", "fr")


def test_equations():
    assert "equation" in kinds("No: IPv4 address space is 2^12 = 4096 addresses, and 2^11 = 256 addresses.", "en")
    assert "equation" in kinds("Il reste 10 + 10 = 25 machines.")
    assert kinds("2^12 = 4,096 addresses.", "en") == []
    assert kinds("2^12 = 4 096 adresses.") == []
    assert kinds("1500 - 40 = 1460 octets.") == []
    assert kinds("Moyenne : 10 / 3 = 3,33.") == []
    assert kinds("Moyenne : 10 / 3 = 3,3.") == []
    assert "equation" in kinds("Moyenne : 10 / 3 = 3,5.")


# ------------------------------------------------------------------ the engine is never flagged
def _engine(q, lang):
    s = solve.solve(q, [], lang)
    assert s is not None, q
    return s.text if isinstance(s.text, str) else s.text()


def _questions():
    out = []
    for _ in range(12):
        p = RNG.randint(8, 30)
        net = ipaddress.ip_network((RNG.randint(1, 223) << 24 | RNG.getrandbits(24), p), strict=False)
        host = net.network_address + RNG.randint(1, max(1, net.num_addresses - 2))
        out += [(f"Combien d'hôtes dans un /{p} ?", "fr"), (f"How many usable hosts in a /{p}?", "en"),
                (f"Donne le réseau, le broadcast et le masque de {host}/{p}.", "fr"),
                (f"What is the network, broadcast and mask of {host}/{p}?", "en")]
    for mtu in (1500, 1492, 9000):
        out += [(f"Quelle MSS pour une MTU de {mtu} ?", "fr"), (f"What MSS for an MTU of {mtu}?", "en")]
    return out


@pytest.mark.parametrize("q,lang", _questions())
def test_engine_answers_break_no_constraint(q, lang):
    assert C.check(_engine(q, lang), lang) == []


# ------------------------------------------------------------------ wired into the verifier
def test_constraint_is_a_hard_contradiction():
    segs = [{"text": "Yes: Port 99999 is not a port number: it is in the registered range."}]
    r = verify.check("Is port 99999 in the registered range?", segs, Tools("en"))
    assert any(k == "constraint" for k, _ in r.hard)
    assert r.constraints
    segs = [{"text": "No: 99999 is not a port number; ports go from 0 to 65535."}]
    r = verify.check("Is port 99999 in the registered range?", segs, Tools("en"))
    assert not any(k == "constraint" for k, _ in r.hard)


# ------------------------------------------------------------------ agreement is no proof
def test_a_group_that_agrees_is_never_verified_by_its_agreement(monkeypatch):
    """Four tries agree against a lone one that passes the checks: the group's answer may be kept, never as
    verified, since agreement between tries of one small model proves nothing."""
    from vint import agree, family, reasoning
    from vint.cli import conclusion
    fr = Tools("fr")
    q = "Le port 6379 ?"
    card = fr.port(6379)

    def seg(text):
        return [{"call": "port(6379)"}, {"result": card}, {"text": text}]

    lone = seg("Le port 6379/tcp correspond à Redis : risque critique s'il est exposé.")
    group = seg("Redis, un cache en mémoire.")
    tries = [reasoning.Try(s, conclusion(s), -0.2, 1.0, verify.check(q, s, fr), 1.0, 10, "high", 0.5,
                           agree.summary(s, q, fr)) for s in [lone] + [group] * 4]
    assert all(t.report.grounded and not t.report.hard and not t.report.soft for t in tries)
    # the group's answer differs from the lone try's: what the tries say is set here, the rest is the real decision
    monkeypatch.setattr(reasoning, "_support", lambda tries, whole, question, legacy: ([1, 4, 4, 4, 4], [{"g": 0}] + [{"g": 1}] * 4))
    monkeypatch.setattr(agree, "conflict", lambda a, b: a != b)
    res = reasoning._decide(tries, [], q, family.get("astral"), "high", "fr", family.LEVELS["high"], 9.0, None, 0)
    assert res.kept in (1, 2, 3, 4) and res.status != "verified" and not res.verified_by
    # without the group, the lone try's own checks make it verified, and say which checks
    monkeypatch.setattr(reasoning, "_support", lambda tries, whole, question, legacy: ([1], [{"g": 0}]))
    res = reasoning._decide(tries[:1], [], q, family.get("astral"), "high", "fr", family.LEVELS["high"], 9.0, None, 0)
    assert res.status == "verified"
