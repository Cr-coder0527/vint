"""The claim checker and ports (vint/claims.py port_claim): a service given the port of another kind of service, or
a port given to a protocol without ports, is contradicted; a negation, a choice or an example is left alone. The
cases are generated from tcpcat's dictionary, not written for a benchmark."""
import random
import zlib

import pytest

from vint import claims
from vint.understand import understand
from vint.tools import Tools

T = claims._services()


def named(e):
    """A name of the entry the checker reads back to the same entry, in capitals (SSH, SMTP), or None."""
    k = claims._norm(e["ID"])
    hits = T.by_key.get(k)
    return e["ID"].upper() if hits and hits[0]["ID"] == e["ID"] and len(k) >= 3 else None


ENTRIES = [e for e in T.dict if named(e) and ((e["Ports"] or []) + (e["UDP"] or []))]


def cases(seed, n=6):
    rnd = random.Random(seed)
    out = []
    for e in ENTRIES:
        own = set(e["Ports"] or []) | set(e["UDP"] or [])
        others = [(p, x) for x in T.dict if x["ID"] != e["ID"] and not claims._kin(e, x)
                  for p in (x["Ports"] or []) + (x["UDP"] or []) if p not in own
                  and not any(claims._kin(e, y) for y in T.dict if p in (y["Ports"] or []) + (y["UDP"] or []) and y["ID"] != e["ID"])]
        for p, x in rnd.sample(others, min(n, len(others))):
            out.append((e, p, x))
    return out


@pytest.mark.parametrize("seed", [zlib.crc32(b"ports-a"), zlib.crc32(b"ports-b")])
def test_another_services_port_is_contradicted(seed):
    found = cases(seed)
    assert len(found) > 100
    for e, p, x in found:
        for text in (f"{named(e)} écoute sur le port {p}.", f"{named(e)} listens on port {p}."):
            why = claims.port_claim(text, lang="fr" if "écoute" in text else "en")
            assert why and str(p) in why, (text, x["ID"])


def test_own_port_is_never_contradicted():
    for e in ENTRIES:
        for p in (e["Ports"] or []) + (e["UDP"] or []):
            assert claims.port_claim(f"{named(e)} écoute sur le port {p}.") is None
            assert claims.port_claim(f"{named(e)} uses port {p}.", lang="en") is None


@pytest.mark.parametrize("form", ["{s} peut écouter sur le port {p}.", "{s} n'écoute pas sur le port {p}.", "{s} écoute souvent sur le port {p}.",
                                  "On configure parfois {s} sur le port {p}.", "{s} can listen on port {p}.", "{s} never uses port {p}.",
                                  "{s} écoute sur le port {p} au lieu du port habituel."])
def test_a_choice_a_negation_or_an_example_is_left_alone(form):
    for e, p, _ in cases(zlib.crc32(b"ports-c"), n=2):
        assert claims.port_claim(form.format(s=named(e), p=p)) is None


def test_two_services_in_one_sentence_are_left_alone():
    ssh, telnet = T.by_key["ssh"][0], T.by_key["telnet"][0]
    assert claims.port_claim(f"SSH remplace Telnet, qui écoute sur le port {telnet['Ports'][0]}.") is None
    assert claims.port_claim(f"SSH remplace TELNET et répond sur le port {ssh['Ports'][0]}.") is None


@pytest.mark.parametrize("proto", sorted(claims.NO_PORTS))
def test_a_protocol_without_ports_is_never_given_one(proto):
    rnd = random.Random(zlib.crc32(proto.encode()))
    p = rnd.randint(1, 65535)
    name = claims.NO_PORTS[proto]
    assert claims.port_claim(f"{name} utilise le port {p}.")
    assert claims.port_claim(f"Il utilise le port {p}.", subject=name)
    assert claims.port_claim(f"{name} n'utilise aucun port.") is None


def test_a_pronoun_takes_the_questions_subject_and_the_answer_is_stopped():
    seen = 0
    for e, p, x in cases(zlib.crc32(b"ports-d"), n=1)[:20]:
        q = f"À quoi sert {named(e)} ?"
        tools = Tools("fr")
        u = understand(q, [], tools)
        if not u or claims._norm(u.main or "") != claims._norm(named(e)):
            continue
        wrong = claims.check_answer(f"{named(e)} est un service réseau. Il écoute sur le port {p}.", u, [], None, set(), q)
        assert not wrong.passed() and wrong.contradictions
        own = ((e["Ports"] or []) + (e["UDP"] or []))[0]
        right = claims.check_answer(f"{named(e)} est un service réseau. Il écoute sur le port {own}.", u, [], None, set(), q)
        assert not right.contradictions
        seen += 1
    assert seen >= 10


@pytest.mark.parametrize("text", ["Le port 6443/tcp est le serveur d'API.", "BGP écoute sur le port 179.", "Le port 9999 sert à XYZ."])
def test_a_name_the_dictionary_does_not_know_is_left_alone(text):
    assert claims.port_claim(text) is None
