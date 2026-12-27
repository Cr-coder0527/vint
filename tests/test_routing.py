"""An exact engine takes a question for what it asks, never for a word or two of it."""
import pytest

from vint.reasoning import exercise
from vint.tools import Tools

FR, EN = Tools("fr"), Tools("en")


@pytest.mark.parametrize("q", [
    "J'ai 4 VLAN et je veux que le VLAN des caméras n'accède pas à Internet, comment faire ?",
    "Je veux migrer 2 serveurs DHCP sans interruption, dans quel ordre ?",
    "On nous promet 99,95 % de disponibilité, qu'est-ce que ça veut dire pour nous ?",
    "I want to replace 3 switches without downtime, in which order?",
])
def test_a_question_of_method_or_meaning_is_not_a_calculation(q):
    assert exercise(q, [], EN if q.startswith("I ") else FR) is None


@pytest.mark.parametrize("q", [
    "Je veux 3 routeurs et 2 switchs", "Crée une topologie avec 3 switchs", "Dessine 2 routeurs reliés à un switch",
])
def test_atlas_still_draws_what_it_drew(q):
    r = exercise(q, [], FR)
    assert r is not None and r.topology is not None and r.topology.nodes


def test_availability_is_still_computed():
    r = exercise("Deux serveurs redondants à 99 % chacun, quelle disponibilité globale ?", [], FR)
    assert r is not None and "99,99" in r.text


@pytest.mark.parametrize("q,lang", [
    ("Les pages web ne s'ouvrent pas, et ce n'est pas le DNS, je l'ai vérifié.", "fr"),
    ("Mes sites ne chargent plus, mais c'est pas un problème de DNS", "fr"),
    ("Web pages won't load and it's not the DNS, I checked.", "en"),
])
def test_what_the_user_rules_out_is_not_noted_as_a_symptom(q, lang):
    r = exercise(q, [], FR if lang == "fr" else EN)
    assert r is None or "names_ko" not in (r.data.get("symptoms") or []) and "names_ko" not in ((r.diagnosis or {}).get("symptoms") or {})
    assert r is None or r.data["hypotheses"].get("dns", "excluded") == "excluded"


def test_a_wish_is_not_a_symptom():
    assert exercise("Je veux que mes caméras n'aient pas internet", [], FR) is None
    assert exercise("Il faut que ça remarche, je n'ai plus internet", [], FR) is not None


def test_a_dns_failure_is_still_a_symptom():
    r = exercise("Je n'ai pas de DNS, les noms ne marchent plus", [], FR)
    assert r is not None and "names_ko" in r.diagnosis["symptoms"]
