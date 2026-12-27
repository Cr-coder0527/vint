"""The certainty scale (vint/certainty.py): one level per answer, decided by the code that made it, never a
percentage; an abstention is never shown as confirmed; the diagnosis says "very likely" for a cause it infers and
"confirmed" only for a setting it computes."""
import random
import re

import pytest

from vint import certainty, reasoning, run_family
from vint.solve import solve
from vint.tools import Tools

T = Tools()
PLAN = type("Plan", (), {"backend": "cpu", "quiet": False})()


def answer(q, lang="fr"):
    choice, analysis, res = run_family.answer_question(None, T, [], q, model="nova")
    return res, run_family.to_json(q, choice, analysis, res, PLAN, lang)


def scan(hosts):
    out = []
    for name, ip, ports in hosts:
        out.append(f"Nmap scan report for {name} ({ip})\nPORT     STATE SERVICE")
        out += [f"{p}/tcp open  {s}" for p, s in ports]
    return "\n".join(out) + "\n"


def test_every_status_has_a_level_and_no_percentage():
    for status in certainty.STATUS:
        for lang in ("fr", "en"):
            c = certainty.of_status(status, lang)
            assert c["level"] in certainty.LEVELS
            assert not re.search(r"\d\s?%", c["label"] + c["why"])  # a level is never given as a probability
    assert certainty.of_status("something new") is None


@pytest.mark.parametrize("seed", range(12))
def test_a_computed_exercise_is_confirmed_and_a_missing_value_is_not(seed):
    r = random.Random(seed)
    xs = [r.randint(1, 50) for _ in range(r.randint(3, 8))]
    res, j = answer(f"Quelle est la médiane de {', '.join(map(str, xs))} ?")
    assert res.status == "calculated" and j["certainty"]["level"] == "confirmed"
    res, j = answer(f"Quelle est la moyenne pondérée de {', '.join(map(str, xs))} ?")
    assert res.status == "clarify" and j["certainty"]["level"] == "insufficient"


@pytest.mark.parametrize("seed", range(12))
def test_an_abstention_of_the_scan_engine_is_never_confirmed(seed):
    r = random.Random(seed)
    hosts = [(f"h{i}", f"192.0.2.{10 + i}", [(p, "svc") for p in r.sample([22, 80, 443, 3306, 8080], r.randint(1, 3))]) for i in range(r.randint(2, 4))]
    ask = r.choice(["Quelle est la corrélation entre le nombre de ports et l'adresse ?", "Quelle est la covariance entre les ports et les machines ?"])
    res, j = answer(scan(hosts) + "\n" + ask)
    assert res.status == "abstained"
    assert j["certainty"]["level"] == "insufficient" and j["status"] == "unknown"  # tcpcat reads "unknown": Vint cannot answer
    res, j = answer(scan(hosts) + "\n" + ask + " Et combien de ports ouverts en tout ?")
    assert res.status == "calculated" and j["certainty"]["level"] == "confirmed"
    assert "une partie de la question n'a pas été calculée" in j["certainty"]["why"]  # the part not computed is said


def test_the_written_statuses_never_claim_more_than_likely():
    order = {k: i for i, k in enumerate(certainty.LEVELS)}
    for status in ("verified", "sourced", "ok", "unconfirmed", "unsure"):
        assert order[certainty.of_status(status)["level"]] >= order["likely"]


def diag(text):
    r = solve(text)
    assert r is not None and r.reader == "configuration", (r and r.text)
    return r


def test_a_cause_inferred_from_a_wrong_setting_is_very_likely_not_certain():
    r = diag("Mon PC a l'IP 192.168.1.20/24 et la passerelle 192.168.2.1. Je n'ai pas Internet.")
    assert r.data["levels"].get("gateway_outside") in ("certain", "probable")
    assert "certaine" not in r.text.replace("incertaine", "")
    if r.data["levels"]["gateway_outside"] == "certain":
        assert "Cause très probable" in r.text


def test_a_setting_shown_wrong_without_a_symptom_is_confirmed_by_calculation():
    r = diag("IP 10.0.0.10/24, passerelle 10.0.0.1, DNS 0.0.0.0. Est-ce correct ?")
    assert r.data["levels"].get("dns_invalid") == "certain", r.text
    assert "Erreur confirmée par le calcul" in r.text and "Cause très probable" not in r.text, r.text


def test_levels_of_the_diagnosis_map_onto_the_scale():
    assert certainty.of_diag("certain", symptom=True) == "very_likely"
    assert certainty.of_diag("certain", symptom=False) == "confirmed"
    assert certainty.of_diag("excluded") == "ruled_out"
    assert certainty.stronger("possible", "likely") == "likely"


@pytest.mark.parametrize("q", ["Le trafic passe de 40 Go à 50 Go : quelle est l'augmentation en pourcentage ?",
                               "Combien de temps pour transférer 10 Go à 100 Mbit/s ?"])
def test_a_result_not_computed_again_is_never_said_checked(q):
    res, j = answer(q)
    assert res.status == "calculated"
    if not res.problem.checked or res.problem.checked in certainty.FORM_ONLY:  # no second calculation of the value
        assert j["certainty"]["level"] == "very_likely" and "pas de second calcul" in j["certainty"]["why"]
    else:
        assert j["certainty"]["level"] == "confirmed"


def test_list_statistics_are_computed_twice():
    res, j = answer("Quel est l'écart-type de l'échantillon 3, 9, 4, 12, 7 ?")
    assert res.problem.checked and j["certainty"]["level"] == "confirmed"


@pytest.mark.parametrize("q, once", [
    ("Explique ce qu'est TCP, puis calcule le temps pour transférer 10 Go à 100 Mbit/s.", True),
    ("Explique ce qu'est un masque de sous-réseau, puis donne le réseau de 10.1.2.3/20.", False)])
def test_the_explanation_note_says_checked_only_when_computed_twice(q, once, monkeypatch):
    from vint import family
    problem = reasoning.exercise(q, [], T, None)
    assert problem is not None and problem.knowledge
    monkeypatch.setattr(reasoning, "_respond", lambda *a, **k: reasoning.Result([{"text": "TCP est un protocole."}], "ok", "zenith", "ultra"))
    res = reasoning.respond(None, T, [], q, family.get("zenith"), "ultra", problem=problem)
    text = " ".join(s["text"] for s in res.segs if "text" in s)
    assert ("sans second calcul" in text) is once
    assert ("les calculs qui suivent le sont" in text) is (not once)


def test_the_reason_counts_what_the_sources_back():
    c = certainty.of_status("ok", "fr", proof=(2, 5))
    assert c["level"] == "possible" and "2 phrases sur 5 appuyées" in c["why"] and "non vérifiée" not in c["why"]
    assert "1 phrase sur 3 appuyée par" in certainty.of_status("ok", "fr", proof=(1, 3))["why"] and "aucune phrase appuyée" in certainty.of_status("ok", "fr", proof=(0, 3))["why"]
    assert "2 sentences out of 5 backed" in certainty.of_status("ok", "en", proof=(2, 5))["why"] and certainty.of_status("verified", "fr", proof=(5, 5))["level"] == "likely"
    assert certainty.of_status("ok", "fr", proof=None)["why"] == certainty.of_status("ok", "fr", proof=(0, 0))["why"]
    every = certainty.of_status("ok", "fr", proof=(5, 5))["why"]
    assert "le reste" not in every and "complète" in every and "the rest" not in certainty.of_status("ok", "en", proof=(5, 5))["why"]
