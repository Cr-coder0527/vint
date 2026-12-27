"""The bench 2.1 grader: what it accepts and refuses, on hand-written answers (no Vint involved)."""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "eval" / "bench21"))
import grade  # noqa: E402


def it(expect):
    return {"id": "x", "lang": "fr", "axis": "reasoning", "family": "t", "turns": ["q"], "expect": expect}


def test_numbers_as_people_write_them_and_addresses_are_not_numbers():
    assert grade.numbers("Total : 22,5 Gbit/s, soit 56,25 % ; 1 296 secondes") == [22.5, 56.25, 1296.0]
    assert grade.numbers("la passerelle 192.168.10.1 et un /24") == [24.0]
    assert grade.grade(it({"num": 22.5}), "On arrive à 22.5 Gbit/s.")["pass"]
    assert not grade.grade(it({"num": 168}), "passerelle 192.168.10.1")["pass"]
    assert grade.grade(it({"num": 99.9363, "tol": 0.00005}), "disponibilité de 99,94 %")["pass"]
    assert not grade.grade(it({"num": 99.9363, "tol": 0.00005}), "disponibilité de 99,9 %")["pass"]


def test_parts_need_every_sub_question():
    e = {"parts": [{"num": 22.5}, {"num": 17.5}, {"num": 56.25}], "none": ["Lu comme"]}
    r = grade.grade(it(e), "Total 22,5 Gbit/s. Reste 17,5 Gbit/s.")
    assert not r["pass"] and r["parts"] == [True, True, False] and abs(r["share"] - 2 / 3) < 1e-9
    assert grade.grade(it(e), "Total 22,5 ; reste 17,5 ; taux 56,25 %.")["pass"]
    assert not grade.grade(it(e), "Lu comme : « ... » Total 22,5 ; reste 17,5 ; taux 56,25 %.")["pass"]


def test_short_words_are_whole_words():
    assert not grade.has(grade.fold("le nombre de postes"), "no")
    assert grade.has(grade.fold("No, it is not met."), "no")
    assert grade.has(grade.fold("une boucle de niveau 2"), "boucl")


def test_yes_and_no_read_the_statement_not_a_word():
    assert grade.grade(it({"yes": False}), "Non, l'engagement n'est pas respecté : 27,5 min contre 21,6 autorisées.")["pass"]
    assert not grade.grade(it({"yes": True}), "Non, l'engagement n'est pas respecté.")["pass"]
    assert grade.grade(it({"yes": True}), "Oui : on reste à 56,5 %, sous le seuil de 70 %.")["pass"]
    assert grade.grade(it({"yes": False}), "On dépasserait 85 % : impossible sans changer de lien.")["pass"]


def test_ask_reject_abstain_zero():
    assert grade.grade(it({"ask": ["capacité", "capacity"]}), "Il me manque la capacité de ta liaison : combien fait-elle ?")["pass"]
    assert not grade.grade(it({"ask": ["capacité"]}), "Le taux est de 40 %.")["pass"]
    assert grade.grade(it({"reject": True, "any": ["67", "68"]}), "Non : DHCP utilise les ports UDP 67 et 68.")["pass"]
    assert not grade.grade(it({"reject": True, "any": ["67"]}), "DHCP utilise le port 67.")["pass"]
    assert grade.grade(it({"abstain": True}), "Je ne peux pas répondre avec ces données.")["pass"]
    assert grade.grade(it({"zero": True}), "Aucun dépassement : la limite est respectée.")["pass"]
