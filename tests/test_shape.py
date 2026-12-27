"""The form of an answer against the form of the question (vint/shape.py): five refusals of the brief, each with
answers of the right form that must pass. Values are generated with a seed; no case comes from a benchmark."""
import random
import zlib

import pytest

from vint import shape

SEEDS = [zlib.crc32(f"shape-{i}".encode()) for i in range(8)]


def values(rnd, n):
    return [(f"10.0.0.{i + 1}", rnd.randint(1, 900)) for i in range(n)]


@pytest.mark.parametrize("seed", SEEDS)
def test_a_list_is_refused_when_the_largest_is_asked(seed):
    rnd = random.Random(seed)
    vs = values(rnd, rnd.randint(3, 7))
    top = max(vs, key=lambda x: x[1])
    q = rnd.choice(["Quelle machine a la latence la plus élevée ?", "Quel hôte reçoit le plus de connexions ?", "Which host has the highest latency?"])
    listing = "\n".join(f"- {ip} : {v}" for ip, v in vs)
    assert shape.mismatch(q, "Voici les valeurs :\n" + listing)
    assert shape.mismatch(q, f"La plus élevée : **{top[0]}** ({top[1]}).\n" + listing) is None
    assert shape.mismatch(q, f"**{top[0]}**, avec {top[1]}.") is None
    assert shape.mismatch("Quelles machines ont les latences les plus élevées ?", listing) is None  # several asked


@pytest.mark.parametrize("seed", SEEDS)
def test_machines_are_refused_when_ports_are_counted(seed):
    rnd = random.Random(seed)
    ports, hosts = rnd.randint(2, 40), rnd.randint(2, 9)
    q = rnd.choice(["Combien de ports ouverts au total ?", "How many open ports are there?", "Nombre de ports ouverts sur le réseau ?"])
    assert shape.mismatch(q, f"Il y a **{hosts} machines** dans ce scan.")
    assert shape.mismatch(q, f"**{ports} ports** ouverts, sur {hosts} machines.") is None
    assert shape.mismatch("Combien de machines ont un port ouvert ?", f"**{ports} ports** ouverts.")
    assert shape.mismatch("Combien de machines ont un port ouvert ?", f"**{hosts} machines**.") is None


@pytest.mark.parametrize("seed", SEEDS)
def test_a_share_is_refused_when_a_change_is_asked(seed):
    rnd = random.Random(seed)
    a, b = rnd.randint(10, 400), rnd.randint(10, 400)
    q = rnd.choice([f"Le trafic passe de {a} Go à {b} Go : de combien de pour cent a-t-il évolué ?", f"Traffic went from {a} GB to {b} GB: what is the percentage change?"])
    share = round(b / (a + b) * 100, 1)
    change = round((b - a) / a * 100, 1)
    assert shape.mismatch(q, f"Le second mois représente {share} % du total.")
    assert shape.mismatch(q, f"Le trafic a {'augmenté' if b > a else 'baissé'} de **{abs(change)} %**.") is None
    assert shape.mismatch(q, f"Variation : **{change:+} %**.") is None
    assert shape.mismatch(f"Quelle part du total représente {b} sur {a + b} ?", f"{b} représente {share} % du total.") is None


@pytest.mark.parametrize("q", ["Pourquoi mon SSH ne marche pas depuis ce matin ?", "Mon DNS ne répond plus, d'où ça vient ?", "Why can't my laptop connect to the VPN?"])
def test_a_definition_is_refused_when_a_diagnosis_is_asked(q):
    assert shape.mismatch(q, "SSH est un protocole de connexion à distance chiffré qui fonctionne sur TCP.")
    assert shape.mismatch(q, "Le DNS est un service qui traduit les noms en adresses.")
    assert shape.mismatch(q, "Le plus probable : le pare-feu bloque le port. Vérifie avec `ss -tlnp` puis les règles UFW.") is None
    assert shape.mismatch("C'est quoi SSH ?", "SSH est un protocole de connexion à distance chiffré.") is None


def test_one_subject_is_refused_when_two_are_compared():
    q = "Quelle différence entre TCP et UDP ?"
    assert shape.mismatch(q, "TCP est un protocole fiable avec connexion.", intents=["compare"], subjects=["TCP", "UDP"])
    assert shape.mismatch(q, "TCP établit une connexion et retransmet les pertes, alors qu'UDP envoie sans connexion ni retransmission.",
                          intents=["compare"], subjects=["TCP", "UDP"]) is None
    assert shape.mismatch(q, "TCP vérifie tout et renvoie ce qui manque. UDP envoie sans garantie.", intents=["compare"], subjects=["TCP", "UDP"]) is None  # one sentence each


def test_the_checker_refuses_and_keeps_the_reason():
    from vint.claims import check_answer
    from vint.tools import Tools
    from vint.understand import understand
    q = "Combien de ports ouverts au total ?"
    u = understand(q, [], Tools("fr"), "fr")
    ch = check_answer("Il y a **3 machines** dans ce scan.", u, question=q)
    assert ch.shape and not ch.passed() and ch.shape in ch.reasons
    t = ch.trace()
    assert t["accepted"] is False and ch.shape in t["because"]
    assert ch.as_dict()["trace"] == t
