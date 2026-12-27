"""Analytic questions on scan results (vint/solve/scan_query.py), on data generated afresh for each seed.

The expected answers are computed here with plain sets and counters from what was generated, apart from
the engine. These questions are evaluation material: never train a model on them.
"""
import random
import re
from collections import Counter

import pytest

from vint.solve import scan, scan_query

POOL = {"ssh": 22, "http": 80, "https": 443, "smtp": 25, "mysql": 3306, "redis": 6379, "ftp": 21, "ms-wbt-server": 3389}
SAY = {"ssh": "SSH", "http": "HTTP", "https": "HTTPS", "smtp": "SMTP", "mysql": "MySQL", "redis": "Redis", "ftp": "FTP", "ms-wbt-server": "RDP"}
NAMES = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf"]


def gen(seed, n=(3, 6)):
    rng = random.Random(seed)
    hosts = [f"{name}{rng.randint(1, 9)} (192.0.2.{10 + i})" for i, name in enumerate(rng.sample(NAMES, rng.randint(*n)))]
    es = []
    for h in hosts:
        for svc in rng.sample(list(POOL), rng.randint(1, 6)):
            es.append({"host": h, "port": POOL[svc], "service": svc, "state": rng.choice(["open", "open", "open", "closed", "filtered"])})
    return hosts, es


def nmap(hosts, es):
    out = []
    for h in hosts:
        name, ip = h.split(" (")
        out += [f"Nmap scan report for {name} ({ip}", "PORT      STATE     SERVICE"]
        out += [f"{e['port']}/tcp".ljust(10) + e["state"].ljust(10) + e["service"] for e in es if e["host"] == h]
        out.append("")
    return "\n".join(out)


def csv(hosts, es):
    return "\n".join(["host,port,protocol,state,service"] + [f"{e['host'].split(' (')[1][:-1]},{e['port']},tcp,{e['state']},{e['service']}" for e in es])


def ip(h):
    return h.split(" (")[1][:-1]


def name(h):
    return h.split(" (")[0]


def opened(es, h=None, svc=None):
    return [e for e in es if e["state"] == "open" and (h is None or e["host"] == h) and (svc is None or e["service"] == svc)]


def has(es, h, svc):
    return bool(opened(es, h, svc))


def ask(data, q, lang="fr", history=()):
    r = scan.answer(data + "\n\n" + q, list(history), lang)
    assert r is not None, q
    return r


def record(r):
    qs = r.data["queries"]
    assert qs, r.text
    return qs[-1]


def same_hosts(said, want):
    return sorted(said) == sorted(want)


SEEDS = range(8)


# ------------------------------------------------------------------ and, or, not, xor
@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("form,logic", [
    ("Quelles machines ont {a} et {b} ?", lambda x, y: x and y),
    ("Quelles machines ont {a} et {b} simultanément ?", lambda x, y: x and y),
    ("Quelles machines ont {a} ou {b} ?", lambda x, y: x or y),
    ("Quelles machines ont {a} mais pas {b} ?", lambda x, y: x and not y),
    ("Quelles machines ont soit {a} soit {b} ?", lambda x, y: x != y),
    ("Quelles machines ont {a} ou {b} mais pas les deux ?", lambda x, y: x != y),
    ("Which hosts have {a} and {b}?", lambda x, y: x and y),
    ("Which hosts have {a} or {b}?", lambda x, y: x or y),
    ("Which hosts have {a} but not {b}?", lambda x, y: x and not y),
])
def test_machines_by_what_they_have(seed, form, logic):
    hosts, es = gen(seed)
    a, b = random.Random(seed).sample(list(POOL), 2)
    r = ask(nmap(hosts, es), form.format(a=SAY[a], b=SAY[b]), "en" if form.startswith("Which") else "fr")
    rec = record(r)
    want = [h for h in hosts if logic(has(es, h, a), has(es, h, b))]
    assert same_hosts(rec["result"]["items"], want), (rec, want)


@pytest.mark.parametrize("seed", SEEDS)
def test_and_counts_machines_with_both_or_counts_machines_with_one(seed):
    hosts, es = gen(seed)
    a, b = random.Random(seed + 50).sample(list(POOL), 2)
    both = ask(nmap(hosts, es), f"Combien de machines ont {SAY[a]} et {SAY[b]} ?").value
    either = ask(nmap(hosts, es), f"Combien de machines ont {SAY[a]} ou {SAY[b]} ?").value
    assert both == sum(1 for h in hosts if has(es, h, a) and has(es, h, b))
    assert either == sum(1 for h in hosts if has(es, h, a) or has(es, h, b))


@pytest.mark.parametrize("seed", SEEDS)
def test_machines_without_a_service(seed):
    hosts, es = gen(seed)
    a = random.Random(seed).choice(list(POOL))
    rec = record(ask(nmap(hosts, es), f"Quelles machines n'ont pas {SAY[a]} ?"))
    assert same_hosts(rec["result"]["items"], [h for h in hosts if not has(es, h, a)])


@pytest.mark.parametrize("seed", SEEDS)
def test_ports_that_are_not_a_service(seed):
    hosts, es = gen(seed)
    a = random.Random(seed).choice(list(POOL))
    r = ask(nmap(hosts, es), f"Combien de ports ouverts ne sont pas du {SAY[a]} ?")
    assert r.value == sum(1 for e in opened(es) if e["service"] != a)


@pytest.mark.parametrize("seed", SEEDS)
def test_and_between_two_services_of_ports_counts_both_kinds(seed):
    hosts, es = gen(seed)
    a, b = random.Random(seed).sample(list(POOL), 2)
    r = ask(nmap(hosts, es), f"Combien de ports {SAY[a]} et {SAY[b]} sont ouverts ? Combien de machines ont {SAY[a]} et {SAY[b]} ?")
    ports, machines = r.data["queries"] if len(r.data["queries"]) == 2 else (None, r.data["queries"][0])
    assert machines["result"]["value"] == sum(1 for h in hosts if has(es, h, a) and has(es, h, b))
    n = len(opened(es, svc=a)) + len(opened(es, svc=b))
    assert re.search(rf"\*\*{n} ports?\b", r.text)  # the number of ports is not the number of machines


# ------------------------------------------------------------------ exactly, at least, at most
@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("words,op", [("Exactement {n} machines ont-elles {a} ?", "=="), ("Au moins {n} machines ont-elles {a} ?", ">="),
                                      ("Au plus {n} machines ont-elles {a} ?", "<="), ("Do exactly {n} hosts have {a}?", "=="),
                                      ("Do at least {n} hosts have {a}?", ">=")])
def test_a_number_of_machines(seed, words, op):
    hosts, es = gen(seed)
    rng = random.Random(seed)
    a = rng.choice(list(POOL))
    k = sum(1 for h in hosts if has(es, h, a))
    n = rng.choice([k, k + 1, max(0, k - 1), 2])
    word = {0: "zéro", 1: "une", 2: "deux", 3: "trois", 4: "quatre", 5: "cinq"} if words[0] in "EA" else {}
    r = ask(nmap(hosts, es), words.format(n=word.get(n, n), a=SAY[a]), "en" if words.startswith("Do") else "fr")
    rec = record(r)
    want = {"==": k == n, ">=": k >= n, "<=": k <= n}[op]
    assert rec["result"]["value"] is want and rec["result"]["kind"] == "bool"
    assert r.text.count("**Oui**" if want else "**Non**") + r.text.count("**Yes**" if want else "**No**") == 1


@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("words,op", [("au moins {n}", ">="), ("exactement {n}", "=="), ("au plus {n}", "<="), ("plus de {n}", ">")])
def test_machines_with_a_number_of_open_ports(seed, words, op):
    hosts, es = gen(seed)
    n = random.Random(seed).randint(1, 4)
    r = ask(nmap(hosts, es), f"Combien de machines ont {words.format(n=n)} ports ouverts ?")
    f = {">=": lambda x: x >= n, "==": lambda x: x == n, "<=": lambda x: x <= n, ">": lambda x: x > n}[op]
    assert r.value == sum(1 for h in hosts if f(len(opened(es, h))))


@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("words,op", [("au moins deux machines", lambda k: k >= 2), ("une seule machine", lambda k: k == 1),
                                      ("exactement deux machines", lambda k: k == 2), ("at least two hosts", lambda k: k >= 2)])
def test_ports_found_on_a_number_of_machines(seed, words, op):
    hosts, es = gen(seed)
    per = Counter(e["port"] for e in opened(es))
    r = ask(nmap(hosts, es), (f"Quels ports sont ouverts sur {words} ?" if "host" not in words else f"Which ports are open on {words}?"),
            "en" if "host" in words else "fr")
    got = sorted(k for k, _ in record(r)["result"]["items"])
    assert got == sorted(p for p, k in per.items() if op(k))


# ------------------------------------------------------------------ most, least, average, sum, extremes
@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("q,least", [("Quelle machine a le plus de ports ouverts ?", False), ("Quelle machine a le moins de ports ouverts ?", True),
                                     ("Which host has the most open ports?", False), ("Which host has the fewest open ports?", True)])
def test_the_machine_with_the_most_or_the_least(seed, q, least):
    hosts, es = gen(seed)
    counts = {h: len(opened(es, h)) for h in hosts}
    best = (min if least else max)(counts.values())
    rec = record(ask(nmap(hosts, es), q, "en" if q.startswith("Which") else "fr"))
    assert rec["result"]["kind"] == "best"  # a value and what has it, not a list of machines
    assert rec["result"]["value"] == best
    assert same_hosts(rec["result"]["items"], [h for h, c in counts.items() if c == best])


@pytest.mark.parametrize("seed", SEEDS)
def test_the_most_common_service(seed):
    hosts, es = gen(seed)
    per = Counter(e["service"] for e in opened(es))
    best = max(per.values())
    rec = record(ask(nmap(hosts, es), "Quel service est le plus répandu ?"))
    assert rec["result"]["value"] == best and sorted(rec["result"]["items"]) == sorted(s for s, k in per.items() if k == best)


@pytest.mark.parametrize("seed", SEEDS)
def test_average_per_machine(seed):
    hosts, es = gen(seed)
    r = ask(nmap(hosts, es), "Combien de ports ouverts en moyenne par machine ?")
    assert abs(r.value - sum(len(opened(es, h)) for h in hosts) / len(hosts)) < 1e-9


@pytest.mark.parametrize("seed", SEEDS)
def test_highest_and_lowest_open_port_and_sum(seed):
    hosts, es = gen(seed)
    ports = [e["port"] for e in opened(es)]
    assert ask(nmap(hosts, es), "Quel est le port ouvert le plus élevé ?").value == max(ports)
    assert ask(nmap(hosts, es), "Quel est le plus petit port ouvert ?").value == min(ports)
    assert ask(nmap(hosts, es), "Quelle est la somme des numéros de ports ouverts ?").value == sum(ports)


# ------------------------------------------------------------------ shares, ranks, groups, distinct
@pytest.mark.parametrize("seed", SEEDS)
def test_shares(seed):
    hosts, es = gen(seed)
    a = random.Random(seed).choice(list(POOL))
    r = ask(nmap(hosts, es), "Quel pourcentage des ports sont ouverts ?")
    assert abs(r.value - 100 * len(opened(es)) / len(es)) < 1e-9
    r = ask(nmap(hosts, es), f"Quelle proportion des machines a {SAY[a]} ?")
    assert abs(r.value - 100 * sum(1 for h in hosts if has(es, h, a)) / len(hosts)) < 1e-9


@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("q,asc", [("Classe les machines par nombre de ports ouverts.", False), ("Classe les machines par ordre croissant de ports ouverts.", True),
                                   ("Rank the hosts by open ports.", False)])
def test_ranks(seed, q, asc):
    hosts, es = gen(seed)
    rec = record(ask(nmap(hosts, es), q, "en" if q.startswith("Rank") else "fr"))
    vals = [v for _, v in rec["result"]["items"]]
    assert vals == sorted((len(opened(es, h)) for h in hosts), reverse=not asc)
    assert all(v == len(opened(es, h)) for h, v in rec["result"]["items"])


@pytest.mark.parametrize("seed", SEEDS)
def test_groups_per_service_and_distinct(seed):
    hosts, es = gen(seed)
    rec = record(ask(nmap(hosts, es), "Combien de machines par service ?"))
    assert dict(rec["result"]["items"]) == {s: len({e["host"] for e in opened(es, svc=s)}) for s in {e["service"] for e in opened(es)}}
    assert ask(nmap(hosts, es), "Combien de services différents sont ouverts ?").value == len({e["service"] for e in opened(es)})


# ------------------------------------------------------------------ sets and comparisons between machines
@pytest.mark.parametrize("seed", SEEDS)
def test_sets_between_two_machines(seed):
    hosts, es = gen(seed, (3, 5))
    a, b = random.Random(seed).sample(hosts, 2)
    pa, pb = {e["port"] for e in opened(es, a)}, {e["port"] for e in opened(es, b)}
    data = nmap(hosts, es)
    assert record(ask(data, f"Quels ports sont communs à {name(a)} et {name(b)} ?"))["result"]["items"] == sorted(pa & pb)
    assert record(ask(data, f"Quels ports sont ouverts sur {name(a)} mais pas sur {name(b)} ?"))["result"]["items"] == sorted(pa - pb)
    assert record(ask(data, f"Which ports are open on {ip(a)} but not on {ip(b)}?", "en"))["result"]["items"] == sorted(pa - pb)
    d = record(ask(data, f"Quelles sont les différences entre {name(a)} et {name(b)} ?"))["result"]["extra"]
    assert d["only_a"] == sorted(pa - pb) and d["only_b"] == sorted(pb - pa) and d["both"] == sorted(pa & pb)


@pytest.mark.parametrize("seed", SEEDS)
def test_one_machine_compared_with_another(seed):
    hosts, es = gen(seed, (3, 5))
    a, b = random.Random(seed).sample(hosts, 2)
    rec = record(ask(nmap(hosts, es), f"{name(a)} a-t-elle plus de ports ouverts que {name(b)} ?"))
    assert rec["result"]["value"] is (len(opened(es, a)) > len(opened(es, b)))
    assert rec["result"]["items"] == [[a, len(opened(es, a))], [b, len(opened(es, b))]]


@pytest.mark.parametrize("seed", SEEDS)
def test_ports_open_on_every_machine(seed):
    hosts, es = gen(seed, (2, 4))
    want = set.intersection(*[{e["port"] for e in opened(es, h)} for h in hosts])
    assert record(ask(csv(hosts, es), "Quels ports sont ouverts sur toutes les machines ?"))["result"]["items"] == sorted(want)


# ------------------------------------------------------------------ hypotheses and real changes
@pytest.mark.parametrize("seed", SEEDS)
def test_a_hypothesis_leaves_the_data_as_it_is(seed):
    hosts, es = gen(seed)
    rng = random.Random(seed)
    h = rng.choice(hosts)
    e = rng.choice(opened(es, h) or opened(es))
    h = e["host"]
    data = nmap(hosts, es)
    r = ask(data, f"Si je ferme le port {e['port']} sur {name(h)}, combien de ports restent ouverts ?")
    assert r.value == len(opened(es)) - 1
    assert record(r)["before"]["value"] == len(opened(es))
    assert "Hypothèse (les données fournies restent inchangées)" in r.text
    # the data is unchanged for the next question
    h2 = [{"user": data + "\n\nSi je ferme le port 22 partout, combien de ports restent ouverts ?"}, {"assistant": [{"text": "x"}]}]
    assert scan.answer("Combien de ports sont ouverts ?", h2, "fr").value == len(opened(es))


@pytest.mark.parametrize("seed", SEEDS)
def test_a_real_change_carries_on(seed):
    hosts, es = gen(seed)
    e = random.Random(seed).choice(opened(es))
    data = nmap(hosts, es)
    hist = [{"user": data + "\n\nCombien de ports sont ouverts ?"}, {"assistant": [{"text": "x"}]},
            {"user": f"J'ai fermé le port {e['port']} sur {name(e['host'])}."}, {"assistant": [{"text": "ok"}]}]
    r = scan.answer("Combien de ports sont ouverts ?", hist, "fr")
    assert r.value == len(opened(es)) - 1 and "Modification déjà signalée" in r.text


@pytest.mark.parametrize("seed", SEEDS)
def test_a_hypothesis_on_a_whole_machine(seed):
    hosts, es = gen(seed)
    h = random.Random(seed).choice(hosts)
    rest = [x for x in hosts if x != h]
    counts = {x: len(opened(es, x)) for x in rest}
    best = max(counts.values())
    rec = record(ask(nmap(hosts, es), f"Si je retire la machine {name(h)}, quelle machine a le plus de ports ouverts ?"))
    assert rec["result"]["value"] == best and same_hosts(rec["result"]["items"], [x for x, c in counts.items() if c == best])


# ------------------------------------------------------------------ what it cannot do, and the checker
@pytest.mark.parametrize("q", ["Quelle est la corrélation entre le nombre de ports et le nombre de services par machine ?",
                               "What is the correlation between open ports and services per host?"])
def test_a_limit_is_said_not_answered_with_a_list(q):
    hosts, es = gen(3)
    r = ask(nmap(hosts, es), q, "en" if q.startswith("What") else "fr")
    assert ("Je ne sais pas calculer cela" in r.text or "I cannot compute this" in r.text) and r.value is None
    assert "| Port |" not in r.text and "Machines :" not in r.text


@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("q,stat", [("Quelle est la médiane des ports ouverts par machine ?", "median"),
                                    ("Quel est l'écart type du nombre de ports par machine ?", "pstdev"),
                                    ("What is the standard deviation of open ports per host?", "pstdev")])
def test_statistics_once_out_of_reach_are_computed(seed, q, stat):
    import statistics
    hosts, es = gen(seed)
    xs = [len(opened(es, h)) for h in hosts]
    want = statistics.median(xs) if stat == "median" else statistics.pstdev(xs)
    r = ask(nmap(hosts, es), q, "en" if q.startswith("What") else "fr")
    assert r.value is not None and abs(r.value - want) < 1e-9, r.text
    assert "| Port |" not in r.text


def test_a_list_is_no_answer_to_a_maximum(monkeypatch):
    hosts, es = gen(5)
    real = scan_query.compute

    def wrong(q, entries, names=None):
        r = real(q, entries, names)
        return scan_query.Result("list", len(r.items), r.items) if q.op == "best" else r
    monkeypatch.setattr(scan_query, "compute", wrong)
    r = ask(nmap(hosts, es), "Quelle machine a le plus de ports ouverts ?")
    assert "Je n'ai pas pu vérifier que ce résultat répond à la question" in r.text and r.value is None


def test_a_wrong_value_is_caught(monkeypatch):
    hosts, es = gen(6)
    real = scan_query.compute

    def off(q, entries, names=None):
        r = real(q, entries, names)
        if q.op == "best":
            r.value += 1
        return r
    monkeypatch.setattr(scan_query, "compute", off)
    r = ask(nmap(hosts, es), "Quelle machine a le plus de ports ouverts ?")
    assert "Je n'ai pas pu vérifier" in r.text


@pytest.mark.parametrize("q", ["Combien de ports sont ouverts ?", "Liste les ports ouverts.", "Le port 22 est-il ouvert ?",
                               "Combien de machines ont un port ouvert ?", "Combien de ports sont ouverts par machine ?"])
def test_simple_questions_keep_their_reader(q):
    hosts, es = gen(2)
    r = ask(nmap(hosts, es), q)
    assert r is not None and not [x for x in r.data["queries"] if x["query"]["op"] not in ("group",)]


def test_each_sentence_is_read_on_its_own():
    hosts, es = gen(4)
    r = ask(nmap(hosts, es), "Quelle machine a le plus de ports ouverts ? Combien de machines ont SSH et HTTPS ? Combien de ports sont ouverts ?")
    ops = [x["query"]["op"] for x in r.data["queries"]]
    assert ops == ["best", "count"]
    assert f"**{len(opened(es))} ports ouverts**" in r.text


# ------------------------------------------------------------------ forms found on wordings written after the engine
@pytest.mark.parametrize("seed", SEEDS)
def test_most_ports_without_a_state_word_means_open_ports(seed):
    hosts, es = gen(seed)
    counts = {h: len(opened(es, h)) for h in hosts}
    rec = record(ask(nmap(hosts, es), "Quel serveur expose le plus de ports ?"))
    assert rec["result"]["kind"] == "best" and rec["result"]["value"] == max(counts.values())


@pytest.mark.parametrize("seed", SEEDS)
def test_union_and_difference_said_with_on(seed):
    hosts, es = gen(seed, (3, 5))
    a, b = random.Random(seed).sample(hosts, 2)
    pa, pb = {e["port"] for e in opened(es, a)}, {e["port"] for e in opened(es, b)}
    data = nmap(hosts, es)
    assert record(ask(data, f"Liste les ports ouverts sur {name(a)} ou sur {name(b)}."))["result"]["items"] == sorted(pa | pb)
    assert record(ask(data, f"Qu'est-ce qui tourne sur {name(a)} et pas sur {name(b)} ?"))["result"]["items"] == sorted(pa - pb)


@pytest.mark.parametrize("seed", SEEDS)
def test_machines_with_no_open_port(seed):
    hosts, es = gen(seed)
    want = sum(1 for h in hosts if not opened(es, h))
    assert ask(nmap(hosts, es), "Combien de serveurs n'ont aucun port ouvert ?").value == want
    assert ask(nmap(hosts, es), "How many hosts have no open ports?", "en").value == want


@pytest.mark.parametrize("seed", SEEDS)
def test_two_machines_with_the_same_number_and_the_gap(seed):
    hosts, es = gen(seed, (3, 5))
    a, b = random.Random(seed).sample(hosts, 2)
    na, nb = len(opened(es, a)), len(opened(es, b))
    data = nmap(hosts, es)
    assert record(ask(data, f"Do {ip(a)} and {ip(b)} have the same number of open ports?", "en"))["result"]["value"] is (na == nb)
    rec = record(ask(data, f"De combien de ports ouverts {name(a)} et {name(b)} diffèrent-elles ?"))
    assert rec["result"]["value"] == abs(na - nb) and rec["result"]["items"] == [[a, na], [b, nb]]


@pytest.mark.parametrize("seed", SEEDS)
def test_machines_compared_with_one_named_machine(seed):
    hosts, es = gen(seed, (3, 6))
    y = random.Random(seed).choice(hosts)
    n = {h: len(opened(es, h)) for h in hosts}
    data = nmap(hosts, es)
    rec = record(ask(data, f"Lesquelles ont autant de ports ouverts que {name(y)} ?"))
    assert same_hosts(rec["result"]["items"], [h for h in hosts if h != y and n[h] == n[y]])
    rec = record(ask(data, f"Quelles machines ont un port ouvert de plus que {name(y)} ?"))
    assert same_hosts(rec["result"]["items"], [h for h in hosts if h != y and n[h] == n[y] + 1])
    rec = record(ask(data, f"Which hosts have fewer open ports than {ip(y)}?", "en"))
    assert same_hosts(rec["result"]["items"], [h for h in hosts if h != y and n[h] < n[y]])


@pytest.mark.parametrize("seed", SEEDS)
def test_two_counts_compared(seed):
    hosts, es = gen(seed)
    a, b = random.Random(seed).sample(list(POOL), 2)
    ha = sum(1 for h in hosts if has(es, h, a))
    hb = sum(1 for h in hosts if has(es, h, b))
    data = nmap(hosts, es)
    rec = record(ask(data, f"Y a-t-il moins de machines avec {SAY[a]} qu'avec {SAY[b]} ?"))
    assert rec["result"]["value"] is (ha < hb) and [v for _, v in rec["result"]["items"]] == [ha, hb]
    rec = record(ask(data, f"Are there as many hosts with {SAY[a]} as with {SAY[b]}?", "en"))
    assert rec["result"]["value"] is (ha == hb)
    closed = sum(1 for e in es if e["state"] == "closed")
    rec = record(ask(data, "Y a-t-il plus de ports ouverts que de ports fermés ?"))
    assert rec["result"]["value"] is (len(opened(es)) > closed)


@pytest.mark.parametrize("seed", SEEDS)
def test_a_comparison_inside_each_machine(seed):
    hosts, es = gen(seed)
    want = [h for h in hosts if len(opened(es, h)) > sum(1 for e in es if e["host"] == h and e["state"] == "filtered")]
    rec = record(ask(nmap(hosts, es), "Quelles machines ont plus de ports ouverts que de ports filtrés ?"))
    assert same_hosts(rec["result"]["items"], want)


@pytest.mark.parametrize("seed", SEEDS)
def test_sum_and_average_on_named_machines(seed):
    hosts, es = gen(seed, (3, 5))
    a, b = random.Random(seed).sample(hosts, 2)
    data = nmap(hosts, es)
    assert ask(data, f"Fais la somme des numéros de ports ouverts sur {name(a)}.").value == sum(e["port"] for e in opened(es, a))
    r = ask(data, f"Quelle est la moyenne de ports ouverts entre {name(a)} et {name(b)} ?")
    assert abs(r.value - (len(opened(es, a)) + len(opened(es, b))) / 2) < 1e-9


@pytest.mark.parametrize("seed", SEEDS)
def test_hypotheses_said_in_other_ways(seed):
    hosts, es = gen(seed)
    rng = random.Random(seed)
    a = rng.choice(list(POOL))
    x = rng.choice(hosts)
    data = nmap(hosts, es)
    r = ask(data, f"Et si {SAY[a]} était bloqué sur toutes les machines, combien de ports ouverts resterait-il ?")
    assert r.value == len([e for e in opened(es) if e["service"] != a]) and record(r)["before"]["value"] == len(opened(es))
    r = ask(data, f"If {name(x)} went offline, how many hosts would still have {SAY[a]} open?", "en")
    assert r.value == len([h for h in hosts if h != x and has(es, h, a)])
    r = ask(data, f"Admettons que {name(x)} tombe en panne : combien de machines ont encore un port ouvert ?")
    assert r.value == len([h for h in hosts if h != x and opened(es, h)])


@pytest.mark.parametrize("seed", SEEDS)
def test_share_of_open_ports(seed):
    hosts, es = gen(seed)
    a = random.Random(seed).choice(list(POOL))
    r = ask(nmap(hosts, es), f"What share of the open ports run {SAY[a]}?", "en")
    want = 100 * len(opened(es, svc=a)) / len(opened(es)) if opened(es) else None
    assert (r.value is None and want is None) or abs(r.value - want) < 1e-9


@pytest.mark.parametrize("q", ["Quelle machine a deux fois plus de ports ouverts que bravo3 ?", "Which host has twice as many open ports as bravo3?"])
def test_a_ratio_is_a_limit_not_more_than(q):
    hosts, es = gen(4)
    hosts = [h if i else "bravo3 (192.0.2.10)" for i, h in enumerate(hosts)]
    es = [dict(e, host="bravo3 (192.0.2.10)") if e["host"].endswith("(192.0.2.10)") else e for e in es]
    r = ask(nmap(hosts, es), q, "en" if q.startswith("Which") else "fr")
    assert "Je ne sais pas calculer cela" in r.text or "I cannot compute this" in r.text


def test_english_answers_have_english_names_and_spacing():
    hosts, es = gen(6)
    es.append({"host": hosts[0], "port": 3389, "service": "ms-wbt-server", "state": "open"})
    r = ask(nmap(hosts, es), "What do you make of these results?", "en")
    assert "Bureau à distance" not in r.text and "Serveur web" not in r.text
    assert " : " not in r.text and " ; " not in r.text
    r = ask(nmap(hosts, es), "Which hosts have SSH open?", "en")
    assert " : " not in r.text


# ------------------------------------------------------------------ found when trying the web chat
@pytest.mark.parametrize("seed", SEEDS)
def test_a_count_without_a_noun_after_have_counts_machines(seed):
    hosts, es = gen(seed)
    a, b = random.Random(seed).sample(list(POOL), 2)
    data = nmap(hosts, es)
    r = ask(data, f"Combien de machines ont {SAY[a]} et {SAY[b]} ? Combien ont {SAY[a]} ou {SAY[b]} ?")
    recs = r.data["queries"]
    assert recs[0]["result"]["value"] == sum(1 for h in hosts if has(es, h, a) and has(es, h, b))
    assert recs[1]["result"]["value"] == sum(1 for h in hosts if has(es, h, a) or has(es, h, b))  # machines, not ports


@pytest.mark.parametrize("seed", SEEDS)
def test_a_bare_port_number_in_a_hypothesis(seed):
    hosts, es = gen(seed)
    e = random.Random(seed).choice(opened(es))
    r = ask(nmap(hosts, es), f"Et si je ferme {e['port']} sur {name(e['host'])}, combien de ports restent ouverts ?")
    assert r.value == len(opened(es)) - 1 and record(r)["query"]["changes"][0]["to"] == "closed"


def test_closing_a_machine_is_not_guessed_stopping_it_removes_it():
    hosts, es = gen(2)
    data = nmap(hosts, es)
    r = ask(data, f"Si je ferme {name(hosts[0])}, combien de ports restent ouverts ?")
    assert "Je ne sais pas calculer cela" in r.text
    r = ask(data, f"Si j'arrête {name(hosts[0])}, combien de ports restent ouverts ?")
    assert r.value == len([e for e in opened(es) if e["host"] != hosts[0]])


@pytest.mark.parametrize("seed", SEEDS)
def test_two_counts_in_one_sentence(seed):
    hosts, es = gen(seed)
    data = nmap(hosts, es)
    r = ask(data, "Combien de ports ouverts au total, et sur combien de machines ?")
    n = sum(1 for h in hosts if opened(es, h))
    assert f"**{len(opened(es))} port" in r.text and "**Combien de machines ont des ports ouverts ?**" in r.text
    assert re.search(rf"\*\*{n} machines?\*\* avec au moins un port ouvert", r.text)
    r = ask(data, "How many closed ports are there, and on how many hosts?", "en")
    n = len({e["host"] for e in es if e["state"] == "closed"})
    assert "**How many hosts have closed ports?**" in r.text and re.search(rf"\*\*{n} hosts?\*\* with at least one port closed", r.text)


def test_two_counts_split_only_where_it_is_safe():
    assert scan_query.split_counts("How many hosts run SSH and how many ports does that make?") == ["How many hosts run SSH and how many ports does that make?"]
    assert scan_query.split_counts("Combien de machines et combien de ports ?") == ["Combien de machines ?", "Combien de ports ?"]
    assert scan_query.split_counts("Combien de ports sont ouverts et combien sont fermés ?") == ["Combien de ports sont ouverts ?", "Combien sont fermés ?"]
