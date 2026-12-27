"""Statistics, changes, set relations and references to the conversation on scan results
(vint/solve/describe.py, scan_stats.py, scan_refs.py, scan_query.py), on data generated afresh for each seed.

The expected values are computed here from what was generated, with Python's statistics module and plain
sets, apart from the engine. Machines with no open port, and machines with no port listed at all, are
part of every draw. These questions are evaluation material: never train a model on them.
"""
import random
import statistics
from fractions import Fraction as F

import pytest

from vint.solve import describe, scan

POOL = {"ssh": 22, "http": 80, "https": 443, "smtp": 25, "mysql": 3306, "redis": 6379, "ftp": 21}
NAMES = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"]
SEEDS = range(10)


def gen(seed, n=(3, 6)):
    """Machines with ports (some all closed or filtered), and one machine with no port listed (all filtered)."""
    rng = random.Random(seed)
    names = rng.sample(NAMES, rng.randint(*n) + 1)
    hosts = [f"{x}{rng.randint(1, 9)} (192.0.2.{10 + i})" for i, x in enumerate(names)]
    es = []
    for h in hosts[:-1]:
        shut = rng.random() < 0.25  # a machine with no open port
        for svc in rng.sample(list(POOL), rng.randint(1, 5)):
            es.append({"host": h, "port": POOL[svc], "service": svc,
                       "state": rng.choice(["closed", "filtered"]) if shut else rng.choice(["open", "open", "open", "closed", "filtered"])})
    return hosts, es


def nmap(hosts, es):
    out = []
    for h in hosts:
        mine = [e for e in es if e["host"] == h]
        out.append(f"Nmap scan report for {h}")
        if mine:
            out.append("PORT      STATE     SERVICE")
            out += [f"{e['port']}/tcp".ljust(10) + e["state"].ljust(10) + e["service"] for e in mine]
        else:
            out += ["Host is up.", f"All 1000 scanned ports on {h} are filtered"]
        out.append("")
    return "\n".join(out)


def name(h):
    return h.split(" (")[0]


def opened(es, h):
    return [e for e in es if e["host"] == h and e["state"] == "open"]


def counts(hosts, es):
    return [len(opened(es, h)) for h in hosts]


def ask(data, q, lang="fr", history=()):
    r = scan.answer(data + "\n\n" + q, list(history), lang)
    assert r is not None, q
    return r


def follow(data, turns, lang="fr"):
    """The answers to several turns of one conversation, the data in the first."""
    hist, out = [], []
    for i, t in enumerate(turns):
        text = data + "\n\n" + t if i == 0 else t
        r = scan.answer(text, hist, lang)
        assert r is not None, t
        out.append(r)
        hist.append({"user": text, "assistant": r.text})
    return out


def stats_of(r):
    q = r.data["queries"][-1]
    assert q["query"]["op"] == "stat", r.text
    return q["result"]["extra"]["stats"]


def close(a, b):
    return a is not None and b is not None and abs(float(a) - float(b)) < 1e-9


# ------------------------------------------------------------------ the statistics alone
@pytest.mark.parametrize("seed", range(300))
def test_describe_agrees_with_python(seed):
    rng = random.Random(seed)
    xs = [rng.randint(-5, 30) for _ in range(rng.randint(1, 12))]
    fx = [F(x) for x in xs]
    assert describe.mean(xs) == statistics.mean(fx)
    assert describe.median(xs) == statistics.median(fx)
    assert describe.variance(xs) == statistics.pvariance(fx)
    assert sorted(describe.mode(xs)[0]) == sorted(statistics.multimode(fx))
    assert describe.value_range(xs) == max(xs) - min(xs)
    if len(xs) == 1:
        assert describe.variance(xs, True) is None and describe.why("variance", xs, True)
        return
    assert describe.variance(xs, True) == statistics.variance(fx)
    assert close(describe.sd(xs), statistics.pstdev(xs)) and close(describe.sd(xs, True), statistics.stdev(xs))
    assert list(describe.quartiles(xs)) == statistics.quantiles(fx, n=4, method="inclusive")
    for k in (1, 10, 25, 50, 75, 90, 99):
        p = F(k, 100)
        assert describe.quantile(xs, p) == statistics.quantiles(fx, n=100, method="inclusive")[k - 1]
        mine = describe.quantile(xs, p, "exclusive")
        if describe.quantile_why(len(xs), p, "exclusive"):
            assert mine is None  # outside the data for this method: said, not extrapolated
        else:
            assert mine == statistics.quantiles(fx, n=100, method="exclusive")[k - 1]
        s = sorted(xs)
        nearest = describe.quantile(xs, p, "nearest")
        assert nearest in s and sum(x <= nearest for x in s) >= p * len(s) and sum(x < nearest for x in s) < p * len(s)


def test_describe_edges():
    assert describe.mean([]) is None and describe.median([]) is None and describe.mode([]) is None
    assert describe.why("median", []) == ("aucune valeur", "no value")
    assert describe.weighted_mean([1, 2], [0, 0]) is None and "zéro" in describe.why("wmean", [1, 2], weights=[0, 0])[0]
    assert describe.weighted_mean([1, 2], [1, -1]) is None
    assert describe.weighted_mean([10, 20], [3, 1]) == F(25, 2)
    assert describe.no_single_mode([1, 2, 3]) and not describe.no_single_mode([1, 1, 2]) and not describe.no_single_mode([4, 4])
    assert describe.change(0, 3) == (3, None)  # from zero: no relative change
    assert describe.change(8, 6) == (-2, -25)
    assert describe.sd([2, 4, 4, 4, 5, 5, 7, 9]) == 2 and isinstance(describe.sd([1, 2, 4]), float)


# ------------------------------------------------------------------ statistics on scan results, every machine counted
FORMS = {
    "median": ["Quelle est la médiane du nombre de ports ouverts par machine ?", "C'est quoi la mediane des ports ouverts par serveur ?",
               "What is the median number of open ports per host?"],
    "variance": ["Quelle est la variance de population du nombre de ports ouverts par machine ?", "What is the population variance of open ports per host?"],
    "variance_sample": ["Quelle est la variance d'échantillon du nombre de ports ouverts par machine ?", "Donne la variance corrigée (n-1) des ports ouverts par machine.",
                        "What is the sample variance of the number of open ports per host?"],
    "sd": ["Quel est l'écart-type de population du nombre de ports ouverts par machine ?", "What is the population standard deviation of open ports per host?"],
    "sd_sample": ["Quel est l'écart type d'échantillon du nombre de ports ouverts par machine ?", "What is the sample standard deviation of open ports per server?"],
    "range": ["Quelle est l'étendue du nombre de ports ouverts par machine ?", "What is the range of the number of open ports per host?"],
    "q1": ["Quel est le premier quartile du nombre de ports ouverts par machine ?", "What is Q1 of the number of open ports per host?"],
    "q3": ["Quel est le troisième quartile du nombre de ports ouverts par machine ?"],
    "percentile": ["Quel est le 90e percentile du nombre de ports ouverts par machine ?", "What is the 90th percentile of open ports per host?"],
}


def expected(kind, xs):
    fx = [F(x) for x in xs]
    return {"median": lambda: statistics.median(fx), "variance": lambda: statistics.pvariance(fx),
            "variance_sample": lambda: statistics.variance(fx) if len(fx) > 1 else None, "sd": lambda: statistics.pstdev(xs),
            "sd_sample": lambda: statistics.stdev(xs) if len(xs) > 1 else None, "range": lambda: max(fx) - min(fx),
            "q1": lambda: statistics.quantiles(fx, n=4, method="inclusive")[0], "q3": lambda: statistics.quantiles(fx, n=4, method="inclusive")[2],
            "percentile": lambda: statistics.quantiles(fx, n=100, method="inclusive")[89]}[kind]()


@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("kind,q", [(k, q) for k, qs in FORMS.items() for q in qs])
def test_a_statistic_on_every_machine(seed, kind, q):
    hosts, es = gen(seed)
    xs = counts(hosts, es)
    assert 0 in xs  # the machine with no port listed is one of the values
    r = ask(nmap(hosts, es), q, "en" if q[0] in "WD" and q.split()[0] in ("What", "Donne") and q.startswith("What") else "fr")
    st = stats_of(r)
    assert close(st[kind], expected(kind, xs)), (kind, st, xs)
    # the operation asked, and no other one in its place
    if kind == "variance_sample":
        assert "variance" not in st and "de population" not in r.text.lower()
    if kind == "variance":
        assert "variance_sample" not in st


@pytest.mark.parametrize("seed", SEEDS)
def test_without_population_or_sample_both_are_given_and_named(seed):
    hosts, es = gen(seed)
    xs = counts(hosts, es)
    r = ask(nmap(hosts, es), "Quel est l'écart-type du nombre de ports ouverts par machine ?")
    st = stats_of(r)
    assert close(st["sd"], statistics.pstdev(xs)) and close(st["sd_sample"], statistics.stdev(xs))
    assert "Écart-type de population" in r.text and "Écart-type d'échantillon" in r.text and "les deux sont donnés" in r.text


@pytest.mark.parametrize("seed", SEEDS)
def test_mode_with_ties(seed):
    hosts, es = gen(seed)
    xs = counts(hosts, es)
    r = ask(nmap(hosts, es), "Quel est le mode du nombre de ports ouverts par machine ?")
    modes, k = stats_of(r)["mode"]
    assert sorted(modes) == sorted(statistics.multimode(xs)) and k == max(xs.count(x) for x in xs)
    if len(set(xs)) > 1 and len({xs.count(x) for x in xs}) == 1:
        assert "Pas de mode unique" in r.text
    elif len(modes) > 1:
        assert "ex aequo" in r.text


@pytest.mark.parametrize("seed", SEEDS)
def test_weighted_mean(seed):
    hosts, es = gen(seed)
    rng = random.Random(seed)
    ws = {h: rng.randint(1, 5) for h in hosts}
    said = ", ".join(f"{name(h)} poids {w}" for h, w in ws.items())
    r = ask(nmap(hosts, es), f"Quelle est la moyenne pondérée du nombre de ports ouverts par machine avec {said} ?")
    want = F(sum(len(opened(es, h)) * w for h, w in ws.items()), sum(ws.values()))
    assert close(stats_of(r)["wmean"], want)
    # a machine left without a weight: not guessed
    some = ", ".join(f"{name(h)} poids {w}" for h, w in list(ws.items())[:-1])
    r = ask(nmap(hosts, es), f"Quelle est la moyenne pondérée du nombre de ports ouverts par machine avec {some} ?")
    assert stats_of(r)["wmean"] is None and "il manque le poids de" in r.text


def test_a_sample_statistic_of_one_value_is_not_defined():
    hosts, es = gen(1)
    r = ask(nmap(hosts, es), f"Quelle est la variance d'échantillon du nombre de ports ouverts sur {name(hosts[-1])} ?")
    assert stats_of(r)["variance_sample"] is None and "au moins 2 valeurs" in r.text and r.value is None


@pytest.mark.parametrize("seed", SEEDS)
def test_machines_per_service_and_port_numbers(seed):
    hosts, es = gen(seed)
    per = {}
    for e in es:
        if e["state"] == "open":
            per.setdefault(e["service"], set()).add(e["host"])
    r = ask(nmap(hosts, es), "Quel est le nombre moyen de machines par service ?")
    if per:
        assert close(r.value, statistics.mean(len(v) for v in per.values()))
    nums = [e["port"] for e in es if e["state"] == "open"]
    r = ask(nmap(hosts, es), "Quelle est la médiane des numéros de port ouverts ?")
    if nums:
        assert close(r.value, statistics.median(nums))
    else:
        assert "Aucune valeur" in r.text


# ------------------------------------------------------------------ shares: numerator, denominator, population
@pytest.mark.parametrize("seed", SEEDS)
def test_a_share_says_its_numerator_and_denominator(seed):
    hosts, es = gen(seed)
    ssh = [h for h in hosts if any(e["service"] == "ssh" for e in opened(es, h))]
    r = ask(nmap(hosts, es), "Quelle part des machines a SSH ouvert ?")
    assert close(r.value, 100 * len(ssh) / len(hosts))
    assert f"Numérateur : {len(ssh)}" in r.text and f"dénominateur : {len(hosts)}" in r.text and name(hosts[-1]) in r.text.split("dénominateur")[1]


@pytest.mark.parametrize("seed", SEEDS)
def test_a_share_among_a_subset(seed):
    hosts, es = gen(seed)
    has = lambda h, s: any(e["service"] == s for e in opened(es, h))  # noqa: E731
    pool = [h for h in hosts if has(h, "ssh")]
    r = ask(nmap(hosts, es), "Parmi les machines qui ont SSH, quelle proportion a aussi HTTP ?")
    if pool:
        assert close(r.value, 100 * sum(has(h, "http") for h in pool) / len(pool))
        assert f"dénominateur : {len(pool)}" in r.text
    else:
        assert r.value is None and "vaut 0" in r.text  # a share of nothing: a division by zero, said


# ------------------------------------------------------------------ changes between before and after
@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("port", [22, 80, 443])
def test_a_change_from_a_hypothesis(seed, port):
    hosts, es = gen(seed)
    before = sum(counts(hosts, es))
    after = before - sum(1 for e in es if e["state"] == "open" and e["port"] == port)
    r = ask(nmap(hosts, es), f"Si je ferme le port {port} partout, de combien diminue le nombre de ports ouverts ?")
    v = r.data["queries"][-1]["vary"]
    assert v["before"] == before and v["after"] == after
    if before == after:
        assert "Aucune variation" in r.text
    else:
        assert f"Variation absolue : −{before - after}" in r.text
        assert ("non définie" in r.text) if before == 0 else ("Variation relative" in r.text)


@pytest.mark.parametrize("seed", SEEDS)
def test_an_increase_asked_of_a_decrease_is_not_called_one(seed):
    hosts, es = gen(seed)
    if not any(e["state"] == "open" and e["port"] == 22 for e in es):
        return
    r = ask(nmap(hosts, es), "Si je ferme le port 22 partout, de combien augmente le nombre de ports ouverts ?")
    assert "Pas d'augmentation" in r.text and "(hausse)" not in r.text


@pytest.mark.parametrize("seed", SEEDS)
def test_points_are_for_percentages_only(seed):
    hosts, es = gen(seed)
    h = hosts[0]
    rest = hosts[1:]
    has = lambda x: any(e["service"] == "http" for e in opened(es, x))  # noqa: E731
    before = 100 * sum(map(has, hosts)) / len(hosts)
    after = 100 * sum(map(has, rest)) / len(rest)
    r = ask(nmap(hosts, es), f"Si je retire {name(h)}, de combien de points la part des machines avec HTTP change-t-elle ?")
    v = r.data["queries"][-1]["vary"]
    assert close(v["before"], before) and close(v["after"], after)
    if before != after:
        assert "points de pourcentage" in r.text and "Variation relative" not in r.text
    r = ask(nmap(hosts, es), f"Si je retire {name(h)}, de combien de points le nombre de ports ouverts change-t-il ?")
    assert "ne s'applique qu'à des pourcentages" in r.text or "Aucune variation" in r.text


@pytest.mark.parametrize("seed", SEEDS)
def test_two_machines_in_percent_use_the_reference(seed):
    hosts, es = gen(seed)
    a, b = hosts[0], hosts[1]
    va, vb = len(opened(es, a)), len(opened(es, b))
    r = ask(nmap(hosts, es), f"De combien de pourcent {name(a)} a-t-il plus de ports ouverts que {name(b)} ?")
    if vb == 0:
        assert "non défini" in r.text
    else:
        assert f"{'+' if va > vb else ''}" in r.text and describe.change(vb, va)[1] is not None
        rel = describe.change(vb, va)[1]
        from vint.solve.scan_stats import signed
        assert f"**En pourcentage : {signed(rel, 'fr')} %**" in r.text and f"par rapport à {b}" in r.text


# ------------------------------------------------------------------ sets between machines
def ports(es, h):
    return {e["port"] for e in opened(es, h)}


@pytest.mark.parametrize("seed", SEEDS)
def test_set_relations(seed):
    hosts, es = gen(seed)
    a, b = hosts[0], hosts[1]
    pa, pb = ports(es, a), ports(es, b)
    data = nmap(hosts, es)
    rec = lambda r: r.data["queries"][-1]["result"]  # noqa: E731
    assert rec(ask(data, f"{name(a)} et {name(b)} ont-ils exactement les mêmes ports ouverts ?"))["value"] == (pa == pb)
    assert rec(ask(data, f"Les ports ouverts de {name(a)} sont-ils tous aussi ouverts sur {name(b)} ?"))["value"] == (pa <= pb)
    assert rec(ask(data, f"{name(b)} contient-il tous les ports ouverts de {name(a)} ?"))["value"] == (pa <= pb)
    assert rec(ask(data, f"{name(a)} et {name(b)} n'ont-ils aucun port ouvert en commun ?"))["value"] == (not pa & pb)
    r = rec(ask(data, f"Quelle est la différence symétrique des ports ouverts entre {name(a)} et {name(b)} ?"))
    assert r["value"] == len(pa ^ pb) and sorted(r["items"]) == sorted(pa ^ pb)
    # the machine with no port listed is kept: an empty set, not a missing one
    z = hosts[-1]
    r = rec(ask(data, f"Les ports ouverts de {name(z)} sont-ils tous aussi ouverts sur {name(a)} ?"))
    assert r["value"] is True
    r = rec(ask(data, f"Quels ports ouverts sont communs à {name(a)} et {name(z)} ?"))
    assert r["value"] == 0


# ------------------------------------------------------------------ references to the conversation
@pytest.mark.parametrize("seed", SEEDS)
def test_this_machine_and_the_others(seed):
    hosts, es = gen(seed)
    xs = counts(hosts, es)
    best = max(xs)
    top = [h for h, x in zip(hosts, xs) if x == best]
    r1, r2, r3 = follow(nmap(hosts, es), ["Quelle machine a le plus de ports ouverts ?", "Combien de ports ouverts a cette machine ?",
                                          "Quelle est la moyenne des ports ouverts des autres machines ?"])
    if len(top) > 1:
        assert "Je ne sais pas calculer cela" in r2.text and "plusieurs" in r2.text  # ties: which one is not guessed
        return
    assert f"« cette machine » : {top[0]}" in r2.text
    others = [x for h, x in zip(hosts, xs) if h != top[0]]
    assert close(r3.value, statistics.mean(others))


@pytest.mark.parametrize("seed", SEEDS)
def test_without_this_address(seed):
    hosts, es = gen(seed)
    h = hosts[1]
    xs = [len(opened(es, x)) for x in hosts if x != h]
    r1, r2 = follow(nmap(hosts, es), [f"Combien de ports ouverts a {name(h)} ?", "Sans cette adresse, quelle est la médiane du nombre de ports ouverts par machine ?"])
    assert close(r2.value, statistics.median(xs)) and "retirée" in r2.text


@pytest.mark.parametrize("seed", SEEDS)
def test_hypotheses_are_independent_unless_added_up(seed):
    hosts, es = gen(seed)
    total = sum(counts(hosts, es))
    n22 = sum(1 for e in es if e["state"] == "open" and e["port"] == 22)
    n80 = sum(1 for e in es if e["state"] == "open" and e["port"] == 80)
    r1, r2, r3 = follow(nmap(hosts, es), ["Si je ferme le port 22 partout, combien de ports restent ouverts ?", "Et si je ferme le port 80 ?",
                                          "Et si en plus je ferme le port 22 ?"])
    assert r1.value == total - n22
    assert r2.value == total - n80 and "hypothèse indépendante" in r2.text
    assert r3.value == total - n80 - n22 and "hypothèses cumulées" in r3.text


@pytest.mark.parametrize("seed", SEEDS)
def test_the_new_mean_and_compared_with_before(seed):
    hosts, es = gen(seed)
    h = hosts[0]
    before = statistics.mean(counts(hosts, es))
    after = statistics.mean([len(opened(es, x)) for x in hosts if x != h])
    r1, r2, r3, r4 = follow(nmap(hosts, es), [f"Si je retire {name(h)}, combien de ports restent ouverts ?", "Quelle est la nouvelle moyenne par machine ?",
                                              "Et par rapport à avant ?", "Quelle est la moyenne par machine dans les données initiales ?"])
    assert close(r2.value, after) and "avec l'hypothèse précédente" in r2.text
    v = r3.data["queries"][-1]["vary"]
    assert close(v["before"], before) and close(v["after"], after)
    assert close(r4.value, before)


@pytest.mark.parametrize("seed", SEEDS)
def test_a_real_change_compared_with_the_initial_data(seed):
    hosts, es = gen(seed)
    h = next((x for x in hosts if opened(es, x)), None)
    if h is None:
        return
    p = opened(es, h)[0]["port"]
    total = sum(counts(hosts, es))
    r1, r2 = follow(nmap(hosts, es), [f"J'ai fermé le port {p} sur {name(h)}.", "Combien de ports sont ouverts par rapport aux données initiales ?"])
    v = r2.data["queries"][-1]["vary"]
    assert v["before"] == total and v["after"] == total - 1


@pytest.mark.parametrize("seed", SEEDS)
def test_a_follow_up_statistic(seed):
    hosts, es = gen(seed)
    xs = counts(hosts, es)
    r1, r2, r3 = follow(nmap(hosts, es), ["Quelle est la moyenne du nombre de ports ouverts par machine ?", "Et la médiane ?", "Et l'écart-type d'échantillon ?"])
    assert close(r1.value, statistics.mean(xs)) and close(r2.value, statistics.median(xs)) and close(r3.value, statistics.stdev(xs))
    assert "Écart-type de population" not in r3.text


# ------------------------------------------------------------------ what it still cannot do, said
@pytest.mark.parametrize("q", ["Quelle est la corrélation entre ports et services par machine ?", "Quel est le percentile du nombre de ports par machine ?",
                               "Quelle est la médiane ?"])
def test_honest_limits(q):
    hosts, es = gen(2)
    r = ask(nmap(hosts, es), q)
    assert "Je ne sais pas calculer cela" in r.text and r.value is None


def test_this_machine_with_nothing_before_is_not_guessed():
    hosts, es = gen(3)
    r = ask(nmap(hosts, es), "Combien de ports ouverts a cette machine ?")
    assert "Je ne sais pas calculer cela" in r.text and r.value is None
