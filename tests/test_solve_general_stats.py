"""The exercise engine (vint/solve) on plain lists and network figures: statistics through the shared exact engine
(vint/solve/describe.py), percentage points against relative changes, jitter, VLSM, "the same /23", TCP window.

Expected values come from Python's own modules (statistics, ipaddress) or from a line of arithmetic here, never
from vint/. The questions are generated: values, order, wording and language change with the seed."""
import ipaddress
import math
import random
import re
import statistics
from fractions import Fraction as F

import pytest

from vint import solve

SEEDS = range(40)


def ask(q, lang="fr"):
    s = solve.solve(q, [], lang)
    assert s is not None, q
    return s.text if isinstance(s.text, str) else s.text()


def bold_numbers(text):
    """Every number shown in bold, as floats ("**≈ 2,1381**" -> 2.1381; "16/3 ≈ 5,33" -> both). French writes
    "15 082,5", English "15,082.5": the language is told by the decimal point."""
    out = []
    en = bool(re.search(r"\d\.\d", text)) or bool(re.search(r"\b(?:Sample|Population|Median|Mean|quartile|Percentile|Mode)\b", text))
    for b in re.findall(r"\*\*(.+?)\*\*", text):
        b = re.sub(r"(?<=\d)[\u00a0\u202f ](?=\d{3}(?!\d))", "", b)
        if en:
            b = re.sub(r"(?<=\d),(?=\d{3}(?!\d))", "", b)
        for x in re.findall(r"-?\d+(?:[.,]\d+)?(?:/\d+)?", b):
            x = x.replace(",", ".")
            out.append(float(F(x)) if "/" in x else float(x))
    return out


def has(text, v, tol=1e-3):
    return any(abs(x - float(v)) <= tol * max(1, abs(float(v))) for x in bold_numbers(text))


def series(seed, n=None):
    r = random.Random(seed)
    n = n or r.randint(4, 11)
    return [r.randint(0, 60) for _ in range(n)]


def listed(xs, lang):
    return ", ".join(map(str, xs[:-1])) + (" et " if lang == "fr" else " and ") + str(xs[-1])


# ------------------------------------------------------------------ statistics, population and sample apart
@pytest.mark.parametrize("seed", SEEDS)
def test_sample_and_population_are_never_swapped(seed):
    xs = series(seed)
    r = random.Random(seed)
    fr = r.random() < 0.6
    lang = "fr" if fr else "en"
    kind = r.choice(["sd", "var"])
    word = ("l'écart-type" if kind == "sd" else "la variance") if fr else ("the standard deviation" if kind == "sd" else "the variance")
    pop = statistics.pstdev(xs) if kind == "sd" else statistics.pvariance(xs)
    smp = statistics.stdev(xs) if kind == "sd" else statistics.variance(xs)
    t = ask(f"Quelle est {word} de l'échantillon {listed(xs, lang)} ?" if fr else f"What is {word} of the sample {listed(xs, lang)}?", lang)
    assert has(t, smp), t
    assert not (abs(pop - smp) > 1e-6 and has(t, pop)), t  # the population value is not given in its place
    t = ask(f"Quelle est {word} de la population {listed(xs, lang)} ?" if fr else f"What is {word} of the population {listed(xs, lang)}?", lang)
    assert has(t, pop), t
    assert not (abs(pop - smp) > 1e-6 and has(t, smp)), t
    t = ask(f"Calcule {word} de {listed(xs, lang)}." if fr else f"Compute {word} of {listed(xs, lang)}.", lang)
    assert has(t, pop) and has(t, smp), t  # not said: both, each under its own name
    assert ("échantillon" in t and "population" in t) if fr else ("ample" in t and "opulation" in t)


@pytest.mark.parametrize("seed", SEEDS)
def test_quartiles_percentiles_median_against_python(seed):
    xs = series(seed)
    r = random.Random(seed)
    s = sorted(xs)
    t = ask(f"Quelle est la médiane de {listed(xs, 'fr')} ?")
    assert has(t, statistics.median(xs)), t
    q1, q2, q3 = statistics.quantiles(xs, n=4, method="inclusive")
    t = ask(f"Donne le premier quartile de {listed(xs, 'fr')}.")
    assert has(t, q1), t
    t = ask(f"Give the third quartile of {listed(xs, 'en')}.", "en")
    assert has(t, q3), t
    p = r.choice([10, 25, 75, 90, 95])
    want = statistics.quantiles(xs, n=100, method="inclusive")[p - 1]
    t = ask(f"Quel est le {p}e percentile de {listed(xs, 'fr')} ?")
    assert has(t, want), t
    assert "Méthode" in t  # the method is said: other methods give other values
    t = ask(f"Quel est le 90e percentile, sans interpolation, de {listed(xs, 'fr')} ?")
    k = max(1, math.ceil(0.9 * len(s)))
    assert has(t, s[k - 1]), t


@pytest.mark.parametrize("seed", SEEDS)
def test_mode_and_its_ties(seed):
    r = random.Random(seed)
    base = r.sample(range(1, 50), 4)
    xs = base + [base[0]] * r.randint(1, 2) + ([base[1]] * (xs_tie := r.randint(0, 1)))
    r.shuffle(xs)
    t = ask(f"Quel est le mode de {listed(xs, 'fr')} ?")
    modes = statistics.multimode(xs)
    if len(modes) == 1:
        assert has(t, modes[0]), t
    else:
        assert all(has(t, m) for m in modes) and "plusieurs modes" in t, t
    assert xs_tie in (0, 1)
    t = ask("Quel est le mode de 4, 9, 2, 7 ?")
    assert "aucun" in t  # every value as often: no mode


@pytest.mark.parametrize("seed", SEEDS)
def test_weighted_mean_or_missing_weights(seed):
    r = random.Random(seed)
    xs = [r.randint(5, 20) for _ in range(r.randint(2, 4))]
    ws = [r.randint(1, 5) for _ in xs]
    want = F(sum(x * w for x, w in zip(xs, ws)), sum(ws))
    parts = [f"{x} (coefficient {w})" for x, w in zip(xs, ws)]
    t = ask(f"Quelle est la moyenne pondérée de {', '.join(parts[:-1])} et {parts[-1]} ?")
    assert has(t, want), t
    t = ask(f"Moyenne pondérée des notes {listed(xs, 'fr')} avec les coefficients {listed(ws, 'fr')} ?")
    assert has(t, want), t
    t = ask(f"Quelle est la moyenne pondérée de {listed(xs, 'fr')} ?")
    assert "manque" in t and not has(t, F(sum(xs), len(xs))), t  # never the plain mean in its place


# ------------------------------------------------------------------ percentage points against relative change
@pytest.mark.parametrize("seed", SEEDS)
def test_percentage_points_are_not_a_relative_change(seed):
    r = random.Random(seed)
    a, b = r.randint(1, 60), r.randint(1, 60)
    if a == b:
        b += 1
    thing = r.choice(["Le taux d'erreur", "La part de ports filtrés", "Le taux de perte", "L'utilisation du CPU"])
    t = ask(f"{thing} passe de {a} % à {b} %. De combien de points de pourcentage ?")
    assert re.search(rf"[+−-]{abs(b - a)} points de pourcentage", t), t
    t = ask(f"{thing} passe de {a} % à {b} %. Quel est le pourcentage {'d' + chr(39) + 'augmentation' if b > a else 'de diminution'} ?")
    rel = (b - a) * 100 / a
    assert re.search(r"Variation relative", t) and any(abs(abs(x) - abs(rel)) < 0.01 for x in bold_numbers(t)), t
    assert "points" in t  # the difference in points is named apart
    if b < a:
        t = ask(f"{thing} passe de {a} % à {b} %. Quel est le pourcentage d'augmentation ?")
        assert "Pas d'augmentation" in t, t


def test_relative_change_from_zero_is_not_defined():
    t = ask("Le taux d'erreur passe de 0 % à 4 %. Quelle est la variation relative ?")
    assert "non définie" in t and "+4 points" not in t.replace("+4 points de pourcentage", "+4 points")[:0]


# ------------------------------------------------------------------ jitter is not the mean delay
@pytest.mark.parametrize("seed", SEEDS)
def test_jitter_is_the_mean_change_between_consecutive_delays(seed):
    r = random.Random(seed)
    ds = [r.randint(10, 90) for _ in range(r.randint(3, 8))]
    want = F(sum(abs(b - a) for a, b in zip(ds, ds[1:])), len(ds) - 1)
    t = ask(f"Quelle est la gigue si les délais mesurés sont {', '.join(map(str, ds))} ms ?")
    assert has(t, want), t
    assert "RFC 3393" in t and "RFC 3550" in t  # the definition taken is said, the other one named
    mean = F(sum(ds), len(ds))
    if abs(mean - want) > 1:
        assert not any(abs(x - float(mean)) < 1e-3 for x in bold_numbers(t)), t  # the mean delay is never the answer


# ------------------------------------------------------------------ VLSM, checked with ipaddress
@pytest.mark.parametrize("seed", SEEDS)
def test_vlsm_fits_or_says_why(seed):
    r = random.Random(seed)
    pre = r.choice([22, 23, 24])
    base = ipaddress.ip_network(f"10.{r.randint(0, 200)}.{r.choice([0, 4, 8, 16])}.0/{pre}")
    needs = sorted((r.randint(2, 120) for _ in range(r.randint(2, 5))), reverse=r.random() < 0.5)
    t = ask(f"Découpe {base} en sous-réseaux pour {listed(needs, 'fr')} hôtes (VLSM).")
    blocks = [2 ** math.ceil(math.log2(n + 2)) for n in needs]
    if sum(blocks) > base.num_addresses:
        assert "ne tient pas" in t, t
        return
    got = [ipaddress.ip_network(x) for x in re.findall(r"\*\*(\d+\.\d+\.\d+\.\d+/\d+)\*\*", t)]
    assert len(got) == len(needs), t
    for a in got:
        assert a.subnet_of(base)
        assert all(not a.overlaps(b) for b in got if b != a)
    assert sorted(g.num_addresses for g in got) == sorted(blocks)


@pytest.mark.parametrize("seed", SEEDS)
def test_same_prefix(seed):
    r = random.Random(seed)
    p = r.randint(16, 30)
    a = ipaddress.ip_address(f"10.{r.randint(0, 255)}.{r.randint(0, 255)}.{r.randint(1, 254)}")
    b = ipaddress.ip_address(int(a) + r.choice([1, 2, 255, 256, 511, 1024]))
    same = ipaddress.ip_network(f"{a}/{p}", strict=False) == ipaddress.ip_network(f"{b}/{p}", strict=False)
    t = ask(f"Est-ce que {a} et {b} sont dans le même /{p} ?")
    assert t.startswith("**Oui**" if same else "**Non**"), t


def test_window_over_rtt():
    t = ask("Avec un RTT de 80 ms et une fenêtre de 64 Ko, quel débit TCP maximal ?")
    assert has(t, 6.4) and "1024" in t  # the KB/KiB reading is said
    t = ask("Avec un RTT de 50 ms et une fenêtre de 128 Kio, quel débit TCP maximal ?")
    assert has(t, 128 * 1024 * 8 / 0.05 / 1e6, tol=1e-2), t


def test_what_cannot_be_computed_is_not_answered_with_something_else():
    for q in ("Quel est le coefficient de variation de 3, 5, 7 ?", "Quelle est la corrélation entre 1, 2, 3 et 2, 4, 6 ?"):
        s = solve.solve(q, [], "fr")
        assert s is None or "manque" in (s.text if isinstance(s.text, str) else s.text()), q
