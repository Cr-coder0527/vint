"""Simulations (phase 8): a hypothesis is computed on a copy and said as initial state, change, result, differences
and limits; the conversation's network stays as it was unless the user builds on it; nothing real is changed. Every
case is generated with a seed and checked against a calculation made here another way."""
import ipaddress  # noqa: F401
import random
import zlib
from fractions import Fraction

import pytest

from vint.solve import graph, solve

SEEDS = [zlib.crc32(f"simulation-{i}".encode()) for i in range(10)]


def ring(n):
    names = [f"R{i}" for i in range(1, n + 1)]
    return names, ", ".join(f"{a}-{b}" for a, b in zip(names, names[1:] + names[:1]))


def components(nodes, links, gone):
    left = [n for n in nodes if n not in gone]
    adj = {n: set() for n in left}
    for a, b in links:
        if a in adj and b in adj:
            adj[a].add(b)
            adj[b].add(a)
    seen, parts = set(), []
    for n in left:
        if n in seen:
            continue
        todo, part = [n], set()
        while todo:
            x = todo.pop()
            if x in part:
                continue
            part.add(x)
            todo += list(adj[x] - part)
        seen |= part
        parts.append(part)
    return parts


def chain_text(rnd):
    """A random tree of devices with a hub, as "A-B" pairs."""
    n = rnd.randint(4, 9)
    names = [f"R{i}" for i in range(1, n + 1)]
    links = [(names[i], names[rnd.randrange(i)]) for i in range(1, n)]
    for _ in range(rnd.randint(0, 2)):
        a, b = rnd.sample(names, 2)
        if (a, b) not in links and (b, a) not in links:
            links.append((a, b))
    return names, links, ", ".join(f"{a}-{b}" for a, b in links)


@pytest.mark.parametrize("seed", SEEDS)
def test_a_failure_is_said_against_the_network_before_it(seed):
    rnd = random.Random(seed)
    names, links, text = chain_text(rnd)
    down = rnd.choice(names)
    r = solve(f"{text}. Que se passe-t-il si {down} tombe en panne ?", lang="fr")
    assert r is not None and r.kind == "graph"
    t = r.text
    assert t.startswith("**Simulation** sur une copie du schéma") and "État initial" in t and f"Modification hypothétique : {down} en panne" in t
    parts = components(names, links, {down})
    before = components(names, links, set())
    cut = sum(1 for i, a in enumerate(names) for b in names[i + 1:] if down not in (a, b)
              and any(a in p and b in p for p in before) and not any(a in p and b in p for p in parts))
    if cut:
        assert f"({cut} communication{'s' if cut > 1 else ''} perdue" in t and "**Le réseau est coupé en" in t
    else:
        assert "**Aucune communication coupée**" in t
    assert r.data.get("hypothesis") and r.base is not None and not r.base.node_down  # the copy kept the initial state


@pytest.mark.parametrize("seed", SEEDS[:5])
def test_the_next_question_starts_from_the_initial_state_unless_built_on(seed):
    from vint import cli
    rnd = random.Random(seed)
    n = rnd.randint(4, 7)
    names, text = ring(n)
    a, b = rnd.sample(names[1:], 2)
    first = solve(f"{text}. Que se passe-t-il si {a} tombe en panne ?", lang="fr")
    history = [{"user": "…"}, {"assistant": cli.segments(first)}]
    alone = solve(f"Et si {b} tombe en panne ?", history, lang="fr")
    assert f"Modification hypothétique : {b} en panne." in alone.text  # from the initial state: only b is down
    both = solve(f"Et si {b} tombe aussi ?", history, lang="fr")
    assert both.topology.node_down == {a, b}  # built on the simulation, as asked


def test_a_change_told_as_done_is_said_as_a_change_of_the_diagram():
    from vint import cli
    first = solve("R1-R2, R2-R3, R3-R1. Quel chemin de R1 à R3 ?", lang="fr")
    r = solve("Coupe R1-R3.", [{"user": "…"}, {"assistant": cli.segments(first)}], lang="fr")
    assert r.text.startswith("Modifié sur le schéma (pas sur le réseau réel)") and "C'est fait" not in r.text


def test_a_cost_change_compares_the_paths():
    r = solve("R1-R2 coût 10, R2-R3 coût 10, R1-R3 coût 30. Quel chemin de R1 à R3 ? Et si le coût R1-R3 passe à 15 ?", lang="fr")
    t = r.text
    assert "R1 → R2 → R3" in t and "Modification hypothétique : R1-R3 : coût 30 → 15" in t and "**R1 → R3**, pour un coût total de **15**" in t


def test_a_list_of_neighbours_is_no_chain():
    top, _ = graph.read("S relié à A, B, C et D. Si S tombe, que se passe-t-il ?", None, "fr")
    assert sorted(tuple(sorted((x.source, x.target))) for x in top.links) == [("A", "S"), ("B", "S"), ("C", "S"), ("D", "S")]


# ------------------------------------------------------------------ a link's load
@pytest.mark.parametrize("seed", SEEDS)
def test_link_load_after_growth(seed):
    rnd = random.Random(seed)
    cap = rnd.choice([100, 200, 500, 1000])
    now = rnd.randint(10, cap)
    g = rnd.choice([10, 20, 25, 40, 50, 75, 100])
    for lang, q in (("fr", f"Mon lien fait {cap} Mbit/s et mon trafic moyen est de {now} Mbit/s. Si mon trafic augmente de {g} %, mon lien sera-t-il saturé ?"),
                    ("en", f"My link is {cap} Mbit/s and my average traffic is {now} Mbit/s. If traffic grows by {g}%, will the link be saturated?"),
                    ("fr", f"Trafic de {now} Mbit/s sur une fibre de {cap} Mbit/s : avec une hausse de {g} %, ça tient ?")):
        r = solve(q, lang=lang)
        assert r is not None and r.kind == "rate", q
        after = Fraction(now) * (1 + Fraction(g, 100))
        assert Fraction(r.data["after_bps"]) == after * 10 ** 6 and r.data["saturated"] == (after >= cap)
        assert Fraction(r.value) == after / cap * 100
        assert ("Oui" if after >= cap else "Non") in r.text.split("\n")[0] or ("Yes" if after >= cap else "No") in r.text.split("\n")[0]


def test_link_load_needs_the_rates():
    r = solve("Si le trafic augmente de 20 %, le lien est-il saturé ?", lang="fr")
    assert r.missing and "capacité du lien" in r.text and "prix" not in r.text


# ------------------------------------------------------------------ MTU change
@pytest.mark.parametrize("old, new", [(1500, 1400), (1500, 1280), (9000, 1500), (1492, 1420)])
def test_the_new_mtu_gives_the_new_mss(old, new):
    for q, lang in ((f"Ma MTU est de {old} octets. Si je réduis la MTU à {new}, quelle sera la nouvelle MSS ?", "fr"),
                    (f"My MTU is {old} bytes. If I set the MTU to {new}, what will the MSS be?", "en")):
        r = solve(q, lang=lang)
        assert r.value == new - 40 and str(old - 40) in r.text, q


# ------------------------------------------------------------------ a new device and the cost said once for its links
def _chain(rnd):
    n = rnd.randint(3, 5)
    names = [chr(ord("A") + i) for i in range(n)]
    costs = [rnd.randint(2, 40) for _ in names[1:]]
    return names, costs, ", ".join(f"{a}-{b} coût {c}" for a, b, c in zip(names, names[1:], costs))


@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("form", ["relié à {a} et à {b}, coût {c} chacun", "relié à {a} et à {b} avec un coût de {c}", "relié à {a} (coût {c}) et à {b} (coût {c})"])
def test_a_new_device_gets_the_cost_on_its_links_only(seed, form):
    rnd = random.Random(seed)
    names, costs, text = _chain(rnd)
    new, c = chr(ord("A") + len(names)), rnd.randint(1, 9)
    a, b = names[0], names[-1]
    history = []
    for q in (f"Routeurs {', '.join(names)} : {text}. Quel chemin de {a} vers {b} ?",
              f"On ajoute un routeur {new} " + form.format(a=a, b=b, c=c) + "."):
        r = solve(q, history, "fr")
        from vint import cli
        history += [{"user": q}, {"assistant": cli.segments(r)}]
    top = r.topology
    assert top.link(new, a).cost == c and top.link(new, b).cost == c
    for x, y, k in zip(names, names[1:], costs):
        assert top.link(x, y).cost == k  # the links already there keep their cost
    assert f"{new} ajouté" in r.text
    want = min(sum(costs), 2 * c)
    assert f"**{want}**" in r.text
