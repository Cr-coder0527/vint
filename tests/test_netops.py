"""Vint Atlas 3.0: messages with several operations, several networks in one conversation, failures one after the other
(vint/solve/netops.py). The conversations are drawn at random with a seed and their networks have the same device names;
every result is compared with a count of all the paths made here, which shares no code with vint/topology.py."""
import itertools
import random
import re
import zlib

import pytest

from vint import cli
from vint.solve import graph, last_topology, netops, solve
from vint.topology import Topology

SEEDS = [zlib.crc32(f"netops-{i}".encode()) for i in range(60)]


# ------------------------------------------------------------------ the oracle: every path, one by one
def ways(links, s, d, gone=(), cut=()):
    """[(cost, path)] of every simple path. links: {frozenset(ends): cost}."""
    if s in gone or d in gone:
        return []
    adj = {}
    for e, c in links.items():
        a, b = tuple(e)
        if e not in cut and a not in gone and b not in gone:
            adj.setdefault(a, {})[b] = c
            adj.setdefault(b, {})[a] = c
    out, stack = [], [(0, (s,))]
    while stack:
        c, p = stack.pop()
        if p[-1] == d:
            out.append((c, p))
            continue
        stack += [(c + w, p + (x,)) for x, w in adj.get(p[-1], {}).items() if x not in p]
    return sorted(out)


def shortest(links, s, d, gone=(), cut=()):
    all_ = ways(links, s, d, gone, cut)
    return (all_[0][0], sorted(p for c, p in all_ if c == all_[0][0])) if all_ else None


def unavoidable(links, s, d):
    all_ = [p for _, p in ways(links, s, d)]
    return {x for x in all_[0] if x not in (s, d) and all(x in p for p in all_)} if all_ else set()


# ------------------------------------------------------------------ conversations
class Talk:
    def __init__(self, lang="fr"):
        self.history, self.lang = [], lang

    def say(self, text):
        r = solve(text, self.history, self.lang)
        assert r is not None, text
        self.history += [{"user": text}, {"assistant": cli.segments(r)}]
        return r


def ops(r):
    return {o["n"]: o for o in r.data["operations"] if o["what"] != "describe"}


def edges(top):
    return {frozenset((x.source, x.target)) for x in top.links}


def a_network(r, n=None):
    n = n or r.randint(4, 7)
    names = [f"R{i}" for i in range(1, n + 1)]
    links = {frozenset((a, b)): r.randint(1, 9) for a, b in zip(names, names[1:])}  # in one piece
    for a, b in itertools.combinations(names, 2):
        if frozenset((a, b)) not in links and r.random() < 0.4:
            links[frozenset((a, b))] = r.randint(1, 9)
    return names, links


def told(links, r, lang):
    """The links in words, in one of the ways people write them."""
    rows = [sorted(e) + [c] for e, c in links.items()]
    r.shuffle(rows)
    k = r.randrange(4)
    if k == 0:
        return "\n".join(f"{a} — {b} : {c}" for a, b, c in rows)
    if k == 1:
        return "\n".join(f"- {a} {'relié à' if lang == 'fr' else 'connected to'} {b}, {'coût' if lang == 'fr' else 'cost'} {c}" for a, b, c in rows)
    if k == 2:
        return ", ".join(f"{a}-{b} {'coût' if lang == 'fr' else 'cost'} {c}" for a, b, c in rows) + "."
    return "\n".join(f"{a}-{b} ({'coût' if lang == 'fr' else 'cost'} {c})" for a, b, c in rows)


OPEN = {"fr": ["Voici mon réseau OSPF :", "Voici une nouvelle infrastructure :", "J'ai un autre réseau :", "Nouvel exercice. Soit la topologie suivante :"],
        "en": ["Here is my OSPF network:", "Here is a new network:", "I have another network:", "New exercise. Consider this topology:"]}
ASK = {"count": {"fr": ["Combien de chemins optimaux y a-t-il de {s} à {d} ?", "Quel est le nombre de plus courts chemins entre {s} et {d} ?"],
                 "en": ["How many shortest paths are there from {s} to {d}?", "What is the number of equal-cost paths between {s} and {d}?"]},
       "best": {"fr": ["Quel chemin prend le trafic de {s} vers {d} ?", "Calcule le meilleur chemin entre {s} et {d}."],
                "en": ["Which path does the traffic take from {s} to {d}?", "Compute the shortest path between {s} and {d}."]},
       "spof": {"fr": ["Existe-t-il un point unique de défaillance entre {s} et {d} ?", "Quels sont les points d'articulation entre {s} et {d} ?"],
                "en": ["Is there a single point of failure between {s} and {d}?", "What are the articulation points between {s} and {d}?"]},
       "ecmp": {"fr": ["L'ECMP est-il possible entre {s} et {d} ?"], "en": ["Is ECMP possible between {s} and {d}?"]},
       "fail": {"fr": ["Simule la panne de {x}.", "Mets {x} en panne.", "Coupe {x}."], "en": ["Simulate a failure of {x}.", "Take {x} down.", "Fail {x}."]},
       "also": {"fr": ["Simule aussi la panne de {x}.", "Ensuite, {x} tombe également en panne."], "en": ["{x} also fails.", "Now {x} fails as well."]},
       "reach": {"fr": ["{s} peut-il encore joindre {d} ?", "{s} et {d} peuvent-ils toujours communiquer ?"], "en": ["Can {s} still reach {d}?", "Can {s} and {d} still communicate?"]}}


@pytest.mark.parametrize("seed", SEEDS)
def test_successive_networks_with_the_same_names(seed):
    """Three networks in one conversation, all with R1, R2, R3...: each answer rests on the last one told, and on it only."""
    r = random.Random(seed)
    lang = r.choice(("fr", "en"))
    talk, pick = Talk(lang), lambda k, **w: r.choice(ASK[k][lang]).format(**w)
    before = None
    for _ in range(3):
        names, links = a_network(r)
        if before is not None and set(links) <= set(before):
            continue
        s, d = r.sample(names, 2)
        text = [r.choice(OPEN[lang]), told(links, r, lang), ""]
        kinds = r.sample(["count", "best", "spof", "ecmp"], 3)
        text += [f"{i}. {pick(k, s=s, d=d)}" for i, k in enumerate(kinds, 1)]
        ans = talk.say("\n".join(text))
        assert edges(ans.topology) == set(links) and set(ans.topology.nodes) == set(names), text
        assert {frozenset((x.source, x.target)): x.cost for x in ans.topology.links} == links
        assert not ans.topology.node_down and all(x.status == "up" for x in ans.topology.links)
        cost, paths = shortest(links, s, d)
        got = ops(ans)
        assert sorted(got) == ["1", "2", "3"] and all(o["answered"] for o in got.values()), (text, ans.text)
        for i, k in enumerate(kinds, 1):
            res = got[str(i)]["result"]
            if k == "count":
                assert (res["count"], res["cost"]) == (len(paths), cost), text
            elif k == "best":
                assert res["cost"] == cost and sorted(map(tuple, res["paths"])) in (paths, sorted(p[::-1] for p in paths)), text
            elif k == "spof":
                assert set(res["nodes"]) == unavoidable(links, s, d), text
            else:
                assert res["ecmp"] is (len(paths) > 1), text
        drawn = ans.simulation["best"]  # the drawing's own result: the same as the text's
        assert drawn["cost"] == cost and sorted(map(tuple, drawn["paths"])) in (paths, sorted(p[::-1] for p in paths))
        before = links


@pytest.mark.parametrize("seed", SEEDS)
def test_failures_one_after_the_other(seed):
    """In one message or over several: a failure starts from the network as told, unless it is said to add to the last."""
    r = random.Random(seed + 1)
    lang = r.choice(("fr", "en"))
    talk, pick = Talk(lang), lambda k, **w: r.choice(ASK[k][lang]).format(**w)
    names, links = a_network(r, r.randint(5, 7))
    s, d = r.sample(names, 2)
    talk.say(f"{r.choice(OPEN[lang])}\n{told(links, r, lang)}\n\n{pick('best', s=s, d=d)}")
    down = set()
    for _ in range(4):
        also = bool(down) and r.random() < 0.5 and len(down) < 3
        left = [n for n in names if n not in (s, d) and n not in down]
        if not left:
            break
        x = r.choice(left)
        down = (down if also else set()) | {x}
        ask = pick("reach", s=s, d=d)
        ans = talk.say(f"1. {pick('also' if also else 'fail', x=x)}\n2. {ask}")
        assert set(ans.topology.node_down) == down, (talk.history[-2], down)
        assert edges(ans.topology) == set(links)
        want = shortest(links, s, d, down)
        assert [z[2] for z in ops(ans)["2"]["result"]["reach"]] == [want is not None]
        # a plain question afterwards is about the state on the screen
        ans = talk.say(pick("best", s=s, d=d) if want else pick("reach", s=s, d=d))
        assert set(ans.topology.node_down) == down
        if want:
            assert ans.simulation["best"]["cost"] == want[0]
            assert sorted(map(tuple, ans.simulation["best"]["paths"])) in (want[1], sorted(p[::-1] for p in want[1]))
    ans = talk.say("Rétablis tout." if lang == "fr" else "Restore everything.")
    assert not ans.topology.node_down and edges(ans.topology) == set(links)


@pytest.mark.parametrize("seed", SEEDS[:30])
def test_links_that_fail(seed):
    r = random.Random(seed + 2)
    names, links = a_network(r, 6)
    s, d = r.sample(names, 2)
    a, b = sorted(r.choice(list(links)))
    talk = Talk("fr")
    ans = talk.say(f"Voici mon réseau :\n{told(links, r, 'fr')}\n\n1. Quel est le meilleur chemin de {s} à {d} ?\n2. "
                   + r.choice([f"Simule la coupure du lien {a}-{b}.", f"Simule une panne complète de la liaison entre {a} et {b}.", f"Coupe la liaison {a}-{b}."])
                   + f"\n3. Quel chemin prend le trafic de {s} vers {d} ?")
    want = shortest(links, s, d, cut={frozenset((a, b))})
    assert [sorted(x) for x in ans.data["down"]] == [[a, b]]
    assert (ans.simulation["best"] or {}).get("cost") == (want[0] if want else None)
    if want:
        assert ops(ans)["3"]["result"]["cost"] == want[0]


# ------------------------------------------------------------------ no link that was not declared
@pytest.mark.parametrize("ask", ["Calcule le chemin entre {s} et {d}.", "Quel est le chemin optimal entre {s} et {d} ?", "Y a-t-il un point unique de défaillance entre {s} et {d} ?",
                                 "Analyse la redondance entre {s} et {d}.", "{s} et {d} peuvent-ils communiquer ?", "Combien de sauts entre {s} et {d} ?", "Propose une liaison de secours entre {s} et {d}.",
                                 "Compute the path between {s} and {d}.", "Is there any single point of failure between {s} and {d}?", "How redundant is the network between {s} and {d}?"])
def test_the_ends_of_a_question_are_no_link(ask):
    links = {frozenset(x): c for x, c in ((("N1", "N2"), 4), (("N2", "N3"), 4), (("N3", "N4"), 4), (("N4", "N5"), 4))}
    text = "Voici mon réseau :\nN1 - N2 : 4\nN2 - N3 : 4\nN3 - N4 : 4\nN4 - N5 : 4\n\n"
    for q in (text + ask.format(s="N1", d="N5"), text + "1. Affiche tous les équipements.\n2. " + ask.format(s="N1", d="N5")):
        r = solve(q, [])
        assert edges(r.topology) == set(links), (q, edges(r.topology))
    talk = Talk()
    talk.say(text)
    r = solve(ask.format(s="N1", d="N5"), talk.history)
    assert r is None or edges(r.topology) == set(links)


def test_every_subject_of_a_link_is_read():
    for text, want in (("PC1, PC2 et PC3 sont connectés à SW1.", {("PC1", "SW1"), ("PC2", "SW1"), ("PC3", "SW1")}),
                       ("R1 et R2 sont reliés à R3 et R4.", {("R1", "R3"), ("R2", "R3"), ("R1", "R4"), ("R2", "R4")}),
                       ("R1 est relié à SW1, R2 et R3 sont reliés à SW2.", {("R1", "SW1"), ("R2", "SW2"), ("R3", "SW2")}),
                       ("SRV1, SRV2 and SRV3 are all attached to SW1", {("SRV1", "SW1"), ("SRV2", "SW1"), ("SRV3", "SW1")}),
                       ("Les serveurs WEB et DNS sont reliés à SW1", {("WEB", "SW1"), ("DNS", "SW1")}),
                       ("R1, R2 et R3 sont reliés entre eux. R3 est relié à R4.", {("R1", "R2"), ("R1", "R3"), ("R2", "R3"), ("R3", "R4")}),
                       ("R1 relié à R2, R2 relié à R3", {("R1", "R2"), ("R2", "R3")})):
        top, _ = graph.read(text, None, "fr")
        assert edges(top) == {frozenset(x) for x in want}, (text, edges(top))


# ------------------------------------------------------------------ what a message is to the conversation
START = "Voici mon réseau :\nR1 - R2 : 5\nR2 - R3 : 5\nR3 - R4 : 5\nR1 - R4 : 20\n\nQuel est le meilleur chemin de R1 à R4 ?"


@pytest.mark.parametrize("text,context,links,down", [
    ("Voici un nouveau réseau :\nR1 - R5 : 1\nR5 - R4 : 1\nR1 - R4 : 9\n\nQuel est le meilleur chemin de R1 à R4 ?", "new", {("R1", "R5"), ("R4", "R5"), ("R1", "R4")}, set()),
    ("Ajoute une liaison entre R2 et R4 de coût 2.", "change", {("R1", "R2"), ("R2", "R3"), ("R3", "R4"), ("R1", "R4"), ("R2", "R4")}, set()),
    ("Que se passe-t-il si R2 tombe en panne ?", "simulation", {("R1", "R2"), ("R2", "R3"), ("R3", "R4"), ("R1", "R4")}, {"R2"}),
    ("Quels sont les points uniques de défaillance ?", "question", {("R1", "R2"), ("R2", "R3"), ("R3", "R4"), ("R1", "R4")}, set())])
def test_context(text, context, links, down):
    talk = Talk()
    talk.say(START)
    r = talk.say(text)
    assert r.data["context"] == context and edges(r.topology) == {frozenset(x) for x in links} and set(r.topology.node_down) == down


def test_cumulative_simulation_and_the_state_it_started_from():
    talk = Talk()
    talk.say(START)
    talk.say("Et si R2 tombe ?")
    r = talk.say("Et si R3 tombe aussi ?")
    assert r.data["context"] == "cumulative" and set(r.topology.node_down) == {"R2", "R3"} and not r.base.node_down
    r = talk.say("Et si R3 tombe ?")  # not "aussi": from the network as it was told
    assert set(r.topology.node_down) == {"R3"}
    assert not last_topology(talk.history).node_down


def test_a_network_told_in_sentences_is_another_one():
    talk = Talk()
    talk.say(START)
    text = "J'ai une box reliée à un pare-feu, lui-même relié à un switch où sont branchés trois postes. Dessine-moi ça."
    assert graph.retold(text, last_topology(talk.history))
    r = talk.say(text)
    assert not {"R1", "R2", "R3", "R4"} & set(r.topology.nodes) and r.data["context"] == "new"
    for same in ("Dans ce réseau, ajoute un pare-feu relié à R1 et un switch relié au pare-feu.", "R2 est relié à R3 ?", "Le routeur R1 est relié à R2, et R2 à R3."):
        assert not graph.retold(same, Topology.load(talk.history[1]["assistant"][1]["topology"])), same


def test_going_back():
    talk = Talk()
    talk.say(START)
    talk.say("Supprime R3. R1 peut-il joindre R4 ?")
    r = talk.say("Annule et remets le schéma d'origine.")
    assert set(r.topology.nodes) == {"R1", "R2", "R3", "R4"} and len(r.topology.links) == 4


def test_two_networks_in_one_message():
    r = solve("Réseau A : R1-R2 coût 1, R2-R3 coût 1. Réseau B : R1-R3 coût 5, R3-R4 coût 5. Quel est le chemin de R1 à R3 dans le réseau A ?", [])
    assert edges(r.topology) == {frozenset(("R1", "R2")), frozenset(("R2", "R3"))} and r.simulation["best"]["cost"] == 2
    segs = [s for s in cli.segments(r) if "topology" in s]
    assert len(segs) == 2 and {len(s["topology"]["links"]) for s in segs} == {2}
    r = solve("Network 1: A-B cost 2, B-C cost 2. What is the shortest path from A to C?\nNetwork 2: A-C cost 9, C-D cost 1. What is the shortest path from A to D?", [], "en")
    assert [n["operations"][-1]["result"]["cost"] for n in r.data["networks"]] == [4, 10]


# ------------------------------------------------------------------ between conversations
def test_a_new_conversation_starts_empty():
    talk = Talk()
    talk.say(START)
    for q in ("Que se passe-t-il si R2 tombe ?", "Quel est le meilleur chemin de R1 à R4 ?", "R1 peut-il joindre R4 ?", "Quels sont les points uniques de défaillance ?"):
        r = solve(q, [])
        assert r is None or r.topology is None, q
    # what Vint was asked to remember is no drawing: a network in it does not come back by itself
    kept = [{"user": "Mon réseau : R1-R2 coût 5, R2-R4 coût 5.", "memory": ["a"]}, {"assistant": "Noté."}]
    r = solve("Quel est le meilleur chemin de R1 à R4 ?", kept)
    assert r is None or r.topology is None


def test_two_conversations_do_not_mix():
    one, two = Talk(), Talk()
    one.say(START)
    two.say("Voici mon réseau :\nR1 - R2 : 1\nR2 - R4 : 1\n\nQuel est le meilleur chemin de R1 à R4 ?")
    a, b = one.say("Et si R3 tombe ?"), two.say("Et si R2 tombe ?")
    assert set(a.topology.nodes) == {"R1", "R2", "R3", "R4"} and set(a.topology.node_down) == {"R3"}
    assert set(b.topology.nodes) == {"R1", "R2", "R4"} and set(b.topology.node_down) == {"R2"}


# ------------------------------------------------------------------ every question has its answer
def test_what_is_not_computed_is_said():
    r = solve("Voici mon réseau :\nFW1 - SW1\nSW1 - PC1\nSW1 - SRV1\n\n1. PC1 joint-il SRV1 ?\n2. Et si SW1 tombe ?\n3. Quelle marque de pare-feu choisir ?", [])
    got = ops(r)
    assert got["1"]["answered"] and got["2"]["answered"] and not got["3"]["answered"]
    assert r.left == ["Quelle marque de pare-feu choisir ?"] and "Quelle marque de pare-feu choisir ?" in r.text and r.knowledge == r.left[0]


def test_an_unknown_device_breaks_nothing():
    talk = Talk()
    talk.say(START)
    r = talk.say("Simule la panne de R9. R1 joint-il R4 ?")
    assert "R9" in r.text and not r.topology.node_down and set(r.topology.nodes) == {"R1", "R2", "R3", "R4"}


def test_a_weak_point_to_remove_is_no_failure():
    talk = Talk("en")
    talk.say("Here is my network:\nA - B : 3\nB - C : 4\nA - D : 2\nD - C : 5\nC - E : 1\n\nWhich path is used from A to E?")
    r = talk.say("Suggest a link that removes the single point of failure between A and E.")
    assert not r.topology.node_down and set(r.topology.nodes) == {"A", "B", "C", "D", "E"}
    for a, b in ops(r)[""]["result"]["links"]:
        t = r.topology.copy()
        t.add_link(a, b, 1)
        assert not t.between("A", "E")["nodes"]


def test_the_text_and_the_drawing_must_agree():
    """A result of the text that is not the drawing's own is never shown."""
    ans = solve(START, [])
    run = netops.Run(ans.topology, "fr")
    b, _ = run._best(run.now, "R1", "R4")
    run.now.source, run.now.target = "R1", "R4"
    sim = graph.safe_simulation(run.now)
    assert netops.coherent(run, run.now, sim)
    b.cost += 1
    assert not netops.coherent(run, run.now, sim)


# ------------------------------------------------------------------ the graph engine against every path
@pytest.mark.parametrize("seed", SEEDS)
def test_the_engine_against_every_path(seed):
    r = random.Random(seed + 3)
    for _ in range(4):
        n = r.randint(3, 7)
        names = [f"N{i}" for i in range(n)]
        links = {frozenset(e): r.randint(1, 4) for e in itertools.combinations(names, 2) if r.random() < r.choice((.35, .5, .7))}
        if not links:
            continue
        t = Topology()
        for x in names:
            t.add_node(x)
        for e, c in links.items():
            t.add_link(*sorted(e), c)
        s, d = r.sample(names, 2)
        want, b, g = shortest(links, s, d), t.best(s, d), t.between(s, d)
        if want is None:
            assert not b.reachable and not g["joined"]
            continue
        assert (b.cost, b.count) == (want[0], len(want[1]))
        assert set(g["nodes"]) == unavoidable(links, s, d)
        assert {frozenset(x) for x in g["links"]} == {e for e in links if not ways(links, s, d, cut={e})}
        for x in t.backup(s, d):  # each link proposed does what it is proposed for
            u = t.copy()
            u.add_link(*x["link"], 1)
            assert not u.between(s, d)["nodes"] and not u.between(s, d)["links"]


@pytest.mark.parametrize("k", [3, 4, 6, 9])
def test_equal_paths_are_counted_beyond_those_listed(k):
    """On a square grid the shortest ways from a corner to the opposite one are known: 2(k-1) choose (k-1)."""
    from math import comb
    t = Topology()
    for i, j in itertools.product(range(k), repeat=2):
        t.add_node(f"N{i * k + j}")
    for i, j in itertools.product(range(k), repeat=2):
        for a, b in ((i + 1, j), (i, j + 1)):
            if a < k and b < k:
                t.add_link(f"N{i * k + j}", f"N{a * k + b}", 5)
    b = t.best("N0", f"N{k * k - 1}")
    assert b.count == comb(2 * k - 2, k - 1) and b.cost == 10 * (k - 1) and b.more is (b.count > len(b.paths))


# ------------------------------------------------------------------ how many: hops, pairs lost, devices isolated, parts
def drawn_shape(r, lang):
    """A shape told in words, with its links."""
    n = r.randint(4, 8)
    names = [f"R{i}" for i in range(1, n + 1)]
    kind = r.choice(("ring", "line", "star"))
    if kind == "ring":
        text = f"Un anneau de {n} routeurs R1 à R{n}." if lang == "fr" else f"A ring of {n} routers R1 to R{n}."
        links = list(zip(names, names[1:] + names[:1]))
    elif kind == "line":
        text = ("Des routeurs en ligne : " if lang == "fr" else "Routers in a line: ") + "-".join(names) + "."
        links = list(zip(names, names[1:]))
    else:
        text = (f"Un réseau en étoile : R1 au centre, relié à {', '.join(names[1:-1])} et {names[-1]}." if lang == "fr" else
                f"A star network with R1 in the middle and {', '.join(names[1:-1])} and {names[-1]} around it.")
        links = [("R1", x) for x in names[1:]]
    return text, names, {frozenset(x): 1 for x in links}


def pieces(names, links, gone=()):
    left, out = [n for n in names if n not in gone], []
    while left:
        part, todo = {left[0]}, [left[0]]
        while todo:
            a = todo.pop()
            for e in links:
                if a in e and not e & set(gone):
                    b = next(iter(e - {a}))
                    if b not in part:
                        part.add(b)
                        todo.append(b)
        out.append(part)
        left = [n for n in left if n not in part]
    return out


HOW_MANY = {
    "hops": {"fr": ["Si {x} tombe, combien de sauts de {s} à {d} ?", "Simule la panne de {x}. Combien de sauts entre {s} et {d} ?"], "en": ["If {x} fails, how many hops from {s} to {d}?", "How many hops are there from {s} to {d} if {x} is down?"]},
    "lost": {"fr": ["Si {x} tombe, combien de communications sont perdues ?", "Combien de paires ne communiquent plus si {x} tombe en panne ?"], "en": ["If {x} fails, how many communications are lost?"]},
    "isolated": {"fr": ["Si {x} tombe, combien d'équipements sont isolés ?", "Combien d'équipements isole la panne de {x} ?"], "en": ["If {x} fails, how many devices are isolated?"]},
    "parts": {"fr": ["En combien de parties le réseau est-il coupé si {x} tombe ?"], "en": ["Into how many parts is the network split if {x} fails?"]},
    "count": {"fr": ["Si {x} tombe, combien d'équipements restent en service ?"], "en": ["If {x} fails, how many devices are still in service?"]}}


@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("told_before", [False, True])
def test_how_many(seed, told_before):
    r = random.Random(seed + 4)
    lang = r.choice(("fr", "en"))
    text, names, links = drawn_shape(r, lang)
    s, d, x = r.sample(names, 3)
    what = r.choice(list(HOW_MANY))
    q = r.choice(HOW_MANY[what][lang]).format(s=s, d=d, x=x)
    talk = Talk(lang)
    if told_before:
        talk.say(text + (" Dessine le réseau." if lang == "fr" else " Draw the network."))
        ans = talk.say(q)
    else:
        ans = talk.say(f"{text} {q}")
    assert edges(ans.topology) == set(links) and set(ans.topology.node_down) == {x}
    parts = pieces(names, links, {x})
    res = [o["result"] for o in ans.data["operations"] if o["what"] == "ask"][-1]
    if what == "hops":
        want = shortest(links, s, d, {x})
        assert res["hops"] == (want[0] if want else None), (text, q)
        n = want[0] if want else 0
    elif what == "lost":
        n = len(names) - 1
        n = n * (n - 1) // 2 - sum(len(p) * (len(p) - 1) // 2 for p in parts)
        assert res["lost"] == n, (text, q)
    elif what == "isolated":
        n = sum(len(p) == 1 for p in parts)
        assert len(res["isolated"]) == n, (text, q)
    elif what == "parts":
        n = len(parts)
        assert len(res["parts"]) == n, (text, q)
    else:
        n = len(names) - 1
        assert res["devices"] == n, (text, q)
    head = " ".join(ans.text.split("\n")[:3]).lower()  # the number asked for comes first, in bold
    assert f"**{n} " in head or n == 0 and ("**aucun" in head or "**no" in head) or n == 1 and what == "parts" and ("une seule" in head or "one part" in head or "aucun équipement isolé" in head or "no device" in head), (q, ans.text)


# ------------------------------------------------------------------ costs
COST_ASKS = {"fr": ["Quel est le coût de {s} à {d} si {x} tombe ?", "Combien coûte le chemin de {s} à {d} si {x} tombe ?", "Si {x} tombe, quel est le coût du nouveau chemin de {s} à {d} ?", "Coupe {x}. Quel est le coût de {s} à {d} ?", "Si on retire {x}, quel est le coût de {s} à {d} ?"],
             "en": ["What is the cost from {s} to {d} if {x} fails?", "If {x} fails, what does the path from {s} to {d} cost?", "How much does the path from {s} to {d} cost if {x} is down?", "If we remove {x}, what is the cost from {s} to {d}?"]}
MORE_ASKS = {"fr": ["De combien augmente le coût de {s} à {d} si {x} tombe ?", "Quel est le surcoût de {s} à {d} si {x} tombe ?", "Quelle est la différence de coût de {s} à {d} avant et après la panne de {x} ?", "Si {x} tombe, combien de plus coûte le chemin de {s} à {d} ?"],
             "en": ["By how much does the cost from {s} to {d} increase if {x} fails?", "What is the extra cost from {s} to {d} if {x} fails?", "If {x} fails, how much more does the path from {s} to {d} cost?"]}


@pytest.mark.parametrize("seed", SEEDS)
def test_costs_after_a_failure(seed):
    r = random.Random(seed + 5)
    lang = r.choice(("fr", "en"))
    names, links = a_network(r)
    s, d, x = r.sample(names, 3)
    before, after = shortest(links, s, d), shortest(links, s, d, {x})
    text = f"{r.choice(OPEN[lang])}\n{told(links, r, lang)}\n\n"
    q = r.choice(COST_ASKS[lang]).format(s=s, d=d, x=x)
    ans = solve(text + q, [], lang)
    assert ans is not None and edges(ans.topology) <= set(links), (text, q)
    if after:
        assert f"**{after[0]}**" in ans.text, (text, q, ans.text)
    else:
        assert not any(f"**{c}**" in ans.text for c in range(1, 60) if c != before[0]), (text, q, ans.text)
    q = r.choice(MORE_ASKS[lang]).format(s=s, d=d, x=x)
    ans = solve(text + q, [], lang)
    res = [o["result"] for o in ans.data["operations"] if o["what"] == "ask"][-1]
    assert (res["before"], res["after"]) == (before[0], after[0] if after else None), (text, q, ans.text)
    if after:
        assert (f"**{after[0] - before[0]} {'de plus' if lang == 'fr' else 'more'}**" in ans.text) is (after[0] > before[0])


@pytest.mark.parametrize("q,path", [("Si on supprime R1-R2, quel est le coût de R1 à R4 ?", 30), ("Et si le coût de R1-R2 double, quel est le coût de R1 à R4 ?", 25), ("Et si le coût de R1-R3 passe à 2, quel est le coût de R1 à R4 ?", 17),
                                    ("If R1-R2 is removed, what is the cost from R1 to R4?", 30), ("Si on ajoute un lien R1-R4 de coût 12, quel est le coût de R1 à R4 ?", 12)])
def test_the_number_of_a_device_is_no_cost(q, path):
    r = solve("Voici mon réseau : R1-R2 coût 5, R2-R4 coût 15, R1-R3 coût 15, R3-R4 coût 15. " + q, [])
    assert r.simulation["best"]["cost"] == path and f"**{path}**" in r.text, r.text


# ------------------------------------------------------------------ one change, one question, in many words
CHANGES = {"fr": [("n", "{x} tombe en panne"), ("n", "{x} est hors service"), ("n", "{x} ne répond plus"), ("n", "je débranche {x}"), ("n", "il y a une panne de {x}"), ("l", "le lien {a}-{b} est coupé"), ("l", "le câble entre {a} et {b} est débranché"),
                  ("c", "le coût de {a}-{b} passe de {o} à {k}"), ("c", "le lien {a}-{b} passe à {k}"), ("c", "je change le coût de {a}-{b} en {k}"), ("c", "le coût du lien entre {a} et {b} devient {k}"),
                  ("ln", "{x} et le lien {a}-{b} sont hors service"), ("a", "on ajoute un lien {p}-{q} de coût {k}"), ("a", "on tire un nouveau lien entre {p} et {q}, coût {k}"), ("a", "je relie {p} à {q} avec un coût de {k}"),
                  ("n", "{x} n'est plus joignable"), ("n", "on arrête {x} pour maintenance"), ("l", "plus rien ne passe entre {a} et {b}"), ("l", "le lien de {a} vers {b} est rompu"), ("c", "le poids de {a}-{b} grimpe à {k}"), ("c", "on règle {a}-{b} sur un coût de {k}"),
                  ("a", "{p} et {q} sont maintenant reliés directement, coût {k}"), ("a", "on pose une fibre de coût {k} entre {p} et {q}")],
           "en": [("n", "{x} goes down"), ("n", "{x} is out of service"), ("n", "{x} stops responding"), ("n", "I unplug {x}"), ("n", "node {x} disappears"), ("l", "the link {a}-{b} fails"), ("l", "the cable between {a} and {b} is unplugged"),
                  ("c", "the cost of {a}-{b} goes from {o} to {k}"), ("c", "link {a}-{b} now costs {k}"), ("c", "I change the cost of {a}-{b} to {k}"), ("c", "the cost of the link between {a} and {b} is now {k}"),
                  ("ln", "{x} and the link {a}-{b} are down"), ("a", "we add a link {p}-{q} with cost {k}"), ("a", "a new link between {p} and {q} is built, cost {k}"), ("a", "I connect {p} to {q} with a cost of {k}"),
                  ("n", "{x} no longer works"), ("n", "we stop {x} for maintenance"), ("l", "nothing goes through between {a} and {b} any more"), ("l", "the link from {a} to {b} is broken"), ("c", "the weight of {a}-{b} climbs to {k}"), ("c", "we tune {a}-{b} to a cost of {k}"),
                  ("a", "{p} and {q} are now directly linked, cost {k}"), ("a", "we lay a fibre of cost {k} between {p} and {q}")]}
QUESTIONS = {"fr": ["quel est le coût de {s} à {d} ?", "quelle route prend un paquet de {s} vers {d}, et quel est son coût ?", "quelle est la métrique totale de {s} à {d} ?", "par quels routeurs passe-t-on de {s} à {d} ?", "comment {s} joint-il {d} ?",
                    "quel est le coût du chemin de secours de {s} à {d} ?", "le chemin de {s} à {d} change-t-il ? Donne son coût.", "calcule le chemin le moins cher de {s} à {d}."],
             "en": ["what is the cost from {s} to {d}?", "what route does a packet from {s} to {d} take, and what does it cost?", "which routers are crossed from {s} to {d}?", "how does {s} reach {d}?", "cost of the path {s} to {d}?",
                    "what is the cost of the backup path from {s} to {d}?", "does the path from {s} to {d} change? Give its cost.", "give the best path between {s} and {d}."]}
FRAMES = {"fr": ["Si {c}, {q}", "{C} : {q}", "{C}, {q}", "{C}. {Q}", "Après que {c}, {q}", "Imaginons que {c} : {q}", "{Q0} lorsque {c} ?", "Si jamais {c}, {q}", "{C} — {q}", "{C}, du coup {q}"], "en": ["If {c}, {q}", "{C}: {q}", "{C}, {q}", "{C}. {Q}", "After {c}, {q}", "Imagine {c}: {q}", "{Q0} when {c}?", "Assuming {c}, {q}", "{C} — {q}", "{C}, so {q}"]}


def one_change(r, lang):
    """(network told, the message on it, the links after the change, what is down, the pair asked about)"""
    names, links = a_network(r)
    kind, c = r.choice(CHANGES[lang])
    s, d = r.sample(names, 2)
    x = r.choice([n for n in names if n not in (s, d)])
    e = r.choice(sorted(links, key=sorted))
    a, b = r.sample(sorted(e), 2)
    free = [(p, q) for p in names for q in names if p != q and frozenset((p, q)) not in links]
    if kind == "a" and not free:
        return one_change(r, lang)
    p, q = r.choice(free) if free else (a, b)
    k = r.randint(1, 40)
    after, down = dict(links), ()
    if kind in ("l", "ln"):
        del after[e]
    if kind in ("n", "ln"):
        down = {x}
    if kind == "c":
        after[e] = k
    if kind == "a":
        after[frozenset((p, q))] = k
    c = c.format(x=x, a=a, b=b, o=links[e], k=k, p=p, q=q)
    ask = r.choice(QUESTIONS[lang])
    frame = r.choice([f for f in FRAMES[lang] if not (f.startswith("{Q0}") and (not ask.endswith("?") or "change" in ask))])
    ask = ask.format(s=s, d=d)
    cap = lambda t: t[0].upper() + t[1:]
    return links, frame.format(c=c, C=cap(c), q=ask, Q=cap(ask), Q0=cap(ask.rstrip(" ?"))), after, down, s, d


@pytest.mark.parametrize("later", [False, True])
@pytest.mark.parametrize("seed", [s + 9 for s in SEEDS] + [s + 10 for s in SEEDS])
def test_one_change_and_one_question(seed, later):
    """The change is taken in and the pair is the one asked about, whatever the words: in one message or in two."""
    r = random.Random(seed)
    lang = r.choice(("fr", "en"))
    links, message, after, down, s, d = one_change(r, lang)
    cost, paths = shortest(after, s, d, down) or (None, [])
    text = f"{r.choice(OPEN[lang])}\n{told(links, r, lang)}"
    if later:
        talk = Talk(lang)
        talk.say(text)
        ans = talk.say(message)
    else:
        ans = solve(text + "\n\n" + message, [], lang)
    assert ans is not None, (text, message)
    if cost is None:
        assert not (ans.simulation or {}).get("best", {}).get("paths"), (text, message, ans.text)
    else:
        assert re.search(rf"(?<!\d){cost}(?!\d)", ans.text) and any(" → ".join(p) in ans.text for p in paths), (text, message, cost, ans.text)
        assert ans.topology.source == s and ans.topology.target == d
    up = {frozenset((x.source, x.target)): x.cost for x in ans.topology.links if x.status == "up"}
    assert up == after and set(ans.topology.node_down) == set(down), (text, message, ans.text)


@pytest.mark.parametrize("change", ["Si R2 se fait la malle", "Quand le chat mord R2", "If R2 has a bad day"])
def test_a_change_not_understood_is_said(change):
    r = solve(f"R1-R2 coût 5, R2-R4 coût 5, R1-R3 coût 15, R3-R4 coût 15. {change}, quel est le coût de R1 à R4 ?", [])
    said = "pas compris ce changement" if "pas compris" in r.text else "did not understand this change"
    assert said in r.text and r.text.index(said) < r.text.index("**10**"), r.text


def test_a_cost_is_never_a_failure():
    r = solve("R1-R2 coût 5, R2-R4 coût 5, R1-R3 coût 15, R3-R4 coût 15. Si je bidouille le coût de R1-R2 sur 50, quel est le coût de R1 à R4 ?", [])
    assert r is None or not r.topology.node_down and all(x.status == "up" for x in r.topology.links), r.text


@pytest.mark.parametrize("seed", [s + 11 for s in SEEDS])
def test_a_short_follow_up_keeps_the_state_shown(seed):
    """"Et de R2 à R5 ?" after a simulation: the same question of another pair, on the state on the screen, and it says so."""
    r = random.Random(seed)
    lang = r.choice(("fr", "en"))
    links, message, after, down, s, d = one_change(r, lang)
    talk = Talk(lang)
    talk.say(f"{r.choice(OPEN[lang])}\n{told(links, r, lang)}")
    talk.say(message)
    s, d = r.sample(sorted({n for e in links for n in e} - set(down)), 2)
    ans = talk.say(f"Et de {s} à {d} ?" if lang == "fr" else f"And from {s} to {d}?")
    cost, paths = shortest(after, s, d, down) or (None, [])
    if cost is None:
        assert not (ans.simulation or {}).get("best", {}).get("paths"), (message, ans.text)
    else:
        assert re.search(rf"(?<!\d){cost}(?!\d)", ans.text) and any(" → ".join(p) in ans.text for p in paths), (message, s, d, cost, ans.text)
    assert set(ans.topology.node_down) == set(down)
    for x in down:
        assert x in ans.text


@pytest.mark.parametrize("q", ["D n'est plus joignable, du coup trouve la meilleure route de C à A.", "D n'est plus joignable — est-ce que C atteint toujours A ?", "D n'est plus joignable : par où passe C pour joindre A ?"])
def test_a_failure_stays_in_its_clause(q):
    r = solve("Schéma : A-B 5, B-C 5, C-D 5, A-D 5. " + q, [])
    assert set(r.topology.node_down) == {"D"} and "C → B → A" in r.text, r.text


# ------------------------------------------------------------------ follow-ups met on the page
FIVE = "Réseau OSPF :\nR1-R2 = 10\nR1-R3 = 5\nR2-R4 = 10\nR3-R4 = 15\nR4-R5 = 5\n\n"


@pytest.mark.parametrize("q", ["Quels sont-ils ?", "Lesquels ?", "Cite-les.", "Which ones?", "Liste-les."])
def test_which_ones_is_about_the_question_before(q):
    r = solve(FIVE + f"1. Combien de chemins optimaux entre R1 et R5 ?\n2. {q}\n3. Quel routeur est un point unique de défaillance ?", [])
    assert "R1 → R2 → R4 → R5" in r.text and "R1 → R3 → R4 → R5" in r.text and "**2.**" in r.text and "Non traité" not in r.text, r.text
    talk = Talk("fr")
    talk.say(FIVE + "Combien de chemins optimaux entre R1 et R5 ?")
    r = talk.say(q)
    assert "R1 → R2 → R4 → R5" in r.text and "R1 → R3 → R4 → R5" in r.text, r.text


def test_also_adds_to_the_last_supposed_failure():
    """The failure of the last "si R3 tombe" counts, even when the drawing went back to the network as told."""
    talk = Talk("fr")
    talk.say(FIVE + "1. Si R3 tombe, quel est le coût de R1 à R5 ?\n2. Y a-t-il un point unique de défaillance ?")
    r = talk.say("Et si R2 tombe aussi ?")
    assert set(r.topology.node_down) == {"R2", "R3"} and "en plus de R3" in r.text, r.text
    r = talk.say("Et si R4 tombe ?")
    assert "R2" not in r.topology.node_down and "R3" not in r.topology.node_down


@pytest.mark.parametrize("q,lang", [("Quel est le chemin de R1 à R5 ?", "fr"), ("Si R2 tombe, R1 joint-il R4 ?", "fr"), ("If R2 fails, what is the path from R1 to R4?", "en")])
def test_no_network_told_is_said_at_once(q, lang):
    r = solve(q, [], lang)
    assert r is not None and r.missing and r.topology is None and ("Aucun réseau n'est décrit" in r.text or "No network is described" in r.text)


@pytest.mark.parametrize("q", ["C'est quoi un point unique de défaillance ?", "Quelle est la différence entre OSPF et BGP ?", "Comment relier deux switchs ?", "R1 est relié à R2 et R2 à R3 par une fibre : quel chemin de R1 à R3 ?"])
def test_only_a_question_without_a_network_is_sent_back(q):
    r = solve(q, [])
    assert r is None or "Aucun réseau n'est décrit" not in r.text


@pytest.mark.parametrize("q", ["Mon uplink fait 1 Gbit/s.\n\nVLAN 5 : 200 Mbit/s\nVLAN 6 : 300 Mbit/s\nVLAN 7 : 100 Mbit/s\n\nQuel débit reste libre ? Si VLAN 6 augmente de 20 %, est-ce que ça passe ? Puis-je ajouter un poste à 50 Mbit/s ?",
                               "Nous avons 120 ordinateurs. 45 n'accèdent plus au serveur de fichiers.\n\nCombien d'ordinateurs fonctionnent encore, et quel pourcentage cela fait-il ?",
                               "Strange issue today.\n- ping SRV2 fails: name not found\n- ping 10.4.0.9 replies\n- the Internet works\n\nThe DNS server was replaced yesterday. What do you think? Where does it come from?",
                               "J'ai mis un second câble entre mes deux switchs, depuis le CPU est à 100 % et tout clignote. Quelle est la cause ? Quel protocole l'aurait évité ?"])
def test_a_network_is_never_invented(q):
    r = solve(q, [])
    assert r is None or r.topology is None, r.text


def test_a_supposed_link_is_left_by_the_next_full_question():
    for q, kept in (("Et de R1 à R4 ?", True), ("Dans ce cas, quel est le chemin de R1 à R4 ?", True), ("Quel est le chemin de R1 à R4 ?", False)):
        talk = Talk("fr")
        talk.say(FIVE)
        assert talk.say("Et si on ajoute un lien R1-R5 de coût 1, quel est le chemin de R1 à R5 ?").topology.link("R1", "R5") is not None
        r = talk.say(q)
        assert (r.topology.link("R1", "R5") is not None) is kept and ("**6**" in r.text) is kept, (q, r.text)


def test_an_edit_is_compared_with_the_same_failures_in_place():
    talk = Talk("fr")
    talk.say(FIVE + "Si R3 tombe, quel est le coût de R1 à R5 ?")
    talk.say("Et si R2 tombe aussi ?")
    r = talk.say("Le coût de R1-R3 passe à 1. Le chemin de R1 à R5 change-t-il ?")
    assert "ne se joignaient déjà pas" in r.text and "R2 et R3 en panne" in r.text, r.text
    talk = Talk("fr")
    talk.say(FIVE)
    talk.say("Simule la panne de R2.")
    r = talk.say("Le coût de R1-R3 passe à 1. Le chemin de R1 à R5 change-t-il ?")
    assert "**Non**" in r.text and "coût **21** au lieu de 25" in r.text, r.text
    r = talk.say("Le coût de R1-R3 passe à 3. De combien augmente le coût de R1 à R5 ?")
    assert "**2 de plus**" in r.text and "toujours R1 → R3 → R4 → R5" in r.text, r.text


@pytest.mark.parametrize("q, lang", [
    ("Autre site, sans rapport : R1 est relié à EDGE2, R1 est relié à SWA et EDGE2 est relié à SWB. Dessine-le, puis dis-moi si un équipement est un point unique de défaillance.", "fr"),
    ("Another site, unrelated: R1 is connected to EDGE2, R1 is connected to SWA and EDGE2 is connected to SWB. Draw it, then tell me whether a device is a single point of failure.", "en"),
])
def test_another_site_is_a_new_network_even_with_a_name_in_common(q, lang):
    talk = Talk(lang)
    talk.say(FIVE + "Dessine le schéma.")
    r = talk.say(q)
    assert sorted(r.topology.nodes) == ["EDGE2", "R1", "SWA", "SWB"] and r.data.get("context") == "new", r.text
    assert "**EDGE2**" in r.text and "**R1**" in r.text and "Non traité" not in r.text and "Not computed" not in r.text, r.text


@pytest.mark.parametrize("q, what, asks, cond", [
    ("Autre site, sans rapport", "describe", [], ""),  # "sans" supposes nothing here
    ("Sans R2, R1 joint-il R4 ?", "ask", ["reach"], "Sans R2"),
    ("Dessine-le, puis dis-moi si un équipement est un point unique de défaillance.", "ask", ["spof", "draw"], ""),
    ("Vérifie si le lien R1-R2 est un point unique de défaillance.", "ask", ["spof"], ""),
    ("Si R2 tombe, dis-moi si R1 joint R4.", "ask", ["reach"], "Si R2 tombe"),
    ("Vérifie si R1 atteint toujours R5 quand R3 est coupé.", "ask", ["reach"], "quand R3 est coupé."),
    ("R1 joint-il R4 si le lien R2-R3 est coupé ?", "ask", ["reach"], "si le lien R2-R3 est coupé ?"),
])
def test_tell_me_whether_asks_and_supposes_nothing(q, what, asks, cond):
    ops = [(o.what, o.asks, o.if_) for o in netops.plan(q)]
    assert ops == [(what, asks, cond)], ops
