"""Scans of several dates over several machines.

Each observation keeps its scan: the same port written in two scans is no duplicate, a change from one scan to the
next is no contradiction, and every number of a comparison (transitions, counts, variation, intersection,
difference) is found again from what the test itself wrote, never from the engine.

The data is generated: random machines (names with digits, IPv4 or IPv6), 2 to 4 scans marked in many ways, ports
that appear and disappear, states that change, a machine missing from a scan, a scan that says ports are not shown,
a change of point of observation, scans written out of order.
"""
import random
import re
from dataclasses import dataclass, field

import pytest

from vint.cli import segments
from vint.family import analyse, without_non_ports
from vint.solve import scan_query, scan_time
from vint.solve.scan import _answer, ask_of, read, view

POOL = [(22, "tcp", "ssh"), (80, "tcp", "http"), (443, "tcp", "https"), (3306, "tcp", "mysql"), (5432, "tcp", "postgresql"),
        (6379, "tcp", "redis"), (8080, "tcp", "http-proxy"), (53, "udp", "domain"), (25, "tcp", "smtp"), (3389, "tcp", "ms-wbt-server")]
STATES = ["open", "closed", "filtered"]
TRANSITION = {("open", "closed"): "closed", ("closed", "open"): "opened", ("open", "filtered"): "filtered", ("filtered", "open"): "unfiltered"}
PREFIXES = ["web", "db", "dns", "mail", "app", "fw", "vpn", "backup"]
NAMES = [lambda p, i: f"{p.upper()}-{i:02d}", lambda p, i: f"srv-{p}-{i:02d}", lambda p, i: f"{p}{i}", lambda p, i: f"{p}_{i}"]
DECLARATIONS = ["Serveur {n} : {ip}", "Machine {n} ({ip})", "Host: {n} {ip}", "## {n} ({ip})", "Nmap scan report for {n} ({ip})"]
WRAPS = ["{L} :", "## {L}", "**{L}**", "=== {L} ===", "{L}"]
VANTAGES = ["Internet", "VPN", "réseau local", "DMZ"]

# the ways of marking scans: the labels of up to 4 scans, oldest first, and whether the order can be told from the
# labels alone (then the test may write the scans out of order)
MARKERS = {
    "weekday": (["Lundi", "Mardi", "Mercredi", "Jeudi"], True),
    "iso": (["2026-12-20", "2026-12-21", "2026-12-22", "2026-12-23"], True),
    "dmy": (["Scan du 20/12/2026", "Scan du 21/12/2026", "Scan du 22/12/2026", "Scan du 23/12/2026"], True),
    "datetime": (["2026-12-22 09:15", "2026-12-22 14:40", "2026-12-23 08:05", "2026-12-23 18:30"], True),
    "letter": (["Scan A", "Scan B", "Scan C", "Scan D"], True),
    "number": (["Scan 1", "Scan 2", "Scan 3", "Scan 4"], True),
    "ordinal": (["Première analyse", "Deuxième analyse", "Troisième analyse", "Quatrième analyse"], True),
    "offset": (["J-3", "J-2", "J-1", "J"], True),
    "relday": (["Avant-hier", "Hier", "Aujourd'hui"], True),
    "before_after": (["Avant", "Après"], True),
    "oldnew": (["Ancien scan", "Nouveau scan"], True),
    "nmap": (["2026-12-20 10:00", "2026-12-21 10:00", "2026-12-22 10:00", "2026-12-23 10:00"], True),
}


@dataclass
class Gen:
    style: str
    labels: list  # oldest first
    machines: list  # [(name, ip)]
    scans: list  # oldest first: {name: {(port, proto): state}}, a machine missing from a scan is not in its dict
    services: dict
    hidden: list = field(default_factory=list)  # per scan: names whose block says "Not shown: ..."
    vantage: list = field(default_factory=list)  # per scan: point of observation or ""
    written: list = field(default_factory=list)  # the order the scans are written in (indexes, oldest = 0)
    text: str = ""


def generate(seed):
    r = random.Random(seed)
    style = r.choice(sorted(MARKERS))
    labels, sortable = MARKERS[style]
    n = r.randint(2, len(labels))
    labels = labels[:n] if style not in ("offset",) else labels[len(labels) - n:]
    prefixes = r.sample(PREFIXES, r.randint(1, 4))
    v6 = r.random() < 0.3
    machines = []
    for i, p in enumerate(prefixes, 1):
        name = r.choice(NAMES)(p, r.randint(1, 12))
        ip = f"2001:db8::{10 * i:x}" if v6 else f"192.168.{r.randint(0, 40)}.{10 * i}"
        machines.append((name, ip))
    services = {(p, pr): s for p, pr, s in POOL}
    first = {name: {(p, pr): r.choice(STATES) for p, pr, _ in r.sample(POOL, r.randint(1, 5))} for name, _ in machines}
    scans = [first]
    for _ in range(n - 1):
        prev = scans[-1]
        nxt = {}
        for name, _ in machines:
            ports = dict(prev.get(name) or first[name])
            for k in list(ports):
                x = r.random()
                if x < 0.3:
                    ports[k] = r.choice([s for s in STATES if s != ports[k]])
                elif x < 0.4 and len(ports) > 1:
                    del ports[k]
            if r.random() < 0.4:
                p, pr, _ = r.choice(POOL)
                ports.setdefault((p, pr), r.choice(STATES))
            nxt[name] = ports
        scans.append(nxt)
    # a machine missing from one scan (never all of them)
    if len(machines) > 1 and r.random() < 0.35:
        i = r.randrange(n)
        del scans[i][r.choice(machines)[0]]
    g = Gen(style, labels, machines, scans, services)
    g.hidden = [[name for name in s if r.random() < 0.15] for s in scans]
    if r.random() < 0.4:
        g.vantage = [r.choice(VANTAGES) for _ in scans]
    else:
        g.vantage = [""] * n
    g.written = list(range(n))
    if sortable and n > 2 and r.random() < 0.3:
        r.shuffle(g.written)
    decl = "Nmap scan report for {n} ({ip})" if style == "nmap" else r.choice(DECLARATIONS)
    wrap = r.choice(WRAPS)
    blocks = []
    for i in g.written:
        lines = []
        if style == "nmap":
            lines.append(f"Starting Nmap 7.94 ( https://nmap.org ) at {labels[i]} CET")
        else:
            lines.append(wrap.format(L=labels[i]))
        if g.vantage[i]:
            lines.append(f"Point d'observation : {g.vantage[i]}")
        for name, ip in machines:
            if name not in scans[i]:
                continue
            lines.append(decl.format(n=name, ip=ip))
            if name in g.hidden[i]:
                lines.append("Not shown: 990 filtered tcp ports (no-response)")
            for (p, pr), st in scans[i][name].items():
                lines.append(f"{p}/{pr} {st} {services[(p, pr)]}")
            lines.append("")
        blocks.append("\n".join(lines).rstrip())
    g.text = "\n\n".join(blocks)
    return g


def truth(g, a, b):
    """What became of each port between scans a and b (oldest first), from what the test wrote."""
    A, B = g.scans[a], g.scans[b]
    rows = {}
    for name, _ in g.machines:
        pa, pb = A.get(name), B.get(name)
        for k in list(pa or {}) + [k for k in (pb or {}) if k not in (pa or {})]:
            x, y = (pa or {}).get(k), (pb or {}).get(k)
            if x and y:
                kind = "unchanged" if x == y else TRANSITION.get((x, y), "changed")
            elif x:
                kind = "gone" if pb is not None else "unknown"
            else:
                kind = "new" if pa is not None else "unknown"
            rows[(name.lower(), k[0], k[1])] = kind
    return rows


def open_in(g, i, name=None):
    return sum(1 for m, ports in g.scans[i].items() if name in (None, m) for st in ports.values() if st == "open")


def expected_variation(old, new):
    return {"old": old, "new": new, "abs": new - old, "pct": None if old == 0 else round((new - old) / old * 100, 4)}


SEEDS = range(240)


@pytest.mark.parametrize("seed", SEEDS)
def test_generated_scans_are_compared_port_by_port(seed):
    g = generate(seed)
    s = read(g.text)
    n = len(g.scans)
    assert len(s.snapshots) == n, (g.style, [x.label for x in s.snapshots], g.text)
    # each scan of the engine is the generated scan of the same rank (oldest first), entry for entry
    for i, x in enumerate(s.snapshots):
        got = {(scan_time.machine_id(e.host), e.port, e.proto, e.state) for e in s.entries if e.snap == x.id}
        want = {(m.lower(), p, pr, st) for m, ports in g.scans[i].items() for (p, pr), st in ports.items()}
        assert got == want, (g.style, i, x.label, g.written, g.text)
    # the same port in two scans is neither a duplicate nor a contradiction
    assert not s.repeats and not any(e.clash for e in s.entries), g.text
    assert len(s.entries) == sum(len(p) for sc in g.scans for p in sc.values())
    v = view(s)
    for i, x in enumerate(v["snapshots"]):
        assert x["counts"]["open"] == open_in(g, i)
        assert x["counts"]["entries"] == sum(len(p) for p in g.scans[i].values())
        if g.vantage[i]:
            assert x["vantage"], (i, g.vantage, x)
    ids = [x.id for x in s.snapshots]
    for ia in range(n):
        for ib in range(ia + 1, n):
            c = v["comparisons"][f"{ids[ia]}>{ids[ib]}"]
            want = truth(g, ia, ib)
            got = {(t["machine"], t["port"], t["proto"]): t["kind"] for t in c["rows"]}
            assert got == want, (g.style, ia, ib, g.text)
            assert c["variation"]["open"] == expected_variation(open_in(g, ia), open_in(g, ib))
            assert c["check"]["ok"], c["check"]
            for m in c["machines"]:
                name = next(nm for nm, _ in g.machines if nm.lower() == m["id"])
                if name in g.scans[ia]:
                    assert m["open_a"] == open_in(g, ia, name)
                if name in g.scans[ib]:
                    assert m["open_b"] == open_in(g, ib, name)
                assert m["in_a"] == (name in g.scans[ia]) and m["in_b"] == (name in g.scans[ib])
            # a machine missing from one scan: its ports are undetermined, and the comparison says so
            for name, _ in g.machines:
                if (name in g.scans[ia]) != (name in g.scans[ib]):
                    assert any(x["code"] in ("absent_a", "absent_b") for x in c["caveats"]), c["caveats"]
            # "Not shown: ..." in the second scan: a port not listed there may be among the hidden ones
            for t in c["rows"]:
                if t["kind"] == "gone":
                    name = next(nm for nm, _ in g.machines if nm.lower() == t["machine"])
                    assert (t["why"] == "hidden_b") == (name in g.hidden[ib]), (t, g.hidden)
            va, vb = g.vantage[ia], g.vantage[ib]
            codes = {x["code"] for x in c["caveats"]}
            if va and vb and va != vb:
                assert "vantage" in codes
            if va and vb and va == vb:
                assert "vantage" not in codes and "vantage_half" not in codes


def intersection_and_difference(g, a, b):
    open_a = {(m.lower(), p, pr) for m, ports in g.scans[a].items() for (p, pr), st in ports.items() if st == "open"}
    open_b = {(m.lower(), p, pr) for m, ports in g.scans[b].items() for (p, pr), st in ports.items() if st == "open"}
    present_b = {m.lower() for m in g.scans[b]}
    present_a = {m.lower() for m in g.scans[a]}
    both = open_a & open_b
    no_longer = {k for k in open_a - open_b if k[0] in present_b}
    newly = {k for k in open_b - open_a if k[0] in present_a}
    return both, no_longer, newly


QUESTIONS_BOTH = ["Quels ports sont ouverts dans les deux relevés ?", "Which ports are open in both scans?"]
QUESTIONS_GONE = ["Quels ports ne sont plus ouverts ?", "Which ports are no longer open?"]
QUESTIONS_NEW = ["Quels sont les nouveaux ports ouverts ?", "Which ports are newly open?"]
QUESTIONS_VARY = ["Quelle est la variation du nombre de ports ouverts, en pourcentage ?", "By what percentage did the number of open ports change?"]


def comparison_of(r):
    return r.data["comparison"]


@pytest.mark.parametrize("seed", range(0, 240, 3))
def test_set_questions_on_generated_scans(seed):
    """Intersection and difference between the first and the last scan, asked in French and in English."""
    g = generate(seed)
    n = len(g.scans)
    both, no_longer, newly = intersection_and_difference(g, 0, n - 1)
    for qs, want in ((QUESTIONS_BOTH, both), (QUESTIONS_GONE, no_longer), (QUESTIONS_NEW, newly)):
        for q, lang in zip(qs, ("fr", "en")):
            r = _answer(g.text + "\n\n" + q, (), lang)
            assert r is not None and r.reader == "scan", q
            c = comparison_of(r)
            assert (c["a"], c["b"]) == ("s1", f"s{n}"), (q, c["a"], c["b"])
            assert r.value == len(want), (q, r.value, sorted(want), g.text)


@pytest.mark.parametrize("seed", range(1, 240, 3))
def test_variation_in_the_text_is_the_variation_of_the_data(seed):
    g = generate(seed)
    n = len(g.scans)
    old, new = open_in(g, 0), open_in(g, n - 1)
    for q, lang in zip(QUESTIONS_VARY, ("fr", "en")):
        r = _answer(g.text + "\n\n" + q, (), lang)
        text = "\n".join(st.text for st in r.statements)
        c = comparison_of(r)
        assert c["variation"]["open"] == expected_variation(old, new)
        m = re.search(r"(?:Ports ouverts|Open ports) ?: (\d+) \([^)]*\) → (\d+) \([^)]*\)\*\*, (?:soit|i\.e\.|that is) ([^\n]*)", text)
        assert m, text
        assert (int(m.group(1)), int(m.group(2))) == (old, new)
        if old == 0:
            assert "non défini" in m.group(3) or "not defined" in m.group(3), m.group(3)
        else:
            pct = (new - old) / old * 100
            p = re.search(r"\(([+-]?)(\d+(?:[.,]\d+)?)\s?%", m.group(3).replace("\u202f", " "))
            assert p, m.group(3)
            shown = float(p.group(2).replace(",", ".")) * (-1 if p.group(1) == "-" else 1)
            assert abs(shown - pct) < 0.01 and (p.group(1) == "+") == (pct > 0), (pct, m.group(3))
        # the page's card is drawn from the same data
        seg = [x for x in segments(r) if x.get("scan")]
        assert len(seg) == 1
        pair = seg[0]["scan"]["pair"]
        assert pair == f"{c['a']}>{c['b']}"
        assert seg[0]["scan"]["comparisons"][pair]["variation"]["open"] == c["variation"]["open"]
        assert seg[0]["scan"]["comparisons"][pair]["rows"] == c["rows"]


@pytest.mark.parametrize("seed", range(2, 240, 4))
def test_no_question_gives_the_report_of_each_pair(seed):
    g = generate(seed)
    r = _answer(g.text, (), "fr")
    text = "\n".join(st.text for st in r.statements)
    n = len(g.scans)
    assert f"{n} relevés" in text, text[:300]
    for ia in range(min(n - 1, 4)):
        want = truth(g, ia, ia + 1)
        changes = sum(1 for k in want.values() if k in ("closed", "opened", "filtered", "unfiltered", "changed"))
        new = sum(1 for k in want.values() if k == "new")
        gone = sum(1 for k in want.values() if k == "gone")
        if changes:
            assert re.search(rf"\b{changes} changements? d'état", text), (changes, text)
        if new:
            assert re.search(rf"\b{new} ports? nouvellement observés?", text), (new, text)
        if gone:
            assert re.search(rf"\b{gone} ports? non observés? dans le second relevé", text), (gone, text)
    assert "Contradiction" not in text and "Doublon" not in text


def test_a_duplicate_inside_one_scan_is_still_one():
    text = "Lundi :\nServeur WEB-01 : 10.0.0.1\n22/tcp open ssh\n22/tcp open ssh\n80/tcp open http\n\nMardi :\nServeur WEB-01 : 10.0.0.1\n22/tcp open ssh\n80/tcp closed http\n"
    s = read(text)
    assert len(s.snapshots) == 2 and len(s.repeats) == 1 and s.repeats[0].snap == "s1"
    assert not any(e.clash for e in s.entries)
    r = _answer(text + "\nQu'est-ce qui a changé ?", (), "fr")
    body = "\n".join(st.text for st in r.statements)
    assert "Doublon ignoré : 22/tcp sur WEB-01" in body and "Contradiction" not in body


def test_a_contradiction_inside_one_scan_is_still_one():
    text = "Lundi :\nServeur WEB-01 : 10.0.0.1\n22/tcp open ssh\n22/tcp closed ssh\n\nMardi :\nServeur WEB-01 : 10.0.0.1\n22/tcp open ssh\n"
    s = read(text)
    assert [e.snap for e in s.entries if e.clash] == ["s1"]
    c = scan_time.compare(s, "s1", "s2")
    assert [t.kind for t in c.rows] == ["unknown"] and c.rows[0].why == "state_a"


def test_the_same_port_on_two_days_is_no_duplicate_and_a_change_is_no_contradiction():
    text = "Lundi :\nServeur WEB-01 : 10.0.0.1\n22/tcp open ssh\n80/tcp open http\n\nMardi :\nServeur WEB-01 : 10.0.0.1\n22/tcp open ssh\n80/tcp closed http\n"
    r = _answer(text, (), "fr")
    body = "\n".join(st.text for st in r.statements)
    assert "Doublon" not in body and "Contradiction" not in body
    kinds = r.data["comparison"]["kinds"]
    assert kinds["unchanged"] == 1 and kinds["closed"] == 1


def test_scans_out_of_order_are_put_back_in_order_and_it_is_said():
    text = "Mardi :\nServeur WEB-01 : 10.0.0.1\n22/tcp closed ssh\n\nLundi :\nServeur WEB-01 : 10.0.0.1\n22/tcp open ssh\n"
    s = read(text)
    assert [x.label.lower() for x in s.snapshots] == ["lundi", "mardi"]
    assert scan_time.compare(s, "s1", "s2").rows[0].kind == "closed"
    body = "\n".join(st.text for st in _answer(text, (), "fr").statements)
    assert "Ordre des relevés supposé" in body


def test_a_change_of_point_of_observation_is_said():
    text = ("Scan A\nPoint d'observation : Internet\nServeur WEB-01 : 10.0.0.1\n22/tcp open ssh\n\n"
            "Scan B\nPoint d'observation : VPN\nServeur WEB-01 : 10.0.0.1\n22/tcp filtered ssh\n")
    s = read(text)
    c = scan_time.compare(s, "s1", "s2")
    assert ("vantage", {"a": "Internet", "b": "VPN"}) in c.caveats
    body = "\n".join(st.text for st in _answer(text, (), "fr").statements)
    assert "Internet" in body and "VPN" in body


def test_an_incomplete_scan_leaves_ports_undetermined():
    text = ("Hier :\nServeur WEB-01 : 10.0.0.1\n22/tcp open ssh\nServeur DB-01 : 10.0.0.2\n5432/tcp open postgresql\n\n"
            "Aujourd'hui :\nServeur WEB-01 : 10.0.0.1\n22/tcp open ssh\n")
    s = read(text)
    c = scan_time.compare(s, "s1", "s2")
    row = next(t for t in c.rows if t.port == 5432)
    assert row.kind == "unknown" and row.why == "absent_b"
    assert any(code == "absent_b" for code, _ in c.caveats)
    # the open count of the second scan is lower, but the comparison does not say the port was closed
    assert c.variation("open") == {"old": 2, "new": 1, "abs": -1, "pct": -50.0}
    assert c.by_kind()["closed"] == 0 and c.by_kind()["gone"] == 0


def test_a_machine_keeps_its_name_when_its_address_changes():
    text = ("Scan 1\nServeur WEB-01 : 10.0.0.1\n22/tcp open ssh\n\n"
            "Scan 2\nServeur WEB-01 : 10.0.0.9\n22/tcp open ssh\n")
    s = read(text)
    c = scan_time.compare(s, "s1", "s2")
    assert [t.kind for t in c.rows] == ["unchanged"]
    assert any(code == "ip_changed" for code, _ in c.caveats)


@pytest.mark.parametrize("old,new,pct", [(4, 6, 50.0), (6, 3, -50.0), (3, 3, 0.0), (3, 4, 33.3333), (0, 0, None), (0, 5, None), (5, 0, -100.0)])
def test_variation_formula(old, new, pct):
    v = scan_time.variation(old, new)
    assert v["abs"] == new - old and v["pct"] == pct
    text = scan_time.say_variation(v, "fr")
    if old == 0:
        assert "non défini" in text
    else:
        assert "%" in text


# ------------------------------------------------------------------ numbers that are no port
NOT_PORTS = [
    "Combien de ports ouverts sur WEB-01 ?",
    "Combien de ports ouverts sur WEB-01 le 23/12/2026 à 10:30 ?",
    "Quels ports sont ouverts sur DB-01 depuis J-1 ?",
    "Quels ports sont ouverts sur srv-web-02 et APP-7 ?",
    "Combien de machines ont au moins 2 ports ouverts le 2026-12-24 ?",
    "Quels ports sont ouverts à 14h00 ?",
    "Qu'est-ce qui a changé entre le 22 décembre et le 23 décembre ?",
    "What changed between Dec 22 and Dec 23, 2026?",
    "Quels ports étaient ouverts le 2026-12-23T10:30:00Z ?",
    "Quels ports sur db_02 sont ouverts depuis J+1 ?",
]


@pytest.mark.parametrize("q", NOT_PORTS)
def test_numbers_of_names_dates_and_times_are_no_ports(q):
    s = read("Serveur WEB-01 : 192.168.10.10\n22/tcp open ssh\n80/tcp open http\nServeur DB-01 : 192.168.10.20\n5432/tcp open postgresql\n")
    assert analyse(q).ports == [], q
    k = ask_of(q, s)
    assert not getattr(k, "ports", ()), (q, k)
    assert not [m for m in scan_query.mentions(q, s) if m[2][1] == "port"], q


@pytest.mark.parametrize("q,ports", [
    ("Le port 22 est-il ouvert sur WEB-01 ?", [22]),
    ("Le 80/tcp est-il ouvert le 23/12 ?", [80]),
    ("Si je ferme le 22 sur WEB-01, combien de ports restent ouverts le 24 décembre à 22h ?", [22]),
    ("Le port 8080 était-il ouvert hier à 10:30 ?", [8080]),
    ("Le port 80 découvert est-il ouvert ?", [80]),
    ("Les ports 22, 80 et 443 sont-ils ouverts sur 192.168.10.10:8443 ?", [22, 80, 443]),
])
def test_real_ports_are_still_read(q, ports):
    assert analyse(q).ports[:len(ports)] == ports, (q, analyse(q).ports)


@pytest.mark.parametrize("text,kept", [
    ("WEB-01 22/tcp", "22/tcp"), ("le 23/12/2026 à 10:30, port 443", "port 443"), ("22/80/443", "22/80/443"),
    ("ports 20-25", "ports 20-25"), ("8 octets sur 443", "8 octets sur 443"), ("après 22", "après 22"),
])
def test_the_blanking_keeps_places_and_ports(text, kept):
    out = without_non_ports(text)
    assert len(out) == len(text) and kept in out


STATE_KINDS = ("closed", "opened", "filtered", "unfiltered", "changed")


@pytest.mark.parametrize("seed", range(5, 240, 4))
def test_questions_on_one_machine(seed):
    """"sur WEB-01": the comparison keeps that machine's ports only (by name, with digits in it)."""
    g = generate(seed)
    n = len(g.scans)
    both = [name for name, _ in g.machines if name in g.scans[0] and name in g.scans[n - 1]]
    if not both:
        pytest.skip("no machine in the first and the last scan")
    name = both[seed % len(both)]
    want = truth(g, 0, n - 1)
    mine = {k: v for k, v in want.items() if k[0] == name.lower()}
    r = _answer(g.text + f"\n\nCombien de ports ont changé d'état sur {name} ?", (), "fr")
    assert r.value == sum(1 for v in mine.values() if v in STATE_KINDS), (name, mine, "\n".join(s.text for s in r.statements))
    _, no_longer, _ = intersection_and_difference(g, 0, n - 1)
    r = _answer(g.text + f"\n\nQuels ports ne sont plus ouverts sur {name} ?", (), "fr")
    assert r.value == sum(1 for k in no_longer if k[0] == name.lower()), (name, sorted(no_longer))
    r = _answer(g.text + f"\n\nHow many ports changed state on {name}?", (), "en")
    assert r.value == sum(1 for v in mine.values() if v in STATE_KINDS)


@pytest.mark.parametrize("seed", range(6, 240, 4))
def test_per_machine_table_is_the_data(seed):
    g = generate(seed)
    n = len(g.scans)
    r = _answer(g.text + "\n\nQuelle est la variation des ports ouverts par machine ?", (), "fr")
    text = "\n".join(s.text for s in r.statements)
    for name, ip in g.machines:
        row = next((ln for ln in text.splitlines() if ln.startswith(f"| {name} |")), None)
        assert row, (name, text)
        cells = [x.strip() for x in row.strip("|").split("|")]
        a = str(open_in(g, 0, name)) if name in g.scans[0] else "—"
        b = str(open_in(g, n - 1, name)) if name in g.scans[n - 1] else "—"
        assert cells[2:4] == [a, b], (name, cells)


def test_one_scan_said_to_be_from_internet_keeps_its_exposure():
    """"Scan lancé depuis Internet." over one scan: no snapshot, and the exposure is still read from it."""
    text = "Scan lancé depuis Internet.\nMon scan :\n\nPORT     STATE SERVICE\n22/tcp   open  ssh\n3306/tcp open  mysql\n\nQuels ports devrais-je fermer ?"
    s = read(text)
    assert not s.snapshots and s.vantages
    body = "\n".join(st.text for st in _answer(text, (), "fr").statements)
    assert "lancé depuis l'extérieur" in body, body


MONDAY_TUESDAY = """Lundi :
Serveur WEB-01 : 192.168.10.10
22/tcp open ssh
80/tcp open http
443/tcp open https
3306/tcp filtered mysql

Serveur DB-01 : 192.168.10.20
22/tcp open ssh
5432/tcp open postgresql
6379/tcp closed redis

Serveur DNS-01 : 192.168.10.30
53/udp open domain

Mardi :
Serveur WEB-01 : 192.168.10.10
22/tcp open ssh
80/tcp closed http
443/tcp filtered https
3306/tcp open mysql
8080/tcp open http-proxy

Serveur DB-01 : 192.168.10.20
22/tcp open ssh
5432/tcp closed postgresql
6379/tcp open redis

Serveur DNS-01 : 192.168.10.30
53/tcp open domain
"""


@pytest.mark.parametrize("q,lang,value,first", [
    ("Qu'est-ce qui a changé entre lundi et mardi ?", "fr", 8, "Entre lundi et mardi : **5 changements d'état"),
    ("Compare lundi et mardi.", "fr", 8, "Entre lundi et mardi"),
    ("Combien de ports ont changé d'état ?", "fr", 5, "Entre lundi et mardi : **5 changements d'état"),
    ("Quels ports ne sont plus ouverts mardi ?", "fr", 4, "**4 ports ouverts lundi qui ne le sont plus mardi**"),
    ("Quels sont les nouveaux ports ouverts mardi ?", "fr", 4, "**4 ports ouverts mardi qui ne l’étaient pas lundi**"),
    ("Quels ports ont été fermés ?", "fr", 2, "**2 ports devenus fermés**"),
    ("Quels ports sont ouverts les deux jours ?", "fr", 2, "**2 ports ouverts lors des deux relevés**"),
    ("Y a-t-il plus de ports ouverts mardi que lundi ?", "fr", 0, "**Ports ouverts : 6 (lundi) → 6 (mardi)**"),
    ("Quelle machine a le plus changé ?", "fr", 4, "**WEB-01 (192.168.10.10)** : 4 changements"),
    ("Combien de ports ouverts mardi ?", "fr", 6, "*Mardi* :"),
    ("Que dois-je fermer lundi ?", "fr", None, "*Lundi* :"),
    ("Quels risques dans ces relevés ?", "fr", None, "*Mardi* :"),
    ("What changed between Monday and Tuesday?", "en", 8, "Between Lundi and Mardi: **5 state changes"),
    ("Which ports are no longer open?", "en", 4, "**4 ports open in Lundi and not in Mardi**"),
])
def test_wordings_on_two_days(q, lang, value, first):
    r = _answer(MONDAY_TUESDAY + "\n" + q, (), lang)
    lines = [s.text for s in r.statements]
    assert lines[1].startswith(first), lines[:3]
    assert r.value == value
    body = "\n".join(lines)
    assert "Doublon" not in body and "Contradiction" not in body and "Duplicate" not in body
