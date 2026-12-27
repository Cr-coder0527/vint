"""Scan results over several machines: each machine named in the data keeps its ports, until the next one is named.

The same ten entries are written with many ways of naming a machine (French, English, Markdown, nmap, IPv4, IPv6);
every one must give 3 machines, 10 entries (8 open, 1 closed, 1 filtered), no duplicate, no contradiction, and the
same numbers in the text of the answer and in the data the page's card shows (the "scan" segment).
"""
import re

import pytest

from vint.cli import segments
from vint.solve.scan import _declaration, answer, host_parts, read, view

PORTS = {
    "WEB-01": ["22/tcp open ssh", "80/tcp open http", "443/tcp open https", "8080/tcp open http-proxy", "3306/tcp filtered mysql"],
    "DB-01": ["22/tcp open ssh", "5432/tcp open postgresql", "3306/tcp open mysql", "6379/tcp closed redis"],
    "DNS-01": ["53/udp open domain"],
}
V4 = {"WEB-01": "192.168.10.10", "DB-01": "192.168.10.20", "DNS-01": "192.168.10.30"}
V6 = {"WEB-01": "2001:db8::10", "DB-01": "2001:db8::20", "DNS-01": "2001:db8::30"}
QUESTIONS = "Combien de ports sont ouverts au total ? Quel pourcentage des machines a SSH ouvert ? Quelle machine a le moins de ports ouverts ?"

DECLARATIONS = [
    "Serveur {n} : {ip}",
    "Serveur {n} - {ip}",
    "Machine {n} ({ip})",
    "Host: {n} {ip}",
    "Hôte {n} – {ip}",
    "{n} : {ip}",
    "## {n} ({ip})",
    "**Serveur {n}** : {ip}",
    "- Serveur {n} = {ip}",
    "Server {n}: {ip}",
    "Nmap scan report for {n} ({ip})",
    "{ip} ({n})",
    "Machine : {n} ({ip})",
]


def text_of(decl, ips, questions_first=False, blank=True):
    parts = []
    for n, ports in PORTS.items():
        parts.append("\n".join([decl.format(n=n, ip=ips[n])] + ports))
    data = ("\n\n" if blank else "\n").join(parts)
    return f"{QUESTIONS}\n\n{data}" if questions_first else f"{data}\n\n{QUESTIONS}"


def numbers_in_text(text):
    """The opening line's numbers: "3 machines, 10 ports lus (8 ouverts, 1 fermé, 1 filtré)"."""
    m = re.search(r"(\d+) machines, (\d+) ports lus \(([^)]*)\)", text)
    assert m, text[:300]
    states = {w.rstrip("s"): int(k) for k, w in re.findall(r"(\d+) (ouverts?|fermés?|filtrés?)", m.group(3))}
    return int(m.group(1)), int(m.group(2)), states


CASES = [(d, ips, qf, blank) for d in DECLARATIONS for ips in (V4, V6) for qf in (False, True) for blank in (True, False)
         if not (d.startswith("Nmap") and not blank)]


@pytest.mark.parametrize("decl,ips,questions_first,blank", CASES)
def test_three_machines_whatever_the_wording(decl, ips, questions_first, blank):
    text = text_of(decl, ips, questions_first, blank)
    s = read(text)
    assert [host_parts(h) for h in s.hosts] == [(n, ips[n]) for n in PORTS], s.hosts
    assert (len(s.entries), len(s.repeats), len(s.conflicts), s.unread) == (10, 0, 0, [])
    v = view(s)["counts"]
    assert (v["machines"], v["entries"], v["open"], v["closed"], v["filtered"], v["repeats"], v["clashes"], v["complete"]) == (3, 10, 8, 1, 1, 0, 0, True)

    r = answer(text)
    t = r.text
    assert numbers_in_text(t) == (3, 10, {"ouvert": 8, "fermé": 1, "filtré": 1})
    assert "**8 ports ouverts**" in t
    assert "**66,67 %** (2 sur 3)" in t
    assert re.search(r"\*\*DNS-01[^*]*\*\* : 1 port ouvert\.", t), t
    # the declarations are data, never questions of their own
    assert "Aucune machine ne correspond" not in t and "machine non nommée" not in t
    # what the question was read as and the check are in the details, not in the text
    assert "Question comprise" not in t and "Vérifié" not in t
    assert all(q["verified"] and q["read_as"] for q in r.data["questions"])
    # the page's card is given the data the text was computed from
    seg = next(x["scan"] for x in segments(r) if "scan" in x)
    assert seg["counts"] == r.data["reading"] == v
    assert [(e["name"], e["ip"]) for e in seg["entries"]] == [(n, ips[n]) for n, ports in PORTS.items() for _ in ports]


def test_the_same_port_on_two_machines_is_no_duplicate():
    s = read("Serveur A : 10.0.0.1\n22/tcp open ssh\nServeur B : 10.0.0.2\n22/tcp open ssh\n")
    assert [(e.host, e.port) for e in s.entries] == [("A (10.0.0.1)", 22), ("B (10.0.0.2)", 22)]
    assert s.repeats == [] and s.conflicts == []


def test_a_real_duplicate_names_its_machine():
    text = "Serveur A : 10.0.0.1\n22/tcp open ssh\n22/tcp open ssh\nServeur B : 10.0.0.2\n80/tcp open http\nCombien de ports ouverts ?"
    s = read(text)
    assert len(s.entries) == 2 and len(s.repeats) == 1
    assert "22/tcp sur A (10.0.0.1)" in answer(text).text


def test_a_contradiction_stays_on_its_machine():
    text = "Serveur A : 10.0.0.1\n3306/tcp filtered mysql\nServeur B : 10.0.0.2\n3306/tcp open mysql\n3306/tcp closed mysql\nCombien de ports ouverts ?"
    s = read(text)
    assert [(e.host, e.state, e.clash) for e in s.entries] == [("A (10.0.0.1)", "filtered", []), ("B (10.0.0.2)", "open", ["closed"])]
    c = view(s)["counts"]
    assert (c["open"], c["filtered"], c["clashes"]) == (0, 1, 1)
    assert "Contradiction : 3306/tcp sur B (10.0.0.2)" in answer(text).text


def test_one_machine_named_twice_is_one_machine():
    text = "Nmap scan report for 192.168.10.10\n22/tcp open ssh\n\nServeur WEB-01 : 192.168.10.10\n80/tcp open http\n"
    s = read(text)
    assert s.hosts == ["WEB-01 (192.168.10.10)"] and len(s.entries) == 2


def test_a_line_not_understood_is_said_and_nothing_is_called_checked():
    text = ("Serveur WEB-01 : 192.168.10.10\n22/tcp open ssh\n80/tcp open http\n"
            "Serveur DB-01 / 192.168.10.20 / production\n22/tcp open ssh\n5432/tcp open postgresql\n"
            "Quel pourcentage des machines a SSH ouvert ?")
    s = read(text)
    assert [raw for raw, why in s.unread if why == "line"] == ["Serveur DB-01 / 192.168.10.20 / production"]
    r = answer(text)
    assert "Vérifié" not in r.text
    assert "ligne de données non comprise" in r.text and "ne portent que sur les entrées lisibles" in r.text
    assert all(q["verified"] is None and q["not_verified"] for q in r.data["questions"])
    assert view(s)["counts"]["complete"] is False


def test_a_machine_named_with_no_port_is_said():
    text = "Serveur A : 10.0.0.1\n22/tcp open ssh\nServeur B : 10.0.0.2\nServeur C : 10.0.0.3\n80/tcp open http\nCombien de ports ouverts ?"
    s = read(text)
    assert view(s)["counts"]["empty"] == ["B (10.0.0.2)"] and view(s)["counts"]["machines"] == 3
    assert "Aucun port lu pour B (10.0.0.2)" in answer(text).text


@pytest.mark.parametrize("line,expected", [
    ("Serveur WEB-01 : 192.168.10.10", ("WEB-01", "192.168.10.10")),
    ("Machine 2 : 10.0.0.2", ("Machine 2", "10.0.0.2")),
    ("Hôte : web01", ("web01", None)),
    ("Serveur DNS-01 : 2001:db8::30", ("DNS-01", "2001:db8::30")),
    ("- server db.example.org", ("db.example.org", None)),
    ("Passerelle : 192.168.1.1", None),  # a setting, not a machine
    ("Adresse IP : 192.168.1.50", None),
    ("Version : 1.2.3.4", None),
    ("Résultats :", None),
    ("Combien de ports sur WEB-01 ?", None),
    ("Machine 300.1.1.1", None),
])
def test_declarations(line, expected):
    assert _declaration(line) == expected


def test_settings_of_a_troubleshooting_are_no_scan():
    s = read("Mon PC : 192.168.1.50\nMasque : 255.255.255.0\nPasserelle : 192.168.2.1\nJe n'ai plus Internet.")
    assert not s and s.entries == []


def test_english_wording():
    text = text_of("Server {n}: {ip}", V4).replace(QUESTIONS, "How many open ports in total? What share of the hosts has SSH open?")
    t = answer(text, lang="en").text
    assert "3 hosts, 10 ports read (8 open, 1 closed, 1 filtered)" in t
    assert "**66.67 %** (2 of 3)" in t and "Read as" not in t and "Checked" not in t


def test_every_question_says_what_it_was_read_as():
    r = answer(text_of("Serveur {n} : {ip}", V4))
    qs = r.data["questions"]
    assert [q["read_as"] for q in qs] == ["compter les ports ouverts, sur les 3 machines", "part des machines qui ont SSH ouvert.",
                                          "regrouper par machine, mesurer le nombre de ports (ouvert), garder le minimum (ex aequo compris)."]
    assert qs[0]["verified"].startswith("compté deux fois")


def test_a_machine_name_is_no_port_when_choosing_the_profile():
    from vint.family import analyse
    a = analyse(text_of("Serveur {n} : {ip}", V4))
    assert a.ports == [22, 80, 443, 8080, 3306, 5432, 6379, 53]
    assert analyse("Ports 20-25 ouverts sur srv-01 ?").ports == [20, 25]
