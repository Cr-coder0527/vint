"""Port scan results in a question (vint/solve/scan.py): read entry by entry, counted and filtered
by calculation, never by the model nor online.

No expected answer is written by hand: each test builds its own scan with a seeded generator, writes
it in one format, and computes what the answer must be from the entries it generated, apart from the
reader. These questions are evaluation material: never train a model on them.
"""
import json
import random
import re

import pytest

from vint import claims, family, premise, reasoning, run_family
from vint.cli import segments
from vint.solve import scan, solve
from vint.tools import Tools
from vint.understand import understand

SERVICES = ["ssh", "http", "https", "mysql", "smtp", "domain", "ms-wbt-server", "redis", "postgresql", "unknown", None]
STATES = ["open", "closed", "filtered", "open|filtered"]
FR = {"open": "ouvert", "closed": "fermé", "filtered": "filtré", "open|filtered": "ouvert|filtré"}
HOST = "192.0.2.1"  # documentation addresses (RFC 5737)


def gen(seed, hosts=1, n=(2, 9), protos=("tcp",), states=STATES, services=SERVICES):
    rng = random.Random(seed)
    out = []
    for h in range(hosts):
        host = f"192.0.2.{10 + h}" if hosts > 1 else None
        for p in rng.sample(range(1, 65536), rng.randint(*n)):
            out.append({"host": host, "port": p, "proto": rng.choice(protos), "state": rng.choice(states),
                        "service": rng.choice(services)})
    return out


def want(es, state=None, proto=None, host=None):
    """The oracle: the entries that match, from the generated list."""
    return [e for e in es if (state is None or e["state"] == state) and (proto is None or e["proto"] == proto)
            and (host is None or e["host"] == host)]


# ------------------------------------------------------------------ formats
def nmap(es):
    out = []
    for host in dict.fromkeys(e["host"] for e in es):
        if host:
            out.append(f"Nmap scan report for {host}")
        out += ["Host is up (0.0012s latency).", "PORT      STATE         SERVICE"]
        out += [(f"{e['port']}/{e['proto']}".ljust(10) + e["state"].ljust(16) + (e["service"] or "")).rstrip()
                for e in es if e["host"] == host]
        out.append("")
    return "\n".join(out)


def tcpcat(es):
    out = []
    for e in es:
        out.append(f"[+] {e['host'] or HOST}:{e['port']}    ─ {e['state'].upper()}  (time=1.20ms | reason=probe)")
    for e in es:
        if e["service"] and e["state"] == "open":
            out.append(f"[v] {e['host'] or HOST}:{e['port']}    ─ SERVICE: {e['service']}")
    return "\n".join(out)


def masscan(es):
    return "\n".join(f"Discovered open port {e['port']}/{e['proto']} on {e['host'] or HOST}" for e in es if e["state"] == "open")


def grepable(es):
    out = []
    for host in dict.fromkeys(e["host"] for e in es):
        ports = ", ".join(f"{e['port']}/{e['state']}/{e['proto']}//{e['service'] or ''}///" for e in es if e["host"] == host)
        out.append(f"Host: {host or HOST} ()\tPorts: {ports}")
    return "\n".join(out)


def _obj(e, keys=("port", "protocol", "state", "service")):
    d = {"host": e["host"]} if e["host"] else {}
    d.update({keys[0]: e["port"], keys[1]: e["proto"], keys[2]: e["state"]})
    if e["service"]:
        d[keys[3]] = e["service"]
    return d


def json_list(es):
    return json.dumps([_obj(e) for e in es], indent=2)


def json_compact(es):
    return json.dumps([_obj(e) for e in es])


def json_nested(es):
    hosts = []
    for host in dict.fromkeys(e["host"] for e in es):
        hosts.append({"ip": host or HOST, "ports": [
            {"portid": str(e["port"]), "protocol": e["proto"], "state": {"state": e["state"], "reason": "syn-ack"},
             **({"service": {"name": e["service"], "product": "x"}} if e["service"] else {})}
            for e in es if e["host"] == host]})
    return json.dumps({"scan": {"hosts": hosts}})


def json_by_port(es):
    return json.dumps({f"{e['port']}/{e['proto']}": {"state": e["state"], **({"service": e["service"]} if e["service"] else {})}
                       for e in es})


def python_repr(es):
    return str([_obj(e) for e in es])  # single quotes, None: what people paste from Python


def csv(es, sep=","):
    multi = any(e["host"] for e in es)
    head = (["host"] if multi else []) + ["port", "protocol", "state", "service"]
    rows = [sep.join(([e["host"]] if multi else []) + [str(e["port"]), e["proto"], e["state"], e["service"] or ""]) for e in es]
    return "\n".join([sep.join(head)] + rows)


def markdown(es):
    multi = any(e["host"] for e in es)
    head = "| " + ("Machine | " if multi else "") + "Port | Protocole | État | Service |"
    rows = ["| " + (f"{e['host']} | " if multi else "") + f"{e['port']} | {e['proto']} | {e['state']} | {e['service'] or ''} |" for e in es]
    return "\n".join([head, "|" + "---|" * (5 if multi else 4)] + rows)


def ws_table(es):
    rows = [f"{e['port']}  {e['proto']}  {FR[e['state']]}  {e['service'] or 'unknown'}" for e in es]
    return "\n".join(["Port  Protocole  État  Service"] + rows)


def xml(es):
    out = ['<?xml version="1.0" encoding="UTF-8"?>', "<nmaprun>"]
    for host in dict.fromkeys(e["host"] for e in es):
        out.append(f'<host><status state="up"/><address addr="{host or HOST}" addrtype="ipv4"/><ports>')
        for e in es:
            if e["host"] == host:
                svc = f'<service name="{e["service"]}" method="table" conf="3"/>' if e["service"] else ""
                out.append(f'<port protocol="{e["proto"]}" portid="{e["port"]}"><state state="{e["state"]}" reason="syn-ack"/>{svc}</port>')
        out.append("</ports></host>")
    out.append("</nmaprun>")
    return "\n".join(out)


def inline(es):
    return "Mon scan donne : " + ", ".join(f"{e['port']}/{e['proto']} {e['state']}" + (f" {e['service']}" if e["service"] else "")
                                           for e in es) + "."


FORMATS = {"nmap": nmap, "tcpcat": tcpcat, "masscan": masscan, "grepable": grepable, "json": json_list, "json_compact": json_compact,
           "json_nested": json_nested, "json_by_port": json_by_port, "python_repr": python_repr, "csv": csv,
           "csv_semicolon": lambda es: csv(es, ";"), "csv_tab": lambda es: csv(es, "\t"), "markdown": markdown,
           "ws_table": ws_table, "xml": xml, "inline": inline}


def ask(data, question, lang="fr"):
    r = solve(f"Voici les résultats de mon scan :\n\n{data}\n\n{question}", [], lang)
    assert r is not None and r.reader == "scan", "the scan reader did not take the question"
    return r


def table_rows(text):
    rows = [[c.strip() for c in l.strip().strip("|").split("|")] for l in text.splitlines() if l.startswith("| ")]
    return rows[1:]


# ------------------------------------------------------------------ counting, in every format
@pytest.mark.parametrize("fmt", sorted(FORMATS))
@pytest.mark.parametrize("seed", [1, 2, 3, 4])
def test_counts_open_ports_in_every_format(fmt, seed):
    es = gen(seed * 101 + len(fmt))
    if fmt == "masscan":
        es[0]["state"] = "open"  # masscan lists only open ports: an empty output is no scan
    if fmt == "json_by_port":
        es = [e for i, e in enumerate(es) if all(e["port"] != x["port"] for x in es[:i])]
    r = ask(FORMATS[fmt](es), "Combien de ports sont ouverts ?")
    expected = want(es, "open")
    assert r.value == len(expected)
    for e in expected:
        assert str(e["port"]) in r.text
    assert len(r.data["entries"]) == (len(want(es, "open")) if fmt == "masscan" else len(es))


@pytest.mark.parametrize("state,question", [("closed", "Combien de ports sont fermés ?"), ("filtered", "Combien de ports filtrés ?"),
                                            ("closed", "How many ports are closed?"), ("filtered", "how many filtered ports")])
@pytest.mark.parametrize("fmt", ["nmap", "json", "csv", "xml"])
def test_counts_other_states(state, question, fmt):
    es = gen(len(question) * 7 + len(fmt))
    r = ask(FORMATS[fmt](es), question, "en" if question[0] in "Hh" else "fr")
    assert r.value == len(want(es, state))


@pytest.mark.parametrize("question", [
    "Combien de ports sont ouverts ?", "combien de ports ouverts", "Nombre de ports ouverts ?", "How many ports are open?",
    "how many open ports?", "conbien de port son ouvert ?", "Cobien de ports ouverts ?", "combien de port ouvers ?",
    "Combiens de ports sont ouverst ?", "Peux-tu me dire combien de ports sont accessibles ?", "hw many ports r opne?",
    "Tu peux compter les ports ouverts ?", "Total des ports ouverts ?", "Combien y a-t-il de ports ouverts sur ce serveur ?",
    "nbr de ports ouvert", "Compte les ports ouverts stp",
])
def test_natural_and_misspelled_wordings(question):
    es = gen(sum(map(ord, question)))
    r = ask(nmap(es), question, "en" if re.match(r"(?i)h\w*w ", question) else "fr")
    assert r.value == len(want(es, "open"))


# ------------------------------------------------------------------ several machines
@pytest.mark.parametrize("fmt", ["nmap", "grepable", "json", "json_nested", "csv", "markdown", "xml", "tcpcat", "masscan"])
def test_several_machines(fmt):
    es = gen(len(fmt) * 13, hosts=3)
    es[0]["state"] = "open"
    r = ask(FORMATS[fmt](es), "Combien de ports sont ouverts par machine ?")
    assert r.value == len(want(es, "open"))
    for host in dict.fromkeys(e["host"] for e in want(es, "open")):
        assert f"{host} : {len(want(es, 'open', host=host))}" in r.text


@pytest.mark.parametrize("which", [0, 1, 2])
def test_one_machine_asked(which):
    es = gen(77 + which, hosts=3)
    host = f"192.0.2.{10 + which}"
    r = ask(nmap(es), f"Combien de ports sont ouverts sur {host} ?")
    assert r.value == len(want(es, "open", host=host))


def test_machines_with_an_open_port():
    es = gen(5, hosts=3, states=["closed", "filtered"])
    es[0]["state"] = "open"
    r = ask(json_nested(es), "Combien de machines ont un port ouvert ?")
    assert r.value == len({e["host"] for e in want(es, "open")}) == 1


# ------------------------------------------------------------------ protocols and states
@pytest.mark.parametrize("question,lang", [("Combien de ports UDP sont ouverts ?", "fr"), ("How many UDP ports are open?", "en"),
                                           ("conbien de port udp ouvert ?", "fr"), ("Combien de ports TCP sont ouverts ?", "fr")])
def test_protocol_filter(question, lang):
    es = gen(len(question), n=(6, 12), protos=("tcp", "udp"))
    proto = "udp" if "udp" in question.lower() else "tcp"
    r = ask(nmap(es), question, lang)
    assert r.value == len(want(es, "open", proto=proto))


@pytest.mark.parametrize("seed", [11, 12])
def test_open_filtered_is_not_counted_as_open(seed):
    es = gen(seed, states=["open", "open|filtered"], n=(4, 8))
    r = ask(nmap(es), "Combien de ports sont ouverts ?")
    assert r.value == len(want(es, "open"))
    if want(es, "open|filtered"):
        assert "open|filtered" in r.text and "Non compté" in r.text


@pytest.mark.parametrize("state", ["unfiltered", "closed|filtered"])
def test_rare_states_are_kept(state):
    es = gen(31, n=(4, 6))
    es[0]["state"] = state
    r = ask(nmap(es), "Liste les ports sous forme de tableau.")
    assert len(table_rows(r.text)) == len(es)


@pytest.mark.parametrize("hidden_state,question,extra", [("closed", "Combien de ports sont fermés ?", True),
                                                         ("closed", "Combien de ports sont ouverts ?", False)])
def test_ports_not_shown_are_counted_only_in_their_state(hidden_state, question, extra):
    es = gen(41)
    data = nmap(es).replace("PORT      STATE", f"Not shown: 993 {hidden_state} tcp ports (reset)\nPORT      STATE", 1)
    r = ask(data, question)
    state = "closed" if "fermés" in question else "open"
    assert r.value == len(want(es, state)) + (993 if extra else 0)


# ------------------------------------------------------------------ lists, tables, services, yes or no
@pytest.mark.parametrize("fmt", ["nmap", "json", "csv", "xml"])
def test_table_keeps_each_entry_together(fmt):
    es = gen(len(fmt) * 3 + 50)
    r = ask(FORMATS[fmt](es), "Donne-moi le numéro, le protocole et le service de chaque port ouvert sous forme de tableau.")
    rows = table_rows(r.text)
    got = {(int(x[0]), x[1], x[3]) for x in rows}
    assert got == {(e["port"], e["proto"], e["service"] or "non indiqué") for e in want(es, "open")}
    assert all(x[2] == "ouvert" for x in rows)


@pytest.mark.parametrize("question", ["Quels services sont accessibles ?", "Quels sont les services ouverts ?", "Which services are open?"])
def test_services_listed_with_their_port(question):
    es = gen(len(question) + 300, n=(4, 9))
    r = ask(nmap(es), question, "en" if question.startswith("Which") else "fr")
    for e in want(es, "open"):
        if e["service"]:
            assert f"{e['service']} ({e['port']}/{e['proto']})" in r.text
    for e in es:
        if e["state"] != "open":
            assert f"({e['port']}/{e['proto']})" not in r.text


@pytest.mark.parametrize("state,word", [("open", "**Oui**"), ("closed", "**Non**"), ("filtered", "**Non**")])
def test_is_this_port_open(state, word):
    es = gen(61 + len(state))
    es[0]["state"] = state
    r = ask(nmap(es), f"Le port {es[0]['port']} est-il ouvert ?")
    assert r.text.splitlines()[1].startswith(word)


def test_a_port_absent_from_the_data_is_not_called_closed():
    es = gen(71)
    absent = next(p for p in range(1, 65536) if all(e["port"] != p for e in es))
    r = ask(nmap(es), f"Le port {absent} est-il ouvert ?")
    assert "Je ne peux pas le dire" in r.text and "Absent ne veut pas dire fermé" in r.text


@pytest.mark.parametrize("present", [True, False])
def test_is_this_service_open(present):
    es = [{"host": None, "port": 22, "proto": "tcp", "state": "open", "service": "ssh"},
          {"host": None, "port": 8080 + present, "proto": "tcp", "state": "closed", "service": "http-proxy"}]
    if present:
        es.append({"host": None, "port": 23, "proto": "tcp", "state": "open", "service": "telnet"})
    r = ask(nmap(es), "Est-ce que telnet est ouvert ?")
    assert ("**Oui**" in r.text) is present and ("Je ne peux pas le dire" in r.text) is not present


def test_a_follow_on_port_in_the_same_message():
    es = gen(81)
    es[0]["state"], es[1]["state"] = "closed", "open"
    r = ask(nmap(es), f"Le port {es[0]['port']} est-il ouvert ? Et le {es[1]['port']} ?")
    lines = r.text.splitlines()
    assert any(l.startswith("**Non**") for l in lines) and any(l.startswith("**Oui**") for l in lines)


# ------------------------------------------------------------------ services absent or unknown
def test_a_missing_service_is_said_and_the_registry_is_marked_external():
    es = [{"host": None, "port": 22, "proto": "tcp", "state": "open", "service": None},
          {"host": None, "port": 443, "proto": "tcp", "state": "open", "service": None}]
    r = ask(nmap(es), "Combien de ports sont ouverts ?")
    assert r.value == 2
    assert "connaissance externe, pas une donnée du scan" in r.text
    assert any(s.origin == "RETRIEVED_FACT" and "IANA" in s.basis for s in r.statements)


def test_an_unknown_service_stays_as_given():
    es = [{"host": None, "port": 31337, "proto": "tcp", "state": "open", "service": "unknown"},
          {"host": None, "port": 22, "proto": "tcp", "state": "open", "service": "ssh"}]
    r = ask(nmap(es), "Liste les ports ouverts sous forme de tableau.")
    assert {tuple(x[:4]) for x in table_rows(r.text)} == {("31337", "tcp", "ouvert", "unknown"), ("22", "tcp", "ouvert", "ssh")}


def test_a_table_cell_with_no_service_says_so():
    es = gen(91)
    es[0]["service"], es[0]["state"] = None, "open"
    r = ask(json_list(es), "Donne le tableau des ports.")
    row = next(x for x in table_rows(r.text) if x[0] == str(es[0]["port"]))
    assert row[3] == "non indiqué"


def test_services_counted_apart_from_ports_without_one():
    es = gen(93, n=(5, 8), states=["open"])
    es[0]["service"] = None
    r = ask(nmap(es), "Combien de services sont ouverts ?")
    assert r.value == len([e for e in es if e["service"]])


# ------------------------------------------------------------------ duplicates
def test_an_entry_given_twice_counts_once():
    es = gen(101, states=["open", "closed"])
    data = nmap(es + [dict(es[0])])
    r = ask(data, "Combien de ports sont ouverts ?")
    assert r.value == len(want(es, "open")) and "Doublon" in r.text


def test_contradictory_entries_are_not_counted():
    es = gen(103, states=["open"], n=(3, 6))
    data = nmap(es) + f"\n{es[0]['port']}/{es[0]['proto']} closed {es[0]['service'] or ''}"
    r = ask(data, "Combien de ports sont ouverts ?")
    assert r.value == len(es) - 1 and "Contradiction" in r.text


def test_same_port_on_two_machines_is_no_duplicate():
    es = gen(105, hosts=2, states=["open"])
    es[-1]["port"], es[-1]["proto"] = es[0]["port"], es[0]["proto"]
    r = ask(nmap(es), "Combien de ports sont ouverts ?")
    assert r.value == len(es) and "Doublon" not in r.text


def test_duplicates_across_formats_in_one_message():
    es = gen(107, states=["open", "closed"])
    data = nmap(es) + "\n\n" + json_list(es)
    r = ask(data, "Combien de ports sont ouverts ?")
    assert r.value == len(want(es, "open"))


# ------------------------------------------------------------------ follow-ups
def converse(*turns):
    history, r = [], None
    for t in turns:
        r = solve(t, history, "fr")
        history += [{"user": t}, {"assistant": segments(r) if r else [{"text": "..."}]}]
    return r


@pytest.mark.parametrize("follow,state,proto", [("Et combien sont fermés ?", "closed", None), ("Et en UDP ?", "open", "udp"),
                                                ("Combien de ports filtrés ?", "filtered", None), ("et les fermés ?", "closed", None),
                                                ("Et en TCP ?", "open", "tcp")])
def test_follow_up_counts(follow, state, proto):
    es = gen(len(follow) + 400, n=(6, 12), protos=("tcp", "udp"))
    r = converse(f"Voici mon scan :\n{nmap(es)}\nCombien de ports sont ouverts ?", follow)
    assert r is not None and r.reader == "scan"
    assert r.value == len(want(es, state, proto))


def test_follow_up_which_ones():
    es = gen(421, n=(5, 9))
    r = converse(f"Voici mon scan :\n{nmap(es)}\nCombien de ports sont fermés ?", "Lesquels ?")
    assert {int(x[0]) for x in table_rows(r.text)} | set(map(int, re.findall(r"\b(\d+)/tcp", r.text))) >= {e["port"] for e in want(es, "closed")}
    for e in es:
        if e["state"] != "closed":
            assert f"{e['port']}/" not in r.text


def test_follow_up_on_one_port():
    es = gen(431)
    es[2]["state"] = "open"
    r = converse(f"Voici mon scan :\n{nmap(es)}\nCombien de ports sont ouverts ?", f"Et le port {es[2]['port']} ?")
    assert "**Oui**" in r.text


@pytest.mark.parametrize("unrelated", ["Pourquoi ?", "Explique-moi OSPF.", "Merci !", "Combien d'hôtes dans un /26 ?"])
def test_a_question_on_something_else_is_left_alone(unrelated):
    es = gen(441)
    r = converse(f"Voici mon scan :\n{nmap(es)}\nCombien de ports sont ouverts ?", unrelated)
    assert r is None or r.reader != "scan"


def test_follow_up_after_other_turns_finds_the_scan():
    es = gen(451, n=(4, 8))
    r = converse(f"Voici mon scan :\n{nmap(es)}\nAnalyse ces résultats.", "Combien de ports sont ouverts ?", "Et fermés ?")
    assert r.value == len(want(es, "closed"))


# ------------------------------------------------------------------ malformed data
def test_broken_json_is_read_object_by_object():
    es = gen(501, n=(4, 7))
    data = json_compact(es)
    broken = data.replace(', "state"', ' "state"', 1)  # the first object loses a comma
    r = ask(broken, "Combien de ports sont ouverts ?")
    assert r.value == len(want(es[1:], "open"))
    assert "JSON mal formé" in r.text and "entrées lisibles" in r.text


def test_cut_xml_reads_what_is_whole():
    es = gen(503, n=(4, 7))
    data = xml(es)
    cut = data[:data.rfind("<port ")] + '<port protocol="tcp" portid="9"><state state="op'
    r = ask(cut, "Combien de ports sont ouverts ?")
    assert r.value == len(want(es[:-1], "open")) and "XML mal formé" in r.text


def test_an_invalid_port_number_is_set_aside():
    es = gen(505, states=["open"], n=(2, 4))
    data = nmap(es) + "\n70000/tcp open weird"
    r = ask(data, "Combien de ports sont ouverts ?")
    assert r.value == len(es) and "70000" in r.text and "Ignoré" in r.text


def test_an_unknown_state_is_never_counted():
    es = gen(507, states=["open"], n=(2, 4))
    data = nmap(es) + "\n4444/tcp up krb524"
    r = ask(data, "Combien de ports sont ouverts ?")
    assert r.value == len(es) and "4444" in r.text


@pytest.mark.parametrize("slip,state", [("opne", "open"), ("closd", "closed"), ("filterd", "filtered")])
def test_a_slip_in_the_state_is_read_and_said(slip, state):
    es = gen(509, n=(3, 5))
    es[0]["state"] = state
    data = nmap(es).replace(f"{es[0]['port']}/{es[0]['proto']}".ljust(10) + state, f"{es[0]['port']}/{es[0]['proto']}".ljust(10) + slip, 1)
    r = ask(data, f"Combien de ports sont {FR[state]}s ?")
    assert r.value == len(want(es, state)) and f"« {slip} »" in r.text and "faute de frappe probable" in r.text


def test_a_csv_row_with_missing_columns_is_set_aside():
    es = gen(511, n=(3, 6))
    data = csv(es) + "\n9999,tcp"
    r = ask(data, "Combien de ports sont ouverts ?")
    assert r.value == len(want(es, "open")) and "9999" in r.text


def test_nothing_readable_asks_for_the_data_again():
    r = ask('[{"port": "abc", "state": "open"}, {"port": 99999, "state": "open"}]', "Combien de ports sont ouverts ?")
    assert r.missing and r.value is None and "aucune entrée" in r.text


def test_xml_entities_are_never_expanded():
    data = ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;">]>'
            '<nmaprun><host><ports><port protocol="tcp" portid="22"><state state="open"/></port></ports></host></nmaprun>')
    r = ask(data, "Combien de ports sont ouverts ?")
    assert r.value is None and "entités" in r.text


# ------------------------------------------------------------------ the questions of the report (2026-12-24)
def _lines_open(data):
    return len(re.findall(r"(?m)^\s*\d+/tcp\s+open\b", data)) + len(re.findall(r'"state"\s*:\s*"open"', data))


@pytest.mark.parametrize("data,question", [
    ("22/tcp open ssh\n80/tcp open http", "Combien de ports sont ouverts ?\nDonne-moi le numéro et le service associé\nà chaque port sous forme de tableau."),
    ("22/tcp open\n80/tcp open", "Combien de ports sont ouverts ?"),
    ('[\n  {"port":22,"protocol":"tcp","state":"open","service":"ssh"},\n  {"port":80,"protocol":"tcp","state":"open","service":"http"}\n]',
     "Combien de ports sont ouverts ?"),
    ("22/tcp    open     ssh\n80/tcp    open     http\n443/tcp   open     https\n3306/tcp  open     mysql\n8080/tcp  closed   http-proxy",
     "Combien de ports sont ouverts ?"),
])
def test_reported_questions(data, question):
    r = ask(data, question)
    assert r.value == _lines_open(data)
    assert "est celui de" not in r.text  # no false premise about the data


# ------------------------------------------------------------------ routing: no model, nothing online
class NoBrain:
    def __getattr__(self, name):
        raise AssertionError(f"the model was used: {name}")


@pytest.mark.parametrize("profile", list(family.profiles()))
def test_counting_uses_no_model_and_no_lookup(profile, monkeypatch):
    tools = Tools("fr")
    monkeypatch.setattr(tools, "call", lambda c: pytest.fail(f"tool called: {c}"))
    monkeypatch.setattr(run_family, "research_for", lambda *a, **kw: pytest.fail("looked up online"))
    es = gen(601)
    q = f"Voici mon scan :\n{json_list(es)}\nCombien de ports sont ouverts ?"
    _, _, res = run_family.answer_question(NoBrain(), tools, [], q, profile, "ultra", online=True)
    assert res.status == "calculated" and res.tries == []
    assert res.problem.value == len(want(es, "open"))


def _fake_model(model):
    def run(brain, tools, history, question, profile, level, *a, **kw):
        model.append((question, kw.get("prefill")))
        return reasoning.Result([{"text": "Limitez SSH aux adresses connues."}], "ok", profile.id, level)
    return run


def test_advice_on_the_data_stays_local(monkeypatch):
    """Advice about the scan is the analysis: computed, the cards given to the model, nothing online."""
    online, model = [], []
    monkeypatch.setattr(run_family, "research_for", lambda question, *a, **kw: online.append(question))
    monkeypatch.setattr(reasoning, "_respond", _fake_model(model))
    q = ("J'ai effectué un scan TCP sur 192.0.2.7 et obtenu :\n22/tcp open ssh OpenSSH 8.9p1\n3306/tcp open mysql MySQL 8.0.36\n"
         "Combien de ports sont ouverts ? Quels éléments dois-je vérifier pour sécuriser mon serveur ?")
    _, _, res = run_family.answer_question(NoBrain(), Tools("fr"), [], q, "zenith", "ultra", online=True)
    assert res.status == "calculated" and res.problem.value == 2
    assert not online
    asked = [x for x, _ in model]
    assert len(asked) == 2 and any("SSH" in x for x in asked) and any("MySQL" in x for x in asked)
    assert not any("192.0.2.7" in x or "8.9" in x or "8.0.36" in x for x in asked)  # no address, no version
    assert all(p and p[0]["call"] and p[1]["result"] for _, p in model)  # each starts from its card
    assert [d["port"] for d in res.diagnostic["interpretation"]] == ["3306/tcp", "22/tcp"]


def test_other_knowledge_goes_on_without_the_data(monkeypatch):
    online, model = [], []
    monkeypatch.setattr(run_family, "research_for", lambda question, *a, **kw: online.append(question))
    monkeypatch.setattr(reasoning, "_respond", _fake_model(model))
    q = ("J'ai effectué un scan TCP sur 192.0.2.7 et obtenu :\n22/tcp open ssh OpenSSH 8.9p1\n3306/tcp open mysql MySQL 8.0.36\n"
         "Combien de ports sont ouverts ? Explique-moi comment fonctionne le protocole TLS.")
    _, _, res = run_family.answer_question(NoBrain(), Tools("fr"), [], q, "zenith", "ultra", online=True)
    assert res.status == "calculated" and res.problem.value == 2
    assert online and not any(re.search(r"\d", x) for x in online)  # no address, port, version online
    assert model and "TLS" in model[0][0] and "192.0.2.7" not in model[0][0] and "8.9" not in model[0][0]


@pytest.mark.parametrize("q", ["Voici les résultats de mon serveur :\n22/tcp open ssh\n80/tcp open http\nCombien de ports sont ouverts ?",
                               "J'ai effectué un scan TCP sur mon serveur et obtenu :\n22/tcp open ssh\n80/tcp open http\nEst-ce grave ?"])
def test_scan_data_is_no_false_premise(q):
    tools = Tools("fr")
    p = premise.check(q, understand(q, tools=tools), tools, "fr")
    assert not [c for c in p.corrections if c.kind == "port"]


def test_the_checker_takes_the_users_data_as_proof():
    q = "Mon scan montre 22/tcp open ssh et 3306/tcp open mysql. Est-ce dangereux ?"
    tools = Tools("fr")
    u = understand(q, tools=tools)
    ch = claims.check_answer("Le port 3306 est ouvert pour MySQL.", u, [], question=q)
    assert ch.claims and ch.claims[0].state in ("confirmed", "partial") and ch.claims[0].source == "USER_INPUT"
    plain = claims.check_answer("Le port 3306 est ouvert pour MySQL.", u, [], question="Est-ce dangereux ?")
    assert not any(c.source == "USER_INPUT" for c in plain.claims)


# ------------------------------------------------------------------ what is not scan data stays where it was
@pytest.mark.parametrize("q", [
    "Combien de ports TCP existe-t-il ?", "Le port 22/tcp est-il ouvert par défaut sur Ubuntu ?", "Quel port utilise SSH ?",
    "Combien d'hôtes dans un /26 ?", "Explique le scan SYN.", "Si le port 22 est ouvert, que faire ?",
    "Pourquoi le port 445 est-il dangereux ?", "Combien de ports sont ouverts par défaut sur Windows ?",
    "Mon scan montre 3306/tcp open mysql. Est-ce dangereux ?",
])
def test_questions_without_scan_data_are_left_to_the_other_readers(q):
    r = solve(q, [], "fr")
    assert r is None or r.reader != "scan"
