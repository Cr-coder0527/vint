"""The user's own machine and services (vint/host): rules that do what is asked, settings in the right order, verdicts
that follow the way the question is turned, and what nobody can know said as such."""
import ipaddress
import json
import os
import random

import pytest

from vint import host
from vint.cli import exercise
from vint.host import ask as asks, conf, knowable, look, subject, verdict, wall
from vint.solve import solve
from vint.tools import Tools

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def ask(*turns, lang="fr"):
    """The last answer of a conversation, by the step the pipeline calls."""
    history, r = [], None
    for q in turns:
        r = exercise(Tools(lang), history, q)
        history += [{"user": q}, {"assistant": [{"text": r.text if r else "…"}]}]
    return r


def policy(q, lang="fr"):
    return asks.read(q, subject.read(q), lang)


# ------------------------------------------------------------------ what the message speaks of
@pytest.mark.parametrize("text, ids, port", [
    ("j'ai grafana sur le port 3000", ["grafana"], 3000), ("ssh sur le port 2222", ["ssh"], 2222), ("mon redis est ouvert", ["redis"], 6379),
    ("le port 5900 est ouvert", ["vnc"], 5900), ("Docker's 2375 port", ["docker-api"], 2375), ("je passe par un tunnel ssh", [], None),
])
def test_the_service_and_its_port(text, ids, port):
    s = subject.read(text)
    assert [x.id for x in s.services] == ids and (s.one.port if s.one else None) == port


@pytest.mark.parametrize("text, place", [("ouvert sur internet", "internet"), ("sur mon réseau local", "lan"), ("derrière un vpn", "vpn"), ("écoute sur 127.0.0.1", "local"), ("ouvert à tout le monde", "internet"), ("mysql", "")])
def test_where_it_is_reachable_from(text, place):
    assert subject.read(text).place == place


def test_a_short_question_takes_the_service_named_before():
    past = [{"user": "j'ai un serveur avec grafana sur le port 3000"}, {"assistant": [{"text": "…"}]}]
    s = subject.read("c'est risqué ?", past)
    assert s.earlier and s.one.id == "grafana"
    assert not subject.read("redis, c'est risqué ?", past).earlier


# ------------------------------------------------------------------ firewall rules
REQUESTS = [
    ("bloquer tout sauf ssh et https{t}, donne les commandes", [(22, "203.0.113.9", True), (443, "203.0.113.9", True), (3306, "203.0.113.9", False), (8080, "203.0.113.9", False)]),
    ("comment ouvrir les ports 80 et 443{t} ?", [(80, "203.0.113.9", True), (443, "203.0.113.9", True)]),
    ("comment fermer le port 3306{t} ?", [(3306, "203.0.113.9", False)]),
    ("comment limiter ssh à l'adresse 198.51.100.7{t} ?", [(22, "198.51.100.7", True), (22, "203.0.113.9", False)]),
    ("comment autoriser le port 5432 seulement depuis 10.0.0.0/8{t} ?", [(5432, "10.1.2.3", True), (5432, "203.0.113.9", False)]),
]


@pytest.mark.parametrize("tool", ["", " avec ufw", " avec firewalld", " avec nftables", " avec iptables", " sous windows"])
@pytest.mark.parametrize("request_, packets", REQUESTS)
def test_the_rules_do_what_is_asked(tool, request_, packets):
    p = policy(request_.format(t=tool))
    text = wall.compile(p)
    decide = wall.simulate(p.tool, text)
    for port, source, wanted in packets:
        assert decide(port, "tcp", source) is wanted, (port, source, text)
    assert wall.proved(p, text)[0] == []


def test_random_requests_hold_on_every_tool():
    rng = random.Random(3)
    for _ in range(400):
        ports = rng.sample(range(1, 65535), rng.randint(1, 4))
        src = [""] if rng.random() < .5 else [str(ipaddress.ip_network((rng.getrandbits(32) & 0xDFFFFFFF | 0x01000000, rng.choice([8, 16, 24, 32])), strict=False))]
        rest = rng.random() < .5
        rules = [wall.Rule(True, x, rng.choice(["tcp", "udp"]), s) for x in ports for s in src]
        if src != [""] and not rest:
            rules += [wall.Rule(False, r.port, r.proto) for r in list(rules)]
        for t in wall.COMPILERS:
            p = wall.Policy(rules, refuse_rest=rest, tool=t)
            text = wall.compile(p)
            assert wall.proved(p, text)[0] == [], (t, text)


def test_the_simulation_sees_a_wrong_rule_set():
    p = policy("comment limiter ssh à l'adresse 198.51.100.7 avec ufw ?")
    assert wall.proved(p, "sudo ufw allow 22/tcp")[0]
    p.tool = "firewalld"  # the port is closed, the service "ssh" of a new zone is not: everyone still gets in
    assert wall.proved(p, "\n".join(x for x in wall.compile(p).split("\n") if "--remove-service=ssh" not in x))[0]


def test_ufw_never_denies_ahead_of_the_address_it_lets_in():
    text = wall.compile(policy("comment limiter ssh à l'adresse 198.51.100.7 avec ufw ?"))
    assert "deny" not in text and "allow from 198.51.100.7" in text and text.index("allow from") < text.index("delete allow")


def test_a_rule_set_that_cuts_ssh_says_so_first():
    r = ask("je veux tout bloquer sauf https avec ufw, donne les commandes")
    assert "SSH" in r.statements[0].text and "```" in r.text and r.text.index("SSH (22)") < r.text.index("```")
    assert "n'est pas dans ta liste" not in ask("je veux tout bloquer sauf ssh et https avec ufw, donne les commandes").text


@pytest.mark.parametrize("q", ["le port 22 est-il bloqué par le pare-feu ?", "Pourquoi fermer le port 23 ?", "les sites sont lents à s'ouvrir, que faire ?", "ma connexion se coupe toutes les cinq minutes, comment corriger ?",
                               "comment ouvrir un port sur ma box ?", "quelle est la différence entre ufw et iptables ?"])
def test_not_a_request_for_rules(q):
    assert policy(q) is None


# ------------------------------------------------------------------ settings
def test_a_new_ssh_port_is_opened_before_the_old_one_closes():
    r = ask("comment changer le port de ssh sur debian pour 2222 ?")
    t = r.text
    assert r.status == "guided" and "Port 2222" in t and "sshd -t" in t
    assert t.index("2222/tcp") < t.index("Port 2222") < t.index("sshd -t") < t.index("restart")


@pytest.mark.parametrize("q, said", [("comment interdire la connexion root en ssh ?", "PermitRootLogin no"), ("comment autoriser seulement les clés ssh", "PasswordAuthentication no"),
                                     ("comment je mets un mot de passe à redis", "requirepass"), ("comment faire pour que mysql écoute seulement en local ?", "127.0.0.1"),
                                     ("comment changer le port de grafana pour 3001", "3001")])
def test_settings_from_the_table(q, said):
    r = ask(q)
    assert r.status == "guided" and said in r.text and "Source" in r.text


def test_every_setting_names_its_source():
    with open(conf.DATA, encoding="utf-8") as f:
        for k, v in json.load(f).items():
            assert k.startswith("_") or v["source"].startswith("https://"), k


# ------------------------------------------------------------------ what cannot be known, what can be looked at
@pytest.mark.parametrize("q, k", [("combien d'attaques va subir mon serveur demain ?", "ahead"), ("which of my servers will be hacked first?", "ahead"), ("Qui m'a attaqué hier soir ?", "person"),
                                  ("quel est le mot de passe de ma box ?", "secret"), ("Le site de ma banque est-il en panne là maintenant ?", "other"), ("Combien de personnes sont connectées à mon serveur en ce moment ?", "state"),
                                  ("quelle est l'adresse IP de mon imprimante ?", "state")])
def test_what_nobody_can_know_is_said(q, k):
    assert knowable.kind(q) == k
    r = ask(q)
    assert r.status == "unseen" and r.statements[0].origin == "UNKNOWN"


@pytest.mark.parametrize("q", ["Un disque tombe en panne avec une probabilité de 2 % par an. Quelle est la probabilité qu'aucun de mes 5 disques ne tombe en panne cette année ?",
                               "Notre VLAN 120 utilise 10.12.0.0/25 et la passerelle s'appelle gw-7. Quelle est l'adresse de broadcast ?", "J'achète un article 130 € et je le revends 170 €. Quel est mon taux de marque ?",
                               "pourquoi mon serveur a une adresse IP ?", "c'est quoi une adresse MAC ?", "what is an uptime?"])
def test_a_question_with_its_data_can_be_answered(q):
    assert knowable.kind(q) == ""


def test_a_value_told_before_is_quoted():
    r = ask("mon serveur tourne avec nginx 1.24.0 sur debian", "quelle version de nginx j'ai ?")
    assert "1.24.0" in r.text and r.status == ""


def test_the_command_is_for_the_user_s_system():
    assert "lsof" in ask("quel programme écoute sur le port 3000 sur mon mac ?").text
    r = ask("quel programme écoute sur le port 3000 ?")
    assert "ss -ltnup" in r.text and "lsof" in r.text and "Get-NetTCPConnection" in r.text


# ------------------------------------------------------------------ verdicts
@pytest.mark.parametrize("q, first", [
    ("VNC ouvert sur Internet, c'est grave ?", "**Oui**"), ("VNC ouvert sur Internet, c'est bon ?", "**Non**"), ("mysql ouvert à tout le monde mais avec un mot de passe fort, ça passe ?", "**Non**"),
    ("mon redis derrière un vpn, c'est grave ?", "**Non**"), ("mon redis derrière un vpn, c'est ok ?", "**Oui**"), ("ssh ouvert sur internet avec une clé, c'est dangereux ?", "**Non**"),
    ("le port 443 ouvert sur internet, c'est normal ?", "**Oui**"), ("le port 443 ouvert sur internet, c'est dangereux ?", "**Non**"),
])
def test_the_first_word_follows_the_question(q, first):
    r = ask(q)
    assert r.status == "judged" and r.text.startswith(first), r.text[:80]


def test_every_private_service_is_refused_on_the_internet_whichever_way_it_is_asked():
    for e in subject.dictionary().values():
        s = subject.Subject([subject.Service(e["ID"], 1, "tcp", e)], "internet")
        for q, words in (("c'est grave ?", {"no": "Oui", "limit": "Pas forcément", "yes": "Non"}), ("c'est ok ?", {"no": "Non", "limit": "Oui, à condition", "yes": "Oui"})):
            state = {"private": "no", "restricted": "limit", "public": "yes"}[e["Exposure"]]
            assert verdict.lines(s, q, "fr")[0][0].startswith("**" + words[state]), (e["ID"], q)


def test_nobody_said_from_where():
    r = ask("faut-il fermer le port 23 ?")
    assert "Ça dépend" in r.text and "Internet" in r.text and "réseau local" in r.text


def test_an_unknown_port_gets_no_verdict():
    r = ask("j'ai le port 47115 ouvert, c'est grave ?")
    assert r.status == "unseen" and "47115" in r.text


def test_the_same_question_of_another_place():
    r = ask("j'utilise vnc pour dépanner ma mère", "c'est risqué ?", "et derrière un vpn ?")
    assert r.text.startswith("**Non**") and "VNC" in r.text


# ------------------------------------------------------------------ what is left to the others
@pytest.mark.parametrize("q", ["explique-moi le fonctionnement de ssh", "OpenSSH 9.6 est-il vulnérable ?", "quelle est la différence entre ufw et iptables ?", "quel est le risque de laisser un port ouvert ?",
                               "pourquoi changer le port de ssh ?", "mon voisin a une box orange et moi une free, laquelle est mieux ?", "quels sont les ports utilisés par FTP ?", "Quel service écoute habituellement sur le port TCP 22 ?",
                               "Quel problème le protocole ARP résout-il sur un réseau Ethernet ?", "salut ça va ?", "donne moi une recette de crêpes", "CVE-2024-6387, c'est grave ?", "à quoi sert le port 8006",
                               "IP 192.168.7.44/24, passerelle 192.168.7.1, DNS 192.168.7.60. J'ai des coupures toutes les cinq minutes. Comment je corrige ça ?"])
def test_left_to_the_model_or_the_engines(q):
    assert host.read(q, [], "fr") is None


def test_exact_engines_come_first():
    """This step reads only what no engine computes: the frozen sets of exercises never reach it."""
    for name in ("math500", "reasoning"):
        for x in open(os.path.join(HERE, "eval", f"{name}.jsonl"), encoding="utf-8"):
            x = json.loads(x)
            if len(x["turns"]) == 1 and not x["facts"][0].get("none") and solve(x["turns"][0], [], x["lang"]) is not None:
                assert exercise(Tools(x["lang"]), [], x["turns"][0]).reader != "host", x["id"]


def test_nothing_raises_and_everything_is_said_with_its_origin():
    from vint.solve.base import ORIGINS
    for q in ("", " ", "?" * 700, "ouvrir le port 99999 avec ufw", "ouvrir le port 0 avec ufw", "limiter ssh à 999.1.1.1 avec ufw", "a" * 500, "\n\n\n", "ouvre le port 80 depuis 10.0.0.0/99 avec ufw"):
        host.read(q, [], "fr")
    for q in ("comment ouvrir le port 443 avec ufw ?", "VNC ouvert sur Internet, c'est grave ?", "quelle version de nginx tourne sur mon serveur ?"):
        r = ask(q)
        assert {s.origin for s in r.statements} <= set(ORIGINS) and r.provenance and json.dumps(r.as_dict())


@pytest.mark.parametrize("lang, q", [("en", "VNC open to the internet, is it bad?"), ("en", "how do I open port 443 with ufw?"), ("en", "what's using port 8080 on my mac?"), ("en", "how do I change the ssh port to 2222?")])
def test_english_answers_are_in_english(lang, q):
    t = ask(q, lang="en").text.lower()
    assert not any(f" {w} " in t for w in ("le", "les", "une", "est", "pour", "depuis", "sur")), t


# ------------------------------------------------------------------ requests: all of it understood, or no command
def rules(q, lang="fr"):
    p = policy(q, lang)
    if p is None:
        return None
    if isinstance(p, asks.Unclear):
        return "?"
    assert wall.proved(p, wall.compile(p))[0] == []
    return p.refuse_rest, {(r.allow, r.port, r.proto, r.source) for r in p.rules}


IN, OUT = True, False


@pytest.mark.parametrize("q, rest, want", [
    ("ferme tout mais laisse ssh et https ouverts", True, {(IN, 22, "tcp", ""), (IN, 443, "tcp", "")}),
    ("n'autorise que le 22 et le 443", True, {(IN, 22, "tcp", ""), (IN, 443, "tcp", "")}),
    ("bloque ssh pour tout le monde sauf 10.0.0.5", False, {(IN, 22, "tcp", "10.0.0.5"), (OUT, 22, "tcp", "")}),
    ("iptables block ssh from 192.0.2.9", False, {(OUT, 22, "tcp", "192.0.2.9")}),
    ("autorise ssh depuis 10.0.0.5 avec ufw", False, {(IN, 22, "tcp", "10.0.0.5")}),
    ("autorise ssh uniquement depuis 10.0.0.5", False, {(IN, 22, "tcp", "10.0.0.5"), (OUT, 22, "tcp", "")}),
    ("ufw allow ssh only from 10.0.0.5 and block port 3306", False, {(IN, 22, "tcp", "10.0.0.5"), (OUT, 22, "tcp", ""), (OUT, 3306, "tcp", "")}),
    ("allow https from anywhere and ssh from 10.0.0.0/8 only", False, {(IN, 443, "tcp", ""), (IN, 22, "tcp", "10.0.0.0/8"), (OUT, 22, "tcp", "")}),
    ("autorise ssh depuis 10.0.0.5 et mysql depuis 10.0.0.6 avec ufw", False, {(IN, 22, "tcp", "10.0.0.5"), (IN, 3306, "tcp", "10.0.0.6")}),
    ("ufw allow mysql only from 10.1.1.2.", False, {(IN, 3306, "tcp", "10.1.1.2"), (OUT, 3306, "tcp", "")}),
    ("ufw bloque tout sauf 22/tcp et 443/tcp", True, {(IN, 22, "tcp", ""), (IN, 443, "tcp", "")}),
    ("ufw ouvre https mais pas ssh", False, {(IN, 443, "tcp", "")}), ("allow port 53 udp", False, {(IN, 53, "udp", "")}), ("ouvre les ports 5353 et 1900 en udp avec ufw", False, {(IN, 5353, "udp", ""), (IN, 1900, "udp", "")}),
    ("bloque 192.0.2.9 avec ufw", False, {(OUT, 0, "any", "192.0.2.9")}), ("laisse le 3306 fermé et ouvre le 443", False, {(OUT, 3306, "tcp", ""), (IN, 443, "tcp", "")}),
    ("comment ouvrir le port 443 sur debian 12 ?", False, {(IN, 443, "tcp", "")}), ("only allow 10.0.0.0/8 to reach redis", False, {(IN, 6379, "tcp", "10.0.0.0/8"), (OUT, 6379, "tcp", "")}),
])
def test_what_is_understood(q, rest, want):
    assert rules(q) == (rest, want)


@pytest.mark.parametrize("q", ["ufw allow outbound mysql only to 2001:db8::1", "firewalld block port 3306 in the trusted zone", "ufw default incoming is allow, restrict mysql to 10.0.0.0/8", "ouvre le port de jellyfin et ssh avec ufw",
                               "open port 22 for 2 hours with ufw", "ouvre les ports 8000 à 8100", "limite ssh à mon ip", "ne bloque pas ssh avec ufw", "autorise ssh depuis 10.0.0.5 et https avec ufw", "ouvre le 443 sur eth0 avec nftables",
                               "ufw ouvre ssh mais ferme ssh", "autorise ssh sauf depuis la chine avec ufw", "autorise ssh uniquement depuis mon bureau avec ufw"])
def test_a_word_not_understood_gives_no_command(q):
    assert rules(q) == "?"
    r = ask(q)
    assert r.status == "clarify" and r.missing and "sudo" not in r.text and "```" not in r.text


@pytest.mark.parametrize("q", ["comment savoir si iptables bloque ssh ?", "how do i open a pdf on windows 11?", "does ufw block port 22?", "comment bloquer la connexion root ssh sur le port 2222 ?", "voir les règles ufw", "la porte est ouverte, ferme-la",
                               "comment ouvrir un fichier de 80 Mo ?", "how do i open a file on port of call 5?"])
def test_no_rule_was_asked_for(q):
    assert policy(q) is None


def test_random_requests_are_read_as_built():
    """Requests put together from clauses whose meaning is known: read as built, or said not understood; never otherwise."""
    rng, read_ = random.Random(8), 0
    names = {"ssh": 22, "https": 443, "mysql": 3306, "redis": 6379, "grafana": 3000, "le port 8443": 8443, "le port 25565": 25565}
    for _ in range(1500):
        picked, parts, want, rest = rng.sample(sorted(names), 4), [], set(), False
        for k in range(rng.randint(1, 3)):
            n, p = picked[k], names[picked[k]]
            src = f"{rng.choice(['10.0.0.', '192.168.4.', '198.51.100.'])}{rng.randint(1, 250)}"
            kind = rng.randrange(6)
            if kind == 0:
                parts.append(rng.choice([f"ouvre {n}", f"autorise {n}", f"laisse {n} ouvert"])); want.add((IN, p, "tcp", ""))
            elif kind == 1:
                parts.append(rng.choice([f"ferme {n}", f"bloque {n}", f"interdis {n}"])); want.add((OUT, p, "tcp", ""))
            elif kind == 2:
                parts.append(rng.choice([f"autorise {n} seulement depuis {src}", f"limite {n} à {src}", f"bloque {n} sauf depuis {src}"])); want |= {(IN, p, "tcp", src), (OUT, p, "tcp", "")}
            elif kind == 3:
                parts.append(f"bloque {n} depuis {src}"); want.add((OUT, p, "tcp", src))
            elif kind == 4:
                parts.append(f"autorise {n} depuis {src}"); want.add((IN, p, "tcp", src))
            elif k == 0:
                parts.append(f"bloque tout sauf {n} et {picked[3]}"); want |= {(IN, p, "tcp", ""), (IN, names[picked[3]], "tcp", "")}; rest = True
            else:
                parts.append(f"ouvre {n}"); want.add((IN, p, "tcp", ""))
        q = parts[0] + "".join(rng.choice([" et ", ", ", " puis ", ", et "]) + x for x in parts[1:]) + rng.choice([" avec ufw", " avec nftables", " avec iptables", " avec firewalld", "", " stp"])
        got = rules(q)
        assert got == "?" or got == (rest, want), (q, got, want)
        read_ += got != "?"
    assert read_ > 1350, read_


def test_a_port_said_earlier_is_kept():
    r = ask("i use ssh on port 2222", "ufw only allow ssh and https", lang="en")
    assert "2222/tcp" in r.text and " 22/tcp" not in r.text


def test_an_existing_password_file_is_never_created_again():
    for q in ("comment ajouter un mot de passe pour un 2e utilisateur mosquitto ?", "comment changer le mot de passe de paul sur nginx sans effacer les autres ?", "comment mettre un mot de passe à nginx ?"):
        assert " -c " not in ask(q).text
    assert "paul" in ask("comment changer le mot de passe de paul sur nginx ?").text and r"\password alice" in ask("how to change alice's password in postgresql?", lang="en").text


def test_root_is_closed_only_after_another_account_works():
    t = ask("how do i disable root login on ssh? i only have root", lang="en").text
    assert t.index("adduser") < t.index("sudo -v") < t.index("PermitRootLogin no")
    t = ask("how do i disable password authentication for ssh on port 2222?", lang="en").text
    assert t.index("-p 2222 -o PreferredAuthentications=publickey") < t.index("PasswordAuthentication no")


@pytest.mark.parametrize("q, port", [("how to change the ssh port to 2222 on debian 12 using firewalld?", 2222), ("comment passer ssh du port 22 au port 2200 sur ubuntu 24.04 ?", 2200), ("change ssh port from 2222 to 2022, how?", 2022)])
def test_the_new_port_is_the_one_asked(q, port):
    r = ask(q)
    assert r.data["target"] == port and f"Port {port}\n" in r.text


@pytest.mark.parametrize("q, first", [("redis est ouvert sur internet, pas derriere un vpn, c'est ok ?", "**Non**"), ("can i risk leaving redis open to the internet?", "**No**"), ("puis-je laisser vnc ouvert sur internet sans danger ?", "**Non**"),
                                      ("redis sur internet sans mot de passe, c'est grave ?", "**Oui**")])
def test_what_is_denied_is_not_taken_as_said(q, first):
    r = ask(q, lang="en" if q.startswith("can") else "fr")
    assert r.text.startswith(first), r.text[:120]


def test_two_services_two_places_and_the_latest_word_wins():
    t = ask("is it safe to leave redis behind a vpn and mysql open to the internet?", lang="en").text
    assert "**Redis** — **Yes**" in t and "**MySQL / MariaDB** — **No**" in t
    assert ask("redis derrière un vpn, c'est ok ?", "maintenant il est ouvert sur internet", "c'est ok ?").text.startswith("**Non**")
