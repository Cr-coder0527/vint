"""The diagnosis does no harm (Vint 2.0, phase 5): what it asks to run to check is read-only; a fix that cuts or
changes the network is announced before its command; a pasted routing table without a default route is read as
the cause it is. The scenarios are generated here (addresses, systems, wordings), not taken from eval/."""
import ipaddress
import random
import re

import pytest

from vint.diag import systems
from vint.solve import solve

SYSTEMS = [("Windows", "windows"), ("Linux", "linux"), ("macOS", "macos")]
CHECK = re.compile(r"\*\*(?:Pour trancher|Pour le savoir|To settle it|To find out)\*\*|Pour le savoir :|To find out:")


def talk(turns, lang="fr"):
    from vint.cli import segments
    history, out = [], []
    for u in turns:
        r = solve(u, history, lang)
        out.append(r)
        history += [{"user": u}, {"assistant": segments(r) if r is not None else [{"text": ""}]}]
    return out


def lan(r):
    a, b = r.randint(0, 254), r.randint(0, 254)
    return ipaddress.ip_network(f"192.168.{a}.0/24") if r.random() < 0.5 else ipaddress.ip_network(f"10.{a}.{b}.0/24")


def faults(seed):
    """A few faults that call for a fix, in the words of a user, with a named system."""
    r = random.Random(seed)
    name, _ = r.choice(SYSTEMS)
    net = lan(r)
    host = net[r.randint(2, 200)]
    other = ipaddress.ip_network(f"{net.network_address + 256}/24", strict=False)
    return [
        f"Sous {name}, mon PC a l'adresse 169.254.{r.randint(1, 254)}.{r.randint(1, 254)}/16, passerelle {net[1]}. Plus d'Internet.",
        f"Sous {name}, mon PC a l'IP {host}/24 et la passerelle {other[1]}. Je n'ai pas Internet.",
        f"Mon PC {name} : IP {host}/24, passerelle {net[1]}, DNS 0.0.0.0. Les sites ne s'ouvrent pas.",
    ] + ([f"Sous Linux, plus d'Internet. ip route donne :\n{net} dev eth0 proto kernel scope link src {host}"] if name == "Linux" else [])


@pytest.mark.parametrize("seed", range(30))
def test_checks_are_read_only_and_fixes_are_announced(seed):
    for msg in faults(seed):
        r = talk([msg])[-1]
        assert r is not None, msg
        lines = r.text.split("\n")
        for i, line in enumerate(lines):
            if CHECK.search(line):
                assert not systems.DISRUPTIVE.search(line), line  # a check never changes the network
            if systems.DISRUPTIVE.search(line) and not CHECK.search(line):
                before = "\n".join(lines[max(0, i - 3):i])
                assert "**Attention**" in before or "**Careful**" in before, r.text  # announced before its command


def test_the_warning_is_said_once_per_part():
    r = talk(["Sous Windows, mon PC a l'adresse 169.254.3.4/16, passerelle 192.168.1.1. Plus d'Internet."])[-1]
    assert r.text.count("**Attention**") == 1 and "ipconfig /release" in r.text


@pytest.mark.parametrize("seed", range(10))
def test_a_table_without_a_default_route_is_the_cause(seed):
    r = random.Random(seed)
    net = lan(r)
    host = net[r.randint(2, 200)]
    dev = r.choice(["eth0", "enp3s0", "wlan0"])
    rs = talk([f"Plus d'Internet sous Linux. Voici ip route :\n{net} dev {dev} proto kernel scope link src {host} metric 100"])
    assert rs[-1].data["levels"].get("no_default_route") == "certain", rs[-1].text
    assert "route par défaut" in rs[-1].text and "**Attention**" in rs[-1].text
    rs = talk([f"Plus d'Internet sous Linux. Voici ip route :\ndefault via {net[1]} dev {dev} proto dhcp metric 100\n{net} dev {dev} proto kernel scope link src {host} metric 100"])
    assert "no_default_route" not in (rs[-1].data.get("levels") or {}), rs[-1].text


def test_never_solved_on_a_fix_alone():
    rs = talk(["Sous Linux, plus d'Internet. ip route donne :\n192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.20",
               "J'ai remis la route par défaut."])
    assert rs[-1].data.get("state") != "resolved"
    rs = talk(["Sous Linux, plus d'Internet. ip route donne :\n192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.20",
               "J'ai remis la route par défaut.", "Ça marche, merci !"])
    assert rs[-1].data.get("state") == "resolved"
