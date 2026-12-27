"""The language of a question is the user's: the words of pasted data (nmap's "Nmap scan report for", "Host is up",
XML attributes, JSON keys, CSV headers) do not count."""
import pytest

from vint.chat_format import detect_lang, prose

NMAP = """Starting Nmap 7.94 ( https://nmap.org ) at 2026-12-24 10:00 CET
Nmap scan report for web-01 (10.0.0.5)
Host is up (0.0012s latency).
Not shown: 995 closed tcp ports (reset)
PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 9.6
80/tcp   open  http    nginx 1.24.0
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel
Nmap done: 1 IP address (1 host up) scanned in 0.52 seconds"""
XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV 10.0.0.5">
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"/></port></ports></host>
</nmaprun>"""
JSON = """[
  {"host": "web-01", "address": "10.0.0.5", "port": 22, "protocol": "tcp", "state": "open", "service": "ssh"},
  {"host": "web-01", "address": "10.0.0.5", "port": 80, "protocol": "tcp", "state": "open", "service": "http"}
]"""
CSV = "host,address,port,protocol,state,service\nweb-01,10.0.0.5,22,tcp,open,ssh\nweb-01,10.0.0.5,80,tcp,open,http"
GREP = "# Nmap 7.94 scan initiated as: nmap -oG - 10.0.0.5\nHost: 10.0.0.5 (web-01)\tPorts: 22/open/tcp//ssh///, 80/open/tcp//http///"
TABLE = "| Host | Port | State |\n|---|---|---|\n| web-01 | 22/tcp | open |"
DATA = [NMAP, XML, JSON, CSV, GREP, TABLE, f"```\n{NMAP}\n```"]


@pytest.mark.parametrize("data", DATA)
@pytest.mark.parametrize("q,lang", [("Combien de ports sont ouverts ?", "fr"), ("Quelles machines exposent SSH ?", "fr"),
                                    ("Que dois-je fermer en priorité ?", "fr"), ("Lesquelles ?", "fr"),
                                    ("How many ports are open?", "en"), ("Which hosts expose SSH?", "en")])
def test_the_data_does_not_choose_the_language(data, q, lang):
    other = "en" if lang == "fr" else "fr"
    assert detect_lang(f"{data}\n\n{q}", other) == lang
    assert detect_lang(f"{q}\n\n{data}", other) == lang


@pytest.mark.parametrize("data", DATA)
def test_data_alone_tells_nothing(data):
    assert detect_lang(data, "fr") == "fr" and detect_lang(data, "en") == "en"


def test_sentences_with_commas_are_kept():
    text = "Bonjour, voici mes deux scans, merci de les comparer"
    assert prose(text) == text and detect_lang(text, "en") == "fr"
