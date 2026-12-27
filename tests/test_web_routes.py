"""The page's read-only helpers: the scan reader behind the scan card, and the typical diagrams of Vint Atlas.
Both answer without the model (tests/page_server.py has none)."""
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))

SCAN = """Nmap scan report for a (192.0.2.1)
Not shown: 998 filtered tcp ports (no-response)
PORT   STATE  SERVICE
22/tcp open   ssh
80/tcp closed http
"""


@pytest.fixture(scope="module")
def url():
    server = subprocess.Popen([sys.executable, os.path.join(HERE, "page_server.py")], stdout=subprocess.PIPE, text=True)
    try:
        yield server.stdout.readline().strip()
    finally:
        server.terminate()
        server.wait()


def post(url, body):
    req = urllib.request.Request(url + "api/scan", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)


def test_examples_are_the_engine_list(url):
    from vint.atlas import EXAMPLES

    with urllib.request.urlopen(url + "api/atlas/examples", timeout=10) as r:
        got = json.load(r)["examples"]
    assert got == [n for n, _, _ in EXAMPLES]
    assert "ospf" in got


def test_scan_is_read_by_the_engine(url):
    r = post(url, json.dumps({"text": SCAN}).encode())
    assert [(e["host"], e["port"], e["proto"], e["state"], e["service"]) for e in r["entries"]] == [
        ("a (192.0.2.1)", 22, "tcp", "open", "ssh"), ("a (192.0.2.1)", 80, "tcp", "closed", "http")]
    assert r["hidden"] == [["a (192.0.2.1)", 998, "filtered"]]
    assert r["unread"] == []
    assert [(e["name"], e["ip"]) for e in r["entries"]] == [("a", "192.0.2.1")] * 2
    c = r["counts"]
    assert (c["machines"], c["entries"], c["open"], c["closed"], c["filtered"], c["hidden"], c["complete"]) == (1, 2, 1, 1, 0, 998, True)


def test_text_without_ports_gives_no_entry(url):
    assert post(url, json.dumps({"text": "Bonjour, ma box ne marche plus."}).encode())["entries"] == []


@pytest.mark.parametrize("body", [b"{oops", b'"just a string"', b'{"text": 5}'])
def test_bad_bodies_are_refused(url, body):
    with pytest.raises(urllib.error.HTTPError) as e:
        post(url, body)
    assert e.value.code == 400
