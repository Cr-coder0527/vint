"""Vint's memory (vint/memory.py) and the secrets it never keeps (vint/redact.py, vint/data/secrets.json).

Nothing is kept on its own; what is kept can be read, changed and deleted; a password, a key or a token is
masked before anything is written, in the memory, in the traces and in what goes online."""
import json
import os
import random
import zlib
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from vint import memory, redact, trace
from vint.online import privacy


@pytest.fixture(autouse=True)
def own_file(tmp_path, monkeypatch):
    monkeypatch.setenv("VINT_MEMORY", str(tmp_path / "memory.json"))
    monkeypatch.setenv("VINT_TRACES", str(tmp_path / "traces.jsonl"))
    yield tmp_path


SECRETS = [  # (text, what must not stay)
    ("enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0", "hx5rVt7rPNoS4wqbXKX7m0"),
    ("username admin privilege 15 secret 0 Sup3rS3cret", "Sup3rS3cret"),
    ("snmp-server community n0tpublic RO", "n0tpublic"),
    ("line vty 0 4\n password cisco123\n login", "cisco123"),
    ('set system root-authentication encrypted-password "$6$xyz$abcdefgh"', "$6$xyz$abcdefgh"),
    ("password=Hunter2!", "Hunter2!"),
    ("le mot de passe est toto123", "toto123"),
    ("le mot de passe du routeur est admin123", "admin123"),
    ("le mot de passe de la box : 8k2!hQ", "8k2!hQ"),
    ("the root password is letmein42", "letmein42"),
    ("api_key: 'abcd1234efgh5678ijkl'", "abcd1234efgh5678ijkl"),
    ("https://admin:S3cr3t@192.0.2.5/api", "S3cr3t"),
    ("Authorization: Bearer abcdefghijklmnop.qrs", "abcdefghijklmnop.qrs"),
    ("AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
    ("ghp_1234567890abcdefghijklmnopqrstuvwxyz12", "ghp_1234567890abcdefghijklmnopqrstuvwxyz12"),
    ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcdefghijk", "eyJhbGciOiJIUzI1NiJ9"),
    ("root:$6$saltsalt$abcdefghijklmnop:19000:0:99999:7:::", "$6$saltsalt$abcdefghijklmnop"),
    ("PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="),
    ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU\n-----END OPENSSH PRIVATE KEY-----", "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo", "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo"),  # cut short
    ("Set-Cookie: sessionid=abc123xyz789; Path=/", "abc123xyz789"),
]
PLAIN = ["Quel port utilise SSH ?", "J'ai oublié mon mot de passe, que faire ?", "Nmap scan report for web1 (192.0.2.10)\n22/tcp open ssh",
         "IP 192.168.1.20/24, passerelle 192.168.1.1, DNS 192.168.1.1", "La passerelle du bureau est 192.168.1.254"]


@pytest.mark.parametrize("text,secret", SECRETS)
def test_each_kind_of_secret_is_masked(text, secret):
    r = random.Random(zlib.crc32(text.encode()))  # the same draw at every run
    around = r.choice(["Voici ma config : {} merci", "{}", "Bonjour,\n{}\nPourquoi ça ne marche pas ?"]).format(text)
    out, found = redact.redact(around)
    assert secret not in out and found and redact.mask("fr") in out
    assert redact.has_secret(around)


@pytest.mark.parametrize("text", PLAIN)
def test_an_ordinary_question_is_left_as_it_is(text):
    assert redact.redact(text) == (text, [])


def test_adding_reading_changing_deleting():
    a, _ = memory.add("La passerelle du bureau est 192.168.1.254", "bureau")
    b, _ = memory.add("Le NAS est 192.168.1.10", "bureau")
    c, _ = memory.add("La box est 192.168.0.1", "maison")
    assert {x["id"] for x in memory.items()} == {a["id"], b["id"], c["id"]}
    assert memory.spaces() == {"bureau": 2, "maison": 1}
    memory.edit(b["id"], "Le NAS est 192.168.1.11")
    assert [x["text"] for x in memory.items("bureau")] == ["La passerelle du bureau est 192.168.1.254", "Le NAS est 192.168.1.11"]
    assert memory.delete(item_id=a["id"]) == 1
    assert memory.delete(space="Bureau") == 1  # the space's name, case and accents aside
    assert memory.delete(everything=True) == 1 and memory.items() == []
    assert oct(os.stat(memory.path()).st_mode & 0o777) == "0o600"  # this user only


def test_a_secret_is_masked_before_it_is_kept():
    item, found = memory.add("Le Wi-Fi du bureau : wpa_passphrase=Tr0ub4dor&3", "bureau")
    assert "Tr0ub4dor" not in open(memory.path()).read() and found
    item, found = memory.edit(item["id"], "mot de passe : azerty123")
    assert "azerty123" not in open(memory.path()).read()
    item, found = memory.add("password=hunter2")
    assert found and "hunter2" not in open(memory.path()).read()


def test_nothing_is_kept_without_being_asked():
    for text in PLAIN:
        assert memory.command(text) is None
    assert memory.items() == []


def test_what_the_user_says_to_it():
    out = memory.command("Retiens que la passerelle du bureau est 192.168.1.254 (espace bureau)")
    assert "Retenu" in out[0] and memory.items("bureau")[0]["text"] == "la passerelle du bureau est 192.168.1.254"
    out = memory.command("Remember that the office NAS is 10.0.0.5", "en")
    assert "Kept" in out[0]
    out = memory.command("Retiens que le mot de passe du routeur est admin123")
    assert "masqué" in " ".join(out) and "admin123" not in json.dumps(memory.items())
    assert "Ce que je retiens" in memory.command("Qu'as-tu en mémoire ?")[0]
    assert "Effacé" in memory.command("Oublie tout")[0] and memory.items() == []


def test_off_means_off(monkeypatch):
    monkeypatch.setenv("VINT_MEMORY", "off")
    assert "désactivée" in memory.command("Retiens que le NAS est 10.0.0.5")[0]
    with pytest.raises(ValueError):
        memory.add("le NAS est 10.0.0.5")


def test_used_only_as_what_the_user_said_before():
    memory.add("La passerelle du bureau est 192.168.1.254", "bureau")
    t = memory.as_turn("bureau")
    assert t["user"].startswith("Données mémorisées") and "192.168.1.254" in t["user"] and len(t["memory"]) == 1
    assert memory.as_turn("maison") is None


def test_traces_never_hold_a_secret(own_file):
    class R:  # the least of a Result that trace.record reads
        pass
    rec = {"question": "Ma config : enable secret 0 Pl41nT3xt et password=Hunter2!", "tries": [{"text": "token: abcdefgh12345678"}]}
    trace.write(redact.redact_all(rec))
    text = open(trace.path()).read()
    assert "Pl41nT3xt" not in text and "Hunter2" not in text and "abcdefgh12345678" not in text


def test_a_secret_never_goes_online():
    with pytest.raises(privacy.PrivacyError):
        privacy.assert_clean("https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=password%3DHunter2", {"services.nvd.nist.gov"})


def test_the_page_masks_like_the_server():
    page = redact.for_page()
    assert len(page["patterns"]) == len(redact.PATTERNS) and all(p["flags"].startswith("g") for p in page["patterns"])


def test_the_memory_page_api():
    from vint import web
    srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(None))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    def post(body):
        req = urllib.request.Request(base + "/api/memory", json.dumps(body).encode(), {"Content-Type": "application/json"})
        return json.loads(urllib.request.urlopen(req).read())
    try:
        r = post({"op": "add", "text": "Le NAS est 10.0.0.5, password=Hunter2!", "space": "lab"})
        assert r["masked"] and "Hunter2" not in json.dumps(r)
        got = json.loads(urllib.request.urlopen(base + "/api/memory").read())
        assert got["enabled"] and got["items"][0]["space"] == "lab"
        post({"op": "delete", "id": got["items"][0]["id"]})
        assert json.loads(urllib.request.urlopen(base + "/api/memory").read())["items"] == []
        page = urllib.request.urlopen(base + "/").read().decode()
        assert "/*VINT_SECRETS*/null" not in page and '"private_key"' in page  # the page gets the server's list
    finally:
        srv.shutdown()
