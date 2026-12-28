"""The local page answers its own page and the programs of this machine, never another site open in the same browser."""
import http.client
import json
import threading

import pytest

from vint import web


@pytest.fixture()
def port(tmp_path, monkeypatch):
    monkeypatch.setenv("VINT_MEMORY", str(tmp_path / "memory.json"))
    worker = type("W", (), {"ready": threading.Event(), "info": {"name": "Vint"}})()
    worker.ready.set()
    server = web.Server(("127.0.0.1", 0), web.make_handler(worker))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def ask(port, method, path, body=None, **headers):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.putrequest(method, path, skip_host=True)
    data = json.dumps(body).encode() if body is not None else b""
    for k, v in {"Host": f"127.0.0.1:{port}", **{k.replace("_", "-"): v for k, v in headers.items()}, "Content-Length": str(len(data))}.items():
        c.putheader(k, v.replace("PORT", str(port)))
    c.endheaders(data)
    r = c.getresponse()
    return r.status, dict(r.getheaders())


SCAN = {"text": "22/tcp open ssh"}


@pytest.mark.parametrize("headers", [
    {"Origin": "https://evil.example"}, {"Origin": "null"}, {"Origin": "http://127.0.0.1:1"}, {"Origin": "http://localhost:PORT"},
    {"Sec_Fetch_Site": "cross-site"}, {"Sec_Fetch_Site": "same-site"}, {"Host": "evil.example:PORT", "Origin": "http://evil.example:PORT"}])
@pytest.mark.parametrize("path,body", [("/api/scan", SCAN), ("/api/memory", {"op": "clear"}), ("/api/chat", {"question": "scan 192.0.2.1"}), ("/api/topology", {"example": "x"})])
def test_another_site_changes_nothing(port, path, body, headers):
    assert ask(port, "POST", path, body, Content_Type="text/plain", **headers)[0] == 403


@pytest.mark.parametrize("path", ["/", "/api/memory", "/api/info", "/character.js"])
def test_a_name_pointed_at_this_machine_reads_nothing(port, path):
    assert ask(port, "GET", path, Host="evil.example:PORT")[0] == 403


@pytest.mark.parametrize("headers", [
    {}, {"Origin": "http://127.0.0.1:PORT"}, {"Host": "localhost:PORT", "Origin": "http://localhost:PORT"}, {"Host": "[::1]:PORT"},
    {"Host": "192.168.1.5:PORT", "Origin": "http://192.168.1.5:PORT"}, {"Sec_Fetch_Site": "same-origin", "Origin": "http://127.0.0.1:PORT"}])
def test_the_page_and_local_programs_are_answered(port, headers):
    assert ask(port, "POST", "/api/scan", SCAN, **headers)[0] == 200


def test_the_page_cannot_be_framed(port):
    code, headers = ask(port, "GET", "/")
    assert code == 200 and headers["X-Frame-Options"] == "DENY" and headers["X-Content-Type-Options"] == "nosniff"


@pytest.mark.parametrize("headers, code", [({"Sec_Fetch_Site": "cross-site"}, 403), ({"Sec_Fetch_Site": "same-site"}, 403), ({"Origin": "https://example.com"}, 403), ({"Sec_Fetch_Site": "same-origin"}, 200), ({}, 200)])
def test_what_vint_keeps_is_not_served_to_another_site(port, headers, code):
    assert ask(port, "GET", "/api/memory", **headers)[0] == code
    assert ask(port, "GET", "/", Sec_Fetch_Site="cross-site")[0] == 200  # a link to the page opens it
