"""The commands of an answer against the conditions the user set (vint/neural/conditions.py)."""
import types

import pytest

from vint.neural.conditions import broken
from vint.neural.writer import without_documents

DOCKER = "mon conteneur docker sert une page sur 8080, je veux la publier sur le 3000 du pc uniquement en local"


@pytest.mark.parametrize("answer, holds", [
    ("Lance `docker run -p 3000:8080 image`.", False), ("Lance `docker run -p 127.0.0.1:3000:8080 image`.", True), ("`docker run --network=host image`", False),
    ("`-p 127.0.0.1:3000:8080`, et non `-p 3000:8080` qui ouvre à tous.", True), ("`docker run -p 127.0.0.1:8080:3000 image`", False), ("Demande à ton administrateur.", True),
])
def test_only_on_this_machine_is_read_in_the_command(answer, holds):
    assert bool(broken(DOCKER, [], answer)) is not holds


def test_a_condition_said_earlier_still_holds():
    before = [{"user": "un serveur de fichiers avec python 3, port 8765"}, {"assistant": "ok"}, {"user": "les autres ne doivent pas pouvoir s'y connecter"}, {"assistant": "ok"}]
    assert "--bind 127.0.0.1" in broken("la ligne complète ?", before, "`python3 -m http.server 8765`")[0]
    assert not broken("la ligne complète ?", before, "`python3 -m http.server 8765 --bind 127.0.0.1`")
    assert not broken("la ligne complète ?", before[:2], "`python3 -m http.server 8765`")  # nobody asked for it


def test_nothing_is_said_of_an_opening_that_was_asked_for():
    assert not broken("publie mon conteneur docker (port 80) sur le port 8080 pour tout le réseau", [], "`docker run -p 8080:80 nginx`")
    assert not broken("only allow my laptop to reach the printer", [], "ping 192.0.2.1")


@pytest.mark.parametrize("text, kept", [
    ("Regarde ta box. Le document que j'ai trouvé ne concerne que SIP, rien à voir. Fin.", "Regarde ta box. Fin."), ("The provided documents do not say it. Run `ip a`.", "Run `ip a`."),
    ("Les documents fournis donnent 1500 octets [1].", None), ("Le document que tu ouvres est protégé.", None), ("Les documents fournis n'en parlent pas.", None),
])
def test_what_vint_read_is_not_told(text, kept):
    assert " ".join(without_documents(text).split()) == (kept or text)


HOST = "My container listens on port 80. Publish it on port 8080 on the host only on this machine."


@pytest.mark.parametrize("answer, said", [
    ("docker run -p 0.0.0.0:8080:80 nginx", 1), ("docker run -p '[::]:80:8080' nginx", 2), ("docker run -p 127.0.0.1:8080:80 -p 8081:80 nginx", 1), ("docker run -p [::1]:8080:80 nginx", 0), ("docker run -p 127.0.0.1:8080:80/tcp -p 0.0.0.0:8080:80/udp nginx", 1),
    ('services:\n  web:\n    ports:\n      - "8080:80"\n', 1), ('services:\n  web:\n    ports:\n      - "127.0.0.1:8080:80"\n', 0)])
def test_each_published_port_is_read_by_itself(answer, said):
    out = broken(HOST, [], answer, "en")
    assert len(out) == said and all("127.0.0.1:80:8080" not in x for x in out)


@pytest.mark.parametrize("q, local", [
    ("Serve files so anyone can connect", False), ("les autres ne peuvent pas se connecter à mon serveur web", False), ("it works for me but nobody else can connect", False), ("je veux que les autres puissent se connecter", False), ("Serve files so no one has trouble connecting.", False),
    ("publish it so nobody else can reach it", True), ("serve this folder, only locally", True), ("serve this folder locally only", True), ("je ne veux pas que les autres y accèdent", True), ("others should not be able to access it", True), ("sans que personne d'autre puisse y accéder", True)])
def test_a_complaint_is_not_a_condition(q, local):
    assert bool(broken(q, [], "`python3 -m http.server 8000`")) is local


@pytest.mark.parametrize("text, kept", [
    ("Do not run this unless you have console access, as the provided documents warn.\n`sudo ufw deny 22/tcp`", "Do not run this unless you have console access. `sudo ufw deny 22/tcp`"),
    ("Run `ufw deny 22/tcp` as the provided documents suggest but only if you have console access.", "Run `ufw deny 22/tcp` but only if you have console access."),
    ("Ferme le port 23, comme les documents fournis le conseillent.", "Ferme le port 23."),
    ("D'après les documents fournis, le port 5060 est celui de SIP.", "Le port 5060 est celui de SIP."), ("The provided documents warn that you should never expose Redis.", None),
    ("Je n'ai rien trouvé dans les documents fournis. Essaie `ss -ltnp`.", "Essaie `ss -ltnp`.")])
def test_what_a_remark_on_the_documents_holds_for_the_user_stays(text, kept):
    assert " ".join(without_documents(text).split()) == (kept or text)


def test_the_model_knows_the_condition_before_it_writes():
    from vint.neural.conditions import told
    said = told(DOCKER, [], "fr")
    assert "127.0.0.1:A:B" in said[0] and told(HOST, [], "en")[1].endswith("`8080:80`.")
    assert not told("publie mon conteneur docker sur le port 8080 pour tout le réseau", []) and not told("à quoi sert un NAS ?", [])
    assert not told("je veux que seul mon pc puisse joindre l'imprimante", [])


def test_a_command_that_misses_the_condition_is_announced_first():
    from vint import reasoning, verify
    from vint.neural import decide
    from vint.tools import Tools
    text = "Lance :\n```bash\ndocker run -p 3000:8080 image\n```\nPuis ouvre http://localhost:3000."
    segs = [{"text": text}]
    t = reasoning.Try(segs, "", 0.0, 1.0, verify.check(DOCKER, segs, Tools("fr"), "", False), 1.0, 10, 0, 0.7, {})
    t.broken = broken(DOCKER, [], text)
    r = decide.decide([t], [], DOCKER, types.SimpleNamespace(id="astral"), "medium", "fr", {}, 1.0, None, 0)
    shown = "\n".join(s["text"] for s in r.segs if "text" in s)
    assert shown.startswith("**Attention, la commande proposée") and "127.0.0.1:3000:8080" in shown.split("```")[0] and "localhost" not in shown.split("```")[-1].split("Puis")[0]
    assert r.status == "unconfirmed" and "introuvable : lien" not in shown



def test_a_safe_command_does_not_hide_another_one():
    q = "Serve both locally only"
    unsafe = "```bash\ndocker run -p 127.0.0.1:8080:80 nginx\npython3 -m http.server 9000\n```"
    assert any("http.server 9000" in x for x in broken(q, [], unsafe, "en"))
    assert not broken(q, [], "```bash\ndocker run -p 127.0.0.1:8080:80 app --host 0.0.0.0\n```", "en")  # inside the container, it has to
