"""The commands of an answer against the conditions the user set (vint/neural/conditions.py)."""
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
