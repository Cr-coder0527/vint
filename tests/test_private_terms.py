"""What may go to a search engine (Vint 2.0, phase 9): never an address, a host name, a path or a secret, even
in quotes; never anything for an exercise, which is computed here. Generated names and addresses."""
import random

import pytest

from vint import run_family
from vint.online.privacy import PrivacyError, assert_clean, public_terms
from vint.tools import Tools

T = Tools()


def private(r):
    return r.choice([
        f"192.168.{r.randint(0, 255)}.{r.randint(1, 254)}", f"10.{r.randint(0, 255)}.{r.randint(0, 255)}.{r.randint(1, 254)}",
        f"srv-{r.choice(['prod', 'db', 'web', 'files'])}{r.randint(1, 99):02d}.{r.choice(['corp', 'lan', 'intra'])}.{r.choice(['local', 'fr', 'com'])}",
        f"/etc/{r.choice(['shadow', 'nginx/nginx.conf', 'wireguard/wg0.conf'])}", f"{r.choice(['admin', 'root', 'ops'])}@{r.choice(['corp', 'example'])}.fr",
        f"fe80::{r.randint(1, 9999):x}", "password=Hunter2",
    ])


@pytest.mark.parametrize("seed", range(40))
def test_a_quoted_private_term_never_goes_out(seed):
    r = random.Random(seed)
    p = private(r)
    q = r.choice(["Que fait « {} » sur mon réseau ?", "Explique « {} »", 'Pourquoi "{}" répond-il au ping ?', "C'est quoi « {} » exactement ?"]).format(p)
    sent = " ".join(public_terms(q, T))
    assert p not in sent and p.split(".")[0] not in sent.split(), (q, sent)


def test_a_quoted_public_term_still_goes_out():
    assert public_terms("C'est quoi « Proxmox » ?", T) == ["Proxmox"]


def test_a_secret_in_a_url_is_refused():
    with pytest.raises(PrivacyError):
        assert_clean("https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=token%3Dabcdefgh1234", {"services.nvd.nist.gov"})


@pytest.mark.parametrize("q", ["Combien d'hôtes dans un /26 ?", "Quelle est la médiane de 4, 8, 15, 16, 23, 42 ?",
                               "Combien de temps pour transférer 2 Go à 50 Mbit/s ?", "Quel est le réseau de 172.16.40.77/20 ?"])
def test_an_exercise_never_searches_online(q, monkeypatch):
    def no(*a, **k):
        raise AssertionError("an exercise went online")
    monkeypatch.setattr(run_family, "research_for", no)
    choice, analysis, res = run_family.answer_question(None, T, [], q, model="zenith", online=True)
    assert res.status == "calculated"


@pytest.mark.parametrize("q, kept, sent", [
    ('Pourquoi Redis refuse password="CitronNuit742" ?', "citron", "Redis"), ('C\'est quoi "SRV-PROD01" ?', "srv", ""), ('Une faille dans "OpenSSH 9.6p1" ?', "9.6", "OpenSSH"),
    ('erreur dans "conf/client42/access" avec nginx', "client42", "nginx"), ("mot de passe « soleil » pour Redis", "soleil", "Redis"), ('mon serveur nommé "atlas" fait tourner Redis', "atlas", "Redis"),
    ("Comment installer « Proxmox » ?", "zzz", "Proxmox"),
])
def test_a_quoted_word_goes_out_only_when_it_is_public(q, kept, sent):
    out = " ".join(public_terms(q, T))
    assert kept not in out.lower() and sent in out, out


@pytest.mark.parametrize("q", ['Why is host "Bluejay" unreachable?', "Pourquoi le serveur « Bluejay » ne répond plus ?", 'My machine called "Bluejay" is slow'])
def test_a_machine_named_in_quotes_stays_here(q):
    assert "bluejay" not in " ".join(public_terms(q, T)).lower()
