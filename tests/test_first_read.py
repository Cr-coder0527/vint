"""What the open model reads first: the opening of the subject's own article, in the user's language, whatever the word
the user has for it. Without it, a right answer is written from memory and nothing can back it."""
import pytest

from vint import compose, rag, understand
from vint.neural import writer
from vint.tools import Tools

pytestmark = pytest.mark.skipif(not rag.available(), reason="needs the local document index (python -m vint.rag build)")


def read(question, lang="fr"):
    u = understand.understand(question, tools=Tools(lang), lang=lang)
    return [d.label for _, d, _ in writer.passages(compose.gather(u, lang=lang), lang=lang)]


@pytest.mark.parametrize("question, lang, title", [
    ("À quoi sert un répartiteur de charge ?", "fr", "Répartition de charge"),
    ("c'est quoi un vlan ?", "fr", "Réseau local virtuel"),
    ("Qu'est-ce qu'une adresse MAC ?", "fr", "Adresse MAC"),
    ("What is a VLAN?", "en", "VLAN"),
])
def test_the_subjects_article_is_read_first(question, lang, title):
    titles = read(question, lang)
    assert titles and title in titles[0], titles


@pytest.mark.parametrize("term, article", [
    ("DNSSEC", "Domain Name System Security Extensions"), ("QoS", "Qualité de service"), ("SSO", "Authentification unique"), ("LACP", "IEEE 802.3ad"), ("2FA", "Multi-factor authentication"),
    ("VLAN", "Réseau local virtuel"), ("VNC", "Virtual Network Computing"), ("RIP", "Routing Information Protocol"), ("Wi-Fi 7", "IEEE 802.11be"), ("DMZ", "DMZ"), ("DDoS", "Déni de service distribué (DDoS)")])
def test_a_short_name_finds_what_it_stands_for(term, article):
    assert rag.articles_for(term, "fr")[:1] == [article]


@pytest.mark.parametrize("term, other", [("LAN", "List of WLAN channels"), ("NFC", "Signature Record Type Definition"), ("SSO", "Central Authentication Service")])
def test_an_article_that_only_uses_the_name_is_not_it(term, other):
    assert other not in rag.articles_for(term, "fr")


def test_a_comparison_reads_what_each_one_is():
    titles = " ".join(read("Explique la différence entre un commutateur et un concentrateur."))
    assert "Commutateur" in titles and "Hub Ethernet" in titles, titles


@pytest.mark.parametrize("word, shown", [("vlan", "VLAN"), ("ssid", "SSID"), ("poe", "PoE"), ("rdp", "RDP")])
def test_an_everyday_acronym_is_one_in_lower_case(word, shown):
    assert understand.understand(f"c'est quoi le {word} ?").main == shown


@pytest.mark.parametrize("question", ["mes ips sont lesquelles ?", "tu peux m'aider stp ?"])
def test_a_common_word_is_no_acronym(question):
    assert understand.understand(question).main not in ("IPS", "STP")


@pytest.mark.parametrize("question, main", [("c'est quoi le wifi 7 ?", "Wi-Fi 7"), ("What is WiFi6e?", "Wi-Fi 6E"), ("le wifi 7 dans une maison", "Wi-Fi 7"), ("Wi-Fi 6 ou câble ?", "Wi-Fi 6")])
def test_a_generation_of_wifi_is_a_name(question, main):
    assert understand.understand(question).main == main


@pytest.mark.parametrize("question", ["mon wifi 5 GHz est lent", "mon wifi 4 fois plus lent"])
def test_a_band_or_a_count_is_none(question):
    assert not (understand.understand(question).main or "").startswith("Wi-Fi 5") and "Wi-Fi 4" not in (understand.understand(question).main or "")


@pytest.mark.parametrize("name, words, article", [
    ("SMB", "server message block", "Server Message Block"),  # not the System Management Bus
    ("NAS", "network-attached storage", "Network-attached storage"),  # nor a network access server
    ("RSTP", "rapid spanning tree protocol", None), ("DSCP", "differentiated services code point", None), ("VLSM", "variable-length subnet masking", None)])
def test_an_acronym_means_what_most_articles_say(name, words, article):
    assert rag.spelled(name)[0].lower() == words
    assert rag.articles_for(name)[:1] == ([article] if article else [])
    if article is None:  # no article of its own: the passages that say what it stands for
        got = rag.spelled_passages(name)
        assert got and all(name in p.text and rag.SPELLED in p.why for p in got)


@pytest.mark.parametrize("name", ["DAC", "IOC", "RAT", "TOR"])
def test_an_acronym_with_two_meanings_is_given_none(name):
    assert rag.spelled(name) == ("", ())


@pytest.mark.parametrize("name, fr, en", [("VPN", "Réseau privé virtuel", "Virtual private network"), ("IPS", "Système de prévention d'intrusion", None),
                                          ("TXT", "TXT record", "TXT record"), ("DNS", "Domain Name System", "Domain Name System"), ("DSL", None, None)])
def test_the_article_of_an_acronym_in_the_language_asked(name, fr, en):
    assert (rag.articles_for(name, "fr") or [None])[0] == fr and (rag.articles_for(name, "en") or [None])[0] == en


@pytest.mark.parametrize("before, short, words", [
    ("introduced with Classless Inter-Domain Routing ", "CIDR", "Classless Inter-Domain Routing"), ("the Secure Sockets Layer ", "SSL", "Secure Sockets Layer"),
    ("using stateless address autoconfiguration ", "SLAAC", "stateless address autoconfiguration"), ("the older protocols of the Spanning Tree ", "VLAN", "")])
def test_what_an_acronym_stands_for_is_read_before_its_bracket(before, short, words):
    assert rag.long_form(short, before) == words


def test_a_list_of_acronyms_titles_no_article():
    assert "802.1aq" not in " ".join(read("c'est quoi RSTP ?")[:1])
