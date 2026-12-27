"""Questions that compare two plain things: "la différence entre un switch et un routeur"."""
import pytest

from vint import claims, compose, rag
from vint.tools import Tools
from vint.understand import understand

FR = Tools("fr", fmt=1)
needs_index = pytest.mark.skipif(not rag.available(), reason="needs the local document index (python -m vint.rag build)")


def test_the_two_things_compared_are_the_subject():
    u = understand("C'est quoi la différence entre un switch et un routeur ?", [], FR, "fr")
    assert (u.main, u.secondary) == ("switch", ["routeur"])
    assert [(s.kind, s.focus) for s in u.subquestions] == [("compare", ["switch", "routeur"])]
    u = understand("What is the difference between a hub and a switch?", [], Tools("en", fmt=1), "en")
    assert (u.main, u.secondary) == ("hub", ["switch"])


def test_a_known_comparison_keeps_its_names_and_fixes():
    u = understand("Quelle différence entre OSFP et IS-IS ?", tools=FR)
    assert u.main == "OSPF"
    u = understand("Quelle est la différence entre TCP et UDP ?", [], FR, "fr")
    assert (u.main, u.secondary) == ("TCP", ["UDP"])


@needs_index
def test_plain_words_find_their_article_in_both_languages():
    assert rag.articles_for("switch", "fr")[:1] == ["Commutateur réseau"]
    assert "Routeur" in rag.articles_for("routeur", "fr")
    assert rag.aliases("routeur", "fr") == []  # the ranking of the search keeps names only
    assert "commutateur" in rag.names_of("switch")


@needs_index
def test_each_side_is_defined_from_its_own_article():
    u = understand("Quelle différence entre un hub et un switch ?", [], FR, "fr")
    c = compose.compose(compose.gather(u, FR, None, "fr"), "fr")
    assert c is not None
    assert "Hub Ethernet" in c.text and "Commutateur réseau" in c.text


def test_a_claim_about_the_wrong_side_is_not_confirmed():
    title = "Commutateur réseau"
    text = ("Un commutateur ne s'intéresse pas à la même couche OSI que le routeur, ils utilisent respectivement les "
            "adresses MAC et les adresses IP pour diriger les données. Le commutateur relie les machines d'un même réseau.")
    claim = "Un routeur relie les machines d'un même réseau grâce aux adresses MAC."
    assert claims._swapped(claim, f"{title}. {text}", ["switch", "routeur"])


def test_a_lead_sentence_that_lost_its_name_is_mended_in_brackets():
    m = compose._mend
    assert m("(littéralement, « protocole »), abrégé TCP, est un protocole.", "Transmission Control Protocol"
             ).startswith("[Transmission Control Protocol] (littéralement")
    assert m("Le (UDP, en français protocole) est un protocole.", "User Datagram Protocol").startswith(
        "Le [User Datagram Protocol] (UDP")
    assert m("Un commutateur réseau, ou , est un équipement.", "Commutateur réseau") == \
        "Un commutateur réseau, ou […], est un équipement."
    assert m("Un VLAN (pour ) est un réseau.", "Réseau local virtuel") == "Un VLAN (pour […]) est un réseau."
    assert m("IPv6 est un protocole réseau.", "IPv6") == "IPv6 est un protocole réseau."


@needs_index
def test_a_term_is_defined_from_the_lead_of_its_article_in_the_question_language():
    got = compose._define_alone("NAT", set(), "fr", n=1)
    assert got and got[1].lang == "fr" and "NAT" in got[2][0]
    got = compose._define_alone("VLAN", set(), "fr", n=1)
    assert got and got[1].title == "Réseau local virtuel"


def test_a_name_of_plain_words_stays_whole():
    u = understand("Qui a inventé le World Wide Web ?", [], FR, "fr")
    assert u.main == "World Wide Web"
    assert [(s.kind, s.focus) for s in u.subquestions] == [("other", ["World Wide Web"])]
    u = understand("Comment fonctionne MP-BGP EVPN-VXLAN ?", [], FR, "fr")
    assert ("define", ["VXLAN"]) in [(s.kind, s.focus) for s in u.subquestions]


@needs_index
def test_a_pronoun_after_the_subject_is_about_it():
    u = understand("How does HTTPS protect my data?", [], Tools("en", fmt=1), "en")
    c = compose.compose(compose.gather(u, Tools("en", fmt=1), None, "en"), "en")
    assert c is not None and "confidentialité" in c.text and "(in French)" in c.text


@needs_index
def test_a_head_noun_and_an_acronym_name_one_article():
    u = understand("C'est quoi une adresse MAC ?", [], FR, "fr")
    assert u.main == "adresse MAC" and u.subquestions[0].focus == ["adresse MAC"]
    assert rag.title_of("adresse mac") == "Adresse MAC"


@needs_index
def test_a_name_inside_a_longer_name_stands_for_nothing():
    assert "Thttpd" not in rag.aliases("HTTP", "fr")  # "Thttpd (tiny HTTP server)"
    assert "SSHFS" not in rag.aliases("SSH", "fr")  # "SSHFS (SSH Filesystem)"
    assert rag.aliases("SSH", "fr")[:1] == ["Secure Shell"]
    assert rag.aliases("VLAN", "fr")[:1] == ["Réseau local virtuel"]  # "appelé VLAN (pour Virtual LAN)"


def test_a_comparison_quotes_the_articles_of_what_is_compared():
    u = understand("Quelle est la différence entre HTTP et HTTPS ?", [], FR, "fr")
    c = compose.compose(compose.gather(u, FR, None, "fr"), "fr")
    assert c is None or "HTTP/2" not in c.text


@needs_index
def test_names_written_in_mixed_case_and_marketing_names_find_their_article():
    assert rag.aliases("DDoS", "fr")[:1] == ["Déni de service distribué (DDoS)"]
    assert rag.aliases("Wi-Fi 6", "fr") == ["IEEE 802.11ax"]  # "également appelée Wi-Fi 6 par la Wi-Fi Alliance"


def test_a_name_inside_another_one_is_no_definition_of_it():
    assert not rag._definition("La mitigation de DDoS est la pratique consistant à supprimer", "DDoS")
    assert not rag._definition("Un réseau FTTH (de l, ce qui signifie « Fibre optique jusqu au domicile ») est un "
                               "type de réseau", "fibre optique")
    assert rag._definition("Multiprotocol Extensions for BGP (MBGP or MP-BGP), sometimes referred to as Multiprotocol "
                           "BGP, is an extension", "MP-BGP")


def test_one_known_name_compared_with_a_plain_word():
    u = understand("Quelle est la différence entre un VPN et un proxy ?", [], FR, "fr")
    assert u.main == "VPN" and "proxy" in u.secondary
    assert ("compare", ["VPN", "proxy"]) in [(s.kind, s.focus) for s in u.subquestions]


@needs_index
def test_plain_subjects_of_how_questions_and_default_gateways():
    u = understand("Comment fonctionne le chiffrement asymétrique ?", [], FR, "fr")
    assert u.main == "chiffrement asymétrique"
    u = understand("C'est quoi une passerelle par défaut ?", [], FR, "fr")
    assert u.main == "passerelle par défaut"
    assert rag.articles_for("passerelle par défaut", "fr")[:1] == ["Default gateway"]


@needs_index
def test_protocol_and_english_names_lead_to_their_article():
    assert "Spanning Tree Protocol" in rag.articles_for("spanning tree", "fr")
    assert "Redirection de port" in rag.articles_for("port forwarding", "fr")  # "(port forwarding ou … en anglais)"
    assert not rag._definition("This section describes the TTL processing for LSPs", "TTL")


def test_two_adjectives_of_one_noun_are_two_things():
    u = understand("Quelle est la différence entre une adresse IP publique et privée ?", [], FR, "fr")
    assert (u.main, u.secondary) == ("adresse IP publique", ["adresse IP privée"])
    u = understand("What is the difference between public and private IP?", [], Tools("en", fmt=1), "en")
    assert (u.main, u.secondary) == ("public IP", ["private IP"])


@needs_index
def test_a_question_that_asks_nothing_beyond_its_subject_gets_its_definition():
    en = Tools("en", fmt=1)
    u = understand("What does NAT do?", [], en, "en")
    c = compose.compose(compose.gather(u, en, None, "en"), "en")
    assert c is not None and "Network address translation" in c.text


def test_a_high_ping_is_a_slowness_complaint():
    import re
    from vint.diag import topics
    from vint.family import fold
    slow = re.compile(topics.SUBJECTS["slow"])
    assert slow.search(fold("Pourquoi mon ping est élevé ?")) and slow.search(fold("high ping in games"))
    assert not slow.search(fold("le ping de 8.8.8.8 est de 12 ms")) and not slow.search(fold("un flag est mis"))


def test_a_rule_turned_around_is_no_proof():
    from vint.claims import _crossed
    source = "Le pare-feu bloque les connexions entrantes et autorise les connexions sortantes."
    assert _crossed("Le pare-feu autorise les connexions entrantes et bloque les connexions sortantes.", source)
    assert _crossed("The server sends the request and the client receives it.", "The client sends the request, which the server receives.")
    for right in ("Le pare-feu bloque les connexions entrantes.", "Les connexions entrantes sont refusées, les sortantes acceptées.", "Le pare-feu protège les connexions entrantes."):
        assert not _crossed(right, source), right
