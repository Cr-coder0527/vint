"""Short names to their articles, answers that say what was asked, RFCs cited for what they are about."""
import pytest

from vint import rag
from vint.verify import rfc_fits

pytestmark = pytest.mark.skipif(not rag.available(), reason="no local document index")


@pytest.mark.parametrize("name,doc", [("DNS", "Domain Name System"), ("DHCP", "Dynamic Host Configuration Protocol"),
                                      ("NAT", "Network address translation"), ("BGP", "Border Gateway Protocol"),
                                      ("HTTPS", "Hypertext Transfer Protocol Secure"), ("ARP", "Address Resolution Protocol")])
def test_short_name_finds_its_article(name, doc):
    assert rag.aliases(name, "fr")[0] == doc


def test_lowercase_words_and_names_in_passing_are_no_aliases():
    assert rag.aliases("routeur", "fr") == []
    assert "NordVPN" not in rag.aliases("VPN", "fr")


def test_article_comes_first_for_what_is():
    found = rag.search(["DNS"], subject="DNS", lang="fr", define=True, k=4)
    assert found and found[0].doc == "Domain Name System"


@pytest.mark.parametrize("n,text,fits", [("4213", "Un VPN (RFC 4213) est un service public.", False),
                                         ("99999", "le DNS (RFC 99999)", False),
                                         ("768", "UDP (RFC 768) envoie des datagrammes", True),
                                         ("791", "IPv4 (RFC 791) utilise des adresses de 32 bits", True),
                                         ("826", "ARP (RFC 826)", True),
                                         ("1918", "les adresses privées (RFC 1918)", None)])
def test_cited_rfc_is_about_the_name_next_to_it(n, text, fits):
    from vint.tools import Tools
    assert rfc_fits(n, text, Tools("fr", fmt=1).rfcs) is fits


def test_factual_question_outside_the_documents_quotes_nothing():
    from vint import compose, understand
    from vint.tools import Tools
    q = "Quelle est la capitale de l'Australie ?"
    t = Tools("fr", fmt=1)
    c = compose.compose(compose.gather(understand.understand(q, [], t, "fr"), t, None, "fr"), "fr")
    assert c is None or "capitale" in c.text.split("Sources")[0].lower().split("—", 1)[-1]
