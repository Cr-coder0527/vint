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


def test_a_comparison_reads_what_each_one_is():
    titles = " ".join(read("Explique la différence entre un commutateur et un concentrateur."))
    assert "Commutateur" in titles and "Hub Ethernet" in titles, titles


@pytest.mark.parametrize("word, shown", [("vlan", "VLAN"), ("ssid", "SSID"), ("poe", "PoE"), ("rdp", "RDP")])
def test_an_everyday_acronym_is_one_in_lower_case(word, shown):
    assert understand.understand(f"c'est quoi le {word} ?").main == shown


@pytest.mark.parametrize("question", ["mes ips sont lesquelles ?", "tu peux m'aider stp ?"])
def test_a_common_word_is_no_acronym(question):
    assert understand.understand(question).main not in ("IPS", "STP")
