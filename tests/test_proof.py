""""Verified" asks for a proof of each sentence (vint/claims.py proven); small talk is neither proved nor doubted."""
import pytest

from vint import certainty, claims, reasoning
from vint.neural import writer
from vint.tools import Tools
from vint.understand import understand

FR = Tools("fr")
PAGE = ("DHCP", "DHCP", "DHCP attribue automatiquement une adresse IP à chaque appareil du réseau. Le serveur prête cette adresse pour une durée limitée, appelée bail. "
        "Les échanges utilisent les ports UDP 67 et 68. Le relais transmet les demandes d'un autre réseau vers le serveur. UDP ne garantit pas la livraison des paquets.")


def check(text, passages=(PAGE,), q="Comment fonctionne DHCP ?"):
    return claims.check_answer(text, understand(q, tools=FR), list(passages), FR.rfcs, set(), q)


def test_every_sentence_backed_in_one_place_is_proven_and_quotes_it():
    ch = check("DHCP attribue automatiquement une adresse IP à chaque appareil du réseau. Le serveur prête cette adresse pour une durée limitée, appelée bail.")
    assert ch.proven and all(c.proof and c.source for c in ch.claims)
    assert "bail" in ch.claims[1].proof
    assert ch.as_dict()["claims"][0]["proof"]


@pytest.mark.parametrize("last", ["Il chiffre aussi tout le trafic des appareils avec une clé partagée.", "Le relais supprime les adresses déjà prêtées au bout de trois jours."])
def test_one_sentence_without_a_source_is_enough_to_lose_it(last):
    text = "DHCP attribue automatiquement une adresse IP à chaque appareil du réseau. Le serveur prête cette adresse pour une durée limitée, appelée bail. "
    assert not check(text + last).proven


def test_words_scattered_over_a_page_are_no_proof():
    page = ("Page", "Page", "Le bail est un mot du droit. " + "Une phrase sans rapport occupe la place. " * 6 + "Une adresse mène à un appareil. " + "Une autre phrase sans rapport. " * 6 + "Le serveur dort.")
    ch = check("Le serveur prête une adresse à un appareil avec un bail.", [page])
    assert not ch.proven


def test_the_opposite_of_the_source_is_never_proven():
    ch = check("UDP garantit la livraison des paquets.", q="UDP garantit-il la livraison ?")
    assert not ch.proven


def test_no_claim_no_proof():
    assert not check("").proven and not check("DHCP attribue une adresse IP à chaque appareil.", []).proven


@pytest.mark.parametrize("q, chat", [("salut ça va ?", True), ("merci beaucoup !", True), ("t'es qui ?", True), ("what can you do?", True), ("salut, le port 22 est ouvert ?", False), ("merci, et redis ?", False),
                                     ("bonjour comment sécuriser ssh", False), ("comment fonctionne TCP ?", False), ("super, maintenant calcule un /26", False)])
def test_small_talk_is_told_apart(q, chat):
    assert reasoning.is_chat(q) is chat


def test_small_talk_has_no_certainty_and_the_new_states_have_theirs():
    assert certainty.of_status("chat", "fr") is None
    for status, level in (("judged", "very_likely"), ("guided", "very_likely"), ("unseen", "insufficient")):
        for lang in ("fr", "en"):
            c = certainty.of_status(status, lang)
            assert c["level"] == level and c["why"]


@pytest.mark.parametrize("said, kept", [("C'est généralementlement ouvert.", "C'est généralement ouvert."), ("un mécanmécanisme", "un mécanisme"), ("FFFFFFFFFFFF", "FFFFFFFFFFFF"), ("sont généralement généralement ouverts", "sont généralement ouverts"),
                                        ("l'établissement et le traitement", "l'établissement et le traitement")])
def test_the_stammer_of_a_quantized_model_is_removed(said, kept):
    assert writer.tidy(said) == kept
