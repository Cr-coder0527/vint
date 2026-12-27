"""Context contamination: what a document or an earlier answer says never becomes the user's network.

The case these tests come from: an answer made of document extracts quoted a page on a blade-server
enclosure ("the Mellanox SwitchX M4001F and M4001Q ... connectivity"); pasted back into the next
message, the two switches were read as a link of the user's network, a path between them was asked
for, and the reply came in English because the extracts were. The tests below go over several
exchanges and several subjects: rates, routing, a simulation, an address plan, a troubleshooting,
the language of each engine, the tool gate, and the drawing (Atlas)."""
import random

from vint import cli, family, provenance
from vint.provenance import DOC, PREV, USER
from vint.solve import solve
from vint.solve.base import ORIGINS
from vint.understand import understand

BLADE = ("« The total switching capacity is 960 Gbit/s Other options are the Mellanox SwitchX M4001F and M4001Q and the "
         "Mellanox M2401G 20Gb Infiniband switch for the M1000e enclosure The M4001 switches offer either 40 GBit/s (M4001Q) "
         "or the 56 Gbit/s (M4001F) connectivity and has 16 external interfaces using QSFP ports and 16 internal connections "
         "to the Infiniband Mezzanine card on the blades. » (en anglais) [3]")
SATA = ("« SATA 3 Gbit/s and SATA 6 Gbit/s are compatible with each other. Most devices that are only SATA 3 Gbit/s can "
        "connect with devices that are SATA 6 Gbit/s, and vice versa. » (en anglais) [2]")
RATES = ("Une liaison possède une capacité de 40 Gbit/s.\n\nCinq clients consomment respectivement 8,5 Gbit/s, 4,5 Gbit/s, "
         "2,75 Gbit/s, 0,75 Gbit/s et 6 Gbit/s.\n\nQuel est le débit total consommé par les cinq clients ?")
COMPOSED = ("**Une liaison possède une capacité de 40 Gbit/s** — " + SATA + "\n\n"
            "**Quel est le débit total consommé par les cinq clients** — " + BLADE + "\n\n"
            "Réponse composée d'extraits de mes documents, cités tels quels : je n'ai pas réussi à rédiger moi-même une "
            "réponse qui passe mes vérifications.\n\nSources :\n[2] Wikipedia (en) — SATA — https://en.wikipedia.org/wiki/SATA\n"
            "[3] Wikipedia (en) — Dell M1000e — https://en.wikipedia.org/wiki/Dell_M1000e")
FOREIGN_NAMES = ("M4001F", "M4001Q", "M2401G", "M1000e", "SATA", "QSFP", "ABR1", "ABR2", "CORE7")


def converse(turns, lang=None, answers=None):
    """Each turn through the engine, with the answers kept as the page keeps them; `answers` replaces
    the engine's answer of a turn by a given text (what the model would have written)."""
    history, out = [], []
    for i, q in enumerate(turns):
        r = solve(q, history, lang)
        out.append(r)
        segs = cli.segments(r) if r is not None else [{"text": ""}]
        if answers and answers.get(i) is not None:
            segs = [{"text": answers[i]}]
        history += [{"user": q}, {"assistant": segs}]
    return out, history


def names_in(r):
    if r is None:
        return set()
    text = r.text + " " + str(r.data) + " " + (str(r.topology.to_dict()) if r.topology is not None else "")
    return {n for n in FOREIGN_NAMES if n in text}


# ------------------------------------------------------------------ the split itself
def test_a_pasted_answer_of_extracts_keeps_only_the_users_words():
    s = provenance.split(COMPOSED)
    kinds = [k for k, _ in s.foreign]
    assert kinds.count(DOC) >= 4 and kinds.count(PREV) == 1  # two quotations, the sources' title and lines; Vint's note
    assert s.declared == "Une liaison possède une capacité de 40 Gbit/s\n\nQuel est le débit total consommé par les cinq clients"
    for n in FOREIGN_NAMES:
        assert n not in s.declared


def test_a_message_with_nothing_pasted_is_left_exactly_as_it_is():
    rng = random.Random(7)
    words = "R1 R2 relié coût chemin le la de à vers et ; , . ? 10 20 « » \" [1] (note) — Sources : http://x".split()
    for _ in range(300):
        text = " ".join(rng.choice(words) for _ in range(rng.randint(1, 30)))
        s = provenance.split(text)
        if not s.changed:
            assert s.declared == text
    for text in ("Le routeur affiche « %LINK-3-UPDOWN: Interface Gi0/1, changed state to down » depuis ce matin.",
                 "Mon collègue m'a dit \"le pare-feu bloque tout le trafic sortant\" : c'est possible ?",
                 "Sources : je n'en ai pas, c'est mon réseau. R1-R2 coût 10, quel chemin ?",
                 "[1] R1 est relié à R2\n[2] R2 est relié à R3"):
        s = provenance.split(text)
        assert not s.changed and s.declared == text, text  # a quotation without a citation mark is what they saw


def test_a_sentence_of_an_earlier_answer_is_vints_and_a_sentence_of_the_user_stays_theirs():
    answer = "Le trafic de R1 vers R3 prend R1 → R2 → R3, pour un coût total de 15. Je suppose un protocole qui additionne les coûts des liens."
    question = "R1-R2 coût 10, R2-R3 coût 5, R1-R3 coût 30. Quel est le plus court chemin de R1 à R3 ?"
    history = [{"user": question}, {"assistant": [{"text": answer}]}]
    s = provenance.split("Je suppose un protocole qui additionne les coûts des liens. Pourquoi ?", history)
    assert [k for k, _ in s.foreign] == [PREV] and s.declared == "Pourquoi ?"
    # the user asks again what Vint repeated: still theirs
    echoed = [{"user": question}, {"assistant": [{"text": f"**{question}** — rien trouvé."}]}]
    assert not provenance.split(question, echoed).changed


def test_vints_fixed_sentences_are_still_the_ones_the_code_writes():
    from vint import compose, reasoning
    from vint.online import Research
    for lang in ("fr", "en"):
        assert any(compose.TEXTS[lang]["note"].startswith(x) for x in provenance.FIXED)
        assert any(reasoning.VERIFIED_DATA[lang].startswith(x) for x in provenance.FIXED)
    for fr in (True, False):
        head = Research.__new__(Research)
        head.web = [type("W", (), {"how": "net", "title": "t", "url": "https://x", "snippet": "s", "kind": "web"})()]
        try:
            line = head._web_lines(fr)[0]
        except Exception:
            continue
        assert any(line.startswith(x) for x in provenance.FIXED), line
    r = solve("cb d hotes pr un /26")
    assert r is not None and any(r.text.startswith(x) for x in provenance.FIXED)  # "Lu comme : « … »"


# ------------------------------------------------------------------ the reported case, over several exchanges
def test_the_switches_of_an_extract_never_become_a_link_of_the_users_network():
    rs, history = converse([RATES, COMPOSED], answers={0: COMPOSED})
    second = rs[1]
    assert not names_in(second)
    assert second is None or second.topology is None
    assert provenance.language(COMPOSED, history[:2], "en") == "fr"
    u = understand(COMPOSED, history[:2])
    assert u.lang == "fr" and not any(n in str(u.main) for n in FOREIGN_NAMES)
    a = family.analyse(COMPOSED, history[:2])
    assert not a.rfcs and 960 not in a.ports and 16 not in a.ports


def test_the_same_extract_pasted_with_no_conversation_before():
    r = solve(COMPOSED, [])
    assert not names_in(r) and (r is None or r.topology is None)


def test_words_like_connectivity_or_connections_join_no_two_devices():
    for text in ("The M4001 switches offer either 40 Gbit/s (M4001Q) or 56 Gbit/s (M4001F) connectivity: the M4001F and M4001Q, which one?",
                 "Le M4001F et le M4001Q, quelle connectivité ? lequel passe le mieux le trafic ?",
                 "M4001F and M4001Q offer internal connections; which one is best?"):
        r = solve(text)
        assert r is None or r.topology is None or not r.topology.links, text


# ------------------------------------------------------------------ routing, then a document, then a simulation
def test_a_document_pasted_during_a_routing_conversation_adds_no_router():
    turns = ["R1-R2 coût 10, R2-R3 coût 5, R1-R3 coût 30. Quel est le plus court chemin de R1 à R3 ?",
             "Dans la doc j'ai lu : « In this design ABR1 and ABR2 connect area 0 to the backbone through CORE7 » (en anglais) [1]. "
             "Et si R2 tombe ?",
             "Et maintenant, quel est le chemin de R1 à R3 ?"]
    rs, _ = converse(turns)
    for r in rs:
        assert r is not None and r.reader == "network" and r.lang == "fr"
        assert set(r.topology.nodes) == {"R1", "R2", "R3"}, r.topology.nodes
        assert not names_in(r)
    assert rs[1].text.startswith("Mis de côté : 1 extrait de documents")
    assert rs[1].statements[0].origin == "DOCUMENT_EXTRACT"
    assert rs[1].provenance["set_aside"] == {"DOCUMENT_EXTRACT": 1, "PREVIOUS_ANSWER": 0}
    assert rs[1].provenance["SIMULATION"] or "imulation" in rs[1].text
    assert any("earlier answer" in x for x in rs[1].provenance["PREVIOUS_ANSWER"])


def test_an_extract_read_in_an_earlier_message_is_not_read_again_later():
    """With no drawing yet, the engine reads the earlier messages again: their extracts stay out."""
    turns = ["Voici ce que dit la documentation : « Switch CORE7 is connected to ABR1, ABR1 is connected to ABR2 » [1]",
             "R1 est relié à R2, R2 est relié à R3. Quel est le chemin de R1 à R3 ?"]
    rs, _ = converse(turns)
    assert rs[0] is None or rs[0].topology is None
    assert rs[1] is not None and set(rs[1].topology.nodes) == {"R1", "R2", "R3"}


# ------------------------------------------------------------------ other subjects in between
def test_a_change_of_subject_with_a_pasted_extract_keeps_each_engine_on_the_users_data():
    turns = ["R1-R2 coût 1, R2-R3 coût 1. Dessine le réseau.",
             "Autre chose : combien d'hôtes dans un /26 ? J'ai vu « a /26 between router ALPHA and router BRAVO gives 62 hosts » [4]",
             "Et dans un /27 ?"]
    rs, _ = converse(turns)
    assert rs[0].topology is not None and set(rs[0].topology.nodes) == {"R1", "R2", "R3"}
    assert rs[1] is not None and "62" in rs[1].text and rs[1].topology is None
    assert "ALPHA" not in rs[1].text and "BRAVO" not in rs[1].text
    assert rs[2] is not None and "30" in rs[2].text and rs[2].lang == "fr"


def test_a_troubleshooting_goes_on_whatever_is_pasted_in_the_middle():
    turns = ["Je n'ai plus Internet depuis ce matin sur mon PC.",
             "J'ai trouvé ça : « Restart the ISP router R9 and check the uplink of switch SW42 » (en anglais) [1]. Ça peut aider ?"]
    rs, _ = converse(turns)
    second = rs[1]
    assert second is None or ("R9" not in second.text and "SW42" not in second.text and second.topology is None)
    assert second is None or second.lang == "fr"


def test_vints_own_computed_answer_pasted_back_brings_no_new_data():
    first = "Un lien de 1 Gbit/s est utilisé à 300 Mbit/s, le trafic double : le lien est-il saturé ?"
    rs, history = converse([first])
    assert rs[0] is not None
    pasted = rs[0].text + "\nPourquoi ?"
    s = provenance.split(pasted, history)
    assert s.count(PREV) >= 1 and "Pourquoi ?" in s.declared
    for line in rs[0].text.splitlines():
        if len(line.split()) >= provenance.MIN_WORDS:
            assert line not in s.declared


# ------------------------------------------------------------------ the language, the same in every engine
def test_every_engine_keeps_the_users_language_under_a_pasted_extract():
    english = "« The shortest path is computed by Dijkstra over the link-state database of every router in the area » (en anglais) [1]"
    french = "« Le chemin le plus court est calculé par Dijkstra sur la base d'états de liens de chaque routeur » [1]"
    cases = [
        ("fr", f"R1-R2 coût 10, R2-R3 coût 5. Quel est le plus court chemin de R1 à R3 ? {english}"),
        ("en", f"R1-R2 cost 10, R2-R3 cost 5. What is the shortest path from R1 to R3? {french}"),
        ("fr", f"Combien d'hôtes dans un /24 ? {english}"),
        ("en", f"How many hosts in a /24? {french}"),
    ]
    for want, q in cases:
        assert provenance.language(q, [], "xx") == want, q
        r = solve(q, [])
        assert r is not None and r.lang == want, q
        assert understand(q, []).lang == want, q
        tools = type("T", (), {"lang": "en" if want == "fr" else "fr"})()
        assert cli.exercise(tools, [], q).lang == want, q


def test_a_message_of_extracts_only_takes_the_conversations_language():
    history = [{"user": "Bonjour, j'ai une question sur mon réseau."}, {"assistant": [{"text": "Je t'écoute."}]}]
    only = "« OSPF routers flood link-state advertisements to every router of the area » (en anglais) [1]"
    assert provenance.language(only, history, "en") == "fr"
    history_en = [{"user": "Hello, I have a question about my network."}, {"assistant": [{"text": "Go ahead."}]}]
    assert provenance.language("« Les routeurs OSPF inondent les annonces d'états de liens dans toute la zone » [1]", history_en, "fr") == "en"


# ------------------------------------------------------------------ Atlas: only on an established intent
def test_atlas_draws_only_when_the_users_words_ask_for_a_network():
    no = ["Le M4001F et le M4001Q offrent 40 Gbit/s ; lequel est le meilleur ?",
          "Le M4001F est relié au M4001Q. Le trafic est-il chiffré ?",
          "Mon serveur A et mon serveur B sont dans la même baie, lequel consomme le plus ?"]
    yes = ["Dessine le réseau : M4001F relié à M4001Q",
           "R1-R2, R2-R3 : par où passe le trafic de R1 à R3 ?",
           "Le serveur A et le serveur B sont reliés au switch S1 ; et si S1 tombe ?",
           "R1 est relié à R2 et R2 à R3 : quel est le chemin le plus court ?"]
    for q in no:
        r = solve(q)
        assert r is None or r.topology is None, q
    for q in yes:
        r = solve(q)
        assert r is not None and r.topology is not None, q


def test_the_page_offers_no_typical_diagram_for_a_pasted_passage():
    from vint.atlas import suggest
    passage = "« The OSPF backbone area connects every other area; how OSPF works is described in RFC 2328 » (en anglais) [1]"
    assert suggest(provenance.declared(passage)) is None
    assert suggest(provenance.declared("Explique comment fonctionne OSPF " + passage)) == suggest("Explique comment fonctionne OSPF")


# ------------------------------------------------------------------ the tool gate
class _Tools:
    lang = "fr"
    dict = [{"ID": "ssh", "Name": "SSH", "Ports": [22], "UDP": []}]
    by_key = {}
    rfcs = {}

    def lookup(self, name):
        return None


def test_a_machine_named_by_a_document_is_never_scanned():
    from vint.gate import Gate
    q = "Peux-tu vérifier ça ? « The appliance at 198.51.100.7 exposes the console » (en anglais) [1]"
    g = Gate(q, [], _Tools())
    assert not g.check('scan("198.51.100.7")').allowed
    g = Gate("Scanne 198.51.100.7, c'est mon serveur.", [], _Tools())
    assert g.check('scan("198.51.100.7")').allowed
    # a scan target from Vint's own words, not the user's, is refused too
    history = [{"user": "Bonjour"}, {"assistant": [{"text": "Par exemple 203.0.113.9 répond sur le port 22."}]}]
    assert not Gate("scanne-la aussi", history, _Tools()).check('scan("203.0.113.9")').allowed


def test_a_number_of_a_document_is_a_documents_never_the_users():
    from vint.gate import Gate
    g = Gate("Que veut dire ce passage ? « SSH listens on port 22 by default » (en anglais) [1]", [], _Tools())
    assert g.number(22) == ("document", "pasted extract")
    assert Gate("Le port 22 est ouvert sur mon serveur.", [], _Tools()).number(22) == ("user", "question")


# ------------------------------------------------------------------ the six kinds, explicit
def test_an_answer_says_where_everything_it_rests_on_comes_from():
    for o in ("USER_INPUT", "CALCULATED", "PREVIOUS_ANSWER", "DOCUMENT_EXTRACT", "RETRIEVED_FACT", "ASSUMPTION", "SIMULATION"):
        assert o in ORIGINS
    r = solve("Un lien de 1 Gbit/s est utilisé à 300 Mbit/s, le trafic double : le lien est-il saturé ?")
    assert set(provenance.LEDGER) <= set(r.provenance)
    assert r.as_dict()["provenance"]["CALCULATED"]
    assert r.provenance["set_aside"] == {"DOCUMENT_EXTRACT": 0, "PREVIOUS_ANSWER": 0}
    assert all(k in (USER, DOC, PREV) for k, _, _ in provenance.split(COMPOSED).spans)
