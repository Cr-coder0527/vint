"""The tokens an open model does not see (vint/neural/blind.json): never written, and given to it in other pieces when
it reads. No model is loaded here."""
import json
import os

from vint.neural import registry, worker

VOCAB = {" gén": 1, "éral": 2, "ement": 3, " généralement": 4, " g": 5, "énér": 6, "alement": 7, " le": 8, " réseau": 9, " mécan": 10, "isme": 11, " m": 12, "écan": 13}


def encode(text):
    """The longest pieces first, as a tokenizer does; a letter that starts none is a token of its own."""
    out = []
    while text:
        w = next((w for w in sorted(VOCAB, key=len, reverse=True) if text.startswith(w)), None)
        out.append(VOCAB[w] if w else 100 + ord(text[0]))
        text = text[len(w or text[0]):]
    return out


def test_a_blind_word_is_told_in_the_fewest_pieces_it_sees():
    got = worker.respell([" généralement", " mécan", "introuvable"], encode)
    assert got[4] in ([1, 2, 3], [5, 6, 7]) and got[10] == [12, 13] and set(got) == {4, 10}


def test_a_single_character_keeps_its_token():
    """It cannot be cut: it is not written, and read as it is."""
    assert worker.respell(["-", " mécan"], lambda t: [99] if t == "-" else encode(t))[99] == [99]


def test_the_model_reads_no_blind_token():
    m = worker.Model.__new__(worker.Model)
    m.raw, m.blind = encode, worker.respell([" généralement", " mécan"], encode)
    ids = m.encode(" le mécanisme généralement")
    assert not set(ids) & {4, 10} and ids[:4] == [8, 12, 13, 11]


def test_the_list_is_kept_by_model():
    lists = json.load(open(worker.BLIND, encoding="utf-8"))
    dirs = {e.directory for e in registry.engines().values() if e.directory}
    assert set(lists) <= dirs and all(isinstance(w, str) and w for x in lists.values() for w in x)
    assert worker.blind_of(os.path.join("x", "never-tested")) == []
    assert {" généralement", " mécan", " constituer", " ln", "PING"} <= set(worker.blind_of("models/qwen3.5-9b-4bit"))
