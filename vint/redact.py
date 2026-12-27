"""Secrets Vint never keeps on its own (Vint 2.0, phase 4): passwords, private keys, tokens, API keys, hashes.

redact(text) replaces each secret's value by a mask and keeps what names it ("password = [secret retiré]"), so
the sentence still reads. It is applied before anything is written by Vint itself: the local traces
(vint/trace.py), the memory (vint/memory.py), and the conversations the page keeps in the browser (the page
reads the same list, vint/data/secrets.json). A question is still answered with what was pasted: the secret
stays in the conversation being answered, never in what is kept after it.

The list is deliberately wide: a word that only looks like a secret ("le mot de passe est correct") is masked
too; masking too much loses a word, keeping a password loses the password.
"""
import json
import os
import re

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "secrets.json")


def _load():
    with open(DATA, encoding="utf-8") as f:
        d = json.load(f)
    flags = {"i": re.I, "m": re.M, "": 0}
    out = []
    for p in d["patterns"]:
        f = 0
        for c in p["flags"]:
            f |= flags[c]
        out.append((p["kind"], re.compile(p["re"], f), re.sub(r"\$(\d)", r"\\g<\1>", p["to"])))
    return out, d["mask"]


PATTERNS, MASKS = _load()


def mask(lang="fr"):
    return MASKS["en" if lang == "en" else "fr"]


def redact(text, lang="fr"):
    """(the text with every secret's value masked, the kinds found: a list)."""
    if not isinstance(text, str) or not text:
        return text, []
    found = []
    m = mask(lang)
    for kind, rx, to in PATTERNS:
        text, n = rx.subn(lambda x: x.expand(to.replace("{mask}", m)), text)
        if n:
            found.append(kind)
    return text, found


def has_secret(text):
    return bool(isinstance(text, str) and any(rx.search(text) for _, rx, _ in PATTERNS))


def redact_all(obj, lang="fr"):
    """The same structure (dicts, lists, strings) with every string redacted."""
    if isinstance(obj, str):
        return redact(obj, lang)[0]
    if isinstance(obj, dict):
        return {k: redact_all(v, lang) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact_all(v, lang) for v in obj]
    return obj


def for_page():
    """The list as the page reads it (JavaScript RegExp sources and flags)."""
    with open(DATA, encoding="utf-8") as f:
        d = json.load(f)
    return {"patterns": [{"kind": p["kind"], "re": p["re"], "flags": "g" + p["flags"], "to": p["to"]} for p in d["patterns"]], "mask": d["mask"]}
