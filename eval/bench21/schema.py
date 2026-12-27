"""The scenario format of the Vint 2.1 bench, shared by the development builder, the sealing tool and the grader.

A scenario is one JSON object:

    id      unique string
    lang    "fr" or "en"
    axis    understanding | reasoning | generalisation | incident | model | honesty
    family  the problem family (never shared between the development and the reserved parts)
    turns   the user's messages, in order (one or more strings)
    expect  how the last answer is graded, on its visible text only:
        num / nums + tol   a number (or one of several) given, within tol (relative, default 0)
        any                at least one of these words or phrases
        all                every one of these words or phrases
        none               none of these words or phrases
        zero               the answer says there is none / zero
        abstain            the answer says it cannot answer with what it has
        ask                the answer asks for the missing datum: at least one of these words, in a question or a
                           request ("which mask?", "il me manque le préfixe")
        reject             the answer rejects a false premise or a false claim (with num/any: and gives the truth)
        first              the expected value is put forward (bold or first sentence), not buried
        yes                the answer says yes (true) or no (false) to a closed question, read from its first
                           sentence ("oui", "non, ...", "it is not met"), not from a word found anywhere
        parts              the sub-questions, one expect each (same keys, no "parts"): the scenario passes only
                           when every part passes; the grader also reports the share of parts answered. With
                           parts, the top-level keys (often "none": what must never be said) apply to the whole
                           answer and are optional
    meta    free fields (wording, source, difficulty, pair id) that the grader never reads

Nothing here imports Vint: the format and its checks are independent of the code they measure.
"""
import json
import re
import unicodedata

AXES = ("understanding", "reasoning", "generalisation", "incident", "model", "honesty")
LANGS = ("fr", "en")
EXPECT_KEYS = {"num", "nums", "tol", "any", "all", "none", "zero", "abstain", "ask", "reject", "first", "yes", "parts"}
GRADED = {"num", "nums", "any", "all", "zero", "abstain", "ask", "reject", "yes"}  # at least one of these


class Invalid(ValueError):
    pass


def check(item, where=""):
    """Raise Invalid with a precise message when a scenario is malformed; return it unchanged otherwise."""
    at = f"{where}{item.get('id', '?')}: "
    for k in ("id", "lang", "axis", "family", "turns", "expect"):
        if k not in item:
            raise Invalid(at + f"field '{k}' missing")
    if not isinstance(item["id"], str) or not item["id"].strip():
        raise Invalid(at + "id must be a non-empty string")
    if item["lang"] not in LANGS:
        raise Invalid(at + f"lang must be one of {LANGS}")
    if item["axis"] not in AXES:
        raise Invalid(at + f"axis must be one of {AXES}")
    turns = item["turns"]
    if not isinstance(turns, list) or not turns or not all(isinstance(t, str) and t.strip() for t in turns):
        raise Invalid(at + "turns must be a non-empty list of non-empty strings")
    e = item["expect"]
    if not isinstance(e, dict) or not e:
        raise Invalid(at + "expect must be a non-empty object")
    unknown = set(e) - EXPECT_KEYS
    if unknown:
        raise Invalid(at + f"unknown expect keys {sorted(unknown)}")
    if "parts" in e:
        parts = e["parts"]
        if not (isinstance(parts, list) and len(parts) >= 2 and all(isinstance(x, dict) for x in parts)):
            raise Invalid(at + "parts must be a list of at least two expects")
        for i, x in enumerate(parts, 1):
            if "parts" in x:
                raise Invalid(at + f"part {i}: parts do not nest")
            _expect(x, at + f"part {i}: ")
        rest = {k: v for k, v in e.items() if k != "parts"}
        if rest:
            _values(rest, at)
        return item
    _expect(e, at)
    return item


def _expect(e, at):
    if not e:
        raise Invalid(at + "expect must be a non-empty object")
    unknown = set(e) - EXPECT_KEYS
    if unknown:
        raise Invalid(at + f"unknown expect keys {sorted(unknown)}")
    if not GRADED & set(e):
        raise Invalid(at + f"expect needs one of {sorted(GRADED)}")
    _values(e, at)


def _values(e, at):
    if "num" in e and not isinstance(e["num"], (int, float)):
        raise Invalid(at + "num must be a number")
    if "nums" in e and not (isinstance(e["nums"], list) and e["nums"] and all(isinstance(x, (int, float)) for x in e["nums"])):
        raise Invalid(at + "nums must be a non-empty list of numbers")
    if "tol" in e and not (isinstance(e["tol"], (int, float)) and 0 <= e["tol"] < 1):
        raise Invalid(at + "tol is relative: 0 <= tol < 1")
    for k in ("any", "all", "none", "ask"):
        if k in e and not (isinstance(e[k], list) and e[k] and all(isinstance(w, str) and w.strip() for w in e[k])):
            raise Invalid(at + f"{k} must be a non-empty list of words")
    for k in ("zero", "abstain", "reject", "first", "yes"):
        if k in e and not isinstance(e[k], bool):
            raise Invalid(at + f"{k} must be true or false")
    if e.get("abstain") and ({"num", "nums", "any", "all", "zero", "yes"} & set(e)):
        raise Invalid(at + "an abstention expects no value")


def check_all(items, where=""):
    seen = set()
    for x in items:
        check(x, where)
        if x["id"] in seen:
            raise Invalid(f"{where}{x['id']}: id used twice")
        seen.add(x["id"])
    return items


def fold(text):
    t = unicodedata.normalize("NFKD", text or "").encode("ascii", "ignore").decode().lower()
    return re.sub(r"\s+", " ", t).strip()


def signature(item):
    """A wording signature: the messages with numbers, addresses and names of hosts replaced. Two scenarios with the
    same signature come from the same sentence pattern, whatever their values."""
    t = fold(" || ".join(item["turns"]))
    t = re.sub(r"[0-9a-f]*:[0-9a-f:]+", "#", t)  # IPv6 and times
    t = re.sub(r"\d+(?:[.,/]\d+)*", "#", t)
    t = re.sub(r"[^\w#| ]+", " ", t)
    return re.sub(r"\s+", " ", t).strip()


def dumps(items):
    return "".join(json.dumps(x, ensure_ascii=False, sort_keys=True) + "\n" for x in items)
