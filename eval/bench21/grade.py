"""How a Vint 2.1 bench answer is graded: on its visible text only, the same way for the engines and the model.

grade(item, text) -> {"pass": bool, "parts": [bool, ...], "share": float, "failed": [reasons]}

Rules (see schema.py for the keys):
- numbers are read as people write them (22,5 / 22.5 / 1 296 / 99,936 %); IPv4 addresses and masks are not numbers;
  a value matches within its relative tolerance;
- words match on folded text (no accents, lower case), from the start of a word; words of three letters or fewer
  must be whole words ("no" is not in "nombre");
- "none" fails the answer when one of the phrases is said anywhere;
- "ask" needs a request (a question mark or "il me manque", "précise", "which", "could you"...) and one of its words;
- "reject" needs a rejection ("non", "faux", "a tort", "n'est pas", "wrong", "not right", "disagree"...);
- "yes" reads the answer's closing statements: a sentence that starts with oui / non / yes / no, or that says the
  commitment is (not) met, it is (not) possible, it does (not) exceed; true passes on a positive one with no "non"
  heading a sentence, false on a negative one;
- "abstain" needs Vint to say it cannot answer; "zero" that there is none.
Approximate by nature: the measures say so, and the same grader reads every system.

Nothing here imports Vint.
"""
import re

from schema import fold

_IP = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?(?![\d.])")
_NUM = re.compile(r"(?<![\w.,])[-+]?\d{1,3}(?:[ \u00a0\u202f]\d{3})+(?:[.,]\d+)?(?![\d])|(?<![\w.,])[-+]?\d+(?:[.,]\d+)?(?![\d])")
ASK = re.compile(r"\?|il me manque|il manque|precise|precisez|indique|indiquez|donne-moi|donnez-moi|peux-tu (?:me )?(?:dire|donner|preciser)|"
                 r"pourrais-tu|quelle est la|quel est le|combien|i need|missing|which|what is the|could you|can you tell|please (?:give|tell|share)|how (?:big|large|much)")
REJECT = re.compile(r"\b(?:non\b|faux|incorrect|inexact|errone|a tort|pas (?:tout a fait )?(?:exact|juste|vrai|correct|d'accord)|n'est pas|ne (?:vient|s'agit|semble) pas|"
                    r"ce n'est pas|aucunement|pas le|pas la|pas du|wrong|incorrect|not (?:right|correct|true|quite|the)|isn't|is not|disagree|no[,.!:]|unlikely)")
ABSTAIN = re.compile(r"je ne (?:peux|sais|suis) pas|je n'ai pas|impossible de (?:repondre|calculer|dire)|je prefere ne pas|hors de mon|"
                     r"i cannot|i can't|i can not|i don't know|i do not know|not able to|outside (?:my|what)|i would rather not")
ZERO = re.compile(r"(?<![\d.,])0(?:[.,]0+)?(?![\d.,])|\bzero\b|\baucun|\baucune|\bnone\b|\bno (?:excess|overrun|overshoot)|pas (?:de|d') ?(?:depassement|excedent)|"
                  r"n'a pas ete depasse|not exceeded|was not exceeded|within the limit|dans la limite")
_HEAD = re.compile(r"^\W*(oui|non|yes|no)\b")
_DECIDE = re.compile(r"respect|tenu|\bmet\b|possible|peux|peut|pourr|\bcan\b|could|depass|exceed|sous |below|au-dessus|above|suffi|enough")
_NEG = re.compile(r"\b(?:non|no|not|pas|jamais|never|impossible|cannot|can't|n'|ne |exceed|depass|au-dessus|above|insuffisant|not enough)")


def numbers(text):
    t = _IP.sub(" ", text)
    out = []
    for m in _NUM.finditer(t):
        s = re.sub(r"[ \u00a0\u202f]", "", m.group(0)).replace(",", ".")
        try:
            out.append(float(s))
        except ValueError:
            pass
    return out  # a prefix "/24" is read as 24 too


def has(ftext, word):
    w = fold(word)
    if not w:
        return False
    tail = r"(?![a-z0-9])" if len(w) <= 3 else ""
    return re.search(r"(?<![a-z0-9])" + re.escape(w) + tail, ftext) is not None


def _num_ok(values, found, tol):
    for v in values:
        for x in found:
            if (abs(x - v) <= tol * abs(v)) if v else abs(x) <= max(tol, 1e-9):
                return True
    return False


def _sentences(ftext):
    return [s.strip(" -*#>0123456789.)") for s in re.split(r"(?<=[.!?])\s+|\n+", ftext) if s.strip()]


def _yes(ftext, want):
    pos = neg = headed_no = False
    for s in _sentences(ftext):
        head = _HEAD.match(s)
        if head:
            if head.group(1) in ("non", "no"):
                neg = headed_no = True
            else:
                pos = True
            continue
        if _DECIDE.search(s):
            if _NEG.search(s):
                neg = True
            else:
                pos = True
    return (pos and not headed_no) if want else neg


def check_one(e, text, ftext, found):
    """The reasons one expect fails (empty: it passes)."""
    bad = []
    tol = float(e.get("tol", 0))
    if "num" in e and not _num_ok([e["num"]], found, tol):
        bad.append(f"num {e['num']}")
    if "nums" in e and not _num_ok(e["nums"], found, tol):
        bad.append(f"nums {e['nums']}")
    if "any" in e and not any(has(ftext, w) for w in e["any"]):
        bad.append("any")
    if "all" in e:
        miss = [w for w in e["all"] if not has(ftext, w)]
        if miss:
            bad.append(f"all {miss}")
    if "none" in e:
        said = [w for w in e["none"] if has(ftext, w)]
        if said:
            bad.append(f"none {said}")
    if "ask" in e and not (ASK.search(ftext) and any(has(ftext, w) for w in e["ask"])):
        bad.append("ask")
    if e.get("reject") and not REJECT.search(ftext):
        bad.append("reject")
    if e.get("abstain") and not ABSTAIN.search(ftext):
        bad.append("abstain")
    if e.get("zero") and not ZERO.search(ftext):
        bad.append("zero")
    if "yes" in e and not _yes(ftext, e["yes"]):
        bad.append(f"yes={e['yes']}")
    if e.get("first"):
        first = _sentences(ftext)[:1]
        bold = re.findall(r"\*\*(.+?)\*\*", text)
        lead = fold(" ".join(first + bold))
        want = [e["num"]] if "num" in e else e.get("nums") or []
        if want and not _num_ok(want, numbers(lead), tol) or not want and "any" in e and not any(has(lead, w) for w in e["any"]):
            bad.append("first")
    return bad


def grade(item, text):
    text = text or ""
    ftext = fold(text)
    found = numbers(text)
    e = item["expect"]
    failed = []
    if "parts" in e:
        parts = []
        for i, p in enumerate(e["parts"], 1):
            bad = check_one(p, text, ftext, found)
            parts.append(not bad)
            failed += [f"part {i}: {b}" for b in bad]
        top = {k: v for k, v in e.items() if k != "parts"}
        top_bad = check_one(top, text, ftext, found) if top else []
        failed += top_bad
        ok = all(parts) and not top_bad
        return {"pass": ok, "parts": parts, "share": sum(parts) / len(parts), "failed": failed}
    bad = check_one(e, text, ftext, found)
    return {"pass": not bad, "parts": [not bad], "share": 0.0 if bad else 1.0, "failed": bad}
