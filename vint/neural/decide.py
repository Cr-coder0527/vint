"""The decision on what an open model wrote.

vint/reasoning.py's own decision was measured on Vint's 69M model: nine tries, a vote, and extracts of documents in
place of any text no document backs. An open model writes one or two answers, most of them right and in its own words:
what counts is whether something contradicts them. So here
  - nothing contradicts the answer: it is shown, "verified" when its claims are backed by passages or cards, else
    "ok", which the page shows as not verified. A right answer never gives way to an extract about something else;
  - something contradicts it: the model is told what, once, and writes again (issues(), used by the retries);
  - it is still contradicted: the answer is given with a warning, or kept back at the levels that abstain."""
import re

from vint import agree
from vint.claims import DECISIVE
from vint.family import fold

CUT = {"fr": "(Réponse interrompue : la longueur ou le temps prévu est atteint.)", "en": "(Answer cut short: the planned length or time was reached.)"}


def words(t):
    return "\n".join(s["text"] for s in t.segs if "text" in s).strip()


def cut(t):
    return bool(t.numbers) and t.numbers[-1].get("finish") in ("length", "time", "loop")


def contradicted(t):
    return list(t.check.contradictions) if t.check is not None else []


def known_port(item):
    """A port nothing in the question or the tools shows, but that the registries know: a printer's 9100 is no invention.
    Given to the wrong service, it is contradicted by other checks (vint/claims.py port_claim, vint/verify.py wrong_pairs)."""
    from vint.tools import Tools
    if item[0] != "port" or not str(item[1]).isdigit():
        return False
    t = _TOOLS[0] if _TOOLS else _TOOLS.append(Tools("en")) or _TOOLS[0]
    n = int(item[1])
    return any(t.etc.get((n, p)) for p in ("tcp", "udp")) or any(n in (e["Ports"] or []) + (e["UDP"] or []) for e in t.dict)


_TOOLS = []


def issues(t, lang):
    """What the checks hold against a try, in words the model can act on; empty when nothing does."""
    fr = lang == "fr"
    names = t.report.labels("hard", lang)
    out = [("contredit ou introuvable : " if fr else "contradicted or not found: ") + names[i] for i, x in enumerate(t.report.hard) if not known_port(x)]
    out += [("contredit par un document ou une fiche : " if fr else "contradicted by a document or a card: ") + str(x)[:300] for x in contradicted(t)]
    return out[:6]


def doubts(t, lang):
    """What no source of Vint knows (an RFC, a link, a service it names): worth writing again, no proof that it is wrong."""
    kinds = [x for x in t.report.soft if x[0] not in ("off_topic", "no_tool", "service")]  # a term left aside, or a program named, is no doubt on what is said
    names = t.report.labels("soft", lang)
    return [("introuvable dans mes sources : " if lang == "fr" else "not found in my sources: ") + names[i] for i, x in enumerate(t.report.soft) if x in kinds][:4]


def verified(t, evidence):
    """Claims backed by passages or cards about the subject, none contradicted, and what was asked is dealt with."""
    c = t.check
    if t.report.hard or t.report.soft or c is None:
        return False
    if any(x.state != "confirmed" and re.search("|".join(DECISIVE), re.sub(r"['’]", " ", fold(x.text))) for x in c.claims):
        return False  # encrypted, in cleartext, open without a password: said, and backed by nothing
    backed = c.subject_named and not c.counts["contradicted"] and c.claims and c.support >= 0.6 and c.answers
    return bool(backed and (t.report.grounded or evidence is not None and evidence.found))


def decide(tries, history, question, profile, level, lang, spec, seconds, research, skipped, understanding=None, evidence=None):
    from vint.cli import NO_ANSWER
    from vint.reasoning import CANNOT_CONFIRM, GIVES_UP, NOTE_CONTRADICTED, NOTE_UNCONFIRMED, VERIFIED_DATA, Result, _first_card
    whole = [t for t in tries if t.sure > -100]
    # nothing against it first; among equals, the last one: it was written knowing what was wrong before
    best = min(whole or tries, key=lambda t: (len(issues(t, lang)), cut(t), len(doubts(t, lang)), -tries.index(t)))
    kept = tries.index(best)
    agreeing = [i for i, t in enumerate(tries) if t in whole and (i == kept or not agree.conflict(best.content or {}, t.content or {}))]
    segs, status, by = [dict(s) for s in best.segs], "ok", []
    against = issues(best, lang)
    if not whole:
        status, segs = "no_answer", [{"text": NO_ANSWER[lang if lang in NO_ANSWER else "en"]}]
    elif against and spec.get("abstain"):
        status = "cannot_confirm"
        data = _first_card(best.segs) or (research.digest(lang, web=False) if research and research.facts else "")
        segs = [s for s in segs if "text" not in s] + [{"text": CANNOT_CONFIRM[lang]}] + ([{"text": VERIFIED_DATA[lang].format(data=data)}] if data else [])
    elif against:
        status = "unconfirmed"
        segs.append({"text": NOTE_CONTRADICTED[lang].format(items="; ".join(against[:3]))})
    elif GIVES_UP.search(re.sub(r"['’]", " ", fold(words(best)))):
        status = "cannot_confirm"  # it declines, in its own words
    elif verified(best, evidence):
        status, c = "verified", best.check
        by = ([f"affirmations appuyées par un passage ou une fiche : {round(c.support * 100)} %, aucune contredite",
               "nombres, ports, adresses et égalités de la réponse recalculés : aucune contrainte violée"] if lang == "fr" else
              [f"claims backed by a passage or a tool card: {round(c.support * 100)} %, none contradicted",
               "the answer's numbers, ports, addresses and equalities recomputed: no constraint broken"])
    else:
        left = doubts(best, lang)
        if left:
            status = "unconfirmed"
            segs.append({"text": NOTE_UNCONFIRMED[lang].format(items=", ".join(x.split(" : " if lang == "fr" else ": ", 1)[1] for x in left))})
    if whole and cut(best) and status != "cannot_confirm":
        segs.append({"text": CUT["fr" if lang == "fr" else "en"]})
    if research and research.shown and status != "cannot_confirm":
        segs.append({"text": research.digest(lang, snippets=status == "unconfirmed")})
    elif research and status == "cannot_confirm" and (research.web or research.web_note):
        segs.append({"text": research.web_digest(lang)})
    history.append({"user": question})
    history.append({"assistant": segs})
    res = Result(segs, status, profile.id, level, tries, kept, len(agreeing), seconds, sum(t.tokens for t in tries), research, skipped,
                 agreeing, lang, understanding, evidence)
    res.verified_by = by
    return res
