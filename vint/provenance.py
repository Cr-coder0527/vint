"""Where each part of a message comes from, before any engine reads it.

A message is not always all the user's own words. It can carry a document's text (an RFC
paragraph, an encyclopedia passage, the extracts Vint quoted in an earlier answer with their
« … » [n] marks and their list of sources) or Vint's own earlier answer, pasted back. Read as
the user's words, a device named in a document became a device of their network (two
switches of a blade-server page, drawn as a link and asked for a path), and the English of
an extract turned a French conversation into English.

split(text, history) gives each part of a message one origin:

    USER_DECLARED     the user's own words: what they say of their network, what they ask
    DOCUMENT_EXTRACT  a document's text: a quotation with a citation mark (« … » [2],
                      “…” (en anglais) [1]) or a list of sources ([1] RFC 9376 … — https://…)
    PREVIOUS_ANSWER   Vint's own words, pasted back: a sentence of an answer of this
                      conversation that the user never wrote, or one of Vint's fixed sentences

The engines (vint/solve and Atlas, vint/understand, the profile choice, the tool gate,
the language) read declared() only: a reference is never a device of the user's network, a
number of an extract never one of their measures. The model still gets the whole message,
since the user may ask about the passage itself.

A quotation without a citation mark stays the user's: « %LINK-3-UPDOWN … changed state to
down » is what their router said. A sentence the user wrote before stays theirs even when
an answer repeated it (Vint quotes the sub-questions it answers).

The other origins of an answer (calculated, hypothesis, simulation, documents Vint looked
up) belong to its statements (vint/solve/base.py ORIGINS); ledger() puts them all together.
"""
import re
from dataclasses import dataclass, field

from vint.family import fold

USER, DOC, PREV = "USER_DECLARED", "DOCUMENT_EXTRACT", "PREVIOUS_ANSWER"
KINDS = (USER, DOC, PREV)

# a quotation and its citation mark, as vint/compose.py writes them and as any cited text looks
_QUOTE = r"«[^«»]{12,}?»|“[^“”]{12,}?”|\"[^\"\n]{12,}?\""
_LANG_NOTE = r"\((?:en anglais|en fran[cç]ais|in english|in french)\)"
CITED = re.compile(rf"(?:{_QUOTE})\s*(?:{_LANG_NOTE}\s*)?(?:\[\d{{1,3}}\])+|(?:{_QUOTE})\s*{_LANG_NOTE}")
# a list of sources: its title, then lines "[n] name … — https://…"
SOURCES_HEAD = re.compile(r"(?im)^[ \t]*(?:\*\*)?(?:sources officielles consult[ée]es|official sources consulted|sources|r[ée]f[ée]rences)"
                          r"(?:\*\*)?(?:[ \t]*\([^)\n]{0,80}\))?[ \t]*:?[ \t]*$")
SOURCE_LINE = re.compile(r"(?m)^[ \t]*\[\d{1,3}\][ \t]+\S[^\n]*(?:https?://|\bRFC[ \t]?\d|wikip[ée]dia|[ \t][—–][ \t])[^\n]*$", re.I)
# Vint's fixed sentences (tests/test_provenance.py checks they are still the ones the code writes):
# each begins a line, which is Vint's to its end
FIXED = (
    "Réponse composée d'extraits de mes documents", "Answer made of extracts of my documents",
    "Recherche web (SearXNG local", "Web search (local SearXNG",
    "Ce que disent mes outils et mes sources", "What my tools and sources say",
    "Lu comme : «", "Read as: “",
)
_FIXED = re.compile(r"(?m)^[ \t]*(?:\*\*)?(?:" + "|".join(re.escape(x) for x in FIXED) + r")[^\n]*$")
# a sentence: what a line holds up to a full stop followed by a capital, or up to a dash between two parts
_UNIT = re.compile(r"[^\n]+?(?:(?<=[.!?])(?=\s+[«\"*A-ZÀ-Ý])|(?=\s[—–]\s)|$)", re.M)
MIN_WORDS = 7  # shorter, a sentence an answer repeated may be the user's again ("le lien est-il saturé ?")


@dataclass
class Split:
    text: str
    spans: list = field(default_factory=list)  # (kind, start, end), in order, covering the text

    @property
    def foreign(self):
        """The parts that are not the user's: (kind, text)."""
        return [(k, self.text[a:b]) for k, a, b in self.spans if k != USER and self.text[a:b].strip()]

    @property
    def changed(self):
        return bool(self.foreign)

    def count(self, kind):
        return sum(1 for k, t in self.foreign if k == kind)

    @property
    def declared(self):
        """The user's own words; the message itself when it has nothing else."""
        if not self.changed:
            return self.text
        out = []
        for k, a, b in self.spans:
            part = self.text[a:b]
            out.append(part if k == USER else ("\n" if "\n" in part else " "))
        s = "".join(out)
        s = s.replace("**", "")
        s = re.sub(r"[ \t]+[—–:][ \t]*(?=\n|$)", "", s)  # "question — «extract» [1]": the dash stays alone
        s = re.sub(r"(?m)^[ \t]*[—–][ \t]*", "", s)
        s = re.sub(r"[ \t]{2,}", " ", s)
        s = re.sub(r"\n\s*\n(?:\s*\n)+", "\n\n", s)
        return s.strip()

    def as_dict(self):
        return {"declared_chars": len(self.declared), "document_extracts": self.count(DOC),
                "previous_answer": self.count(PREV)}


def _norm(s):
    s = fold(s)
    s = re.sub(r"[*_`«»“”\"']", " ", s)
    return re.sub(r"\s+", " ", s).strip(" .,;:!?—–-")


def _history_texts(history):
    said, asked = [], []
    for t in history or ():
        if not isinstance(t, dict):
            continue
        if "user" in t:
            asked.append(str(t["user"]))
        a = t.get("assistant")
        for s in a if isinstance(a, list) else []:
            if isinstance(s, dict) and isinstance(s.get("text"), str):
                said.append(s["text"])
    return " \n ".join(_norm(x) for x in said), " \n ".join(_norm(x) for x in asked)


def split(text, history=()):
    """Each part of the message with its origin. Never raises."""
    text = "" if text is None else str(text)
    marks = []  # (start, end, kind)
    try:
        for m in CITED.finditer(text):
            marks.append((m.start(), m.end(), DOC))
        for m in SOURCES_HEAD.finditer(text):
            # a title, followed by its source lines: alone, "Sources :" may be the user's own heading
            after = text[m.end():m.end() + 400]
            if SOURCE_LINE.match(after.lstrip("\n")):
                marks.append((m.start(), m.end(), DOC))
        for m in SOURCE_LINE.finditer(text):
            marks.append((m.start(), m.end(), DOC))
        for m in _FIXED.finditer(text):
            marks.append((m.start(), m.end(), PREV))
        said, asked = _history_texts(history)
        if said:
            for m in _UNIT.finditer(text):
                unit = m.group(0)
                n = _norm(unit)
                if len(n.split()) >= MIN_WORDS and n in said and n not in asked:
                    marks.append((m.start(), m.end(), PREV))
    except re.error:
        marks = []
    return Split(text, _cover(text, marks))


def _cover(text, marks):
    """Spans in order over the whole text; where two marks overlap, the first one found keeps its part."""
    owner = [USER] * len(text)
    for a, b, k in marks:
        for i in range(a, b):
            if owner[i] == USER:
                owner[i] = k
    spans, i = [], 0
    while i < len(text):
        j = i
        while j < len(text) and owner[j] == owner[i]:
            j += 1
        spans.append((owner[i], i, j))
        i = j
    return spans


def declared(text, history=()):
    """The user's own words of a message (the message itself when it holds nothing else)."""
    return split(text, history).declared


def user_turns(history):
    """The user's messages of a conversation, each reduced to their own words."""
    out, past = [], []
    for t in history or ():
        if isinstance(t, dict) and "user" in t:
            out.append(declared(str(t["user"]), past))
        past.append(t)
    return out


def language(text, history=(), default="en"):
    """'fr' or 'en' from the user's own words; when they tell nothing (a pasted passage, "ospf ?"),
    the language of their earlier messages; `default` last."""
    from vint.chat_format import detect_lang
    lang = detect_lang(declared(text, history), None)
    if lang:
        return lang
    turns = user_turns(history)
    for t in reversed(turns):
        lang = detect_lang(t, None)
        if lang:
            return lang
    return default


# ------------------------------------------------------------------ an answer's whole provenance
LEDGER = ("USER_DECLARED", "CALCULATED", "PREVIOUS_ANSWER", "DOCUMENT_EXTRACT", "ASSUMPTION", "SIMULATION")


def ledger(solution, parts=None, earlier=None):
    """What an engine's answer rests on, in six kinds: what the user declared, what was computed,
    what came from Vint's earlier answers (a network drawn before, a troubleshooting under way),
    the documents (pasted ones set aside, facts Vint looked up), the hypotheses, the simulation.
    `parts` is the message's Split, `earlier` what the engine took from the conversation."""
    st = list(getattr(solution, "statements", None) or [])

    def said(*origins):
        return [s.text for s in st if s.origin in origins and s.text]

    out = {k: [] for k in LEDGER}
    out["USER_DECLARED"] = said("USER_INPUT")
    out["CALCULATED"] = said("CALCULATED", "INFERRED")
    out["ASSUMPTION"] = said("ASSUMPTION")
    out["DOCUMENT_EXTRACT"] = said("RETRIEVED_FACT", "DOCUMENT_EXTRACT")
    out["PREVIOUS_ANSWER"] = said("PREVIOUS_ANSWER") + list(earlier or [])
    out["SIMULATION"] = said("SIMULATION")
    if getattr(solution, "base", None) is not None or (solution.data or {}).get("hypothetical"):
        out["SIMULATION"].append("hypothetical network: computed on a copy, the network as it was stays the reference")
    if parts is not None:
        out["set_aside"] = {"DOCUMENT_EXTRACT": parts.count(DOC), "PREVIOUS_ANSWER": parts.count(PREV)}
    return out
