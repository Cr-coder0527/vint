"""What a question on scan results points back to (vint/solve/scan_query.py reads it after this).

A conversation goes on from one question to the next: "cette machine" is the one the previous answer gave
(or the one the previous question named), "les autres serveurs" every machine but that one, "sans cette
adresse" the same data without that machine, "la nouvelle moyenne" the previous hypothesis kept,
"les données initiales" the data before the changes said to be real, "par rapport à avant" the value
before compared with the value after. A short follow-up ("Et la médiane ?") asks the previous question
again with what it changes.

Each reference is resolved from the questions before, read again (nothing is remembered but the text),
and said in the answer ("« cette machine » : web1"). One that cannot be resolved is said as such: the
engine does not guess which machine is meant.
"""
import copy
import re
from dataclasses import dataclass, field

from vint.family import fold

HOST_REF = re.compile(r"\b(?:cette|cet|ce|la meme|le meme)\s+(?:machine|serveur|hote|adresse(?: ip)?|ip|poste|cible|equipement|vm|noeud)\b|"
                      r"\bcelle-ci\b|\bcelui-ci\b|\bcelle-la\b|\bcelui-la\b|"
                      r"\b(?:this|that|the same)\s+(?:machine|host|server|address|ip|box|target|node)\b")
OTHERS_REF = re.compile(r"\b(?:les|des|aux|the)\s+autres\s+(?:machines|serveurs|hotes|adresses|ip|postes|cibles|equipements|vms|noeuds)\b|"
                        r"\b(?:toutes les|tous les) autres\b(?!\s+(?:ports?|services?|protocoles?|etats?|numeros?))|\bthe other (?:machines|hosts|servers|addresses|ips|targets|nodes)\b|"
                        r"\bthe others\b|\b(?:les|des|aux) autres\b(?!\s+(?:ports?|services?|protocoles?|etats?|numeros?|lignes?|entrees?|questions?|cas|valeurs?))")
WITHOUT = r"\b(?:sans|without|en excluant|excluding|hors|en retirant|en enlevant|en otant|leaving out)\s+(?:la machine |le serveur |l'hote |l'adresse |l'ip |the (?:host|machine|server|address) )?$"
NEW_REF = re.compile(r"\b(?:la|le|les|sa|son) nouve(?:lle|au|aux|lles)\b|\bthe new\b|\bapres (?:ce|cette|cela|ca|le|la) (?:changement|modification|hypothese|retrait|fermeture)\b|"
                     r"\bafter (?:this|that|the) (?:change|hypothesis)\b|\bdans ce cas\b|\bin that case\b|\bin this case\b")
INITIAL_REF = re.compile(r"\b(?:dans |sur |avec |of |in |on )?(?:les |the )?donnees (?:initiales|de depart|d'origine|originales|fournies au depart)\b|\binitialement\b|\bau depart\b|"
                         r"\ba l'origine\b|\boriginally\b|\b(?:in |on )?the (?:original|initial) data\b|\bat the start\b|\bavant (?:toute|les|la|ma|mes) modifications?\b|"
                         r"\bbefore (?:any|the|my) changes?\b")
CUMUL = re.compile(r"\ben plus\b|\bde plus\b|\baussi\b|\begalement\b|\ben outre\b|\bcumul\w*|\ba la suite\b|\ben gardant\b|\ben conservant\b|\bpar-dessus\b|"
                   r"\bin addition\b|\balso\b|\bas well\b|\btoo\b|\badditionally\b|\bon top\b|\bcumulative\w*|\bkeeping\b")
FOLLOW = re.compile(r"^\s*(?:et|and|puis|then|aussi|also|et pour|what about|how about|et si|and if)\b")


@dataclass
class Context:
    last: object = None  # the last Query read (not a Limit, not a real change)
    answer: list = field(default_factory=list)  # the machines its answer gave
    named: list = field(default_factory=list)  # the machines it named
    changes: list = field(default_factory=list)  # the last hypothesis (its changes), for "la nouvelle moyenne", "en plus"
    real: list = field(default_factory=list)  # the real changes said ("j'ai fermé le port 22")

    def referent(self):
        """(machine, how it was found) for "cette machine", or (None, why)."""
        if len(self.answer) == 1:
            return self.answer[0], ("la réponse précédente", "the previous answer")
        if len(self.named) == 1:
            return self.named[0], ("la question précédente", "the previous question")
        if self.answer or self.named:
            many = self.answer or self.named
            return None, (f"la question précédente en donne plusieurs ({', '.join(map(str, many))})", f"the previous question gives several ({', '.join(map(str, many))})")
        return None, ("aucune machine précise dans la question précédente", "no single machine in the previous question")


@dataclass
class Resolved:
    text: str
    notes: list = field(default_factory=list)  # (fr, en): what each reference was read as
    changes: list = field(default_factory=list)  # the changes the references make ("sans cette adresse", "la nouvelle")
    base: str = None  # "initial": computed on the data before the real changes
    before: bool = False  # compare with before ("par rapport à avant")
    inherit: object = None  # a follow-up: the previous Query, to be asked again
    limit: tuple = None  # (fr, en): a reference that cannot be resolved
    carried: bool = False  # the previous hypothesis is kept ("la nouvelle", a follow-up)


def _label(h):
    """One way of naming a machine in a sentence: its name, else its address (never both, so it is named once)."""
    from vint.solve.scan import host_parts
    n, ip = host_parts(h)
    return n or ip or (h if h else "?")


def _join(xs, lang):
    xs = [str(x) for x in xs]
    if len(xs) <= 1:
        return "".join(xs)
    return ", ".join(xs[:-1]) + (" et " if lang == "fr" else " and ") + xs[-1]


def _say_changes(changes, lang):
    from vint.solve.scan_query import say_change
    return (" ; " if lang == "fr" else "; ").join(say_change(c, lang) for c in changes)


def resolve(sentence, scan, lang, ctx):
    """The sentence with its references to the conversation resolved (vint/solve/scan_query.py parses it after)."""
    from vint.solve.scan import machines_named
    from vint.solve.scan_query import Change, hosts_in
    ctx = ctx or Context()
    text = fold(sentence) if len(fold(sentence)) != len(sentence) else sentence
    f = fold(text)
    out = Resolved(text)
    everyone = machines_named(scan)

    def put(a, b, new):
        nonlocal text, f
        text = text[:a] + new + text[b:]
        f = fold(text)
    # "cette machine": the machine of the previous answer, or of the previous question (with one machine, that one)
    ms = list(HOST_REF.finditer(f)) if len(everyone) > 1 else []
    if ms:
        here = hosts_in(text[:ms[0].start()], scan)
        if len(here) == 1:
            h, how = here[0][2], ("nommée plus tôt dans la phrase", "named earlier in the sentence")
        else:
            h, how = ctx.referent()
        if h is None:
            out.limit = (f"je ne sais pas de quelle machine il s'agit ({how[0]})", f"I cannot tell which machine is meant ({how[1]})")
            return out
        for m in reversed(ms):
            put(m.start(), m.end(), _label(h))
        out.notes.append((f"« {ms[0].group(0)} » : {h} ({how[0]})", f"\"{ms[0].group(0)}\": {h} ({how[1]})"))
    # "les autres serveurs": every machine but the one named or pointed at
    m = OTHERS_REF.search(f) if len(everyone) > 1 else None
    if m:
        named = [x[2] for x in hosts_in(text[:m.start()] + " " * (m.end() - m.start()) + text[m.end():], scan)]
        excl = named or ([ctx.referent()[0]] if ctx.referent()[0] else [])
        if not excl:
            out.limit = ("« les autres » : autres que quelle machine ? Aucune n'est nommée avant", "\"the others\": other than which machine? None is named before")
            return out
        if named and re.search(r"\b(?:plus|moins|autant|more|fewer|less|as many)\b.*\b(?:que|qu'|than|as)\b", f):
            out.limit = (f"comparer {_join(named, 'fr')} aux autres machines peut vouloir dire à chacune ou à leur total : nommez celle(s) à comparer",
                         f"comparing {_join(named, 'en')} with the other machines may mean with each one or with their total: name the one(s) to compare with")
            return out
        others = [h for h in everyone if h not in excl]
        if not others:
            out.limit = ("il n'y a pas d'autre machine dans les données", "there is no other machine in the data")
            return out
        put(m.start(), m.end(), _join(others, lang))
        out.notes.append((f"« {m.group(0)} » : {_join(others, 'fr')} (toutes les machines sauf {_join(excl, 'fr')})",
                          f"\"{m.group(0)}\": {_join(others, 'en')} (every machine but {_join(excl, 'en')})"))
    # "sans web1", "sans cette adresse": the same data without that machine (a hypothesis)
    for a, b, h in reversed(hosts_in(text, scan)):
        w = re.search(WITHOUT, f[:a])
        if w:
            tail = re.match(r"\s*\([^()]*\)", f[b:])  # "sans web1 (192.0.2.10)": the address goes with the name
            b = b + tail.end() if tail else b
            out.changes.insert(0, Change("removed", ("true",), [h], text[w.start():b]))
            put(w.start(), b, " ")
    # "par rapport à avant": the value before compared with the value after
    from vint.solve.scan_stats import BEFORE
    m = BEFORE.search(f)
    if m:
        out.before = True
        put(m.start(), m.end(), " ")
    # "les données initiales": before the real changes
    m = INITIAL_REF.search(f)
    if m and not out.before:
        out.base = "initial"
        put(m.start(), m.end(), " ")
        out.notes.append(("calcul sur les données initiales, avant les modifications signalées" if ctx.real else "données initiales : aucune modification n'a été signalée, ce sont les données fournies",
                          "computed on the initial data, before the changes said" if ctx.real else "initial data: no change was said, they are the data given"))
    # "la nouvelle moyenne": with the previous hypothesis
    if NEW_REF.search(f) and not out.base:
        if ctx.changes:
            out.changes = list(ctx.changes) + out.changes
            out.carried = True
            out.notes.append((f"« nouvelle » : avec l'hypothèse précédente ({_say_changes(ctx.changes, 'fr')})",
                              f"\"new\": with the previous hypothesis ({_say_changes(ctx.changes, 'en')})"))
        elif ctx.real:
            out.notes.append(("« nouvelle » : après les modifications signalées", "\"new\": after the changes said"))
        else:
            out.notes.append(("« nouvelle » : aucune modification avant cette question, la valeur est celle des données fournies",
                              "\"new\": no change before this question, the value is that of the data given"))
    out.text = re.sub(r"\s+", " ", text).strip()
    return out


def follow_up(text, res, scan, lang, ctx, asks_stat, changed=False):
    """A short question that asks the previous one again with something changed ("Et la médiane ?", "Et par
    rapport à avant ?", "Et en échantillon ?", "Et si je ferme le port 80 ?"): the new Query, a Limit reason
    (fr, en), or None. text: the sentence without its hypothesis and its words of change."""
    if ctx is None or ctx.last is None:
        return None
    f = fold(text)
    words = re.findall(r"[\w']+", f)
    from vint.solve.scan_query import HOST_NOUN, PORT_NOUN, SERVICE_NOUN, hosts_in, mentions
    nouns = re.search(rf"\b(?:{HOST_NOUN}|{PORT_NOUN}|{SERVICE_NOUN}|combien|how many|nombre|number)\b", f)
    from vint.solve.scan_stats import SAMPLE, POPULATION, NEAREST, EXCLUSIVE
    tweak = asks_stat(f) or SAMPLE.search(f) or POPULATION.search(f) or NEAREST.search(f) or EXCLUSIVE.search(f) or re.search(r"\bmoyen\w*|\baverage\b|\bmean\b", f)
    short = len(words) <= 8 and (FOLLOW.search(f) or not nouns or not words)
    if not short or not (tweak or res.before or res.carried or changed) or hosts_in(text, scan) or mentions(text, scan):
        return None
    last = ctx.last
    q = copy.deepcopy(last)
    q.notes = []
    if tweak:
        from vint.solve import scan_stats
        if last.op in ("avg", "stat", "best", "rank", "group") and (last.by in ("host", "service", "number") or last.unit == "number"):
            by, measure = last.by, last.measure
        elif last.op in ("count", "list") and last.unit == "port":
            by, measure = "host", "entries"
        elif last.op == "sum" or (last.op == "extreme"):
            by, measure = None, None
        else:
            return ("je ne vois pas sur quelles valeurs prendre cette statistique dans la question précédente",
                    "I cannot tell on which values to take this statistic in the previous question")
        spec, why = scan_stats.read_stat(text, f, scan, last.hosts, hosts_in(text, scan), "host", HOST_NOUN)
        if spec is None:
            return why
        if not spec["kinds"] and last.op == "stat":
            old = dict(last.stat)
            old.update({k: v for k, v in spec.items() if k != "kinds" and v is not None})
            spec = old
        elif not spec["kinds"]:
            return ("je ne vois pas quelle statistique est demandée", "I cannot tell which statistic is asked")
        q.op, q.by, q.measure, q.stat = "stat", by, measure, spec
        q.unit = "host" if by == "host" else (by or "number")
        if spec["kinds"] == ["mean"] and by is not None:
            q.op, q.stat = "avg", None
    q.origin = last.origin or last.text.strip()
    q.notes.append((f"suite de la question « {q.origin} »", f"follow-up of the question \"{q.origin}\""))
    if last.changes:
        q.notes.append((f"même hypothèse que la question précédente : {_say_changes(last.changes, 'fr')}",
                        f"same hypothesis as the previous question: {_say_changes(last.changes, 'en')}"))
    return q


def remember(ctx, q, result=None):
    """What a question leaves for the next ones: itself, the machines it named and those its answer gave."""
    if ctx is None or q is None or getattr(q, "op", "limit") in ("limit", "change"):
        return
    ctx.last = q
    ctx.named = list(q.hosts)
    ctx.answer = []
    if q.changes:
        ctx.changes = list(q.changes)
    if result is None:
        return
    if q.unit == "host" and q.op in ("count", "list", "yesno"):
        ctx.answer = [h for h in result.items if isinstance(h, str) or h is None]
    elif q.op == "best" and q.by == "host":
        ctx.answer = list(result.items)
    elif q.op == "rank" and q.by == "host" and result.items:
        top = [k for k, v in result.items if v == result.items[0][1]]
        ctx.answer = top
    elif q.op == "extreme" and result.items:
        ctx.answer = list(dict.fromkeys(e.host for e in result.items))
