"""Scan results taken at several moments: Monday and Tuesday, scan A and scan B, before and after a change, two
nmap runs. Each observation keeps the scan it belongs to; two scans are compared, never merged, so the same port
seen twice is no duplicate, and a port that changed between two days is no contradiction.

    marker(line)        a line that starts a scan of its own: "Lundi :", "## Scan B (depuis Internet)",
                        "Après la mise à jour :", "J-1", "23/12/2026 10:30", "Deuxième analyse", and nmap's
                        "Starting Nmap ... at 2026-12-23 10:30"
    assign(found, s)    each entry gets its scan (the marker before it, or its own date column), and the scans
                        their chronological order
    compare(scan, a, b) every port of either scan once: unchanged, open -> closed, closed -> open,
                        open -> filtered, filtered -> open, another change, newly observed, not observed in the
                        second scan, or undetermined (a state not given, or a machine the other scan left out)
    answer(...)         the questions: what changed, how much (absolute, in %), per machine or in all, which
                        ports are in both scans or in one only; the others are answered scan by scan

A machine is the same from one scan to the next by its name, or by its address when it has no name. Nothing here
uses the model or the network.
"""
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone

from vint.family import fold

# ------------------------------------------------------------------ markers
WEEKDAYS = {"lundi": 0, "mardi": 1, "mercredi": 2, "jeudi": 3, "vendredi": 4, "samedi": 5, "dimanche": 6,
            "monday": 0, "tuesday": 1, "wednesday": 2, "thursday": 3, "friday": 4, "saturday": 5, "sunday": 6}
DAY_NAMES = {0: ("lundi", "monday"), 1: ("mardi", "tuesday"), 2: ("mercredi", "wednesday"), 3: ("jeudi", "thursday"),
             4: ("vendredi", "friday"), 5: ("samedi", "saturday"), 6: ("dimanche", "sunday")}
RELDAYS = {"avant-hier": -2, "avant hier": -2, "day before yesterday": -2, "hier": -1, "yesterday": -1,
           "aujourd'hui": 0, "aujourd hui": 0, "aujourdhui": 0, "today": 0, "ce matin": 0, "this morning": 0,
           "cet apres-midi": 0.4, "cet apres midi": 0.4, "this afternoon": 0.4, "ce soir": 0.6, "this evening": 0.6, "tonight": 0.6,
           "demain": 1, "tomorrow": 1}
REL_ALIASES = {-2: ("avant-hier", "avant hier", "day before yesterday"), -1: ("hier", "yesterday"),
               0: ("aujourd'hui", "aujourd hui", "aujourdhui", "today", "ce matin", "this morning"),
               0.4: ("cet apres-midi", "this afternoon"), 0.6: ("ce soir", "tonight", "this evening"), 1: ("demain", "tomorrow")}
MONTHS = {"janv": 1, "jan": 1, "fev": 2, "feb": 2, "mars": 3, "mar": 3, "avr": 4, "apr": 4, "mai": 5, "may": 5, "juin": 6,
          "jun": 6, "juil": 7, "jul": 7, "aout": 8, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}
MONTH = r"(janv\w*|janvier|fevr?\w*|mars|avr\w*|mai|juin|juil\w*|aout|sept?\w*|oct\w*|nov\w*|dec\w*|jan\w*|feb\w*|mar\w*|apr\w*|may|jun\w*|jul\w*|aug\w*)"
ORDINALS = {"premier": 1, "premiere": 1, "1er": 1, "1re": 1, "1ere": 1, "first": 1, "initial": 1, "initiale": 1, "1st": 1,
            "deuxieme": 2, "2e": 2, "2eme": 2, "2nd": 2, "second": 2, "seconde": 2,
            "troisieme": 3, "3e": 3, "3eme": 3, "third": 3, "3rd": 3, "quatrieme": 4, "4e": 4, "4eme": 4, "fourth": 4, "4th": 4,
            "cinquieme": 5, "5e": 5, "5eme": 5, "fifth": 5, "5th": 5,
            "dernier": 99, "derniere": 99, "last": 99, "final": 99, "finale": 99}
OLDNEW = {"ancien": 0, "ancienne": 0, "old": 0, "older": 0, "previous": 0, "precedent": 0, "precedente": 0,
          "nouveau": 1, "nouvelle": 1, "new": 1, "newer": 1, "actuel": 1, "actuelle": 1, "current": 1, "latest": 1, "recent": 1}
NOUN = r"(?:scans?|releves?|analyses?|resultats?|results?|observations?|etats?|situations?|captures?|snapshots?|runs?|passages?|mesures?|" \
       r"inventaires?|sorties?|outputs?|audits?|controles?|verifications?|photos?|states?|surveys?|nmap|tcpcat)"
LINK = r"(?:\s+(?:du|de la|de l'|de|d'|des|of|from|on|at|taken|pris|fait|faite|realise|realisee|effectue|effectuee|lance|lancee|le|la|l'))*\s*"
TIME = r"(?:\s*(?:,|a|at|-|vers|@)?\s*(\d{1,2})\s*(?:h|:)\s*(\d{2})?(?::(\d{2}))?(?:\s*(?:z|utc|gmt|cet|cest|[+-]\d{2}:?\d{2}))?)?"
PART = {"matin": 0.2, "morning": 0.2, "midi": 0.5, "apres-midi": 0.6, "apres midi": 0.6, "afternoon": 0.6, "soir": 0.8, "evening": 0.8, "nuit": 0.9, "night": 0.9}
VWORDS = r"(?:internet|exterieur|externe|external|outside|wan|lan|reseau local|local network|interieur|interne|internal|inside|vpn|dmz|" \
         r"bastion|sonde|probe|localhost|cloud|bureau|office|datacenter|data center|site \w+|(?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})"
VANTAGE_LINE = re.compile(r"^\s*(?:[-*•·>]\s*)?[*_]{0,2}(?:point d'observation|point de vue|vantage(?: point)?|observe depuis|scanne depuis|scan lance depuis|"
                          r"lance depuis|scanned from|run from|scan(?:ned)? from|origine du scan|source du scan|depuis|from)[*_]{0,2}\s*[:=-]?\s*(?P<v>.{2,60}?)\s*[.]?\s*$")


@dataclass
class Mark:
    pos: int
    group: str  # date, weekday, relday, ba, seq, offset, ordinal, oldnew, time, run, field, start
    rank: tuple
    label: str
    vantage: str = ""
    when: str = ""  # an ISO date (and time) when the marker gives one

    @property
    def key(self):
        return (self.group, self.rank)


@dataclass
class Snapshot:
    id: str
    label: str
    group: str
    rank: tuple
    pos: int
    when: str = ""
    vantage: str = ""

    def as_dict(self):
        return {"id": self.id, "label": self.label, "kind": self.group, "when": self.when, "vantage": self.vantage}


def _clean(line):
    """(text, strong): the line without its bullets, heading marks and emphasis; strong when it is set apart (a
    heading, bold, a rule, or a colon at its end), which free wording needs to be a marker."""
    t = line.strip()
    strong = bool(re.match(r"^(?:#{1,6}\s|\*\*|__|={2,}|-{3,}|–{2,}|—)", t)) or bool(re.search(r"(?:\*\*|__|={2,}|-{3,}|:)\s*$", t))
    t = re.sub(r"^(?:[-*•·>]\s+|\d{1,2}[.)]\s+)", "", t)
    t = t.replace("**", "").replace("__", "").replace("`", "")
    t = re.sub(r"^[\s#=~\-–—|]+|[\s=~\-–—|:.;]+$", "", t)
    return t.strip(), strong


def _vantage(x):
    """The point of observation a few words name ("depuis Internet", "LAN", "203.0.113.5"), or ""."""
    x = x.strip().strip("()").strip().rstrip(":.")
    y = re.sub(r"^(?:(?:vu|vue|vus|vues|seen|scann\w*|lanc\w*|observ\w*|run|fait|faite)\s+)?(?:depuis|de|from|via|par|through|a travers|à travers)?\s*"
               r"(?:le |la |les |l'|l’|the |un |une )?", "", x, flags=re.I).strip()
    return y if y and re.search(rf"(?<![\w.:]){VWORDS}(?![\w.:])", fold(y)) else ""


def _split_vantage(t):
    """(text, vantage, extra): a point of observation said at the end of a marker is set apart."""
    m = re.search(r"\s*\(([^()]{1,60})\)\s*$", t)
    if m:
        v = _vantage(m.group(1))
        return t[:m.start()].strip(), v, "" if v else m.group(1).strip()
    m = re.search(r"\s*(?:[-–—,]\s*)?((?:(?:vu|vue|seen|scann\w*|lanc\w*|observ\w*)\s+)?(?:depuis|from|via|through)\s+.{2,50})$", t, re.I)
    if m:
        v = _vantage(m.group(1))
        if v:
            return t[:m.start()].strip(), v, ""
    return t, "", ""


def _year(y):
    if not y:
        return 0
    y = int(y)
    return y + 2000 if y < 100 else y


def _month(w):
    w = fold(w).rstrip(".")
    for k, v in MONTHS.items():
        if w.startswith(k):
            return v
    return None


def _hm(h, m, s=None):
    if h is None:
        return None
    h, m, s = int(h), int(m or 0), int(s or 0)
    return (h, m, s) if h < 24 and m < 60 and s < 60 else None


def _date(f):
    """(year, month, day, h, m, s, span) of the first date in a folded text, or None. Day before month when both
    could be ("05/06" is the 5th of June), month first when the day cannot be the month ("12/23")."""
    pats = [
        (rf"(?<![\d/.-])(\d{{4}})-(\d{{1,2}})-(\d{{1,2}})(?:[t ]+(\d{{1,2}})[:h](\d{{2}})(?::(\d{{2}}))?)?", "ymd"),
        (rf"(?:(?:mon|tue|wed|thu|fri|sat|sun)\w*\s+)?{MONTH}\.?\s+(\d{{1,2}})\s+(\d{{1,2}}):(\d{{2}})(?::(\d{{2}}))?\s+(\d{{4}})", "ctime"),
        (rf"(?<![\d/.:-])(\d{{1,2}})[/.](\d{{1,2}})(?:[/.](\d{{2,4}}))?(?![\d/.]*\d)" + TIME, "dmy"),
        (rf"(?<!\d)(\d{{1,2}})(?:er|st|nd|rd|th)?\s+{MONTH}\.?(?:\s+(\d{{4}}))?" + TIME, "dMy"),
        (rf"{MONTH}\.?\s+(\d{{1,2}})(?:st|nd|rd|th)?,?(?:\s+(\d{{4}}))?" + TIME, "Mdy"),
    ]
    for p, kind in pats:
        m = re.search(p, f)
        if not m:
            continue
        g = m.groups()
        if kind == "ymd":
            y, mo, d, hm = int(g[0]), int(g[1]), int(g[2]), _hm(g[3], g[4], g[5])
        elif kind == "ctime":
            mo, d, hm, y = _month(g[0]), int(g[1]), _hm(g[2], g[3], g[4]), int(g[5])
        elif kind == "dmy":
            a, b, y, hm = int(g[0]), int(g[1]), _year(g[2]), _hm(g[3], g[4], g[5])
            d, mo = (a, b) if b <= 12 else (b, a)
        elif kind == "dMy":
            d, mo, y, hm = int(g[0]), _month(g[1]), _year(g[2]), _hm(g[3], g[4], g[5])
        else:
            mo, d, y, hm = _month(g[0]), int(g[1]), _year(g[2]), _hm(g[3], g[4], g[5])
        if not mo or not 1 <= mo <= 12 or not 1 <= d <= 31:
            continue
        return (y, mo, d) + (hm or (0, 0, 0)) + (bool(hm), m.span())
    return None


def _iso(d):
    y, mo, dd, h, mi, s, has_time = d[:7]
    day = f"{y:04d}-{mo:02d}-{dd:02d}" if y else f"--{mo:02d}-{dd:02d}"
    return day + (f" {h:02d}:{mi:02d}" + (f":{s:02d}" if s else "") if has_time else "")


def _time_rank(f):
    m = re.search(r"(?<![\d:/.])(\d{1,2})\s*(?:h|:)\s*(\d{2})?(?![\d/])", f)
    if m and _hm(m.group(1), m.group(2)):
        h, mi, _ = _hm(m.group(1), m.group(2))
        return h * 60 + mi
    for w, v in PART.items():
        if re.search(rf"\b{w}\b", f):
            return int(v * 24 * 60)
    return 0


def marker(line, pos=0, loose=False):
    """The Mark a line sets when it starts a scan of its own, else None. loose: a value of a date or scan column,
    which needs no heading nor colon."""
    t, strong = _clean(line)
    if not t or len(t) > 90 or "?" in t or re.search(r"\b\d{1,5}\s*/\s*(?:tcp|udp|sctp)\b", t, re.I):
        return None
    t, vantage, extra = _split_vantage(t)
    f = fold(t)
    same = len(f) == len(t)
    lead = re.match(rf"^(?:(?:le|la|les|un|une|the|a)\s+|l')?(?:{NOUN}{LINK})?", f)
    noun = bool(lead and re.search(NOUN, lead.group(0)))
    i = lead.end() if lead else 0
    core = f[i:].strip()
    off = i + (len(f[i:]) - len(f[i:].lstrip()))

    def label(a=None, b=None, whole=False):
        if whole or not same or a is None:
            x = t
        else:
            x = t[off + a:off + b] if b is not None else t[off + a:]
        x = x.strip(" ,:-")
        return (x[:1].upper() + x[1:]) if x else t

    if not core:
        return None
    # a date, with or without a weekday before it: "23/12/2026 10:30", "lundi 22 décembre", "2026-12-23T10:30Z"
    d = _date(core)
    if d:
        a, b = d[7]
        before = core[:a].strip(" ,")
        after = core[b:].strip(" ,")
        if (not before or before in WEEKDAYS or re.fullmatch(r"(?:le|du|the|on)(?:\s+\w+)?", before)) and \
                (not after or re.fullmatch(r"(?:z|utc|gmt|cet|cest|[+-]\d{2}:?\d{2}|matin|soir|morning|evening)", after)):
            return Mark(pos, "date", d[:6], label(0, None) if before in WEEKDAYS or not before else label(a, None), vantage, _iso(d))
    m = re.fullmatch(rf"(?:le\s+)?(lundi|mardi|mercredi|jeudi|vendredi|samedi|dimanche|monday|tuesday|wednesday|thursday|friday|saturday|sunday)"
                     rf"(?:\s+(?:dernier|prochain|last|next))?(?:\s+(?:matin|midi|apres-midi|apres midi|soir|nuit|morning|afternoon|evening|night))?{TIME}", core)
    if m:
        return Mark(pos, "weekday", (WEEKDAYS[m.group(1)], _time_rank(core)), label(m.start(1) if m.start(1) >= 0 else 0, None), vantage)
    m = re.fullmatch(rf"({'|'.join(sorted(map(re.escape, RELDAYS), key=len, reverse=True))}){TIME}", core)
    if m:
        return Mark(pos, "relday", (RELDAYS[m.group(1)], _time_rank(core[m.end(1):])), label(0, None), vantage)
    m = re.fullmatch(r"(?:jour\s+)?(j|d)\s*(?:([+-])\s*(\d{1,3}))?|(t)\s*(?:([+-])\s*(\d{1,3})|(\d))", core)
    bare_letter = m is not None and not (m.group(2) or m.group(5) or m.group(7))
    if m and noun and bare_letter:
        m = None  # "Scan D" is the fourth scan, not D-day
    if m and (m.group(2) or m.group(4) or strong or loose or core.startswith("jour") or core == "j"):
        n = int(m.group(3) or m.group(6) or m.group(7) or 0) * (-1 if (m.group(2) or m.group(5)) == "-" else 1)
        return Mark(pos, "offset", (n,), label(0, None).upper() if len(core) <= 6 else label(0, None), vantage)
    if noun or loose:
        m = re.fullmatch(r"(?:n°|no\.?|numero|number|#)?\s*([a-h]|\d{1,2})", core)
        if m:
            x = m.group(1)
            rank = (0, int(x)) if x.isdigit() else (1, ord(x) - ord("a"))
            return Mark(pos, "seq", rank, label(whole=True) if noun else label(0, None).upper(), vantage)
    ords = "|".join(sorted(map(re.escape, ORDINALS), key=len, reverse=True))
    olds = "|".join(sorted(map(re.escape, OLDNEW), key=len, reverse=True))
    for table, group, pat in ((ORDINALS, "ordinal", ords), (OLDNEW, "oldnew", olds)):
        m = re.fullmatch(rf"(?:(?:le|la|l'|the)\s+)?({pat})\s+{NOUN}(?:\s+.{{0,30}})?|(?:(?:le|la|l'|the)\s+)?{NOUN}\s+(?:plus\s+)?({pat})", f)
        if m:
            w = m.group(1) or m.group(2)
            if m.group(1) and m.end(1) < len(f) and not strong and len(f) - m.end(1) > 20:
                continue
            return Mark(pos, group, (table[w],), label(whole=True), vantage)
    m = re.fullmatch(r"(avant|apres|before|after)(?:\s+(.{1,60}))?", core)
    rest = m.group(2) if m else None
    if rest and (re.match(r"(?:de|d'|avoir|etre|que|qu'|doing|having|being|that|the scan)\b", rest) or "," in rest or len(rest.split()) > 6):
        m = None  # "Avant de commencer, voici le scan :" is no scan of its own
    if m and (strong or loose or not m.group(2)):
        return Mark(pos, "ba", (0 if m.group(1) in ("avant", "before") else 1,), label(whole=True), vantage)
    if noun or strong or loose:
        m = re.fullmatch(rf"(?:a\s+|at\s+|vers\s+)?(\d{{1,2}})\s*(?:h|:)\s*(\d{{2}})?", core)
        if m and _hm(m.group(1), m.group(2)):
            return Mark(pos, "time", (_time_rank(core),), label(0, None), vantage)
    return None


def nmap_start(line, pos):
    """nmap's first line, "Starting Nmap 7.94 ( https://nmap.org ) at 2026-12-23 10:30 CET": a run of its own."""
    m = re.match(r"^\s*Starting Nmap\b.*?\bat\s+(.+?)\s*$", line, re.I)
    if not m:
        return None
    d = _date(fold(m.group(1)))
    if d:
        return Mark(pos, "date", d[:6], _iso(d), "", _iso(d))
    return Mark(pos, "run", (pos,), m.group(1).strip())


def vantage_line(line):
    """The point of observation a line of its own gives ("Point d'observation : Internet", "Depuis : LAN"), or ""."""
    t, _ = _clean(line)
    f = fold(t)
    m = VANTAGE_LINE.match(f)
    if not m or "?" in t:
        return ""
    v = _vantage(m.group("v"))
    if not v:
        return ""
    # the same words as written
    i = fold(t).find(fold(v))
    return t[i:i + len(v)] if i >= 0 and len(fold(t)) == len(t) else v


def value_mark(value, pos):
    """The Mark of a date or scan column's value ("2026-12-23", "lundi", "A", "scan 2")."""
    v = str(value).strip()
    if not v:
        return None
    m = marker(v, pos, loose=True)
    if m is None:
        d = _date(fold(v))
        if d:
            m = Mark(pos, "date", d[:6], v, "", _iso(d))
    if m is not None and m.group == "date" and re.search(r"[A-Za-z]{3}", v) and m.when:
        m.label = m.when  # "Tue Dec 23 10:30:00 2026" (nmap's XML) is said as "2026-12-23 10:30", in any language
    if m is None and re.fullmatch(r"\d{9,10}(?:\.\d+)?", v):  # a Unix time, as nmap's XML gives it
        dt = datetime.fromtimestamp(float(v), tz=timezone.utc)
        m = Mark(pos, "date", (dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second), dt.strftime("%Y-%m-%d %H:%M UTC"), "",
                 dt.strftime("%Y-%m-%d %H:%M"))
    return m or Mark(pos, "field", (fold(v),), v)


# ------------------------------------------------------------------ which scan each entry belongs to
MAX_SNAPSHOTS = 12


def assign(found, s):
    """Each entry gets its scan (e.snap), the scans their order (s.snapshots, oldest first). Fewer than two scans:
    nothing changes, the data is one scan as before."""
    marks = sorted(s.marks, key=lambda m: m.pos)
    by_value = {}
    start = Mark(-1, "start", (0,), "")

    def by_pos(pos):
        last = None
        for m in marks:
            if m.pos <= pos:
                last = m
            else:
                break
        return last

    def mark_of(e, pos):
        if e.when:
            if e.when not in by_value:
                by_value[e.when] = value_mark(e.when, pos)
            return by_value[e.when]
        return by_pos(pos) or start

    owner = [mark_of(e, pos) for pos, e in found]
    first = {}
    for m in owner + marks:
        if m.key not in first or (m.pos >= 0 and (first[m.key].pos < 0 or m.pos < first[m.key].pos)):
            first[m.key] = m
    used = {m.key for m in owner}
    keys = [k for k in first if k in used or any(m.key == k for m in marks)]
    if start.key in keys and start.key not in used:
        keys.remove(start.key)
    s.snapshots = []
    if len(keys) < 2:
        for _, e in found:
            e.snap = None
        return
    groups = {k[0] for k in keys}
    appearance = sorted(keys, key=lambda k: (first[k].pos, k[1]))
    if len(groups) == 1 and next(iter(groups)) not in ("field", "run", "start"):
        order = sorted(keys, key=lambda k: k[1])
        if next(iter(groups)) == "weekday" and order != appearance:
            s.notes.append(("Ordre des relevés supposé : jours d'une même semaine, du lundi au dimanche.",
                            "Order of the scans assumed: days of one week, Monday to Sunday."))
    else:
        order = appearance
    order = order[:MAX_SNAPSHOTS]
    ids = {k: f"s{i + 1}" for i, k in enumerate(order)}
    for k in order:
        m = first[k]
        label = m.label or ("Premier relevé (sans repère)" if k == start.key else f"Relevé {len(s.snapshots) + 1}")
        s.snapshots.append(Snapshot(ids[k], label, k[0], k[1], m.pos, m.when, m.vantage))
    if len({x.label for x in s.snapshots}) < len(s.snapshots):  # two scans written alike: told apart by their rank
        for i, x in enumerate(s.snapshots):
            x.label = f"{x.label} ({i + 1})"
    for (pos, e), m in zip(found, owner):
        e.snap = ids.get(m.key)
    # what was said apart from the entries: a point of observation, a machine named, ports not listed
    snap_at = lambda pos: ids.get((by_pos(pos) or start).key)
    for pos, v in s.vantages:
        sid = snap_at(pos)
        x = next((x for x in s.snapshots if x.id == sid), None)
        if x is not None and not x.vantage:
            x.vantage = v
    for _, e in found:
        if e.seen_from and e.snap:
            x = next(x for x in s.snapshots if x.id == e.snap)
            x.vantage = x.vantage or e.seen_from
    s.hidden_snap = [snap_at(p) for p in s.hidden_at]
    s.declared_in = {}
    for pos, h in s.decl_at:
        s.declared_in.setdefault(snap_at(pos), []).append(h)


def at(scan, sid):
    """The data of one scan, as a scan of its own (the usual answers then work on it unchanged)."""
    from vint.solve.scan import Scan
    sub = Scan()
    sub.entries = [e for e in scan.entries if e.snap == sid]
    sub.repeats = [e for e in scan.repeats if e.snap == sid]
    sub.unread = list(scan.unread)  # a line not understood is in no scan for sure: every result says it
    sub.hidden = [h for h, w in zip(scan.hidden, scan.hidden_snap) if w == sid]
    sub.sources = list(scan.sources)
    sub.spans = list(scan.spans)
    sub.declared = list(dict.fromkeys(scan.declared_in.get(sid, [])))
    sub.notes = list(scan.notes)
    return sub


def snapshot(scan, sid):
    return next((x for x in scan.snapshots if x.id == sid), None)


def of_scan(x, lang):
    """"le relevé de lundi", "le relevé du 2026-12-23", "le relevé « Scan A »"; "the Monday scan", "the scan A"."""
    if lang != "fr":
        return f"the {x.label} scan"
    w = said(x, lang)
    if x.group in ("weekday",):
        return f"le relevé de {w}"
    if x.group == "relday":
        return f"le relevé d'{w}" if w[:1] in "aeiouh" else f"le relevé de {w}"
    if x.group in ("date", "time"):
        return f"le relevé du {w}"
    return f"le relevé « {x.label} »"


def said(x, lang):
    """A scan's name inside a sentence: "lundi", "hier", "avant la mise à jour" (a day takes no capital in French)."""
    if lang == "fr" and x.group in ("weekday", "relday", "ba", "ordinal", "oldnew") and x.label[:1].isupper() and not x.label[1:2].isupper():
        return x.label[:1].lower() + x.label[1:]
    return x.label


# ------------------------------------------------------------------ comparing two scans
KINDS = ("closed", "opened", "filtered", "unfiltered", "changed", "new", "gone", "unknown", "unchanged")
KIND_WORDS = {
    "unchanged": ("inchangé", "unchanged"), "closed": ("ouvert → fermé", "open → closed"), "opened": ("fermé → ouvert", "closed → open"),
    "filtered": ("ouvert → filtré", "open → filtered"), "unfiltered": ("filtré → ouvert", "filtered → open"),
    "changed": ("autre changement d'état", "other state change"), "new": ("nouvellement observé", "newly observed"),
    "gone": ("non observé dans le second relevé", "not observed in the second scan"), "unknown": ("état indéterminé", "state undetermined"),
}
DETERMINED = ("open", "closed", "filtered", "unfiltered")
STATE_KINDS = ("closed", "opened", "filtered", "unfiltered", "changed")  # a port seen in both scans, in another state


def machine_id(host):
    """The same machine from one scan to the next: by its name, else by its address."""
    from vint.solve.scan import host_parts
    n, ip = host_parts(host)
    return fold(n) if n else (ip or "")


def _state(e):
    """The state an entry gives for sure, else None (not given, contradictory, or open|filtered)."""
    if e is None or e.clash or e.state not in DETERMINED:
        return None
    return e.state


@dataclass
class Transition:
    machine: str
    host_a: str
    host_b: str
    port: int
    proto: str
    before: str  # the state in the first scan (None: not observed, or not determined)
    after: str
    seen_a: bool
    seen_b: bool
    service_a: str
    service_b: str
    kind: str
    why: str = ""  # absent_a, absent_b, state_a, state_b, hidden_b

    @property
    def host(self):
        return self.host_b or self.host_a

    def label(self):
        return f"{self.port}/{self.proto}" if self.proto else str(self.port)

    def as_dict(self):
        from vint.solve.scan import host_parts
        n, ip = host_parts(self.host)
        return {"machine": self.machine, "host": self.host, "name": n, "ip": ip, "ip_a": host_parts(self.host_a)[1] if self.host_a else None,
                "ip_b": host_parts(self.host_b)[1] if self.host_b else None, "port": self.port, "proto": self.proto,
                "before": self.before, "after": self.after, "seen_a": self.seen_a, "seen_b": self.seen_b,
                "service": self.service_b or self.service_a, "service_a": self.service_a, "service_b": self.service_b,
                "kind": self.kind, "why": self.why}


@dataclass
class Comparison:
    a: Snapshot
    b: Snapshot
    rows: list = field(default_factory=list)
    machines: list = field(default_factory=list)  # [{id, host, name, ip_a, ip_b, open_a, open_b, changes, in_a, in_b}]
    counts: dict = field(default_factory=dict)  # per scan: {"a": reading, "b": reading}
    caveats: list = field(default_factory=list)  # [(code, details)]
    check: dict = field(default_factory=dict)

    def by_kind(self):
        c = Counter(t.kind for t in self.rows)
        return {k: c[k] for k in KINDS}

    def variation(self, state="open", host=None):
        sel = (lambda t: True) if host is None else (lambda t: t.machine == host)
        old = sum(1 for t in self.rows if sel(t) and t.seen_a and t.before == state)
        new = sum(1 for t in self.rows if sel(t) and t.seen_b and t.after == state)
        return variation(old, new)

    def as_dict(self):
        return {"a": self.a.id, "b": self.b.id, "labels": [self.a.label, self.b.label], "rows": [t.as_dict() for t in self.rows],
                "machines": self.machines, "kinds": self.by_kind(), "counts": self.counts,
                "variation": {st: self.variation(st) for st in ("open", "closed", "filtered")},
                "caveats": [{"code": c, **d} for c, d in self.caveats], "check": self.check}


def variation(old, new):
    """(new - old) / old × 100; with no old value the percentage is not defined, and said so."""
    d = new - old
    return {"old": old, "new": new, "abs": d, "pct": None if old == 0 else round(d / old * 100, 4)}


def _seen_state(e):
    """The state an observation counts in: its own, or None when contradictory (as the usual counts do)."""
    return None if e is None or e.clash else e.state


def compare(scan, a, b):
    """Every port of the two scans once, with what became of it, and what the comparison can and cannot say."""
    from vint.solve.scan import host_parts, reading
    sa, sb = snapshot(scan, a), snapshot(scan, b)
    ea = [e for e in scan.entries if e.snap == a]
    eb = [e for e in scan.entries if e.snap == b]
    ma = {machine_id(e.host) for e in ea} | {machine_id(h) for h in scan.declared_in.get(a, [])}
    mb = {machine_id(e.host) for e in eb} | {machine_id(h) for h in scan.declared_in.get(b, [])}
    hidden_b = {}
    for (h, n, st), w in zip(scan.hidden, scan.hidden_snap):
        if w == b:
            hidden_b[machine_id(h)] = hidden_b.get(machine_id(h), []) + [(n, st)]
    key = lambda e: (machine_id(e.host), e.port, e.proto or "")
    da, db = {key(e): e for e in ea}, {key(e): e for e in eb}
    rows = []
    for k in list(da) + [k for k in db if k not in da]:
        x, y = da.get(k), db.get(k)
        before, after = _seen_state(x), _seen_state(y)
        why = ""
        if x is not None and y is not None:
            s1, s2 = _state(x), _state(y)
            if s1 is None or s2 is None:
                kind, why = "unknown", "state_a" if s1 is None else "state_b"
            elif s1 == s2:
                kind = "unchanged"
            else:
                kind = {("open", "closed"): "closed", ("closed", "open"): "opened", ("open", "filtered"): "filtered",
                        ("filtered", "open"): "unfiltered"}.get((s1, s2), "changed")
        elif y is None:
            if k[0] not in mb:
                kind, why = "unknown", "absent_b"
            else:
                kind, why = "gone", "hidden_b" if hidden_b.get(k[0]) else ""
        else:
            kind, why = ("unknown", "absent_a") if k[0] not in ma else ("new", "")
        rows.append(Transition(k[0], x.host if x else None, y.host if y else None, k[1], k[2] or None, before, after,
                               x is not None, y is not None, x.service if x else None, y.service if y else None, kind, why))
    c = Comparison(sa, sb, rows)
    sub_a, sub_b = at(scan, a), at(scan, b)
    c.counts = {"a": reading(sub_a), "b": reading(sub_b)}
    machines = list(dict.fromkeys([t.machine for t in rows] + sorted(ma | mb)))
    for mid in machines:
        ts = [t for t in rows if t.machine == mid]
        ha = next((t.host_a for t in ts if t.host_a), None) or next((h for h in scan.declared_in.get(a, []) if machine_id(h) == mid), None)
        hb = next((t.host_b for t in ts if t.host_b), None) or next((h for h in scan.declared_in.get(b, []) if machine_id(h) == mid), None)
        host = hb or ha
        n, _ = host_parts(host)
        v = c.variation("open", mid)
        c.machines.append({"id": mid, "host": host, "name": n, "ip_a": host_parts(ha)[1] if ha else None, "ip_b": host_parts(hb)[1] if hb else None,
                           "open_a": v["old"], "open_b": v["new"], "abs": v["abs"], "pct": v["pct"], "in_a": mid in ma, "in_b": mid in mb,
                           "changes": sum(1 for t in ts if t.kind not in ("unchanged", "unknown"))})
    # what the comparison cannot say for sure
    if sa.vantage and sb.vantage and fold(sa.vantage) != fold(sb.vantage):
        c.caveats.append(("vantage", {"a": sa.vantage, "b": sb.vantage}))
    elif bool(sa.vantage) != bool(sb.vantage):
        c.caveats.append(("vantage_half", {"a": sa.vantage, "b": sb.vantage}))
    for side, other, name in (("a", mb, "absent_b"), ("b", ma, "absent_a")):
        mine = ma if side == "a" else mb
        gone = [m for m in machines if m in mine and m not in other]
        if gone:
            c.caveats.append((name, {"machines": [next(x["host"] for x in c.machines if x["id"] == m) for m in gone]}))
    for x in c.machines:
        if x["ip_a"] and x["ip_b"] and x["ip_a"] != x["ip_b"]:
            c.caveats.append(("ip_changed", {"machine": x["name"] or x["id"], "a": x["ip_a"], "b": x["ip_b"]}))
    if scan.unread:
        c.caveats.append(("unread", {"lines": len(scan.unread)}))
    # every observation of either scan in one transition, and the counts of each scan found again from them
    placed_a, placed_b = sum(t.seen_a for t in rows), sum(t.seen_b for t in rows)
    again = all(c.variation(st)["old"] == c.counts["a"][st] and c.variation(st)["new"] == c.counts["b"][st] for st in ("open", "closed", "filtered"))
    c.check = {"observations_a": len(ea), "observations_b": len(eb), "placed_a": placed_a, "placed_b": placed_b,
               "counts_again": again, "ok": placed_a == len(ea) and placed_b == len(eb) and again and not scan.unread}
    return c


# ------------------------------------------------------------------ the questions
ORD_WORDS = {0: r"premier|premiere|1er|1re|1ere|first|initial|initiale", 1: r"deuxieme|2e|2eme|second|seconde|2nd",
             2: r"troisieme|3e|3eme|third|3rd", 3: r"quatrieme|4e|4eme|fourth|4th", 4: r"cinquieme|5e|5eme|fifth|5th"}
MONTH_WORDS = {1: r"janv\w*|jan\w*", 2: r"fevr?\w*|feb\w*", 3: r"mars|mar\w*", 4: r"avr\w*|apr\w*", 5: r"mai|may", 6: r"juin|jun\w*",
               7: r"juil\w*|jul\w*", 8: r"aout|aug\w*", 9: r"sept?\w*", 10: r"oct\w*", 11: r"nov\w*", 12: r"dec\w*"}
BOTH = re.compile(r"\b(?:toujours|encore|still|les deux|both|a la fois|in both|dans chacun|dans les deux|en commun|communs?|in common|"
                  r"reste\w*|remain\w*|stay\w*|demeur\w*|deux fois|chaque fois|each time|every time)\b")
GONE = re.compile(r"n'(?:est|etait|etaient|sont|ont) plus|\bne (?:sont|est|l'est|le sont) plus|\bplus (?:ouverts?|fermes?|filtres?|accessibles?|joignables?|"
                  r"present\w*|visibles?|observ\w*|la|listes?)\b|\bno longer\b|\banymore\b|\bdisparu\w*|\bdisappear\w*|\bvanish\w*|\bmanquant\w*|\bmissing\b")
NEW = re.compile(r"\bnouveaux?\b|\bnouvelles?\b|\bnouvellement\b|\bapparu\w*|\bappear\w*|\bnew(?:ly)?\b|n'etai\w* pas|\bweren't\b|\bwasn't\b|\bpas encore\b")
VARY = re.compile(r"\bvariation\w*|\bvari\w*|\bevolu\w*|\baugment\w*|\bdiminu\w*|\bhausse\w*|\bbaisse\w*|\bincreas\w*|\bdecreas\w*|\bgrew\b|\bgrow\w*|"
                  r"\bdrop\w*|\bprogress\w*|\ben plus\b|\ben moins\b|\bde plus\b|\bde moins\b|\bdelta\b|\becart\w*|\bdifference de\b|\bdifference in\b|"
                  r"\bpourcent\w*|%|\bpercent\w*|\btaux\b|\brate\b")
PCT = re.compile(r"\bpourcent\w*|%|\bpercent\w*|\btaux\b|\brate\b|\bproportion")
CHANGE = re.compile(r"\bchang\w*|\bmodifi\w*|\bbouge\w*|\btransition\w*|\bdifferences?\b|\bdevenu\w*|\bbecame\b|\bbecome\b|\bpasse\w* (?:de|a|en|du)\b|"
                    r"\bwent from\b|\bswitch\w*|\binchang\w*|\bunchanged\b|\bstables?\b|\bidentiques? (?:aux deux|les deux)")
WEAK = re.compile(r"\bcompar\w*|\bdepuis\b|\bsince\b|\bpar rapport\b|\bversus\b|\bvs\b|\bentre\b|\bbetween\b|\bmemes?\b|\bsame\b|\bidentiques?\b|"
                  r"\b(?:plus|moins|autant|more|less|fewer)\b[^.?!]{0,30}\b(?:que|qu'|than)")
# two scans named and set against each other: "plus de ports ouverts mardi que lundi", "les mêmes que lundi"
MORE = re.compile(r"\b(?:plus|moins|autant|more|less|fewer)\b[^.?!]{0,30}\b(?:que|qu'|than)")
AGAINST = re.compile(r"\bcompar\w*|\bmemes?\b|\bsame\b|\bidentiques?\b|\bpar rapport\b|\bversus\b|\bvs\b|" + MORE.pattern)
COUNT = re.compile(r"\bcombien\b|\bnombre\b|\bhow many\b|\bcount\b|\btotal\b|\bcompte\w*\b")
TURNED = re.compile(r"(?:\b(?:ont|a|ont-ils|ont-elles|ont-elles)\s+ete|\bse sont|\bs'est|\b(?:sont|est)\s+(?:devenus?|devenues?|passes?|passees?)|\bdevenus?|\bdevenues?|"
                    r"\bpasses?|\bpassees?|\b(?:have|has)\s+been|\bgot|\bbecame|\bbecome|\bturned|\bwent)\s+"
                    r"(?:(?:de\s+\w+\s+)?a\s+|en\s+|to\s+|from\s+\w+\s+to\s+)?(fermes?|fermees?|ouverts?|ouvertes?|filtres?|filtrees?|bloques?|closed|opened|open|filtered|blocked)\b")
PER_MACHINE = re.compile(r"\bpar (?:machine|serveur|hote|equipement|poste|ip)\b|\bpour chaque (?:machine|serveur|hote)\b|\bmachine par machine\b|"
                         r"\bper (?:host|machine|server)\b|\bfor each (?:host|machine|server)\b|\beach (?:host|machine|server)\b|\bchaque (?:machine|serveur)\b")
MOST = re.compile(r"\b(?:quel|quelle|quels|quelles|which|what)\b.{0,40}\b(?:machines?|serveurs?|hotes?|hosts?|servers?|equipements?|postes?)\b.{0,40}"
                  r"\b(?:le plus|la plus|most|le moins|la moins|least)\b")
STATE_OF = [(re.compile(r"\bouvert\w*|\bopen\w*|\bexpos\w*|\baccessibles?\b|\bjoignables?\b|\breachable\b"), "open"),
            (re.compile(r"\bferm\w*|\bclos\w*"), "closed"), (re.compile(r"\bfiltr\w*|\bfilter\w*|\bbloqu\w*|\bblock\w*"), "filtered")]


def _states_in(f):
    return [st for rx, st in STATE_OF if rx.search(f)]


def aliases(scan):
    """[(pattern on the folded question, scan id)]: the ways a question names each scan."""
    out, snaps = [], scan.snapshots
    dates = Counter(x.rank[:3] for x in snaps if x.group == "date")
    for i, x in enumerate(snaps):
        g, r, pats = x.group, x.rank, []
        if g == "weekday":
            pats += [rf"\b{w}\b" for w in DAY_NAMES[r[0]]]
        elif g == "relday":
            pats += [rf"(?<![\w-]){re.escape(w)}(?![\w-])" for w in REL_ALIASES.get(r[0], ())]
        elif g == "ba":
            pats.append(r"\b(?:avant|before)\b(?! de\b)" if r[0] == 0 else r"\b(?:apres|after)\b")
        elif g == "offset":
            k = r[0]
            pats.append(rf"(?<![\w-])(?:jour\s+)?j\s*{'-' if k < 0 else '[+]'}\s*{abs(k)}(?!\d)" if k else r"(?<![\w-])(?:jour\s+j|j\s*0?)(?![\w+-])")
        elif g == "seq":
            tok = str(r[1]) if r[0] == 0 else chr(ord("a") + r[1])
            pats.append(rf"\b{NOUN}\s*(?:n°|no\.?|#)?\s*{tok}\b")
        elif g == "date":
            y, mo, d, h, mi, _ = r
            day = [rf"(?<![\d/.-])0?{d}[/.]0?{mo}(?:[/.]\d{{2,4}})?(?!\d)", rf"(?<!\d)0?{d}(?:er)?\s+(?:{MONTH_WORDS[mo]})",
                   rf"(?:{MONTH_WORDS[mo]})\s+0?{d}(?!\d)"] + ([rf"\b{y}-0?{mo}-0?{d}\b"] if y else [])
            if dates[r[:3]] > 1:  # two scans the same day: told apart by the time
                tm = rf"(?<!\d)0?{h}\s*(?:h|:)\s*{mi:02d}" if mi else rf"(?<!\d)0?{h}\s*(?:h|:)(?:\s*00)?(?!\d)"
                pats += [rf"(?:{p}).{{0,15}}{tm}" for p in day] + [tm]
            else:
                pats += day
            pats.append(rf"(?<![\w-]){DAY_NAMES[datetime(y or 2000, mo, d).weekday()][0]}(?![\w-])" if y and dates[r[:3]] == 1 else r"(?!x)x")
        elif g == "time":
            h, mi = divmod(r[0], 60)
            pats.append(rf"(?<!\d)0?{h}\s*(?:h|:)\s*{mi:02d}" if mi else rf"(?<!\d)0?{h}\s*(?:h|:)(?:\s*00)?(?!\d)")
        lab = fold(x.label)
        if len(lab) >= 5 and g not in ("date", "time", "weekday", "relday"):
            pats.append(rf"(?<![\w-]){re.escape(lab)}(?![\w-])")
        if i in ORD_WORDS:  # by its place: "le premier scan", "the second scan"
            pats += [rf"\b(?:{ORD_WORDS[i]})\s+{NOUN}", rf"\b{NOUN}\s+(?:{ORD_WORDS[i]})\b"]
        if i == len(snaps) - 1:
            pats += [rf"\b(?:dernier|derniere|last|latest|final|finale|nouveau|nouvelle|new|newer|actuel|actuelle|current|recent|plus recent)\s+{NOUN}",
                     rf"\b{NOUN}\s+(?:actuel|actuelle|final|finale|le plus recent|current|recent|d'aujourd'hui)\b"]
        if i == len(snaps) - 2:
            pats += [rf"\b(?:precedent|precedente|ancien|ancienne|previous|old|older|avant-dernier)\s+{NOUN}",
                     rf"\b{NOUN}\s+(?:precedent|precedente|previous|anterieur|d'avant)\b"]
        out += [(p, x.id) for p in pats]
    return out


def refs_in(f, scan):
    """[(start, end, scan id)] of the scans a folded question names, first named first, without overlaps."""
    hits = []
    for p, sid in aliases(scan):
        for m in re.finditer(p, f):
            hits.append((m.start(), m.end(), sid))
    hits.sort(key=lambda h: (h[0], -(h[1] - h[0])))
    out, end = [], -1
    for a, b, sid in hits:
        if a >= end:
            out.append((a, b, sid))
            end = b
    return out


@dataclass
class TimeQuery:
    op: str  # changes, count_changes, variation, both, only, most_changed
    a: str
    b: str
    kinds: tuple = ()  # the transitions asked (changes, count_changes); () = every change
    after: str = None  # "ont été fermés": the state after, not the one before
    state: str = "open"
    unit: str = "port"  # variation: port, host, service
    hosts: tuple = ()  # machine ids
    per_machine: bool = False
    pct: bool = False
    least: bool = False
    first: str = None  # only: in this scan...
    second: str = None  # ...and not in that one
    text: str = ""


def parse(sentence, scan):
    """The TimeQuery of a sentence that compares scans, else None (it asks something of one scan, or of each)."""
    from vint.solve import scan_query
    f = fold(sentence)
    refs = refs_in(f, scan)
    blank = f
    for a, b, _ in refs:
        blank = blank[:a] + " " * (b - a) + blank[b:]
    ids = list(dict.fromkeys(sid for _, _, sid in refs))
    order = [x.id for x in scan.snapshots]
    strong = CHANGE.search(blank) or VARY.search(blank) or BOTH.search(blank) or GONE.search(blank) or NEW.search(blank) or TURNED.search(blank)
    # "nouveaux ports" asks what appeared; "le nouveau scan" names a scan (taken out above)
    if not (strong or len(ids) >= 2 or (ids and WEAK.search(blank))):
        return None
    if len(ids) >= 2 and not strong and not COUNT.search(blank) and not AGAINST.search(blank) and not re.search(r"mais (?:pas|plus|non)|but not|and not|et pas|sauf|except", blank):
        return None  # "Liste les ports ouverts lundi et mardi": each scan's list
    if len(ids) >= 2:
        a, b = sorted(ids[:2], key=order.index)
    elif ids:
        r = ids[0]
        if r == order[-1] and len(order) > 1 and not re.search(r"\bdepuis\b|\bsince\b|\bpar rapport\b|\bcompared\b", blank):
            a, b = order[order.index(r) - 1], r  # "qu'est-ce qui a changé mardi ?": from the scan before
        else:
            a, b = r, (order[-1] if r != order[-1] else order[-2])
            a, b = sorted((a, b), key=order.index)
    else:
        a, b = order[0], order[-1]
    states = _states_in(blank)
    st = states[0] if states else "open"
    hosts = tuple(dict.fromkeys(machine_id(h) for _, _, h in scan_query.hosts_in(sentence, scan)))
    q = TimeQuery("changes", a, b, state=st, hosts=hosts, per_machine=bool(PER_MACHINE.search(blank)), pct=bool(PCT.search(blank)), text=sentence)
    turned = TURNED.search(blank)
    if MOST.search(blank) and (CHANGE.search(blank) or VARY.search(blank) or re.search(r"\bevolu|\bbouge", blank)):
        q.op, q.least = "most_changed", bool(re.search(r"\b(?:le moins|la moins|least)\b", blank))
    elif len(ids) >= 2 and re.search(r"mais (?:pas|plus|non)|but not|and not|et pas|sauf|except", blank):
        q.op, q.first, q.second = "only", ids[0], ids[1]
    elif BOTH.search(blank) and not GONE.search(blank):
        q.op = "both"
    elif GONE.search(blank) and not re.search(r"\bdisparu\w*|\bdisappear\w*|\bvanish\w*|\bmanquant\w*|\bmissing\b|plus (?:present\w*|visibles?|observ\w*|la|listes?)", blank):
        q.op, q.first, q.second = "only", a, b  # "ne sont plus ouverts": open before, not after
    elif NEW.search(blank) and states and not turned:
        q.op, q.first, q.second = "only", b, a  # "nouveaux ports ouverts": open after, not before
    elif COUNT.search(blank) and (turned or re.search(r"\bchang\w*|\bmodifi\w*|\bbouge\w*|\bnouveaux?\b|\bnew\b|\bdisparu\w*|\bdisappear\w*", blank)):
        q.op = "count_changes"
    elif VARY.search(blank) or COUNT.search(blank) or MORE.search(blank):
        q.op = "variation"
        if re.search(r"\bmachines?\b|\bserveurs?\b|\bhotes?\b|\bhosts?\b|\bservers?\b", blank) and not re.search(r"\bports?\b", blank):
            q.unit = "host"
        elif re.search(r"\bservices?\b", blank) and not re.search(r"\bports?\b", blank):
            q.unit = "service"
    if q.op in ("changes", "count_changes"):
        if turned:
            q.after = next(st for rx, st in STATE_OF if rx.search(turned.group(1)))
        elif re.search(r"\binchang\w*|\bunchanged\b|\bstables?\b|n'ont pas change|did not change|didn't change|\bidentiques?\b", blank):
            q.kinds = ("unchanged",)
        elif re.search(r"\bindetermin\w*|\bincertain\w*|\bundetermined\b|\binconnu\w*|\bunknown\b", blank):
            q.kinds = ("unknown",)
        elif re.search(r"\bchang\w* d'?\s*etats?\b|\bstate changes?\b|\bchanged (?:their |its )?states?\b", blank):
            q.kinds = STATE_KINDS  # "changé d'état": not the ports that appeared or were no longer seen
        elif NEW.search(blank):
            q.kinds = ("new",)
        elif GONE.search(blank) or re.search(r"\bnon observ\w*|\bnot (?:seen|observed)\b", blank):
            q.kinds = ("gone",)
    return q


# ------------------------------------------------------------------ the answers
def _t(lang, fr, en):
    return fr if lang == "fr" else en


def _sw(st, n, lang):
    from vint.solve.scan import _state_word
    return _state_word(st, n, lang)


def _pl(n, lang, one, many):
    return f"{n} {one if n == 1 else many}"


def _pct(v, lang, sign=True):
    from vint.solve.scan_query import pct
    if v is None:
        return None
    x = pct(abs(v), lang)
    return (("+" if v > 0 else "-" if v < 0 else "") if sign else "") + x


def _signed(d):
    return f"{d:+d}" if d else "0"


def say_variation(v, lang):
    """"+2 (+33,33 %)", or what is not defined when the old value is 0."""
    d = v["abs"]
    ab = f"{d:+d}" if d else "0"
    if v["pct"] is not None:
        return f"{ab} ({_pct(v['pct'], lang)})"
    if v["new"] == 0:
        return _t(lang, "0 (aucune variation ; pourcentage non défini, l'ancienne valeur étant nulle)",
                  "0 (no change; percentage not defined, the old value being zero)")
    return _t(lang, f"{ab} (pourcentage non défini : l'ancienne valeur est nulle)", f"{ab} (percentage not defined: the old value is zero)")


def _cell_state(t, side, lang):
    seen = t.seen_a if side == "a" else t.seen_b
    st = t.before if side == "a" else t.after
    if not seen:
        absent = t.why == ("absent_a" if side == "a" else "absent_b")
        return _t(lang, "machine non relevée", "host not scanned") if absent else _t(lang, "non observé", "not observed")
    if st is None:
        return _t(lang, "contradictoire", "contradictory")
    return _sw(st, 1, lang)



def why_text(t, lang):
    return {"absent_a": _t(lang, "machine absente du premier relevé", "host missing from the first scan"),
            "absent_b": _t(lang, "machine absente du second relevé", "host missing from the second scan"),
            "state_a": _t(lang, "état non déterminé dans le premier relevé", "state not determined in the first scan"),
            "state_b": _t(lang, "état non déterminé dans le second relevé", "state not determined in the second scan")}.get(t.why, "")

def kind_text(t, lang, hidden=None):
    if t.kind == "changed":
        return f"{_sw(t.before, 1, lang)} → {_sw(t.after, 1, lang)}"
    w = KIND_WORDS[t.kind][0 if lang == "fr" else 1]
    if t.kind == "unknown":
        why = {"absent_a": _t(lang, "machine absente du premier relevé", "host missing from the first scan"),
               "absent_b": _t(lang, "machine absente du second relevé", "host missing from the second scan"),
               "state_a": _t(lang, "état non déterminé dans le premier relevé", "state not determined in the first scan"),
               "state_b": _t(lang, "état non déterminé dans le second relevé", "state not determined in the second scan")}.get(t.why, "")
        return f"{w} ({why})" if why else w
    if t.kind == "gone" and t.why == "hidden_b" and hidden:
        return _t(lang, f"{w} (peut faire partie des ports non listés)", f"{w} (may be among the ports not listed)")
    return w


def _table(rows, c, lang, hidden=False):
    from vint.solve.scan import host_parts
    la, lb = c.a.label, c.b.label
    out = [f"| {_t(lang, 'Machine', 'Host')} | {_t(lang, 'Adresse', 'Address')} | Port | {la} | {lb} | {_t(lang, 'Changement', 'Change')} |",
           "|---|---|---|---|---|---|"]
    for t in rows:
        n, ip = host_parts(t.host)
        svc = t.service_b or t.service_a
        out.append(f"| {n or '—'} | {ip or '—'} | {t.label()}{f' ({svc})' if svc else ''} | {_cell_state(t, 'a', lang)} | {_cell_state(t, 'b', lang)} | {kind_text(t, lang, hidden)} |")
    return "\n".join(out)


def _list_table(rows, lang):
    from vint.solve.scan import host_parts
    out = [f"| {_t(lang, 'Machine', 'Host')} | {_t(lang, 'Adresse', 'Address')} | Port | Service |", "|---|---|---|---|"]
    for t in rows:
        n, ip = host_parts(t.host)
        out.append(f"| {n or '—'} | {ip or '—'} | {t.label()} | {t.service_b or t.service_a or '—'} |")
    return "\n".join(out)


def _breakdown(rows, lang):
    """["5 changements d'état (ouvert → fermé : 2, ...)", "2 ports nouvellement observés", ...] for the rows given."""
    k = Counter(t.kind for t in rows)
    parts = []
    moved = [x for x in ("closed", "opened", "filtered", "unfiltered") if k[x]]
    others = Counter(f"{_sw(t.before, 1, lang)} → {_sw(t.after, 1, lang)}" for t in rows if t.kind == "changed")
    n = sum(k[x] for x in moved) + k["changed"]
    if n:
        detail = [f"{KIND_WORDS[x][0 if lang == 'fr' else 1]} : {k[x]}" if lang == "fr" else f"{KIND_WORDS[x][1]}: {k[x]}" for x in moved]
        detail += [f"{w} : {m}" if lang == "fr" else f"{w}: {m}" for w, m in others.items()]
        parts.append(_t(lang, f"{_pl(n, lang, 'changement', 'changements')} d'état ({', '.join(detail)})", f"{n} state change{'s' if n != 1 else ''} ({', '.join(detail)})"))
    if k["new"]:
        parts.append(_t(lang, _pl(k["new"], lang, "port nouvellement observé", "ports nouvellement observés"), f"{k['new']} port{'s' if k['new'] != 1 else ''} newly observed"))
    if k["gone"]:
        parts.append(_t(lang, _pl(k["gone"], lang, "port non observé dans le second relevé", "ports non observés dans le second relevé"),
                        f"{k['gone']} port{'s' if k['gone'] != 1 else ''} not observed in the second scan"))
    return parts, k


def caveats(c, lang):
    out = []
    la, lb = said(c.a, lang), said(c.b, lang)
    for code, d in c.caveats:
        if code == "vantage":
            out.append(_t(lang, f"Attention : les deux relevés n'ont pas été faits du même point d'observation ({d['a']} pour {la}, {d['b']} pour {lb}). "
                                "Une différence peut venir du chemin réseau (pare-feu, NAT, filtrage) et non d'un changement sur la machine.",
                          f"Careful: the two scans were not made from the same point of observation ({d['a']} for {la}, {d['b']} for {lb}). "
                          "A difference may come from the network path (firewall, NAT, filtering), not from a change on the host."))
        elif code == "vantage_half":
            known = f"{d['a']} pour {la}" if d["a"] else f"{d['b']} pour {lb}"
            known_en = f"{d['a']} for {la}" if d["a"] else f"{d['b']} for {lb}"
            out.append(_t(lang, f"Point d'observation donné pour un seul relevé ({known}) : je ne peux pas dire si les deux ont été faits du même endroit.",
                          f"Point of observation given for one scan only ({known_en}): I cannot tell whether both were made from the same place."))
        elif code in ("absent_a", "absent_b"):
            x = c.b if code == "absent_b" else c.a
            where = of_scan(x, lang)
            where = where.replace("le relevé", "du relevé", 1) if lang == "fr" else where
            hs = d["machines"]
            out.append(_t(lang, f"Relevé incomplet : {', '.join(hs)} {'absente' if len(hs) == 1 else 'absentes'} {where}. "
                                + ("Ses ports y sont en état indéterminé, pas « fermés »." if len(hs) == 1 else "Leurs ports y sont en état indéterminé, pas « fermés »."),
                          f"Incomplete scan: {', '.join(hs)} missing from {where}. {'Its' if len(hs) == 1 else 'Their'} ports are undetermined there, not \"closed\"."))
        elif code == "ip_changed":
            out.append(_t(lang, f"{d['machine']} : adresse {d['a']} ({la}) puis {d['b']} ({lb}) ; la machine est reconnue par son nom.",
                          f"{d['machine']}: address {d['a']} ({la}) then {d['b']} ({lb}); the host is matched by its name."))
    return out


def _record(q, c, read_as, scan, lang):
    rec = {"query": {k: v for k, v in q.__dict__.items() if k != "text"}, "read_as": read_as, "verified": None}
    if c.check.get("ok"):
        rec["verified"] = _t(lang, f"chaque observation des deux relevés placée dans une seule transition ({c.check['observations_a']} + {c.check['observations_b']}), "
                                   "et les comptes de chaque relevé retrouvés depuis les transitions",
                             f"every observation of both scans placed in one transition ({c.check['observations_a']} + {c.check['observations_b']}), "
                             "and each scan's counts found again from the transitions")
    else:
        rec["not_verified"] = _t(lang, "des lignes de données n'ont pas pu être lues : ce résultat ne porte que sur les entrées lues",
                                 "some lines of data could not be read: this result covers the entries read only") if scan.unread else \
            _t(lang, "les transitions ne retrouvent pas les comptes de chaque relevé", "the transitions do not give back each scan's counts")
    return rec


def say(q, scan, lang):
    """(lines, value, record) for a TimeQuery."""
    c = compare(scan, q.a, q.b)
    la, lb = said(c.a, lang), said(c.b, lang)
    rows = [t for t in c.rows if not q.hosts or t.machine in q.hosts]
    lines, value = [], None
    hosts_txt = _t(lang, " sur ", " on ") + ", ".join(next((x["host"] for x in c.machines if x["id"] == h), h) for h in q.hosts) if q.hosts else ""
    if q.op == "most_changed":
        ms = [x for x in c.machines if x["in_a"] and x["in_b"]]
        if not ms:
            lines.append(_t(lang, f"Aucune machine n'est dans les deux relevés ({la}, {lb}) : je ne peux pas comparer.",
                            f"No host is in both scans ({la}, {lb}): nothing to compare."))
            return lines, None, _record(q, c, _t(lang, "machine qui a le plus changé", "host that changed most"), scan, lang)
        pick = (min if q.least else max)(x["changes"] for x in ms)
        best = [x for x in ms if x["changes"] == pick]
        lines.append(_t(lang, f"**{', '.join(x['host'] for x in best)}** : {_pl(pick, lang, 'changement', 'changements')} entre {la} et {lb} "
                              f"({'ex aequo, ' if len(best) > 1 else ''}sur {len(ms)} machines présentes dans les deux relevés).",
                        f"**{', '.join(x['host'] for x in best)}**: {_pl(pick, lang, 'change', 'changes')} between {la} and {lb} "
                        f"({'tied, ' if len(best) > 1 else ''}of {len(ms)} hosts in both scans)."))
        lines.append(f"| {_t(lang, 'Machine', 'Host')} | {_t(lang, 'Changements', 'Changes')} |\n|---|---|\n" + "\n".join(f"| {x['host']} | {x['changes']} |" for x in sorted(ms, key=lambda x: -x["changes"])))
        value = pick
        read_as = _t(lang, f"compter les changements de chaque machine entre {la} et {lb}, garder {'le minimum' if q.least else 'le maximum'}",
                     f"count each host's changes between {la} and {lb}, keep the {'lowest' if q.least else 'highest'}")
        return lines, value, _record(q, c, read_as, scan, lang)
    if q.op == "both":
        keep = [t for t in rows if t.seen_a and t.seen_b and t.before == q.state and t.after == q.state]
        lines.append(_t(lang, f"**{_pl(len(keep), lang, 'port ' + _sw(q.state, 1, lang), 'ports ' + _sw(q.state, 2, lang))} lors des deux relevés** ({la} et {lb}){hosts_txt}" + (" :" if keep else "."),
                        f"**{len(keep)} {_sw(q.state, 2 if len(keep) != 1 else 1, lang)} port{'s' if len(keep) != 1 else ''} in both scans** ({la} and {lb}){hosts_txt}" + (":" if keep else ".")))
        if keep:
            lines.append(_list_table(keep, lang))
        unk = [t for t in rows if t.kind == "unknown" and (t.before == q.state or t.after == q.state)]
        if unk:
            lines.append(_t(lang, f"Non comptés, faute de pouvoir les comparer : {', '.join(f'{t.label()} sur {t.host}' for t in unk)} (machine absente d'un relevé, ou état non déterminé).",
                            f"Not counted, as they cannot be compared: {', '.join(f'{t.label()} on {t.host}' for t in unk)} (host missing from one scan, or state not determined)."))
        value = len(keep)
        read_as = _t(lang, f"ports {_sw(q.state, 2, lang)} à la fois dans {la} et dans {lb} (intersection){hosts_txt}",
                     f"ports {_sw(q.state, 2, lang)} in both {la} and {lb} (intersection){hosts_txt}")
        return lines, value, _record(q, c, read_as, scan, lang)
    if q.op == "only":
        first, second = (c.a, c.b) if q.first == q.a else (c.b, c.a)
        fl, sl = said(first, lang), said(second, lang)
        if q.first == q.a:
            keep = [t for t in rows if t.seen_a and t.before == q.state and t.kind != "unknown" and t.after != q.state]
            unk = [t for t in rows if t.seen_a and t.before == q.state and t.kind == "unknown"]
        else:
            keep = [t for t in rows if t.seen_b and t.after == q.state and t.kind != "unknown" and t.before != q.state]
            unk = [t for t in rows if t.seen_b and t.after == q.state and t.kind == "unknown"]
        n = len(keep)
        lines.append(_t(lang, f"**{_pl(n, lang, 'port ' + _sw(q.state, 1, lang), 'ports ' + _sw(q.state, 2, lang))} {fl} qui ne {'l’est' if n == 1 else 'le sont'} plus {sl}**{hosts_txt}" + (" :" if n else ".")
                        if q.first == q.a else
                        f"**{_pl(n, lang, 'port ' + _sw(q.state, 1, lang), 'ports ' + _sw(q.state, 2, lang))} {fl} qui ne {'l’était' if n == 1 else 'l’étaient'} pas {sl}**{hosts_txt}" + (" :" if n else "."),
                        f"**{n} port{'s' if n != 1 else ''} {_sw(q.state, 1, lang)} in {fl} and not in {sl}**{hosts_txt}" + (":" if n else ".")))
        if keep:
            lines.append(_table(keep, c, lang, True))
        if unk:
            lines.append(_t(lang, f"Indéterminés (machine absente d'un relevé, ou état non déterminé) : {', '.join(f'{t.label()} sur {t.host}' for t in unk)}.",
                            f"Undetermined (host missing from one scan, or state not determined): {', '.join(f'{t.label()} on {t.host}' for t in unk)}."))
        value = n
        read_as = _t(lang, f"ports {_sw(q.state, 2, lang)} {fl} et pas {sl} (différence){hosts_txt}",
                     f"ports {_sw(q.state, 2, lang)} in {fl} and not in {sl} (difference){hosts_txt}")
        return lines, value, _record(q, c, read_as, scan, lang)
    if q.op == "variation":
        from vint.solve.scan import host_parts
        noun = {"port": _t(lang, f"Ports {_sw(q.state, 2, lang)}", f"{_sw(q.state, 2, lang).capitalize()} ports"),
                "host": _t(lang, f"Machines avec au moins un port {_sw(q.state, 1, lang)}", f"Hosts with at least one {_sw(q.state, 1, lang)} port"),
                "service": _t(lang, f"Services {_sw(q.state, 2, lang)} (noms distincts)", f"{_sw(q.state, 2, lang).capitalize()} services (distinct names)")}[q.unit]
        if q.unit == "port":
            v = c.variation(q.state) if not q.hosts else variation(sum(c.variation(q.state, h)["old"] for h in q.hosts), sum(c.variation(q.state, h)["new"] for h in q.hosts))
        else:
            def measure(side):
                ts = [t for t in rows if (t.seen_a if side == "a" else t.seen_b) and (t.before if side == "a" else t.after) == q.state]
                return len({t.machine for t in ts}) if q.unit == "host" else len({fold((t.service_a if side == "a" else t.service_b) or "") for t in ts} - {""})
            v = variation(measure("a"), measure("b"))
        lines.append(_t(lang, f"**{noun}{hosts_txt} : {v['old']} ({la}) → {v['new']} ({lb})**, soit {say_variation(v, lang)}.",
                        f"**{noun}{hosts_txt}: {v['old']} ({la}) → {v['new']} ({lb})**, that is {say_variation(v, lang)}."))
        if q.pct and v["pct"] is not None:
            lines.append(_t(lang, f"Calcul : ({v['new']} − {v['old']}) / {v['old']} × 100 = {_pct(v['pct'], lang)}.",
                            f"Computation: ({v['new']} − {v['old']}) / {v['old']} × 100 = {_pct(v['pct'], lang)}."))
        if q.per_machine and q.unit == "port":
            lines.append(_machine_table(c, q, la, lb, lang))
        value = v["pct"] if q.pct and v["pct"] is not None else v["abs"]
        read_as = _t(lang, f"{noun.lower()} dans {la} puis dans {lb}{hosts_txt} : variation absolue" + (" et en pourcentage" if q.pct else "") + (", machine par machine" if q.per_machine else ""),
                     f"{noun.lower()} in {la} then in {lb}{hosts_txt}: absolute change" + (" and in percent" if q.pct else "") + (", host by host" if q.per_machine else ""))
        return lines, value, _record(q, c, read_as, scan, lang)
    # changes, count_changes
    if q.after:
        keep = [t for t in rows if t.kind not in ("unknown",) and t.seen_b and t.after == q.after and t.before != q.after]
    elif q.kinds:
        keep = [t for t in rows if t.kind in q.kinds]
    else:
        keep = [t for t in rows if t.kind not in ("unchanged", "unknown")]
    parts, k = _breakdown(keep, lang)
    n = len(keep)
    if q.after:
        head = _t(lang, f"**{_pl(n, lang, 'port devenu ' + _sw(q.after, 1, lang), 'ports devenus ' + _sw(q.after, 2, lang))}** entre {la} et {lb}{hosts_txt}",
                  f"**{n} port{'s' if n != 1 else ''} turned {_sw(q.after, 1, lang)}** between {la} and {lb}{hosts_txt}")
    elif q.kinds == ("unchanged",):
        head = _t(lang, f"**{_pl(n, lang, 'port inchangé', 'ports inchangés')}** entre {la} et {lb}{hosts_txt}", f"**{n} unchanged port{'s' if n != 1 else ''}** between {la} and {lb}{hosts_txt}")
    elif len(q.kinds) == 1:
        w = KIND_WORDS[q.kinds[0]][0 if lang == "fr" else 1]
        head = _t(lang, f"**{_pl(n, lang, 'port ' + w, 'ports ' + w.replace('observé', 'observés').replace('indéterminé', 'indéterminés'))}** entre {la} et {lb}{hosts_txt}",
                  f"**{n} port{'s' if n != 1 else ''} {w}** between {la} and {lb}{hosts_txt}")
    elif parts:
        head = _t(lang, f"Entre {la} et {lb}{hosts_txt} : **{', '.join(parts)}**", f"Between {la} and {lb}{hosts_txt}: **{', '.join(parts)}**")
    else:
        head = _t(lang, f"**Aucun changement** entre {la} et {lb}{hosts_txt}", f"**No change** between {la} and {lb}{hosts_txt}")
    allk = Counter(t.kind for t in rows)
    if not q.kinds and not q.after:
        extra = []
        if allk["unchanged"]:
            extra.append(_t(lang, _pl(allk["unchanged"], lang, "port inchangé", "ports inchangés"), _pl(allk["unchanged"], lang, "port unchanged", "ports unchanged")))
        if allk["unknown"]:
            extra.append(_t(lang, _pl(allk["unknown"], lang, "port en état indéterminé", "ports en état indéterminé"), _pl(allk["unknown"], lang, "port undetermined", "ports undetermined")))
        if extra:
            head += _t(lang, " ; ", "; ") + ", ".join(extra)
    lines.append(head + ("." if not keep else " :" if lang == "fr" else ":"))
    if keep:
        lines.append(_table(keep, c, lang, True))
    if q.per_machine:
        lines.append(_machine_table(c, q, la, lb, lang, changes=True))
    unk = [t for t in rows if t.kind == "unknown"] if not q.kinds and not q.after else []
    if unk:
        lines.append(_t(lang, "Indéterminés : ", "Undetermined: ") + _t(lang, " ; ", "; ").join(f"{t.label()} {_t(lang, 'sur', 'on')} {t.host} ({why_text(t, lang)})" for t in unk) + ".")
    value = n
    read_as = _t(lang, f"comparer {la} → {lb}{hosts_txt} : " + (f"ports devenus {_sw(q.after, 2, lang)}" if q.after else
                                                               "changements d'état" if q.kinds == STATE_KINDS else
                                                               ", ".join(KIND_WORDS[x][0] for x in q.kinds) if q.kinds else "changements d'état, ports nouvellement observés et non observés"),
                 f"compare {la} → {lb}{hosts_txt}: " + (f"ports turned {_sw(q.after, 1, lang)}" if q.after else
                                                        "state changes" if q.kinds == STATE_KINDS else
                                                        ", ".join(KIND_WORDS[x][1] for x in q.kinds) if q.kinds else "state changes, ports newly observed and not observed"))
    return lines, value, _record(q, c, read_as, scan, lang)


def _machine_table(c, q, la, lb, lang, changes=False):
    """Machine by machine: the ports in the state asked in each scan, the variation, and (changes) how many changed."""
    from vint.solve.scan import host_parts
    st = _sw(q.state, 2, lang)
    cols = [_t(lang, "Machine", "Host"), _t(lang, "Adresse", "Address"), f"{st} ({la})" if lang == "fr" else f"{st} ({la})",
            f"{st} ({lb})", _t(lang, "Variation", "Change"), "%"] + ([_t(lang, "Changements", "Changes")] if changes else [])
    body = []
    for x in c.machines:
        if q.hosts and x["id"] not in q.hosts:
            continue
        vx = c.variation(q.state, x["id"])
        miss = (not x["in_a"]) or (not x["in_b"])
        pc = _t(lang, "non défini (machine absente d'un relevé)", "not defined (host missing from one scan)") if miss else \
            (_pct(vx["pct"], lang) if vx["pct"] is not None else _t(lang, "non défini (ancienne valeur nulle)", "not defined (old value zero)"))
        n_, _ = host_parts(x["host"])
        ips = " → ".join(dict.fromkeys(i for i in (x["ip_a"], x["ip_b"]) if i)) or "—"
        cells = [n_ or "—", ips, str(vx["old"]) if x["in_a"] else "—", str(vx["new"]) if x["in_b"] else "—", _signed(vx["abs"]) if not miss else "—", pc]
        if changes:
            cells.append(str(x["changes"]))
        body.append("| " + " | ".join(cells) + " |")
    return "| " + " | ".join(cols) + " |\n|" + "---|" * len(cols) + "\n" + "\n".join(body)


def report(scan, a, b, lang):
    """What changed from one scan to the next, when nothing more precise is asked."""
    q = TimeQuery("changes", a, b)
    lines, value, rec = say(q, scan, lang)
    c = compare(scan, a, b)
    v = c.variation("open")
    lines.insert(0, _t(lang, f"Ports ouverts : {v['old']} ({said(c.a, lang)}) → {v['new']} ({said(c.b, lang)}), soit {say_variation(v, lang)}.",
                       f"Open ports: {v['old']} ({c.a.label}) → {v['new']} ({c.b.label}), that is {say_variation(v, lang)}."))
    return lines, value, rec


def answer(scan, rest, here, lang, changed=()):
    """The Solution for questions on several scans: comparisons computed on them, other questions scan by scan."""
    from vint.solve import scan as S
    from vint.solve import scan_query
    from vint.solve.base import Solution, Statement
    lang = lang if lang in ("fr", "en") else "en"
    snaps = scan.snapshots
    statements, records, know, values = [], [], [], []
    fmt = S._join(dict.fromkeys(S.SOURCE[lang].get(x, x) for x in scan.sources), lang)
    per = " ; ".join(f"{said(x, lang)} : {sum(1 for e in scan.entries if e.snap == x.id)}" for x in snaps) if lang == "fr" else \
        "; ".join(f"{x.label}: {sum(1 for e in scan.entries if e.snap == x.id)}" for x in snaps)
    nm = S.reading(scan)["machines"]
    labels = ", ".join(said(x, lang) for x in snaps)
    if here:
        statements.append(Statement(_t(lang, f"D'après les données fournies ({fmt}) : {len(snaps)} relevés ({labels}), {_pl(nm, lang, 'machine', 'machines')}, "
                                             f"{_pl(len(scan.entries), lang, 'observation', 'observations')} ({per}).",
                                       f"From the data given ({fmt}): {len(snaps)} scans ({labels}), {_pl(nm, lang, 'host', 'hosts')}, "
                                       f"{_pl(len(scan.entries), lang, 'observation', 'observations')} ({per})."), "USER_INPUT"))
    else:
        statements.append(Statement(_t(lang, f"D'après les relevés donnés plus haut ({labels}) :", f"From the scans given earlier ({labels}):"), "USER_INPUT"))
    for q in changed:
        statements.append(Statement(_t(lang, "Modification déjà signalée, prise en compte dans le dernier relevé : ", "Change said earlier, taken into account in the latest scan: ")
                                    + "; ".join(scan_query.say_change(c, lang) for c in q.changes) + ".", "USER_INPUT"))
    # "Point d'observation : VPN" stays in the text (one scan reads its exposure there); here each scan has its own
    rest = "\n".join(ln for ln in rest.splitlines() if not vantage_line(ln))
    sents = [x for x in S.sentences(rest)]
    asked = []
    for s in sents:
        pq = scan_query.parse(s, at(scan, snaps[-1].id), lang)
        if isinstance(pq, scan_query.Query) and pq.op == "change":  # "j'ai fermé le port 22": the latest scan changes
            scan_query.apply_real(pq, scan)
            statements.append(Statement(_t(lang, "Modification réelle prise en compte dans le dernier relevé (d'après ton message) : ",
                                           "Real change taken into account in the latest scan (from your message): ")
                                        + "; ".join(scan_query.say_change(c, lang) for c in pq.changes) + ".", "USER_INPUT"))
            continue
        tq = parse(s, scan)
        if tq is not None:
            asked.append((s, tq))
            continue
        f = fold(s)
        ids = list(dict.fromkeys(sid for _, _, sid in refs_in(f, scan)))
        sub_asks, sub_know = S.asks_of(s, at(scan, ids[0] if ids else snaps[-1].id), lang)
        if not sub_asks and not sub_know:
            continue  # "Voici mes deux scans :"
        if not sub_asks:  # "quels risques ?": the advice on the scan named, else on the latest one (what is there now)
            asked.append((s, ids or [snaps[-1].id]))
            continue
        # "analyse ces relevés": what changed; "quels risques ?", "que dois-je fermer ?": the advice, scan by scan
        plain = re.sub(r"\banalys\w*|\binterpret\w*|\bverifi\w*|\bcheck\w*|\bque penses\w*|\bwhat do you think\b", " ", f)
        if any(a.op == "summary" for a in sub_asks) and not ids and not S.ADVICE.search(plain):
            asked.append((s, None))  # "analyse ces résultats": what changed
            continue
        asked.append((s, ids or [x.id for x in snaps]))
    if not asked and not know:
        asked = [("", None)]
    many = len([x for x in asked if x[0]]) > 1
    focus = None
    tables = set()
    for s, what in asked:
        if many and s:
            mark = (" ?" if lang == "fr" else "?") if s.rstrip().endswith("?") else ""
            statements.append(Statement(f"**{s.rstrip(' ?.:')}{mark}**", "USER_INPUT"))
        if isinstance(what, TimeQuery):
            lines, value, rec = say(what, scan, lang)
            focus = focus or (what.a, what.b)
            records.append(rec)
            values.append(value)
            for x in lines:
                if x.lstrip().startswith("|") and x in tables:
                    x = _t(lang, "Même tableau que ci-dessus.", "Same table as above.")
                elif x.lstrip().startswith("|"):
                    tables.add(x)
                statements.append(Statement(x, "CALCULATED", "scans compared"))
        elif what is None:
            pairs = [(snaps[i].id, snaps[i + 1].id) for i in range(len(snaps) - 1)][:4]
            for a, b in pairs:
                if len(pairs) > 1:
                    statements.append(Statement(f"**{said(snapshot(scan, a), lang)} → {said(snapshot(scan, b), lang)}**", "CALCULATED"))
                lines, value, rec = report(scan, a, b, lang)
                records.append(rec)
                values.append(value)
                statements += [Statement(x, "CALCULATED", "scans compared") for x in lines]
            focus = focus or (snaps[0].id, snaps[-1].id)
        else:
            for sid in what:
                x = snapshot(scan, sid)
                r = S._answer(s, (), lang, _given=(at(scan, sid), s))
                if r is None:
                    continue
                statements.append(Statement(f"*{x.label}* :" if lang == "fr" else f"*{x.label}*:", "USER_INPUT"))
                for st in r.statements:
                    t = st.text or ""
                    if re.match(r"^(?:D'après|From the|Source ?:|Sources ?:|Les résultats ci-dessus|The results above)", t):
                        continue
                    statements.append(st)
                for rec in r.data.get("questions", []):
                    rec = dict(rec)
                    rec["read_as"] = f"{x.label} : {rec.get('read_as')}" if lang == "fr" else f"{x.label}: {rec.get('read_as')}"
                    records.append(rec)
                values.append(r.value)
                know += [k for k in [r.knowledge] if k]
    # what the comparison cannot say, once
    a, b = focus or (snaps[0].id, snaps[-1].id)
    c = compare(scan, a, b)
    statements += [Statement(x, "UNKNOWN") for x in caveats(c, lang)]
    for e in scan.repeats:
        x = snapshot(scan, e.snap)
        where = of_scan(x, lang).replace("le relevé", "dans le relevé", 1) if x and lang == "fr" else f"in {of_scan(x, lang)}" if x else ""
        statements.append(Statement(_t(lang, f"Doublon ignoré : {e.label()}{(' sur ' + e.host) if e.host else ''} {where} (même entrée répétée dans un même relevé, comptée une fois).",
                                       f"Duplicate ignored: {e.label()}{(' on ' + e.host) if e.host else ''} {where} (the same entry repeated in one scan, counted once)."), "USER_INPUT"))
    for e in scan.conflicts:
        x = snapshot(scan, e.snap)
        vals = " / ".join(str(v) for v in [e.state, *e.clash])
        statements.append(Statement(_t(lang, f"Contradiction {of_scan(x, lang).replace('le relevé', 'dans le relevé', 1) if x else ''} : {e.label()}{(' sur ' + e.host) if e.host else ''} est donné deux fois avec des valeurs différentes ({vals}) ; je ne le compte dans aucun état.",
                                       f"Contradiction in {of_scan(x, lang) if x else 'a scan'}: {e.label()}{(' on ' + e.host) if e.host else ''} is given twice with different values ({vals}); not counted in any state."), "USER_INPUT"))
    statements += S.notes(S.Scan(unread=scan.unread, notes=scan.notes), [], lang)
    if scan.unread:
        statements.append(Statement(_t(lang, "Les résultats ci-dessus ne portent que sur les entrées lisibles.", "The results above only cover the readable entries."), "ASSUMPTION"))
    statements.append(Statement(_t(lang, "Source : uniquement les données fournies ; chaque relevé est lu à part, puis les relevés sont comparés port par port. Ni le modèle ni Internet n'interviennent dans ce calcul.",
                                   "Source: only the data given; each scan is read on its own, then the scans are compared port by port. Neither the model nor the Internet takes part in this calculation."), "INFERRED"))
    scan.focus = (a, b)
    value = next((v for v in values if isinstance(v, (int, float)) and not isinstance(v, bool)), None)
    r = Solution("scan", statements, value=value,
                 data={"entries": [e.as_dict() for e in scan.entries], "asked": [], "sources": scan.sources, "unread": scan.unread,
                       "hidden": scan.hidden, "repeats": len(scan.repeats), "question": True, "queries": [], "questions": records,
                       "reading": S.reading(scan), "snapshots": [x.as_dict() for x in snaps], "comparison": c.as_dict(), "changes": []},
                 missing=[], knowledge=" ".join(know),
                 method=_t(lang, "chaque relevé lu à part, puis comparaison port par port (machine, port, protocole)",
                           "each scan read on its own, then compared port by port (host, port, protocol)"),
                 checked=_t(lang, "chaque observation placée dans une seule transition, et les comptes de chaque relevé retrouvés",
                            "every observation placed in one transition, and each scan's counts found again"), lang=lang)
    r.reader = "scan"
    r.analysis, r.slot = None, None
    r.scan = scan
    r.context = ""
    return r
