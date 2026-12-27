"""Local retrieval: passages of human-written documents, found for a question.

The documents are on this Mac (nothing is sent anywhere): the full text of
the RFCs (corpus/rfc), the technical articles of Wikipedia in French and
English (corpus/wiki_*_tech.txt), and documentation in corpus-domain/
(FRRouting, Wikibooks, Computer Networks: A Systems Approach, FreeBSD,
man pages, MDN). They are cut into passages (a section, at most ~170
words) kept in a SQLite full-text index (FTS5, BM25 ranking), built once:

    python -m vint.rag build          # ~ a few minutes, ~1 GB in data-rag/

Retrieval is hybrid and lexical (there is no embedding model on this Mac,
and none is downloaded without the user's agreement):

  1. BM25 on every term of the question (titles weigh most);
  2. BM25 on the subject alone;
  3. documents whose title is the subject (the article "IS-IS",
     RFC 1195 "Use of OSI IS-IS for Routing in TCP/IP...");
  4. the RFCs the official index says define the subject (vint.rfcfind);

merged by Reciprocal Rank Fusion, then weighed: a passage that does not
name the subject goes far down (an official source off the subject never
answers), a MIB or YANG module only when the question is about one, an
obsolete RFC below its replacement, the question's language first; at most
two passages per document, near-duplicates dropped. Compound terms stay
whole: IS-IS is also indexed as "isis", EVPN-VXLAN as "evpnvxlan".
"""
import gzip
import json
import math
import os
import functools
import re
import sqlite3
import sys
import time
from dataclasses import dataclass, field

from vint import watch
from vint.family import fold

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_DB = os.path.join(HERE, "data-rag", "rag.sqlite")
COMPOUND = re.compile(r"(?<![\w-])[A-Za-z0-9]+(?:[-/][A-Za-z0-9]+)+(?![\w-])")
WORDS = re.compile(r"[A-Za-zÀ-ÿ0-9]+")
MAX_WORDS = 170

# where each kind of document is, its language and how much it is trusted
SOURCES = [
    ("rfc", "corpus/rfc", "en", 1.0),
    ("wiki_fr", "corpus/wiki_fr_tech.txt", "fr", 0.85),
    ("wiki_en", "corpus/wiki_en_tech.txt", "en", 0.85),
    ("frr", "corpus-domain/frr.txt", "en", 0.95),
    ("netbooks", "corpus-domain/netbooks_en.txt", "en", 0.9),
    ("wikibooks_fr", "corpus-domain/wikibooks_fr.txt", "fr", 0.75),
    ("freebsd", "corpus-domain/freebsd.txt", "en", 0.85),
    ("man_en", "corpus-domain/man_en.txt", "en", 0.85),
    ("man_fr", "corpus-domain/man_fr.txt", "fr", 0.85),
    ("mdn_en", "corpus-domain/mdn_en.txt", "en", 0.85),
    ("mdn_fr", "corpus-domain/mdn_fr.txt", "fr", 0.85),
]
LABEL = {"rfc": "RFC Editor", "wiki_fr": "Wikipédia (fr)", "wiki_en": "Wikipedia (en)", "frr": "FRRouting docs",
         "netbooks": "Computer Networks: A Systems Approach", "wikibooks_fr": "Wikilivres (fr)",
         "freebsd": "FreeBSD Handbook", "man_en": "man page", "man_fr": "page de manuel", "mdn_en": "MDN",
         "mdn_fr": "MDN (fr)"}
SKIP_SECTIONS = re.compile(r"(?i)^(?:status of this memo|copyright notice|full copyright statement|table of contents|"
                           r"contents|(?:normative |informative )?references|authors?'? addresses?|"
                           r"acknowledge?ments?|contributors|intellectual property|editors?'? addresses?|"
                           r"index|notices?|license|licence|voir aussi|liens externes|notes et références|"
                           r"références|bibliographie|see also|external links|further reading)\b")
SIDE_DOC = re.compile(r"(?i)\b(?:management information base|mib|yang|data model)\b")


def fused(text):
    """IS-IS -> isis, EVPN-VXLAN -> evpnvxlan, Level-1 -> level1, HTTP/3 -> http3."""
    out = []
    for m in COMPOUND.finditer(text):
        t = m.group(0)
        if any(sum(c.isupper() for c in p) >= 2 for p in re.split(r"[-/]", t)) or re.match(r"[A-Z][a-z]+-\d", t):
            out.append(re.sub(r"[-/]", "", fold(t)))
    return " ".join(out)


def db_path():
    return os.environ.get("VINT_RAG") or DEFAULT_DB


_CONN = {}


def connect(path=None):
    path = path or db_path()
    if path not in _CONN:
        if not os.path.exists(path):
            return None
        c = sqlite3.connect(f"file:{path}?mode=ro", uri=True, check_same_thread=False)
        _CONN[path] = c
    return _CONN[path]


def available():
    return connect() is not None


def term_count(key):
    """In how many passages the index has this term (0 without the index)."""
    c = connect()
    if c is None or not key:
        return 0
    row = c.execute("SELECT doc FROM vocab WHERE term = ?", (key,)).fetchone()
    return row[0] if row else 0


# ------------------------------------------------------------------ building
def _paragraphs(text):
    paras, cur = [], []
    for line in text.split("\n"):
        if line.strip():
            cur.append(line.strip())
        elif cur:
            paras.append(" ".join(cur))
            cur = []
    if cur:
        paras.append(" ".join(cur))
    return [re.sub(r"\s+", " ", p) for p in paras]


def _windows(paras, limit=MAX_WORDS):
    out, cur, n = [], [], 0
    for p in paras:
        w = len(p.split())
        if w > limit:  # a long paragraph: cut on sentences
            if cur:
                out.append(" ".join(cur))
                cur, n = [], 0
            sent, buf, m = re.split(r"(?<=[.!?])\s+", p), [], 0
            for s in sent:
                if m + len(s.split()) > limit and buf:
                    out.append(" ".join(buf))
                    buf, m = [], 0
                buf.append(s)
                m += len(s.split())
            if buf:
                out.append(" ".join(buf))
            continue
        if n + w > limit and cur:
            out.append(" ".join(cur))
            cur, n = [], 0
        cur.append(p)
        n += w
    if cur:
        out.append(" ".join(cur))
    return [x for x in out if len(x.split()) >= 12]


RFC_HEADER = re.compile(r"^RFC \d+\s.*\s(?:19|20)\d\d\s*$|^.*\[Page \d+\]\s*$|^\f")
RFC_SECTION = re.compile(r"^\s{0,4}((?:\d+|[A-Z])(?:\.\d+)*)\.?\s{1,6}([A-Z][^\n]{2,90}?)\s*$")


def rfc_passages(n, text, meta):
    lines = [ln for ln in text.replace("\r", "").split("\n") if not RFC_HEADER.match(ln)]
    sections, title, cur = [], "Abstract", []
    started, last_top = False, 0
    for ln in lines:
        s = ln.strip()
        if started and re.match(r"(?i)^(?:[\dA-Z]+\.\s+)?(?:authors?'? addresses?|full copyright statement|"
                                r"intellectual property|editors?'? addresses?)\s*$", s) and not ln.startswith("   "):
            break  # the end of the document: addresses, copyright
        if re.fullmatch(r"(?i)abstract|introduction|overview", s) and not ln.startswith("      "):
            if cur:
                sections.append((title, cur))
            title, cur, started = s.title(), [], True
            continue
        if started and ln[:1].isalpha() and ln[:1].isupper() and len(s) < 60 and not re.search(r"[.,;:]$", s) \
                and len(s.split()) <= 7 and not RFC_SECTION.match(ln):  # "Status of This Memo", "Copyright Notice"
            if cur:
                sections.append((title, cur))
            title, cur = s, []
            continue
        m = RFC_SECTION.match(ln)
        if m and (". ." in s or ".." in s):
            continue  # a line of the table of contents
        top = m.group(1).split(".")[0] if m else ""
        sane = bool(m) and (not top.isdigit() or (int(top) <= 40 and int(top) <= last_top + 3))
        if m and sane and len(s) < 95 and not s.endswith(".") and started:
            if cur:
                sections.append((title, cur))
            title, cur = f"{m.group(1)}. {m.group(2).strip()}", []
            if top.isdigit():
                last_top = max(last_top, int(top))
            continue
        if m and not started and m.group(1) == "1":
            started, last_top = True, 1
            title, cur = f"{m.group(1)}. {m.group(2).strip()}", []
            continue
        if started:
            cur.append(ln)
    if cur:
        sections.append((title, cur))
    out = []
    for sec, body in sections:
        name = re.sub(r"^(?:\d+|[A-Z])(?:\.\d+)*\.\s+", "", sec)
        if SKIP_SECTIONS.match(name) or re.match(r"(?i)iana considerations", name):
            continue
        for w in _windows(_paragraphs("\n".join(body))):
            if _toc_like(w):
                continue
            out.append((sec, w))
    return out


def _toc_like(text):
    """A table of contents or a list of section numbers, not prose."""
    numbers = len(re.findall(r"(?<![\w.])\d+(?:\.\d+)+\.?\s", text))
    ends = len(re.findall(r"[a-z)]\.\s", text))
    return "...." in text or (numbers >= 3 and numbers > ends)


def doc_passages(text):
    """A document of the dumps: its first line is the title; a short line without final
    punctuation between paragraphs is a section heading."""
    text = text.strip("\n")
    if not text:
        return None, []
    title, _, rest = text.partition("\n")
    out, sec, buf = [], "", []
    blocks = re.split(r"\n\s*\n", rest)
    for b in blocks:
        b = b.strip()
        if not b:
            continue
        first, _, after = b.partition("\n")
        first = first.strip()
        if len(first) <= 70 and not re.search(r"[.!?:;,»)]$", first) and len(first.split()) <= 8 \
                and first[:1].isupper():
            if buf:
                out += [(sec, w) for w in _windows(buf)]
                buf = []
            sec = first
            b = after.strip()
            if not b:
                continue
        if SKIP_SECTIONS.match(sec or ""):
            continue
        buf.append(re.sub(r"\s+", " ", b))
    if buf and not SKIP_SECTIONS.match(sec or ""):
        out += [(sec, w) for w in _windows(buf)]
    return title.strip(), out


def build(root=HERE, path=None, quiet=False):
    from vint.tools import Tools
    path = path or db_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    if os.path.exists(tmp):
        os.remove(tmp)
    c = sqlite3.connect(tmp)
    c.executescript("""
        PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
        CREATE VIRTUAL TABLE p USING fts5(title, section, body, fused,
            tokenize="unicode61 remove_diacritics 2", prefix='');
        CREATE TABLE meta(id INTEGER PRIMARY KEY, source TEXT, doc TEXT, lang TEXT, authority REAL,
                          url TEXT, rfc INTEGER, status TEXT, obsoleted INTEGER, side INTEGER);
        CREATE TABLE info(k TEXT PRIMARY KEY, v TEXT);
    """)
    rfcs = Tools("en").rfcs
    t0, n = time.time(), 0

    def add(source, doc, title, section, body, lang, auth, url, rfc=None, status=None, obsoleted=0, side=0):
        nonlocal n
        n += 1
        c.execute("INSERT INTO p(rowid, title, section, body, fused) VALUES (?,?,?,?,?)",
                  (n, title, section, body, fused(" ".join((title, section, body)))))
        c.execute("INSERT INTO meta VALUES (?,?,?,?,?,?,?,?,?,?)",
                  (n, source, doc, lang, auth, url, rfc, status, obsoleted, side))

    counts = {}
    for source, rel, lang, auth in SOURCES:
        full = os.path.join(root, rel)
        if not os.path.exists(full):
            continue
        before = n
        if source == "rfc":
            for name in sorted(os.listdir(full), key=lambda x: int(re.sub(r"\D", "", x) or 0)):
                m = re.fullmatch(r"rfc(\d+)\.txt", name)
                if not m:
                    continue
                num = int(m.group(1))
                e = rfcs.get(num) or {}
                with open(os.path.join(full, name), encoding="utf-8", errors="replace") as f:
                    text = f.read()
                title = e.get("title") or f"RFC {num}"
                status = e.get("status", "")
                a = auth * (0.6 if e.get("obsoleted_by") else 1.0) * (0.8 if status in ("HISTORIC", "UNKNOWN") else 1)
                side = 1 if SIDE_DOC.search(title) else 0
                url = f"https://www.rfc-editor.org/rfc/rfc{num}"
                if e.get("abstract"):
                    add(source, f"RFC {num}", title, "Abstract", e["abstract"], lang, a, url, num, status,
                        1 if e.get("obsoleted_by") else 0, side)
                for sec, body in rfc_passages(num, text, e):
                    if sec == "Abstract" and e.get("abstract"):
                        continue
                    add(source, f"RFC {num}", title, sec, body, lang, a, url, num, status,
                        1 if e.get("obsoleted_by") else 0, side)
        else:
            with open(full, encoding="utf-8", errors="replace") as f:
                data = f.read()
            for raw in data.split("<|endoftext|>"):
                title, parts = doc_passages(raw)
                if not title:
                    continue
                url = None
                if source.startswith("wiki_"):
                    url = f"https://{source[-2:]}.wikipedia.org/wiki/{title.replace(' ', '_')}"
                for sec, body in parts:
                    add(source, title, title, sec, body, lang, auth, url)
        counts[source] = n - before
        if not quiet:
            print(f"{source}: {n - before} passages ({time.time() - t0:.0f} s)", file=sys.stderr)
    c.execute("CREATE VIRTUAL TABLE v USING fts5vocab(p, 'row')")
    c.execute("CREATE TABLE vocab AS SELECT term, doc FROM v")
    c.execute("CREATE INDEX vocab_term ON vocab(term)")
    c.execute("DROP TABLE v")
    c.execute("CREATE INDEX meta_doc ON meta(doc)")
    c.execute("INSERT INTO info VALUES ('built', ?), ('passages', ?), ('counts', ?)",
              (time.strftime("%Y-%m-%d %H:%M"), str(n), json.dumps(counts)))
    c.execute("INSERT INTO p(p) VALUES ('optimize')")
    c.commit()
    c.close()
    os.replace(tmp, path)
    _CONN.pop(path, None)
    add_rfc_signals(path, root)
    return n, counts


def add_rfc_signals(path=None, root=HERE):
    """How central each RFC is: how many other RFCs cite it, update it or obsolete it
    (corpus/rfc-index.xml and the texts). A protocol's base specification is cited by
    hundreds; an extension, by a few."""
    import collections
    path = path or db_path()
    c = sqlite3.connect(path)
    cites = collections.Counter()
    folder = os.path.join(root, "corpus/rfc")
    for name in os.listdir(folder):
        m = re.fullmatch(r"rfc(\d+)\.txt", name)
        if not m:
            continue
        me = int(m.group(1))
        with open(os.path.join(folder, name), encoding="utf-8", errors="replace") as f:
            text = f.read()
        for n in {int(x) for x in re.findall(r"\bRFC ?(\d{1,5})\b", text)}:
            if n != me:
                cites[n] += 1
    updated = collections.Counter()
    xml = os.path.join(root, "corpus/rfc-index.xml")
    if os.path.exists(xml):
        data = open(xml, encoding="utf-8").read()
        for entry in re.findall(r"<rfc-entry>(.*?)</rfc-entry>", data, re.S):
            m = re.search(r"<doc-id>RFC0*(\d+)</doc-id>", entry)
            ub = re.search(r"<updated-by>(.*?)</updated-by>", entry, re.S)
            if m and ub:
                updated[int(m.group(1))] = len(re.findall(r"<doc-id>", ub.group(1)))
    c.execute("DROP TABLE IF EXISTS rfcinfo")
    c.execute("CREATE TABLE rfcinfo(rfc INTEGER PRIMARY KEY, cites INTEGER, updated_by INTEGER)")
    keys = set(cites) | set(updated)
    c.executemany("INSERT INTO rfcinfo VALUES (?,?,?)", [(n, cites[n], updated[n]) for n in keys])
    c.commit()
    c.close()
    _CONN.pop(path, None)
    return len(keys)


# ------------------------------------------------------------------ the RFCs that define a subject
_EXPAND = {}


def expansions(rfcs):
    """{ACRONYM: [spelled-out forms]} learnt from the RFC index titles and abstracts:
    "Address Resolution Protocol (ARP)" -> ARP: address resolution protocol."""
    if "x" in _EXPAND:
        return _EXPAND["x"]
    import collections
    seen = collections.defaultdict(collections.Counter)
    rx = re.compile(r"((?:[A-Za-z][\w/-]* ){1,8})\(([A-Za-z][A-Za-z0-9/+-]{1,14})\)")
    for e in rfcs.values():
        for text in (e["title"], e.get("abstract") or ""):
            for m in rx.finditer(text):
                acr = m.group(2)
                if sum(c.isupper() for c in acr) < 2:
                    continue
                letters = [c for c in acr.upper() if c.isalpha()]
                words = m.group(1).split()
                got, i = [], len(words)
                while i > 0 and len(got) < len(letters):
                    i -= 1
                    w = words[i]
                    got.insert(0, w[0].upper())
                if got == letters[:len(got)] and len(got) == len(letters):
                    seen[re.sub(r"[^a-z0-9]", "", fold(acr))][" ".join(words[i:]).lower()] += 1
    out = {k: [f for f, n in c.most_common(2) if n >= 1] for k, c in seen.items()}
    _EXPAND["x"] = out
    return out


_FOLDED = {}


def _folded(rfcs):
    if id(rfcs) not in _FOLDED:
        _FOLDED.clear()
        _FOLDED[id(rfcs)] = {n: (re.sub(r"[-/]", " ", fold(e["title"])), re.sub(r"[-/]", " ", fold(e.get("abstract") or "")))
                             for n, e in rfcs.items()}
    return _FOLDED[id(rfcs)]


def _subject_forms(subject, rfcs):
    """The ways a subject is written in titles: itself, its spelled-out form, "IGMPv3" as
    "IGMP ... Version 3"; and the parts that must all be there (EVPN-VXLAN, DNS-over-HTTPS,
    Multihoming All-Active, TLS 1.3)."""
    exp = expansions(rfcs)
    key = re.sub(r"[^a-z0-9]", "", fold(subject))
    forms = [subject] + exp.get(key, [])
    m = re.fullmatch(r"([A-Za-z]+)v(\d)", subject)
    if m:
        base = m.group(1)
        forms += [f"{base} version {m.group(2)}"] + [f"{x} version {m.group(2)}"
                                                    for x in exp.get(base.lower(), [])]
    parts = None
    words_ = subject.split()
    if len(words_) > 1:
        parts = words_
    elif "-" in subject:
        acr = [x for x in subject.split("-") if sum(c.isupper() for c in x) >= 2 and len(x) >= 3]
        if len(acr) >= 2:
            parts = acr
    return forms, parts


def _rx(text):
    return re.compile(rf"(?<![a-z0-9]){re.escape(re.sub(r'[-/]', ' ', fold(text)))}(?![a-z0-9])")


def define_rfcs(subject, rfcs, k=5):
    """The RFCs that define a subject, by document: its name or spelled-out form in the
    title (most) or the abstract, how central the RFC is (other RFCs citing and updating
    it), not an extension, a module or an obsolete text. [(rfc, score, why)]"""
    c = connect()
    if c is None or not subject:
        return []
    key = re.sub(r"[^a-z0-9]", "", fold(subject))
    forms, parts = _subject_forms(subject, rfcs)
    pats = [_rx(f) for f in forms]
    part_pats = [_rx(x) for x in parts] if parts else None
    if part_pats is not None:
        # each part also by its spelled-out form (EVPN: "ethernet vpn")
        exp = expansions(rfcs)
        part_pats = [[_rx(x)] + [_rx(f) for f in exp.get(re.sub(r"[^a-z0-9]", "", fold(x)), [])] for x in parts]
    try:
        cen = _CEN.get("c")
        if cen is None:
            cen = _CEN["c"] = {r[0]: (r[1] or 0, r[2] or 0)
                               for r in c.execute("SELECT rfc, cites, updated_by FROM rfcinfo")}
    except sqlite3.OperationalError:
        cen = {}
    from vint.rfcfind import USES
    out = []
    for n, (t, a) in _folded(rfcs).items():
        if part_pats is not None:
            has = [any(p.search(t + " " + a) for p in alts) for alts in part_pats]
            in_title = [any(p.search(t) for p in alts) for alts in part_pats]
            whole_t = any(p.search(t) for p in pats)
            in_t = whole_t or (all(has) and any(in_title))
            in_a = all(has) or any(p.search(a) for p in pats)
        else:
            in_t = any(p.search(t) for p in pats)
            in_a = any(p.search(a) for p in pats)
        if not (in_t or in_a):
            continue
        e = rfcs[n]
        cites, upd = cen.get(n, (0, 0))
        sc, why = 0.0, []
        if in_t:
            sc += 4
            why.append("title")
            m = re.search(rf"\({re.escape(key)}\)", re.sub(r"[-/]", "", t)) if key else None
            begins = any(re.match(rf"(?:the |a |an )?{p.pattern}", t) for p in pats)
            if begins or (m and not USES.search(t[:max(0, t.find("("))])):
                sc += 2
                why.append("title is about it")
        else:
            sc += 1.5
            why.append("abstract")
        sc += 1.2 * math.log1p(cites) + 1.0 * math.log1p(upd)
        if SIDE_TITLE.search(e["title"]) or SIDE_DOC.search(e["title"]):
            sc -= 4
            why.append("extension or module")
        if e.get("obsoleted_by"):
            sc -= 3
            why.append("obsolete")
        if e.get("status") in ("INTERNET STANDARD", "PROPOSED STANDARD", "DRAFT STANDARD"):
            sc += 1
        elif e.get("status") in ("HISTORIC", "EXPERIMENTAL", "UNKNOWN"):
            sc -= 1
        out.append((n, round(sc, 2), why))
    out.sort(key=lambda x: -x[1])
    return out[:k]


_CEN = {}


# ------------------------------------------------------------------ searching
@dataclass
class Passage:
    id: int
    source: str
    doc: str
    title: str
    section: str
    text: str
    lang: str
    authority: float
    url: str = None
    rfc: int = None
    status: str = None
    obsoleted: bool = False
    side: bool = False
    score: float = 0.0
    ranks: dict = field(default_factory=dict)
    names_subject: bool = False
    why: list = field(default_factory=list)

    @property
    def label(self):
        if self.source == "netbooks" and "Bonaventure" in self.title:  # the second book of that corpus: its chapters open with their author
            return "Computer Networking: Principles, Protocols and Practice — O. Bonaventure"
        if self.source == "rfc":
            return f"RFC {self.rfc} « {self.title} »" if self.rfc else self.title
        return f"{LABEL.get(self.source, self.source)} — {self.title}"

    def as_dict(self):
        return {"id": self.id, "source": self.source, "doc": self.doc, "title": self.title, "section": self.section,
                "lang": self.lang, "score": round(self.score, 4), "names_subject": self.names_subject,
                "ranks": self.ranks, "why": self.why, "url": self.url, "chars": len(self.text)}


def _one(t):
    words = WORDS.findall(fold(t))
    if not words:
        return ""
    phrase = '"' + " ".join(words) + '"'
    if len(words) == 1:
        return phrase
    key = re.sub(r"[^a-z0-9]", "", fold(t))
    alts = [phrase] + ([f"fused:{key}"] if key.isalnum() and re.search(r"[-/]", t) else [])
    parts = [w for w in words if len(w) >= 3]
    if len(parts) >= 2 and re.search(r"[-/]", t):  # EVPN-VXLAN: also "EVPN ... VXLAN" in one passage
        alts.append("(" + " AND ".join(f'"{w}"' for w in parts) + ")")
    return "(" + " OR ".join(alts) + ")"


def _fts_terms(terms, all_of=False):
    """An FTS5 query: each term as a phrase, a compound also by its fused form and by its
    parts together; a subject made of several terms (Multihoming All-Active) needs them all."""
    out = []
    for t in terms:
        if " " in t.strip() and all_of:
            sub = [_one(x) for x in t.split() if _one(x)]
            if sub:
                out.append("(" + " AND ".join(sub) + ")")
            continue
        x = _one(t)
        if x:
            out.append(x)
    return " OR ".join(out)


def _rows(c, query, limit):
    if not query:
        return []
    try:
        return c.execute(
            "SELECT rowid, bm25(p, 10.0, 4.0, 1.0, 6.0) FROM p WHERE p MATCH ? ORDER BY 2 LIMIT ?",
            (query, limit)).fetchall()
    except sqlite3.OperationalError:
        return []


def _load(c, ids):
    if not ids:
        return {}
    q = ",".join("?" * len(ids))
    rows = c.execute(f"SELECT p.rowid, p.title, p.section, p.body, m.source, m.doc, m.lang, m.authority, m.url, "
                     f"m.rfc, m.status, m.obsoleted, m.side FROM p JOIN meta m ON m.id = p.rowid "
                     f"WHERE p.rowid IN ({q})", ids).fetchall()
    return {r[0]: Passage(r[0], r[4], r[5], r[1], r[2], r[3], r[6], r[7], r[8], r[9], r[10], bool(r[11]),
                          bool(r[12])) for r in rows}


def mentions(text, term):
    """Whether a text names a term: IS-IS as "IS-IS", "ISIS" or "IS IS"; a phrase by all its
    parts; a compound of acronyms (EVPN-VXLAN) also by its parts in the same text."""
    f = fold(text)
    flat = re.sub(r"[-/_]", " ", f)
    if " " not in term and "-" in term:
        parts = [x for x in term.split("-") if sum(ch.isupper() for ch in x) >= 2 and len(x) >= 3]
        if len(parts) >= 2 and len(set(parts)) == len(parts) and all(mentions(text, x) for x in parts):
            return True
    if " " in term.strip() and not re.fullmatch(r"\S+ v?\d+(?:\.\d+)?", term.strip()):
        parts = term.split()
        hits = [mentions(text, x) for x in parts]
        return hits[-1] and sum(hits) * 2 >= len(parts)
    for part in [term]:
        p = fold(part)
        k = re.sub(r"[^a-z0-9]", "", p)
        spaced = re.sub(r"[-/_]", " ", p)
        if not (re.search(rf"(?<![a-z0-9]){re.escape(spaced)}(?![a-z0-9])", flat)
                or (len(k) >= 4 and re.search(rf"(?<![a-z0-9]){re.escape(k)}(?![a-z0-9])", f))):
            return False
    return True


SIDE_TITLE = re.compile(r"(?i)\b(?:extensions?|yang|mib|management information base|requirements|considerations|"
                        r"applicability|deprecat\w*|guidance|problem statement|use cases?|operational|registry|"
                        r"iana|monitoring|clarifications?|errata|updates? to|interoperability|sub-tlvs?|tlvs?|"
                        r"codepoints?)\b")


def _definition(text, subject):
    """A sentence that says what the subject is: "IS-IS (...) est un protocole", "VXLAN is a"."""
    f = re.sub(r"[-/]", " ", fold(text))
    s = re.escape(re.sub(r"[-/]", " ", fold(subject)))
    # the subject must be what the verb is about: "For EVPN-VXLAN [...], this field is a" is not a
    # definition, "IS-IS (Intermediate System to Intermediate System, ...) est un protocole" is
    # nor a complement of another name: "la mitigation de DDoS est la pratique…" says what the mitigation is
    return bool(re.search(rf"(?<![a-z0-9])(?<!\bde )(?<!\bdu )(?<!\bdes )(?<!\bd )(?<!\bof ){s}(?![a-z0-9])"
                          rf"(?:\([^)]{{0,80}}\)|[^.,;:()]){{0,80}}?\b(?:est|sont|designe|is|are|refers to|"
                          rf"stands for|specifies|defines)\s+(?:un|une|le|la|l|des|a|an|the)\b", f)
                # ("describes the TTL processing for LSPs" is about the processing: the name must end there)
                or re.search(rf"\b(?:defines|definit|specifies|introduces|describes)\s+(?:the\s+|le\s+|la\s+)?"
                             rf"{s}(?![a-z0-9])(?=\s*(?:[.,;:()]|$|\b(?:protocol|protocole|which|that|qui|as|comme)\b))", f)
                or re.search(rf"(?<![a-z0-9]){s}(?![a-z0-9])\s*(?:\([^)]{{0,40}}\))?\s*,\s*(?:a|an|the|un|une)\s+"
                             rf"[a-z]", f)
                # "Multiprotocol Extensions for BGP (MBGP or MP-BGP), sometimes referred to as ..., is an extension"
                # (the name closes there: "« Fibre optique jusqu'au domicile »" spells out FTTH, it is not fibre)
                or re.search(rf"^[^.(]{{0,80}}\([^)]{{0,30}}(?<![a-z0-9]){s}(?![a-z0-9])\s*[»\"]?\s*(?:(?:[,;]|\bou\b|\bor\b)[^)]{{0,30}})?\)[^.]{{0,140}}?"
                             rf"\b(?:est|is)\s+(?:un|une|a|an|the)\b", f))


REFERENCE = ("wiki_fr", "wiki_en", "mdn_fr", "mdn_en", "wikibooks_fr", "netbooks")
SMALL = {"de", "du", "des", "d", "la", "le", "les", "l", "a", "au", "aux", "en", "et", "of", "the", "and", "for", "over", "on", "to", "in", "par", "pour", "sur"}
_LEADS = {}


def _initials(title):
    """"Domain Name System" → DNS, "HyperText Transfer Protocol Secure" → HTTPS, "Réseau privé virtuel" → RPV."""
    title = re.sub(r"\s*\([^)]*\)$", "", title)
    words = [w for w in re.findall(r"[A-ZÀ-Ý]?[a-zà-ÿ]+|[A-Z0-9]+(?![a-z])", title) if fold(w) not in SMALL]
    return "".join(w[0] for w in words).upper() if len(words) >= 2 else ""


def _leads(c):
    """The first passage of every reference document (an encyclopedia article, a guide): {doc: (source, lang, id)}."""
    if id(c) not in _LEADS:
        q = ",".join("?" * len(REFERENCE))
        _LEADS[id(c)] = {doc: (src, lg, i) for doc, src, lg, i in c.execute(
            f"SELECT doc, source, lang, MIN(id) FROM meta WHERE source IN ({q}) GROUP BY doc", REFERENCE).fetchall()}
    return _LEADS[id(c)]


# the same device or notion in the two languages of the documents: what a French question calls a "switch" the
# French encyclopedia calls a "commutateur", an English one a "network switch"
BILINGUAL = [("switch", "commutateur"), ("router", "routeur"), ("firewall", "pare-feu"), ("gateway", "passerelle"),
             ("hub", "concentrateur"), ("bridge", "pont"), ("access point", "point d'acces"), ("subnet", "sous-reseau"),
             ("load balancer", "repartiteur de charge"), ("load balancer", "load balancing"), ("repartiteur de charge", "repartition de charge"),
             ("proxy", "proxy"), ("repeater", "repeteur"), ("modem", "modem"),
             ("encryption", "chiffrement"), ("certificate", "certificat"), ("frame", "trame"), ("packet", "paquet"),
             ("broadcast", "diffusion"), ("multicast", "multidiffusion"), ("routing", "routage"), ("switching", "commutation"),
             ("default gateway", "passerelle par defaut"), ("port forwarding", "redirection de port"),
             ("public key cryptography", "cryptographie asymetrique"), ("asymmetric encryption", "chiffrement asymetrique"),
             ("chiffrement asymetrique", "cryptographie asymetrique"), ("private network", "reseau prive"),
             ("certificat ssl", "certificat electronique"), ("certificat tls", "certificat electronique"),
             ("ssl certificate", "public key certificate"), ("tls certificate", "public key certificate")]
QUALIFIER = r"(?:reseau|informatique|ethernet|networking|computing|protocol|protocole|\((?:informatique|reseau|networking|computing|telecommunications?)\))"


_TITLES = {}
_LANGS = {}


def _in(doc, lang):
    """Whether an article exists in a language: "Domain Name System" is a title in both."""
    c = connect()
    if id(c) not in _LANGS:
        got = _LANGS[id(c)] = {}
        for d, lg in c.execute(f"SELECT DISTINCT doc, lang FROM meta WHERE source IN ({','.join('?' * len(REFERENCE))})", REFERENCE).fetchall():
            got.setdefault(d, set()).add(lg)
    return lang in _LANGS[id(c)].get(doc, (lang,))


def _first(own, others, lang):
    """The article titled by the name before the others, unless the first of them is in the question's language and it is not."""
    if not own:
        return list(others)
    at = 1 if others and not _in(own, lang) and _in(others[0], lang) else 0
    return list(dict.fromkeys([*others[:at], own, *others[at:]]))


def title_of(name):
    """The reference article titled by a name, whatever its case: "adresse MAC" → "Adresse MAC"."""
    c = connect()
    if c is None or not name:
        return None
    if id(c) not in _TITLES:
        _TITLES[id(c)] = {fold(doc): doc for doc in _leads(c)}
    return _TITLES[id(c)].get(fold(name).strip())


@functools.lru_cache(maxsize=4096)
def articles_for(term, lang="fr", k=3):
    """The reference articles of a name (aliases) or of a plain word ("switch" → "Commutateur réseau")."""
    c = connect()
    if c is None or not term:
        return []
    own = title_of(term)
    if re.fullmatch(r"[a-zà-ÿ][a-zà-ÿ'’ -]{2,40}", term) or any(fold(term) in pair for pair in BILINGUAL):
        got = _common_aliases(c, term, lang, k)  # also "certificat SSL", which the documents call otherwise
    else:
        got = aliases(term, lang, k)
    if own and term.isupper() and len(term) > 1 and not own.isupper():  # "Rip" and "Mac" are not RIP and MAC
        return list(dict.fromkeys(got + [own]))[:k]
    # titled by the term first, in the question's language before the other: "VLAN" is "Réseau local virtuel" in French
    return _first(own, got, lang)[:k]


@functools.lru_cache(maxsize=4096)
def names_of(term, lang="fr"):
    """The names one thing goes by in the documents: "switch" → switch, commutateur; "TCP" → TCP,
    Transmission Control Protocol. Used to tell which of two compared things a sentence is about."""
    f = fold(term).strip()
    out = {term} | {b for a, b in BILINGUAL if a == f} | {a for a, b in BILINGUAL if b == f}
    for d in articles_for(term, lang)[:2]:
        base = re.sub(r"\s*\([^)]*\)$", "", d)
        base = re.sub(rf"\s+{QUALIFIER}$", "", fold(base)) if re.search(rf"\s+{QUALIFIER}$", fold(base)) else base
        out.add(base)
    return tuple(sorted(out, key=len))


def _common_aliases(c, term, lang, k):
    """A plain word to its article: "routeur" → "Routeur" (the title, whatever its case), "switch" →
    "Commutateur réseau", whose lead gives it as the English name ("(en anglais switch)")."""
    leads, f = _leads(c), fold(term).strip()
    names = {f} | {b for a, b in BILINGUAL if a == f} | {a for a, b in BILINGUAL if b == f}
    out = []
    for doc, (src, lg, _) in leads.items():
        t = fold(doc)
        for nm in names:
            if t == nm:
                out.append(((0, 0 if lg == lang else 1, len(doc)), doc))
            elif re.fullmatch(rf"{re.escape(nm)} {QUALIFIER}", t):  # "Commutateur réseau", "Pare-feu (informatique)"
                out.append(((1, 0 if lg == lang else 1, len(doc)), doc))
    if len(f.split()) == 1 and len(f) >= 4:
        firsts = {i: doc for doc, (_, _, i) in leads.items()}
        try:
            hits = [r[0] for r in c.execute("SELECT rowid FROM p WHERE p MATCH ?", (f'body:"{f}"',)).fetchall()]
        except sqlite3.OperationalError:
            hits = []
        ids = [i for i in hits if i in firsts]
        for i, text in (c.execute(f"SELECT rowid, body FROM p WHERE rowid IN ({','.join('?' * len(ids))})", ids).fetchall() if ids else []):
            head = fold((text or "")[:300])
            if re.search(rf"\((?:[^()]{{0,30}}[,;] ?)?(?:en anglais|anglais ?:|de l anglais|english ?:)\s*[«\"]?\s*{re.escape(f)}(?![a-z0-9])", head) \
                    or re.search(rf"\(\s*[«\"]?\s*{re.escape(f)}\s*[»\"]?\s*(?:(?:ou|or|,)[^()]{{0,30}}?)?en anglais", head):
                src, lg, _ = leads[firsts[i]]
                out.append(((2, 0 if lg == lang else 1, len(firsts[i])), firsts[i]))
    return [d for _, d in sorted(set(out))[:k]]


def aliases(term, lang="fr", k=3):
    """The reference articles a short name stands for (_aliases), without those of another meaning of the same letters:
    "SMB" is Server Message Block in 37 articles, not the System Management Bus."""
    got = _aliases(term, lang, k)
    record = title_of(f"{term} record") if term and term.isupper() else None  # a type of DNS record: "TXT", "MX"
    if record:
        return [record] + [d for d in got if d != record][:k - 1]
    words = spelled(term, lang)[0]
    if not words:
        return got
    of = lambda d: re.sub(r"\s*\([^)]*\)$", "", d)  # noqa: E731
    kept = [d for d in got if _initials(d) != term.upper() or _same_words(of(d), words)]
    own = title_of(words)
    if own and own not in kept and (len(kept) < len(got) or not kept or not any(_same_words(of(d), words) or mentions(d, term) for d in kept)):
        kept = _first(own, kept, lang)
    return kept[:k]


def _aliases(term, lang="fr", k=3):
    """The reference articles a short name stands for: "DNS" → "Domain Name System", "VPN" →
    "Réseau privé virtuel" (whose lead spells it out). Only for a name in capitals (DNS, DHCP, NAT,
    BGP, HTTPS); the article must give the name in its first lines, so that an acronym shared by two
    fields does not bring the wrong one. Articles in the question's language first."""
    c = connect()
    if c is None or not term:
        return []
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9]{1,8}|[A-Z][A-Za-z]+-[A-Z][A-Za-z]+ \d{1,2}[A-Z]?", term) \
            or sum(ch.isupper() for ch in term) < 2:
        return []  # a name in capitals, or a marketing name with its number ("Wi-Fi 6")
    key, leads = (term.upper() if term.isupper() else term), _leads(c)
    cs = 0 if term.isupper() else re.I  # "NAT" in capitals only; "DDoS", "IPv6", "Wi-Fi 6" as the documents write them
    firsts = {i: doc for doc, (_, _, i) in leads.items()}
    try:
        hits = [r[0] for r in c.execute("SELECT rowid FROM p WHERE p MATCH ?", (f'body:"{fold(term)}"',)).fetchall()]
    except sqlite3.OperationalError:
        hits = []
    spelled = {}
    lead_ids = [i for i in hits if i in firsts]
    if lead_ids:
        for i, text in c.execute(f"SELECT rowid, body FROM p WHERE rowid IN ({','.join('?' * len(lead_ids))})", lead_ids).fetchall():
            head, doc = (text or "")[:400], firsts[i]
            if not re.search(rf"(?<![\w-]){re.escape(key)}(?![\w-])", head, cs):
                continue
            named = re.search(rf"\([^()]{{0,40}}(?<![\w-]){re.escape(key)}(?![\w-])", head, cs) or re.search(
                rf"(?i)\b(?:abr[ée]g[ée]e?s?|sigle|acronyme|appel[ée]e?s?|ou|or|abbreviated|known as|short for)\s+(?:en\s+)?[«\"“]?\s*{re.escape(key)}\b", head)
            if not named:
                continue
            # the article's own subject: its title, then the name in brackets ("Un réseau privé virtuel (RPV ou VPN ...")
            words = [w for w in WORDS.findall(fold(re.sub(r"\s*\([^)]*\)$", "", doc)))]
            kq, fh = re.escape(fold(key)), fold(head)
            title = r"(?<![a-z0-9])" + r"\W+".join(map(re.escape, words)) + r"(?![a-z0-9])" if words else None
            # the name in brackets stands for the title only where it opens them, or follows a comma or "ou", and
            # closes there ("Secure Shell (SSH)", "(RPV ou VPN"): not "Thttpd (tiny HTTP server)", "SSHFS (SSH Filesystem)"
            inner = rf"\((?:[^()]{{0,50}}?(?:[,;]|\bou\b|\bor\b|\babr\w*\.?|\bsigle)\s*)?[«\"]?\s*{kq}\s*[»\"]?\s*(?:[),;:]|\bou\b|\bor\b|\bpour\b|\bfor\b|\ben\b|\bde l)"
            own = title and (re.search(title + rf"[^()]{{0,12}}" + inner, fh)
                             or re.search(title + rf"[^.()]{{0,30}}\b(?:appele|abrege|dit|ou|or|called|known as)e?s?\s+[«\"]?\s*{kq}"
                                          rf"\s*[»\"]?(?=\s*(?:[(),;:.]|\bou\b|\bor\b|\bis\b|\best\b|\bpar\b|\bby\b|$))", fh))
            # the title lost in the extraction ("(SSH) est à la fois un programme…", "L' (HTTPS, littéralement…")
            own = own or re.match(rf"^\W*(?:l'|le|la|les|un|une|the|an?)?\s*" + inner, fh)
            spelled[doc] = "own" if own else "named"
    out = []
    for doc, (src, lg, _) in leads.items():
        by_name = _initials(doc) == key and doc in spelled
        if not (by_name or spelled.get(doc) == "own"):
            continue  # an article that only names it in passing ("NordVPN", "EDNS") is not what it stands for
        rank = (0 if by_name else 1, 0 if lg == lang else 1, 0 if src.startswith("wiki") else 1, len(doc))
        out.append((rank, doc))
    best = [d for r, d in sorted(out) if r[0] == 0]  # by its initials and spelled out: nothing else is needed
    if best:
        if lang != "en" and not any(_in(d, lang) for d in best):  # "VPN": "Virtual private network", and "Réseau privé virtuel" for a question in French
            best = [d for d in _subject_called(c, key, lang, lead_ids) if _in(d, lang) and _initials(d) != key][:1] + best
        return best[:k]
    # neither its initials nor its title: what the first sentence calls it, in the question's language before the other
    other = [d for _, d in sorted(out)]
    called = _subject_called(c, key, lang, lead_ids)
    return sorted(dict.fromkeys(called + other), key=lambda d: not _in(d, lang))[:k] or _most_about(c, term, hits)


VERB = r"\b(?:est|sont|etait|is|are|was|refers?|permet\w*|allows?|consiste|specifies|defines?|fait|sert)\b"


NAMING = (r"(?:^\W*(?:(?:l'|(?:le|la|les|un|une|the|an?)\s)\s*(?:[a-z]+\s+)?)?|[(,;«\"“]\s*|\b(?:ou|or|et|and|en|by|sigle|acronyme|anglais|simplement|abrege|abreviation|"
          r"appele\w*|nomme\w*|dit|dite|called|known as|abbreviated|enregistrement)\s+)[«\"“]?\s*$")


def _subject_called(c, key, lang, lead_ids):
    """The articles whose first sentence calls its subject by this name, before its verb: "La qualité de service (QDS) ou
    quality of service (QoS) est…", "DNSSEC est un protocole…". Not "Le CAS est un système d'authentification unique (SSO)"."""
    leads, out = _leads(c), []
    firsts = {i: doc for doc, (_, _, i) in leads.items()}
    cs = 0 if key.isupper() else re.I
    for i, text in (c.execute(f"SELECT rowid, body FROM p WHERE rowid IN ({','.join('?' * len(lead_ids))})", lead_ids).fetchall() if lead_ids else []):
        doc = firsts[i]
        src, lg, _ = leads[doc]
        head = (text or "")[:260]
        verb = re.search(VERB, fold(head)) if len(fold(head)) == len(head) else re.search(VERB, head)
        # alone, not the first word of a longer name: "NFC" and not "the NFC Forum"
        m = re.search(rf"(?<![\w-]){re.escape(key)}(?=\s*(?:[»\"”),;(]|{VERB}))", head, cs)
        # nor the end of one: "DNS over HTTPS", "Hierarchical VLAN", "La mitigation de DDoS" are something else
        if src.startswith("wiki_") and verb and m and m.start() < verb.start() and re.search(NAMING, fold(head[:m.start()])):
            title = re.sub(r"\s*\([^)]*\)$", "", doc)
            out.append(((0 if title == key else 1 if _initials(doc) == key.upper() else 2, 0 if lg == lang else 1, m.start() > 90, len(doc)), doc))
    return [d for _, d in sorted(out)]


SPELLED = "says what the acronym stands for"


def initialled(short, before):
    """The last words before a bracket when they start with the letters it gives: "Classless Inter-Domain Routing (CIDR)"."""
    words = re.findall(r"[^\s()]+", before)[-len(short) * 2:]
    return next((" ".join(words[-k:]) for k in range(1, len(words) + 1)
                 if fold(words[-k]) not in SMALL and _initials(" ".join(words[-k:])) == short.upper()), "")


def long_form(short, before):
    """The words an acronym stands for, read before its bracket ("… Classless Inter-Domain Routing (CIDR)"): the shortest
    run of words that starts with its letters, else that holds them in order, the first letter starting a word (Schwartz
    and Hearst, 2003)."""
    exact = initialled(short, before)
    if exact:
        return exact
    text = " ".join(re.findall(r"[^\s()]+", before)[-min(len(short) + 5, len(short) * 2):])
    at = len(text) - 1
    for k in range(len(short) - 1, -1, -1):
        while at >= 0 and (text[at].lower() != short[k].lower() or k == 0 and at > 0 and text[at - 1].isalnum()):
            at -= 1
        if at < 0:
            return ""
        at -= 1
    out = text[at + 1:].strip()
    return out if re.search(r"[\s-]", out) else ""


def _same_words(a, b):
    """Two ways to write one thing: "Variable-length subnet masking", "variable length subnet masks"."""
    ka, kb = (" ".join(w[:4] for w in re.split(r"\W+", fold(x)) if w) for x in (a, b))
    return ka == kb


@functools.lru_cache(maxsize=1024)
def spelled(term, lang="fr"):
    """What an acronym means for the encyclopedia and the books: (its words, the passages that say them). One that opens
    a bracket after its words, "Variable-Length Subnet Masking (VLSM)", in two articles at least, and three times more
    often than any other words with the same letters; else ("", ()): "DAC" is a converter as well as an access control."""
    c = connect()
    if c is None or not re.fullmatch(r"[A-Z][A-Za-z0-9]{2,7}", term or "") or sum(ch.isupper() for ch in term) < 3:
        return "", ()
    named, said, count = re.compile(rf"\(\s*(?:or |ou )?[\"«]?\s*{re.escape(term)}\b"), {}, {}
    rows = c.execute(f"SELECT m.id, m.doc, m.lang, p.body FROM p JOIN meta m ON m.id = p.rowid WHERE p MATCH ? AND m.source IN "
                     f"({','.join('?' * len(REFERENCE))})", (f'body:"{fold(term)}"', *REFERENCE)).fetchall()
    for i, doc, lg, body in rows:
        n = len(re.findall(rf"\b{re.escape(term)}\b", body or ""))
        count[doc] = count.get(doc, 0) + n
        for m in named.finditer(body or "") if n else ():
            words = long_form(term, re.split(r"[().]", body[max(0, m.start() - 120):m.start()])[-1])
            if words:
                said.setdefault(" ".join(w[:4] for w in re.split(r"\W+", fold(words)) if w), []).append((i, doc, lg, n, words))
                break
    docs = sorted(((len({x[1] for x in v}), k) for k, v in said.items()), reverse=True)
    if not docs or docs[0][0] < 2 or len(docs) > 1 and docs[0][0] < 3 * docs[1][0]:
        return "", ()
    most = said[docs[0][1]]
    out, per = [], {}
    for i, doc, lg, n, _ in sorted(most, key=lambda x: (-count[x[1]], x[2] != lang, -x[3], x[0])):
        if per.get(doc, 0) < 2:  # two of the article that says most of it, one of another
            per[doc] = per.get(doc, 0) + 1
            out.append(i)
    forms = [x[4] for x in most]
    return max(set(forms), key=lambda w: (forms.count(w), w)), tuple(out[:3])


def spelled_passages(term, lang="fr"):
    ids = spelled(term, lang)[1]
    got = _load(connect(), list(ids)) if ids else {}
    out = [got[i] for i in ids if i in got]
    for p in out:
        p.names_subject = True
        p.why.append(SPELLED)
    return out


def _most_about(c, term, hits):
    """A name with a number that no first sentence gives ("Wi-Fi 7"): the one article that speaks of it more than all the others."""
    if not re.search(r"\d", term) or not hits:
        return []
    leads, n = _leads(c), {}
    for (doc,) in c.execute(f"SELECT doc FROM meta WHERE id IN ({','.join('?' * min(len(hits), 900))})", hits[:900]).fetchall():
        if doc in leads and leads[doc][0].startswith("wiki"):
            n[doc] = n.get(doc, 0) + 1
    order = sorted(n, key=lambda d: -n[d])
    return order[:1] if order and n[order[0]] >= 3 and (len(order) == 1 or n[order[0]] >= 2 * n[order[1]]) else []


def search(terms, subject=None, lang="fr", k=8, per_doc=2, extra=(), want_side=False, defining=(), define=False):
    """Passages for a list of terms (the subject first). `subject` must be named for a
    passage to count fully; `extra` are plain words of the question (fonctionnement,
    élection...); `defining` are RFC numbers the index says define the subject; with
    define=True, what says what the subject is comes first: a document titled by it,
    a definition sentence, a base specification (cited by many RFCs) before its
    extensions."""
    watch.tell("searching")
    c = connect()
    if c is None:
        return []
    terms = [t for t in terms if t]
    subject = subject or (terms[0] if terms else None)
    rankings = {}
    full = _fts_terms(list(terms) + [w for w in extra if len(w) >= 4][:8])
    rankings["bm25_all"] = [r[0] for r in _rows(c, full, 300)]
    if subject:
        rankings["bm25_subject"] = [r[0] for r in _rows(c, _fts_terms([subject], all_of=True), 200)]
        key = re.sub(r"[^a-z0-9]", "", fold(subject))
        parts = [p for p in subject.split() if p]
        title_q = " OR ".join([f'title:"{" ".join(WORDS.findall(fold(subject)))}"']
                              + ([f"fused:{key}"] if key.isalnum() and re.search(r"[-/]", subject) else []))
        rankings["title"] = [r[0] for r in _rows(c, title_q, 200)
                             if mentions(c.execute("SELECT title FROM p WHERE rowid=?", (r[0],)).fetchone()[0],
                                         parts[0] if len(parts) > 1 else subject)]
    alias = aliases(subject, lang) if subject else []
    if alias:  # "DNS": the article "Domain Name System", whose passages may not say "DNS" again
        q = ",".join("?" * len(alias))
        rankings["alias"] = ids = [r[0] for r in c.execute(f"SELECT id FROM meta WHERE doc IN ({q}) ORDER BY id LIMIT 120", alias).fetchall()]
        words = _fts_terms([w for w in extra if len(w) >= 4][:8] + [t for t in terms if t != subject])
        if words and ids:  # within that article, the passages about what is asked (its working, its use)
            try:
                rankings["alias_bm25"] = [r[0] for r in c.execute(
                    f"SELECT rowid, bm25(p, 10.0, 4.0, 1.0, 6.0) FROM p WHERE p MATCH ? AND rowid IN ({','.join('?' * len(ids))}) ORDER BY 2 LIMIT 40",
                    [words] + ids).fetchall()]
            except sqlite3.OperationalError:
                pass
    if define and subject:
        first = subject.split()[0]
        try:
            docs = c.execute("SELECT m.rfc, MIN(m.id) FROM p JOIN meta m ON m.id = p.rowid WHERE p MATCH ? "
                             "AND m.rfc IS NOT NULL GROUP BY m.rfc LIMIT 3000",
                             (f'title:"{" ".join(WORDS.findall(fold(first)))}"',)).fetchall()
        except sqlite3.OperationalError:
            docs = []
        if docs:
            q = ",".join("?" * len(docs))
            cen = dict(c.execute(f"SELECT rfc, cites + 5 * updated_by FROM rfcinfo WHERE rfc IN ({q})",
                                 [d[0] for d in docs]).fetchall())
            titles = dict(c.execute(f"SELECT m.rfc, p.title FROM p JOIN meta m ON m.id = p.rowid WHERE p.rowid IN "
                                    f"({','.join('?' * len(docs))})", [d[1] for d in docs]).fetchall())
            ranked = sorted(docs, key=lambda d: -(cen.get(d[0], 0) * (0.4 if SIDE_TITLE.search(titles.get(d[0], ""))
                                                                       else 1.0)))
            rankings["base_documents"] = [d[1] for d in ranked[:15]]
    if defining:
        q = ",".join("?" * len(defining))
        rankings["rfc_index"] = [r[0] for r in c.execute(
            f"SELECT id FROM meta WHERE rfc IN ({q}) ORDER BY id", list(defining)).fetchall()][:60]
    fused_scores = {}
    for name, ids in rankings.items():
        for rank, i in enumerate(ids):
            fused_scores.setdefault(i, {})[name] = rank + 1
    passages = _load(c, list(fused_scores))
    rfcnums = list({p.rfc for p in passages.values() if p.rfc})
    central = {}
    if rfcnums:
        q = ",".join("?" * len(rfcnums))
        try:
            central = {r[0]: (r[1] or 0) + 5 * (r[2] or 0) for r in c.execute(
                f"SELECT rfc, cites, updated_by FROM rfcinfo WHERE rfc IN ({q})", rfcnums).fetchall()}
        except sqlite3.OperationalError:
            central = {}
    sfold = re.sub(r"[-/]", " ", fold(subject or ""))
    out = []
    for i, ranks in fused_scores.items():
        p = passages.get(i)
        if p is None:
            continue
        s = sum((3.0 if name == "alias" else 1.0) / (60 + r) for name, r in ranks.items())  # the article the name stands for counts as found by all three lexical searches
        p.ranks = ranks
        p.names_subject = bool(subject) and (mentions(p.text, subject) or mentions(p.title, subject) or p.doc in alias)
        if not p.names_subject:
            s *= 0.25
            p.why.append("does not name the subject")
        if p.side and not want_side:
            s *= 0.3
            p.why.append("MIB/YANG module")
        if p.obsoleted:
            s *= 0.5
            p.why.append("obsolete")
        if p.lang == lang:
            s *= 1.15
        if p.doc in alias:  # the encyclopedia article on the very subject: before the RFCs about one of its uses
            s *= 2.5
            p.why.append("article the name stands for")
        s *= p.authority
        if p.section and re.match(r"(?i)abstract|1\.\s|introduction|description|overview|résumé|définition",
                                  p.section or ""):
            s *= 1.1
        if p.rfc:
            s *= 1 + 0.12 * math.log1p(central.get(p.rfc, 0))
        if define and subject:
            title_f = re.sub(r"[-/]", " ", fold(p.title))
            # the subject spelled in the lead's brackets ("Réseau privé virtuel (RPV ou VPN)"), opening them or after a
            # comma or "ou", and closing there; not "(câble/ADSL/fibre optique)", nor an article on one aspect of it
            # whose title names it ("Mitigation de DDoS")
            bracket = re.search(rf"\((?:[^()]{{0,25}}?(?:[,;]|\bou\b|\bor\b|\babr\w*\.?)\s*)?(?<![\w-]){re.escape(subject)}(?![\w-])"
                                rf"\s*(?:[),;]|\bou\b|\bor\b)", p.text[:250]) \
                if not p.section and not (mentions(p.title, subject) and title_f != sfold) else None
            if bracket:  # the words before it are the title, or spell the name; not a list of others ("(STP, RSTP, MSTP)")
                before = fold(p.text[:bracket.start()])[-90:]
                bracket = title_f in re.sub(r"[-/]", " ", before) or initialled(subject, before)
            if p.source != "rfc" and (title_f == sfold or title_f.startswith(sfold + " (") or bracket or p.doc in alias and not p.section):
                s *= 3.0
                p.why.append("document titled by the subject")
            if _definition(p.text, subject):
                s *= 2.0
                p.why.append("definition sentence")
            if p.rfc and SIDE_TITLE.search(p.title):
                s *= 0.5
                p.why.append("an extension or a side document")
            if not p.section or p.section == "Abstract" or re.match(r"(?i)1\.|introduction|overview", p.section):
                s *= 1.2
        p.score = s
        out.append(p)
    out.sort(key=lambda p: -p.score)
    return _diverse(out, k, per_doc)


def _diverse(ranked, k, per_doc):
    out, per, seen = [], {}, []
    for p in ranked:
        if per.get(p.doc, 0) >= per_doc:
            continue
        words = set(WORDS.findall(fold(p.text)))
        if any(len(words & w) / max(1, len(words | w)) > 0.8 for w in seen):
            continue
        out.append(p)
        seen.append(words)
        per[p.doc] = per.get(p.doc, 0) + 1
        if len(out) >= k:
            break
    return out


def document(doc, limit=12, lead_only=False):
    """The passages of one document, in order (the article "IS-IS", "RFC 1195"); with
    lead_only, its abstract, introduction and overview only."""
    c = connect()
    if c is None:
        return []
    ids = [r[0] for r in c.execute("SELECT id FROM meta WHERE doc = ? ORDER BY id LIMIT 400", (doc,)).fetchall()]
    got = _load(c, ids)
    out = [got[i] for i in ids if i in got]
    if lead_only:
        out = [p for p in out if not p.section or re.match(r"(?i)abstract|1\.|1\.\d|introduction|overview|"
                                                           r"description|présentation|principe", p.section)]
    for p in out:
        p.names_subject = True
        p.why.append("from the subject's own document")
    return out[:limit]


def sentences(text):
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+(?=[A-ZÀ-Ý0-9«\"(])", text) if len(s.strip()) > 20]


def best_sentences(passage, focus, words=(), n=2):
    """The sentences of a passage that answer best: they name the focus terms, then the
    question's words; kept in their order."""
    sents = sentences(passage.text)
    if not sents:
        return []
    wset = {fold(w)[:6] for w in words if len(w) >= 4}

    def score(s):
        f = {w[:6] for w in WORDS.findall(fold(s))}
        return sum(3 for t in focus if mentions(s, t)) + len(wset & f) - 0.002 * len(s)

    ranked = sorted(range(len(sents)), key=lambda i: -score(sents[i]))
    keep = sorted(i for i in ranked[:n] if score(sents[i]) > 0)
    return [sents[i] for i in keep]


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(prog="python -m vint.rag")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build")
    s = sub.add_parser("search")
    s.add_argument("terms", nargs="+")
    s.add_argument("--lang", default="fr")
    a = ap.parse_args(argv)
    if a.cmd == "build":
        n, counts = build()
        print(f"{n} passages -> {db_path()}  {counts}")
    else:
        for p in search(a.terms, lang=a.lang):
            print(f"{p.score:.4f} {p.label} §{p.section} {p.ranks} {p.why}\n    {p.text[:200]}")


if __name__ == "__main__":
    main()
