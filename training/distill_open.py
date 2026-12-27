"""Questions for Vint's own model, written by an open model, answered by sentences of human-written passages.

    python eval/fingerprints.py build DIR/eval-fingerprints.json     # the evaluation side, once
    python training/distill_open.py run --out DIR [--engine qwen3.5-9b] [--n 6000] [--parallel 10] [--until HH:MM]
    python training/distill_open.py build DIR       # DIR/sft.jsonl from DIR/raw.jsonl, in passage order
    python training/distill_open.py stats DIR

The passages come from the corpus Vint was pretrained on, all of it written by people: the RFCs and the Wikipedia
articles on computing, in French and in English (corpus/). Each is the start of one document, whole paragraphs without
their section titles, never from the part of a file kept for the pretraining's validation (its first byte is found by
decoding the validation tokens, DIR/validation-starts.json). The answer is chosen by this file, not by a model: the
first one to three sentences of a paragraph, copied as they are (span()). The open model is shown those sentences only
and writes one question that they answer, in their language. Nothing in the data is written by Claude or Codex: this
file only tells the model what to do and gives it no example to copy.

Why: Codex read 60 kept rows of each version on 2026-12-27 (runs/vint30/DISCUSSIONS.md). When the open model wrote the
answer (versions 1 and 2), 16 of 60 said what the passage does not. When it picked sentences of the whole passage
(version 3), 8 of 60 questions asked or assumed what the sentences do not say, and 13 were off topic or broken text
(lists flattened, a pronoun that points to an earlier sentence). This version (4) did worse: 18 of 60, most of them a
question that asks how or why of a sentence that only states. No version has met the rule set before the reviews (at
most 5 wrong and 10 off topic or broken in 60): nothing it wrote has been trained on.

Kept only when: the sentences open a paragraph, hold no list, no year, price, sale or reference, have three words of
the domain; the question names its subject, is in their language, spelt with words of that language, takes its numbers
and most of its words (80 %) from them; the model's second reading answers exactly YES (the sentences answer the
question, which assumes nothing else) and ends there; neither is in the open evaluation sets (their hashed 6-grams,
built by eval/fingerprints.py: this script never opens the evaluation folder).

Out: DIR/raw.jsonl (every passage, what the model wrote, why it was kept or not), DIR/sft.jsonl (built from raw.jsonl,
in the format of training/train.py sft). The open model's licence must allow it: Qwen3.5 is Apache-2.0."""
import argparse
import hashlib
import json
import os
import random
import re
import sys
import threading
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BRAIN = os.path.join(ROOT, "..", "brain")
SOURCES = {  # file, language, share of the passages, licence of the text
    "wiki_fr_tech": ("wiki_fr_tech", "fr", 0.45, "CC BY-SA 4.0 (Wikipedia)"),
    "wiki_en_tech": ("wiki_en_tech", "en", 0.25, "CC BY-SA 4.0 (Wikipedia)"),
    "rfc": ("rfc_clean", "en", 0.30, "IETF Trust (RFC)"),
}
END = "<|endoftext|>"
WINDOW = 12000

TASK = """You write questions to teach a small assistant for networks, systems and security. You are given a few sentences from {source}.
Write one question that a network administrator, a system administrator or a networking student could really ask, and that these sentences answer completely: everything the question asks is in them, and the question assumes nothing they do not say.
Rules:
- The question names its subject in full (the protocol, the product, the mechanism): never "this protocol", "the proposed solution", "the attack described".
- Write the question in {language}.{tu}
- If the sentences are about history, companies, sales, people, products' features lists or games rather than how networks, systems and their security work, write only SKIP.
Format, nothing else:
QUESTION: ..."""
CHECK = """You are given a question and an answer made of sentences copied from a document.
Write YES if the answer answers the question directly and completely, and the question assumes nothing that the answer does not say. Otherwise write NO. One word."""
NAMES = {"rfc": "an RFC (an Internet standard)", "wiki_fr_tech": "a French Wikipedia article", "wiki_en_tech": "an English Wikipedia article"}
TOPIC = re.compile(r"\b(?:reseaux?|networks?|routeurs?|routers?|routage|routing|commutateurs?|switch\w*|protocol\w*|tcp|udp|ip|ipv4|ipv6|dns|dhcp|vlan|ospf|bgp|rip|"
                   r"pare-feu|firewalls?|paquets?|packets?|ports?|serveurs?|servers?|chiffr\w+|encrypt\w+|tls|ssl|ssh|vpn|ipsec|authentifi\w+|authenticat\w+|ethernet|wi-?fi|"
                   r"sous-reseaux?|subnets?|masques?|netmask|latence|latency|bande passante|bandwidth|nat|http|https|smtp|imap|certificats?|certificates?|attaques?|attacks?|"
                   r"vulnerabilit\w+|cryptograph\w+|ldap|kerberos|snmp|icmp|arp|mac|trames?|frames?|datagrammes?|datagrams?|segments?|cables?|fibres?|fibers?|wan|lan|proxy|mtu|qos|"
                   r"multicast|broadcast|adresses?|address\w*|hotes?|hosts?|clients?|connexions?|connections?|sessions?|liaisons?|links?|noeuds?|nodes?|interfaces?|"
                   r"systemes? d'exploitation|operating systems?|noyau|kernel|linux|unix|windows|mots? de passe|passwords?|cles?|keys?|hachage|hash\w*|signatures?)\b")
BAD = re.compile(r"\b(?:passage|le texte|ce texte|du texte|the text|this text|the document|ce document|le document|cet article|l'article|this article|the article|"
                 r"la section|this section|the section|l'auteur|the author|as an ai|en tant qu'ia|language model|modele de langage|qwen|alibaba|chatgpt|openai|claude|anthropic|"
                 r"decrite? ici|described here|mentionne\w*|susdit\w*|aforementioned|ci-dessus|above|this specification|cette specification|this memo|ce memo|this rfc|cette rfc|ce rfc|"
                 r"proposed solution|solution proposee|decrit\w*|describ\w*|this document|this paper|cet expose|ce memoire|ci-apres|below|sentences?|phrases?)\b")
VAGUE = re.compile(r"\b(?:ce|cet|cette|ces|this|these|that|those|le meme|the same) (?:protocole|protocol|mecanisme|mechanism|option|extension|methode|method|solution|approche|"
                   r"approach|systeme|system|logiciel|software|norme|standard|specification|version|attaque|attack|appareil|device|service|serveur|server|champ|field|message|algorithme|algorithm)s?\b")
NOW = re.compile(r"\b(?:aujourd'hui|actuellement|desormais|de nos jours|a ce jour|a l'heure actuelle|currently|today|nowadays|latest|to date|at present|recent\w*|dernieres? versions?)\b")
# a span that starts like this leans on a sentence it does not include
LEANS = re.compile(r"^(?:il|elle|ils|elles|ce|cet|cette|ces|cela|ceci|celui-ci|celle-ci|ceux-ci|son|sa|ses|leur|leurs|on|y|en outre|de plus|cependant|toutefois|neanmoins|"
                   r"par contre|en revanche|ainsi|donc|alors|aussi|enfin|puis|ensuite|mais|or|et|par consequent|de meme|egalement|pour cela|dans ce cas|"
                   r"it|its|they|their|them|this|these|those|that|such|he|she|his|her|however|also|additionally|furthermore|moreover|thus|therefore|hence|"
                   r"instead|otherwise|in this case|in that case|then|but|and|or|so|as a result|consequently|similarly|likewise|both|the former|the latter|here|note|notez|remarque)\b")
HISTORY = re.compile(r"\b(?:1[5-9]\d\d|20\d\d)\b|[$€£¥]|\b(?:acqui\w+|rachat|rachete\w*|ventes?|sales|sold|vendu\w*|chiffre d'affaires|revenue|fond[ae]\w*|founded|"
                     r"marketing|commerciali\w+|actionna\w+|shareholders?|brevets?|patents?|lawsuit|proces|tribunal|court)\b")
BROKEN = re.compile(r"\(\s*\)|\(\s*(?:pour|for|en|see|voir)\s*\)|\s[,.]|\b(?:la|le|les|du|de la|dans la|dans le|see|voir|in)\s*[.,;)]|\[\s*\]|\.\s*\.")
HEADING = re.compile(r"^[^.!?:;]{1,60}$")
WORD = re.compile(r"[a-zà-öø-ÿœæ]+(?:-[a-zà-öø-ÿœæ]+)*")
VOCAB = {"fr": ("wiki_fr_general.txt", "wiki_fr_tech.txt"), "en": ("wiki_en_general.txt", "wiki_en_tech.txt")}
STOP = set("""avec dans pour par sur sous entre vers mais donc ainsi alors aussi tout tous toute toutes cette celui celle ceux elles leur leurs dont plus moins tres
peut peuvent doit doivent etre avoir fait faire sont sera seront etait comme quand encore autre autres meme memes chaque plusieurs certains certaines quels quelles quelle
which their there these those where while would could should about after before other others being have having been every what does when
through between within without under over into onto from with that this they them then than also such each only very some most more less""".split())
SPLIT = re.compile(r"(?<=[.!?])(?<!\b[A-Z]\.)(?<!\be\.g\.)(?<!\bi\.e\.)(?<!\bvs\.)(?<!\bcf\.)\s+(?=[A-ZÀ-Ý«\"(])")


def fold(t):
    return unicodedata.normalize("NFKD", (t or "").replace("’", "'")).encode("ascii", "ignore").decode().lower()


def sha(t):
    return hashlib.blake2b(t.encode(), digest_size=8).hexdigest()


def corpus(name):
    return os.path.join(BRAIN, "corpus", SOURCES[name][0] + ".txt")


def validation_starts(out):
    """The byte of each corpus file where the pretraining's validation text begins (training/tokenize_corpus.py keeps
    the last 0.5 % of the tokens): the first validation tokens, decoded and found back in the text. Passages are read
    from well before it."""
    path = os.path.join(out, "validation-starts.json")
    files = {name: [os.path.getsize(corpus(name)), os.path.getsize(os.path.join(BRAIN, "data", stem + ".val.bin"))] for name, (stem, *_r) in SOURCES.items()}
    if os.path.exists(path):
        saved = json.load(open(path))
        if saved.get("files") == files:
            return saved["starts"]
    import numpy as np
    from tokenizers import Tokenizer
    tok = Tokenizer.from_file(os.path.join(ROOT, "vint", "data", "tokenizer.json"))
    starts = {}
    for name, (stem, *_rest) in SOURCES.items():
        ids = np.fromfile(os.path.join(BRAIN, "data", stem + ".val.bin"), dtype=np.uint16)[:400].tolist()
        eot = tok.token_to_id(END)
        k = 4 if eot not in ids[4:60] else ids.index(eot, 4) + 1  # the decoded text drops the separator
        lead = tok.decode(ids[:k]) + END * (k > 4)
        key = tok.decode(ids[k:k + 56]).encode("utf-8")
        size = os.path.getsize(corpus(name))
        with open(corpus(name), "rb") as f:
            f.seek(int(size * 0.98))
            tail = f.read()
        at = tail.find(key)
        assert len(key) >= 80 and at >= 0, f"{name}: the first validation tokens are not found in the corpus"
        assert tail.find(key, at + 1) < 0, f"{name}: the first validation tokens are found twice"
        starts[name] = int(size * 0.98) + at - len(lead.encode("utf-8")) - 4096
    with open(path + ".tmp", "w") as f:
        json.dump({"files": files, "starts": starts}, f, indent=1)
    os.replace(path + ".tmp", path)
    return starts


def paragraphs(doc):
    """The paragraphs of a document, each without the section title on its first line."""
    out = []
    for block in re.split(r"\n\s*\n", doc):
        lines = [x.strip() for x in block.split("\n") if x.strip()]
        lines = [x for x in lines if not (HEADING.match(x) and len(x.split()) <= 8)]
        p = re.sub(r"[ \t\u00a0\u202f]+", " ", " ".join(lines)).strip()
        if p:
            out.append(p)
    return out


def passage(path, rng, limit):
    """[[sentence, ...] per paragraph]: about 600 to 2,600 characters of whole paragraphs from the start of one
    document; None when that start is no prose about networks, systems or security."""
    with open(path, "rb") as f:
        f.seek(rng.randrange(0, limit - WINDOW))
        raw = f.read(WINDOW).decode("utf-8", "ignore")
    at = raw.find(END)
    if at < 0:
        return None
    rest = raw[at + len(END):]
    doc, whole = (rest.split(END, 1)[0], True) if END in rest else (rest, False)
    paras = paragraphs(doc)
    if not whole:
        paras = paras[:-1]  # the window may have cut it
    out, size = [], 0
    for p in paras:
        if len(p) < 80 or re.search(r"\.{4,}|Copyright \(c\)|https?://|^\[[\w-]+\]|IESG|Status of This Memo|Table of Contents|Request for Comments:|Category:|ISSN|"
                                    r"This memo|this memo|Internet-Draft|Copyright Notice|Distribution of this|IETF Trust|BCP 78|working documents of the", p):
            continue
        if sum(c.isalpha() for c in p) < 0.65 * len(p):
            continue
        out.append([s.strip() for s in SPLIT.split(p) if s.strip()])
        size += len(p)
        if size >= 900:
            break
    text = " ".join(" ".join(x) for x in out)
    if not 600 <= len(text) <= 2600 or len(set(m.group() for m in TOPIC.finditer(fold(text)))) < 5:
        return None
    return out


FIGURE = re.compile(r"\b(?:to the right|to the left|on the right|on the left|the figure|this figure|figure \d|ci-contre|ci-dessous|la figure|cette figure|consider|considerons|"
                    r"suppose|supposons|for example|par exemple|e\.g|example)\b")
VERB = re.compile(r"\b(?:is|are|was|were|be|been|has|have|had|can|could|may|might|must|shall|should|will|would|does|do|did|allows?|uses?|provides?|defines?|refers?|"
                  r"consists?|works?|runs?|sends?|receives?|contains?|means|enables?|supports?|operates?|requires?|specifies|specify|carries|carry|maps?|assigns?|"
                  r"est|sont|etait|etaient|sera|seront|a|ont|avait|peut|peuvent|doit|doivent|permet\w*|utilis\w+|fourni\w*|design\w+|consist\w+|sert|servent|fonctionn\w+|"
                  r"repos\w+|defini\w*|assur\w+|exist\w+|contien\w*|transm\w+|envo\w+|recoi\w+|correspond\w*|represent\w+|offr\w+|propos\w+|ger\w+|stock\w+|"
                  r"identifi\w+|reli\w+|connect\w+|achemin\w+|compren\w+|comport\w+|controle\w*|proteg\w+|vis\w+|s'\w+|se \w+)\b")


COUNTS = re.compile(r"\b(?:two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|both|deux|trois|quatre|cinq|sept|huit|neuf|dix|onze|douze|"
                    r"first|second|third|premiere?s?|deuxiemes?|troisiemes?|single|seule?s?|only|unique|main|principal\w*|primary)\b")


def span(paras, lang):
    """The answer: the first one to three sentences of the first paragraph whose opening reads alone (it starts no
    reference to what comes before), has no list in it (":" or ";"), no sentence of more than 50 words, 20 to 90 words
    in all, at least three words of the domain, no year, price, sale, reference to a document or broken text."""
    from vint.chat_format import detect_lang
    for p in paras:
        for k in (1, 2, 3):
            if k > len(p):
                break
            a = " ".join(p[:k])
            n = len(a.split())
            if n < 20:
                continue
            f = fold(a)
            if (n > 90 or LEANS.match(f) or FIGURE.search(f) or not VERB.search(fold(p[0])) or re.search(r"[:;\[\]]", a) or any(len(x.split()) > 50 for x in p[:k]) or HISTORY.search(f) or BROKEN.search(a)
                    or BAD.search(f.replace("passage", "")) or NOW.search(f) or not re.search(r"[.!?»)\"]$", a)
                    or len(set(m.group() for m in TOPIC.finditer(f))) < 3 or detect_lang(a, "?") != lang):
                break
            return a
    return None


def plan(n, seed, starts):
    """The n passages of the run with their answer, the same ones each time it is started; one passage a document."""
    rng, out, names, seen = random.Random(seed), [], list(SOURCES), set()
    shares = [SOURCES[k][2] for k in names]
    tries = 0
    while len(out) < n and tries < n * 80:
        tries += 1
        name = rng.choices(names, shares)[0]
        paras = passage(corpus(name), rng, starts[name] - 200000)
        if paras is None or paras[0][0][:120] in seen:
            continue
        seen.add(paras[0][0][:120])
        a = span(paras, SOURCES[name][1])
        if a is None:
            continue
        out.append({"id": len(out), "source": name, "lang": SOURCES[name][1], "paras": paras, "answer": a})
    return out


def numbered(item):
    """The passage as the model sees it, and [(paragraph, sentence)] by number (from 1)."""
    lines, where = [], []
    for i, p in enumerate(item["paras"]):
        for s in p:
            where.append((i, s))
            lines.append(f"[{len(where)}] {s}")
        lines.append("")
    return "\n".join(lines).strip(), where


def text_of(item):
    return "\n\n".join(" ".join(p) for p in item["paras"])


# ---------------------------------------------------------------- what is kept
NUM = re.compile(r"(?<![\w.,])\d+(?:[.,:/]\d+)*(?![\w])")


def numbers(t):
    return {x.replace(",", ".") for x in NUM.findall(t.replace("\u202f", " ").replace("\u00a0", " "))}


def stem(w):
    return re.sub(r"(?:es|s|x)$", "", w) if len(w) > 5 else w


def content(t):
    return [stem(w) for w in re.findall(r"[a-z][a-z-]{4,}", fold(t)) if w not in STOP]


def covered(text, source):
    w, have = content(text), set(content(source))
    return sum(x in have for x in w) / len(w) if w else 1.0


def grams(t, n=6):
    w = re.sub(r"[^a-z0-9]+", " ", fold(t)).split()
    return {hashlib.blake2b(" ".join(w[i:i + n]).encode(), digest_size=8).hexdigest() for i in range(len(w) - n + 1)}


def vocab(out, lang):
    """The words written at least three times in the Wikipedia articles of a language: a word of a question that is in
    none of them, nor in its passage, is a slip of the model ("mécananismes")."""
    path = os.path.join(out, f"vocab-{lang}.txt")
    if not os.path.exists(path):
        from collections import Counter
        c = Counter()
        for f in VOCAB[lang]:
            with open(os.path.join(BRAIN, "corpus", f), encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    c.update(WORD.findall(line.lower()))
        with open(path + ".tmp", "w", encoding="utf-8") as fh:
            fh.write("\n".join(w for w, n in c.items() if n >= 3))
        os.replace(path + ".tmp", path)
    return set(open(path, encoding="utf-8").read().split("\n"))


def slips(text, known, also):
    return [w for w in WORD.findall(text.lower()) if len(w) >= 5 and w not in known and w not in also and not all(p in known for p in w.split("-"))]


def judge(item, text, finish, known, banned):
    """(question, answer, None) when the row may go on to the second reading, else (q, a, why)."""
    from vint.chat_format import detect_lang
    t = text.split("</think>", 1)[-1].strip()
    a = item["answer"]
    if re.fullmatch(r"\W*SKIP\W*", t):
        return "", a, "skip"
    if finish != "stop":
        return "", a, "cut"
    m = re.fullmatch(r"QUESTION\s*:\s*([^\n]+?)\s*", t)
    if not m:
        return "", a, "format"
    q = re.sub(r"\s+", " ", m.group(1)).strip()
    f = fold(q)
    if not q.endswith("?") or not 5 <= len(q.split()) <= 35:
        return q, a, "length"
    if BAD.search(f) or VAGUE.search(f) or NOW.search(f) or HISTORY.search(f):
        return q, a, "words"
    if detect_lang(q, "?") != item["lang"]:
        return q, a, "language"
    if slips(q, known[item["lang"]], set(WORD.findall(a.lower()))):
        return q, a, "spelling"
    if not numbers(q) <= numbers(a) or not set(COUNTS.findall(f)) <= set(COUNTS.findall(fold(a))):
        return q, a, "number"
    if covered(q, a) < 0.8 or len(set(content(q)) & set(content(a))) < 2:
        return q, a, "grounding"
    if (grams(q) | grams(a)) & banned:
        return q, a, "evaluation"
    return q, a, None


def accepted(verdict, finish):
    return finish == "stop" and verdict.strip() == "YES"


def row(item, q, a, engine):
    from vint.chat_format import system_for
    return {"lang": item["lang"], "effort": "low", "system": system_for("low"), "turns": [{"user": q}, {"assistant": [{"text": a}]}],
            "meta": {"question by": engine.title, "question licence": engine.license, "answer from": item["source"],
                     "answer licence": SOURCES[item["source"]][3], "passage": item["id"]}}


def setup(out, engine_name):
    sys.path.insert(0, ROOT)
    from vint.neural import registry
    engine = registry.get(engine_name)
    assert engine.license == "Apache-2.0", f"{engine.title}: its licence ({engine.license}) is not checked for this use"
    fp = os.path.join(out, "eval-fingerprints.json")
    assert os.path.exists(fp), f"{fp} is missing: python eval/fingerprints.py build {fp}"
    banned = set(json.load(open(fp))["grams"])
    known = {lang: vocab(out, lang) for lang in ("fr", "en")}
    return engine, banned, known, validation_starts(out)


def run(a):
    os.environ["VINT_TRACES"] = "off"
    os.makedirs(a.out, exist_ok=True)
    engine, banned, known, starts = setup(a.out, a.engine)
    sys.path.insert(0, os.path.join(ROOT, "training"))
    from open_pool import Pool
    raw = os.path.join(a.out, "raw.jsonl")
    done = set()
    if os.path.exists(raw):
        done = {json.loads(x)["id"] for x in open(raw, encoding="utf-8") if x.strip()}
    items = [x for x in plan(a.n, a.seed, starts) if x["id"] not in done]
    print(f"{len(items)} passages to do ({len(done)} done); {len(banned)} evaluation 6-grams; {engine.title} {getattr(engine, 'conversion', '')}", flush=True)
    if not items:
        return
    until = None
    if a.until:
        h, m = map(int, a.until.split(":"))
        t = time.localtime()
        until = time.mktime((t.tm_year, t.tm_mon, t.tm_mday, h, m, 0, 0, 0, -1))
        until += 86400 if until < time.time() else 0
    model, lock, n = Pool(engine, a.parallel), threading.Lock(), [0, 0, time.time()]
    out_raw = open(raw, "a", encoding="utf-8")

    def one(item):
        if until and time.time() > until:
            return
        lang = "French" if item["lang"] == "fr" else "English"
        seed = a.seed * 100003 + item["id"]
        shown = item["answer"]
        messages = [{"role": "system", "content": TASK.format(source=NAMES[item["source"]], language=lang, tu=" In French, address the person as « tu »." if item["lang"] == "fr" else "")},
                    {"role": "user", "content": shown}]
        text, num = model.generate(messages, think=False, think_budget=0, max_tokens=90, temp=0.7, top_p=0.9, top_k=40, seed=seed)
        q, ans, why = judge(item, text, num.get("finish"), known, banned)
        verdict, vfinish = "", None
        if why is None:
            check = [{"role": "system", "content": CHECK}, {"role": "user", "content": f"QUESTION: {q}\nANSWER: {ans}"}]
            verdict, vnum = model.generate(check, think=False, think_budget=0, max_tokens=4, temp=0.0, top_p=1.0, top_k=0, seed=seed)
            vfinish = vnum.get("finish")
            why = None if accepted(verdict, vfinish) else "second reading"
        with lock:
            out_raw.write(json.dumps({"id": item["id"], "sha": sha(text_of(item)), "source": item["source"], "lang": item["lang"], "q": q, "a": ans, "why": why,
                                      "check": verdict, "check finish": vfinish, "text": text, "finish": num.get("finish"), "tokens": num.get("tokens")}, ensure_ascii=False) + "\n")
            out_raw.flush()
            n[0] += 1
            n[1] += why is None
            if n[0] % 50 == 0:
                print(f"{time.strftime('%H:%M')} {n[0]} done, {n[1]} kept, {n[0] / (time.time() - n[2]) * 3600:.0f} an hour", flush=True)
    try:
        with ThreadPoolExecutor(a.parallel) as pool:
            list(pool.map(one, items))
    finally:
        model.close()
    print(f"{time.strftime('%H:%M')} over: {n[0]} done, {n[1]} kept", flush=True)


def build(a):
    """sft.jsonl from raw.jsonl, in passage order: the rows the second reading accepted that pass this file's rules as
    they are now, on the very passage they were written from; a question kept once."""
    engine, banned, known, starts = setup(a.out, a.engine)
    rows = sorted((json.loads(x) for x in open(os.path.join(a.out, "raw.jsonl"), encoding="utf-8") if x.strip()), key=lambda r: r["id"])
    items, seen, n = {x["id"]: x for x in plan(max(r["id"] for r in rows) + 1, a.seed, starts)}, set(), 0
    with open(os.path.join(a.out, "sft.jsonl.tmp"), "w", encoding="utf-8") as f:
        for r in rows:
            item = items[r["id"]]
            assert sha(text_of(item)) == r["sha"], f"passage {r['id']} is not the one its row was written from"
            q, ans, why = judge(item, r["text"], r["finish"], known, banned)
            key = " ".join(re.sub(r"[^a-z0-9]+", " ", fold(q)).split())
            if why is None and accepted(r["check"], r.get("check finish")) and key not in seen:
                seen.add(key)
                f.write(json.dumps(row(item, q, ans, engine), ensure_ascii=False) + "\n")
                n += 1
    os.replace(os.path.join(a.out, "sft.jsonl.tmp"), os.path.join(a.out, "sft.jsonl"))
    print(n, "rows ->", os.path.join(a.out, "sft.jsonl"))


def stats(a):
    from collections import Counter
    rows = [json.loads(x) for x in open(os.path.join(a.out, "raw.jsonl"), encoding="utf-8")]
    print(len(rows), "passages;", Counter(r["why"] or "kept" for r in rows).most_common())
    print("kept by source:", Counter(r["source"] for r in rows if not r["why"]).most_common())


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    s = p.add_subparsers(dest="cmd", required=True)
    r = s.add_parser("run")
    r.add_argument("--out", required=True)
    r.add_argument("--engine", default="qwen3.5-9b")
    r.add_argument("--n", type=int, default=6000)
    r.add_argument("--seed", type=int, default=1)
    r.add_argument("--parallel", type=int, default=10)
    r.add_argument("--until", help="HH:MM: no new passage after this time")
    b = s.add_parser("build")
    b.add_argument("out")
    b.add_argument("--engine", default="qwen3.5-9b")
    b.add_argument("--seed", type=int, default=1)
    t = s.add_parser("stats")
    t.add_argument("out")
    a = p.parse_args()
    {"run": run, "build": build, "stats": stats}[a.cmd](a)
