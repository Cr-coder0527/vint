"""Independent checks of what an answer states, against mathematical and protocol constraints.

Agreement between tries proves nothing: a small model can repeat the same mistake, and an answer can reuse the words
of a tool card ("99999 is not a port number") and add something impossible ("it is in the registered range").
These checks do not look at the tries, the sources or the model: they recompute what a sentence states.

  port       a port number above 65535 given as a port; a port said to be in a range it is not in
             (well-known 0-1023, registered 1024-49151, dynamic 49152-65535); a number first said not to be a
             port and then given a range or a service
  address    an IPv4 address with a part above 255; a prefix longer than /32 (IPv4) or /128 (IPv6)
  hosts      "a /26 has 64 usable hosts": the count of addresses or usable hosts of a prefix, recomputed
  mask       "/24 (255.255.255.0)": a dotted mask beside a prefix that does not match it
  mss        "MTU 1500 ... MSS 1400": an MSS that is not the MTU minus the IPv4 or IPv6 and TCP headers
  clear      "SSH sends passwords in cleartext": said of a protocol whose standard encrypts what it carries
  equation   "2^11 = 256", "10 + 10 = 25", "1500 - 40 = 1460": an equality written in the answer, recomputed

check(text, lang) -> [(kind, message in the answer's language)]. No model, no network. A negated statement
("n'est pas un numéro de port", "is not valid") is never taken for an affirmation; a negation covers its own clause
only, and a reply word ("No:", "Non,") at the start of a sentence negates nothing.
"""
import ipaddress
import re
import unicodedata
from fractions import Fraction

MAX_PORT = 65535
RANGES = {"well-known": (0, 1023), "registered": (1024, 49151), "dynamic": (49152, 65535)}
# a range is named as a range ("plage enregistrée", "registered range", "ports dynamiques"), never by a word alone:
# "NATS : système de messagerie" says nothing about ranges
_RANGE = {"well-known": r"(?:well[- ]known|bien connus|systeme|system|reserves)",
          "registered": r"(?:registered|enregistres|enregistree?s?|user)",
          "dynamic": r"(?:dynamic|dynamiques|ephemeral|ephemeres|prives|private)"}
RANGE_WORDS = [(k, rf"\b(?:(?:plage|range|zone|intervalle)\s+(?:des\s+ports\s+)?{w}|{w}\s+(?:range|ports?)|ports?\s+{w})\b")
               for k, w in _RANGE.items()]
NEGATION = re.compile(r"\b(?:pas|plus|jamais|aucun|aucune|ni|not|no|never|isn't|aren't|doesn't|invalid|invalide|impossible|n'existe|does not exist|hors|outside|depasse|exceeds?|au-dela|beyond)\b")
# A negation covers its own clause only. "No: port 99999 listens on..." answers the question with "No", then states
# something: the reply word negates nothing that follows, and a colon, a semicolon, a dash or a "but" starts a new
# clause. A comma does not: "le port 99999, qui n'existe pas, ..." is one clause.
REPLY = re.compile(r"^\s*(?:non|no|nope|nan)\s*(?:[:,.!]|\s[-–—])\s*")
CLAUSE_END = re.compile(r"[:;](?=\s|$)|\s[-–—]\s|\b(?:mais|but|however|cependant|pourtant|alors que|tandis que|whereas|while)\b")


def clause(f, start, end):
    """The clause of f around f[start:end]."""
    lo = 0
    for m in CLAUSE_END.finditer(f, 0, start):
        lo = m.end()
    m = CLAUSE_END.search(f, end)
    return f[lo:m.start() if m else len(f)]


def negated(f, start, end):
    return bool(NEGATION.search(clause(f, start, end)))


def fold(text):
    # the signs first: the ascii step would drop them, and "3 × 4 = 13" would never be computed
    t = re.sub("[×∗]", "*", re.sub("[\u2212\u2013\u2014](?=\\s*[\\d(])", "-", (text or "").replace("’", "'").replace("÷", "/")))
    return unicodedata.normalize("NFKD", t).encode("ascii", "ignore").decode().lower()


def sentences(text):
    out = []
    for line in (text or "").split("\n"):
        line = line.strip(" -•*>")
        if not line or line.startswith(("```", "|")):
            continue
        out += [s for s in re.split(r"(?<=[.!?;])\s+(?=[A-ZÀ-Ý«\"(\d*])", line) if s.strip()]
    return out


def say(lang, fr, en):
    return fr if lang == "fr" else en


# ------------------------------------------------------------------ ports
PORT_REF = re.compile(r"\b(?:port|ports)\s+(?:n(?:o|°|umero)\s*)?(\d{1,7})\b|\b(\d{1,7})\s*/\s*(?:tcp|udp|sctp)\b")


def ports(s, f, lang):
    out = []
    for m in PORT_REF.finditer(f):
        n = int(m.group(1) or m.group(2))
        if n > MAX_PORT and not negated(f, m.start(), m.end()):
            out.append(("port", say(lang, f"le port {n} n'existe pas (un numéro de port va de 0 à 65535)",
                                     f"port {n} does not exist (a port number goes from 0 to 65535)")))
            continue
        after = PORT_REF.search(f, m.end())  # "port 22 is well-known and port 8080 is registered": each its own range
        tail = f[m.end():m.end() + 70]
        if after and not re.fullmatch(r"(?:\s|,|et|and|&|ou|or)*", f[m.end():after.start()]):
            tail = tail[:after.start() - m.end()]
        for w, name in sorted(((w, k) for k, words in RANGE_WORDS for w in [re.search(words, tail)] if w), key=lambda x: x[0].start()):
            if re.search(r"\b(?:pas|not|no|hors|outside)\b", tail[:w.start()]):
                continue
            lo, hi = RANGES[name]
            if not lo <= n <= hi:
                out.append(("port", say(lang, f"le port {n} n'est pas dans la plage {lo}-{hi} annoncée",
                                         f"port {n} is not in the announced {lo}-{hi} range")))
            break
    # "99999 is not a port number: it is in the registered range" / "... it is SSH"
    for m in re.finditer(r"\b(\d{1,7})\b[^.;]{0,25}?\b(?:n'est pas un (?:numero de )?port|is not a (?:valid )?port)", f):
        n = int(m.group(1))
        rest = f[m.end():m.end() + 90]
        if any(re.search(words, rest) for _, words in RANGE_WORDS) and not re.search(r"\b(?:pas|not|no|hors|outside)\b[^.]{0,30}(?:plage|range)", rest):
            out.append(("port", say(lang, f"{n} est dit invalide puis rangé dans une plage de ports",
                                     f"{n} is said not to be a port, then put in a port range")))
    return out


# ------------------------------------------------------------------ addresses and prefixes
V4 = re.compile(r"(?<![\w.:])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:/(\d{1,3}))?(?!\w|\.\d)")


def addresses(s, f, lang):
    out = []
    for m in V4.finditer(f):
        parts = [int(x) for x in m.groups()[:4]]
        if negated(f, m.start(), m.end()):
            continue
        if any(p > 255 for p in parts):
            out.append(("address", say(lang, f"{'.'.join(map(str, parts))} n'est pas une adresse IPv4 (chaque nombre va de 0 à 255)",
                                        f"{'.'.join(map(str, parts))} is not an IPv4 address (each part goes from 0 to 255)")))
        elif m.group(5) and int(m.group(5)) > 32:
            out.append(("address", say(lang, f"/{m.group(5)} n'existe pas en IPv4 (préfixe de 0 à 32)",
                                        f"/{m.group(5)} does not exist in IPv4 (prefix from 0 to 32)")))
    for m in re.finditer(r"(?<![\w:])((?:[0-9a-f]{1,4}:){1,7}:?[0-9a-f]{0,4}(?::[0-9a-f]{1,4})*)/(\d{1,3})\b", f):
        if int(m.group(2)) > 128 and not negated(f, m.start(), m.end()):
            out.append(("address", say(lang, f"/{m.group(2)} n'existe pas en IPv6 (préfixe de 0 à 128)",
                                        f"/{m.group(2)} does not exist in IPv6 (prefix from 0 to 128)")))
    return out


HOSTS = re.compile(r"(?<![\w.])(\d[\d   ,.]*\d|\d)\s*(?:\*\*)?\s*(?:(usable|available|assignable|utilisables?)\s+)?(adresses?|addresses|hotes|hosts?|machines?|ips?)\b(\s+(?:utilisables?|usables?|disponibles?|available|assignables?|pour des machines|for hosts))?")
PREFIX = re.compile(r"(?<![\w.\d])/(\d{1,2})\b(?!\s*\d)")
USABLE_WORDS = re.compile(r"\b(?:utilisables?|usable|disponibles?|available|assignables?|hotes|hosts?|machines?)\b")


def _int(text):
    t = re.sub(r"[   ]", "", text)
    if re.fullmatch(r"\d{1,3}(?:,\d{3})+", t) or re.fullmatch(r"\d{1,3}(?:\.\d{3})+", t):
        t = re.sub(r"[,.]", "", t)
    return int(t) if t.isdigit() else None


def hosts(s, f, lang):
    """Only a sentence with one IPv4 prefix and one count: anything else may pair them otherwise."""
    if ":" in re.sub(r"\d:\d\d", "", f) and re.search(r"[0-9a-f]{1,4}::?[0-9a-f]", f):
        return []  # IPv6 around: /64 is not an IPv4 prefix
    prefixes = {int(p) for p in PREFIX.findall(f) if int(p) <= 32}
    counts = [(m, _int(m.group(1))) for m in HOSTS.finditer(f)]
    counts = [(m, n) for m, n in counts if n is not None]
    if len(prefixes) != 1 or len(counts) != 1 or NEGATION.search(f) or re.search(r"\b(?:sous-reseaux|subnets?|reseaux|networks)\b", f):
        return []
    p, (m, n) = prefixes.pop(), counts[0]
    total = 2 ** (32 - p)
    usable = {31: 2, 32: 1}.get(p, total - 2)
    adjective = m.group(2) or m.group(4)
    said_usable = bool(adjective) or m.group(3).startswith(("hote", "host", "machine"))
    if said_usable and n not in (usable, total) or not said_usable and n not in (total, usable):
        return [("hosts", say(lang, f"un /{p} compte {total} adresses dont {usable} utilisables, pas {n}",
                                    f"a /{p} has {total} addresses, {usable} of them usable, not {n}"))]
    if said_usable and n == total and p < 31 and adjective:
        return [("hosts", say(lang, f"un /{p} compte {usable} adresses utilisables, pas {n} (réseau et broadcast exclus)",
                                    f"a /{p} has {usable} usable addresses, not {n} (network and broadcast left out)"))]
    return []


def masks(s, f, lang):
    out = []
    pairs = [(m.group(1), m.group(2)) for m in re.finditer(r"/(\d{1,2})\s*[(:=,]\s*(?:masque\s*|mask\s*)?((?:\d{1,3}\.){3}\d{1,3})", f)]
    pairs += [(m.group(2), m.group(1)) for m in re.finditer(r"((?:\d{1,3}\.){3}\d{1,3})\s*(?:[(:=,]|soit|ou|or|i\.e\.|c'est-a-dire)\s*/(\d{1,2})\b", f)]  # never "224.0.0.0/8": a network, not a mask
    if re.search(r"\b(?:inverse|wildcard|generique)\b", f):
        return out  # a wildcard mask is the complement
    for p, mask in pairs:
        try:
            want = str(ipaddress.ip_network(f"0.0.0.0/{int(p)}").netmask)
        except ValueError:
            continue
        if not re.fullmatch(r"(?:255|254|252|248|240|224|192|128|0)(?:\.(?:255|254|252|248|240|224|192|128|0)){3}", mask):
            continue  # an address, not a mask
        if mask != want:
            out.append(("mask", say(lang, f"le masque de /{p} est {want}, pas {mask}", f"the mask of /{p} is {want}, not {mask}")))
    return out


def mss(s, f, lang):
    mtu = re.findall(r"\bmtu\b\D{0,25}?(\d{3,5})", f)
    ms = re.findall(r"\bmss\b\D{0,25}?(\d{3,5})", f)
    if len(set(mtu)) != 1 or len(set(ms)) != 1 or NEGATION.search(f) or re.search(r"\b(?:avant|before|ancien|old|nouvelle|new|pppoe|vpn|tunnel|ipsec|gre|option)", f):
        return []
    a, b = int(mtu[0]), int(ms[0])
    if a - b not in (40, 52, 60, 72):
        return [("mss", say(lang, f"avec une MTU de {a}, la MSS vaut {a - 40} en IPv4 ({a - 60} en IPv6), pas {b}",
                                  f"with an MTU of {a}, the MSS is {a - 40} over IPv4 ({a - 60} over IPv6), not {b}"))]
    return []


# ------------------------------------------------------------------ equalities written in the answer
TERM = r"\d+(?:[.,]\d+)?"
EXPR = re.compile(r"((?:\(?\s*" + TERM + r"\s*\)?\s*(?:[-+*/^x]|\*\*)\s*)+\(?\s*" + TERM + r"\s*\)?)\s*=\s*(-?" + TERM + r")(?!\d|[.,]\d|\s*[-+*/^x]\s*\(?\d)")


def _eval(expr):
    e = expr.replace(",", ".").replace("^", "**").replace("x", "*")
    if not re.fullmatch(r"[\d.\s+\-*/()]+", e) or "**" in e and re.search(r"\*\*\s*\(?\s*\d{4,}", e):
        return None
    try:
        tokens = re.findall(r"\d+(?:\.\d+)?|\*\*|[-+*/()]", e)
        v = _parse(tokens)
        return v
    except (ValueError, ZeroDivisionError, IndexError, OverflowError):
        return None


def _parse(tokens):
    pos = [0]

    def peek():
        return tokens[pos[0]] if pos[0] < len(tokens) else None

    def take():
        pos[0] += 1
        return tokens[pos[0] - 1]

    def atom():
        t = take()
        if t == "(":
            v = expr()
            if take() != ")":
                raise ValueError
            return v
        if t == "-":
            return -atom()
        return Fraction(t)

    def power():
        v = atom()
        if peek() == "**":
            take()
            e = power()
            if e.denominator != 1 or abs(e) > 64:
                raise ValueError
            v = v ** int(e)
        return v

    def term():
        v = power()
        while peek() in ("*", "/"):
            v = v * power() if take() == "*" else v / power()
        return v

    def expr():
        v = term()
        while peek() in ("+", "-"):
            v = v + term() if take() == "+" else v - term()
        return v

    v = expr()
    if pos[0] != len(tokens):
        raise ValueError
    return v


def equations(s, f, lang):
    out = []
    g = f.replace(" ", " ").replace(" ", " ")
    if lang == "en":
        g = re.sub(r"(?<![\d.,])(\d{1,3}(?:,\d{3})+)(?![\d,])", lambda m: m.group(1).replace(",", ""), g)  # 4,096
    g = re.sub(r"(?<=\d)[  ](?=\d{3}\b)", "", g)  # 16 777 214
    for m in EXPR.finditer(g):
        left, right = m.group(1), m.group(2)
        if re.search(r"\d+\.\d+\.\d+", left) or re.search(r"(?:^|[^\d\s)])\s*/\d{1,3}\b|(?<=\d)/\d{1,2}\b", left):
            continue  # an address or a prefix ("/24", "10.0.0.0/8", "un /26"), not a division: only "a / b" divides
        if len(re.findall(r"[-+*/^x]", left)) == 0:
            continue
        v = _eval(left)
        if v is None:
            continue
        r = Fraction(right.replace(",", "."))
        # a rounded result is right when it is the value rounded to the digits written
        digits = len(right.split(".")[-1].split(",")[-1]) if re.search(r"[.,]", right) else 0
        tol = Fraction(1, 2 * 10 ** digits) if digits or v.denominator != 1 else Fraction(0)
        if abs(v - r) > tol:
            shown = float(v) if v.denominator != 1 else int(v)
            out.append(("equation", say(lang, f"{left.strip()} = {shown:g}, pas {right}" if isinstance(shown, float) else f"{left.strip()} = {shown}, pas {right}",
                                        f"{left.strip()} = {shown:g}, not {right}" if isinstance(shown, float) else f"{left.strip()} = {shown}, not {right}")))
    return out


# RFC 4251 (SSH), 8446 (TLS), 9000 (QUIC), 4301 (IPsec); what runs over them is encrypted with them
CIPHERED = r"\b(?:ssh(?:v2|-2)?|sftp|scp|https|tls|ldaps|imaps|pop3s|smtps|ftps|wireguard|ipsec|quic|http/3)\b"
CLEAR = r"\b(?:en clair|(?:in )?clear ?-?text|(?:in )?plain ?-?text|unencrypted|not encrypted|sans (?:aucun )?chiffrement|non chiffree?s?)\b"
CARRIES = r"\b(?:envoie|envoi|transmet\w*|transport\w*|fait passer|laisse passer|circul\w*|pass(?:e|ent)|expos\w*|sends?|transmits?|transfers?|carr(?:y|ies)|exposes?|travels?)\b"
OTHERS = r"\b(?:telnet|ftp|http|snmp|rlogin|rsh|tftp|pop3|imap|smtp|ldap|vnc|syslog|rien|nothing|sans|without|si|if|unless|sauf|except|contrairement|contrary|unlike|remplac\w*|replac\w*|au lieu|instead|avant|before|metadonnees|metadata|entetes?|headers?|banniere|banner|version)\b"


def clear(s, f, lang):
    """Only a plain sentence about one such protocol: another one named, a negation or a comparison, and it says nothing."""
    names = {m.group() for m in re.finditer(CIPHERED, f)}
    if len(names) != 1 or not re.search(CLEAR, f) or not re.search(CARRIES, f) or re.search(OTHERS, f):
        return []
    a, b = re.search(CIPHERED, f), re.search(CLEAR, f)
    if a.start() > b.start() or NEGATION.search(re.sub(CLEAR, " ", clause(f, a.start(), b.end()))):
        return []
    name = names.pop().upper()
    return [("clear", say(lang, f"{name} chiffre ce qu'il transporte, mots de passe compris : rien n'y passe en clair", f"{name} encrypts what it carries, passwords included: nothing goes in cleartext"))]


def check(text, lang="fr"):
    """Every constraint an answer breaks: [(kind, message)], each said once."""
    out = []
    for s in sentences(text):
        f = REPLY.sub("", fold(s).replace("**", ""))  # "No: ..." / "Non, ...": a reply, not a negation
        for rule in (ports, addresses, hosts, masks, mss, clear, equations):
            for item in rule(s, f, lang):
                if item not in out:
                    out.append(item)
    return out
