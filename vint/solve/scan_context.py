"""What port scan results mean beyond what they say (vint/solve/scan.py reads them).

Deterministic, and each conclusion says what it rests on:
  - exposure: the Internet, an internal network, this machine only, or unknown, from the addresses
    (the target's, or the one a socket listens on) and from what the question says of the scan;
  - identification: confirmed (a version was detected, or the listening program is given), declared
    (a name with no version: tools often name a service from its port number alone), assumed (no
    name: the registry's for that port), unknown;
  - intent: made to be reached (a web server on the Internet), to restrict (SSH), never to be reached
    from there (a database on the Internet), from the tcpcat dictionary and what the question wants;
  - vulnerability: none established by the data, possible (CVEs listed from the version), reported
    by a test of the tool; never proven by Vint itself;
  - what is missing to conclude, and the hypotheses, said as such.
Recommendations come from the dictionary's advice, each with the observation that calls for it. The
model's explanations (vint/scan_explain.py) come between the context and the recommendations.
"""
import ipaddress
import re
from dataclasses import dataclass, field

from vint.family import fold

RISK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
RISK_FR = {"critical": "critique", "high": "élevé", "medium": "moyen", "low": "faible", "info": "informatif"}
EXPO_FR = {"public": "public (fait pour être joint depuis Internet)", "restricted": "restreint (à limiter à des adresses connues)",
           "private": "privé (jamais depuis Internet)"}
EXPO_EN = {"public": "public (made to be reached from the Internet)", "restricted": "restricted (to known addresses)",
           "private": "private (never from the Internet)"}
INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                                   "169.254.0.0/16", "fc00::/7", "fe80::/10")]
EXTERNAL = re.compile(r"depuis (?:l'|un |une )?(?:internet|exterieur|dehors|reseau externe|autre reseau|4g|5g|mon telephone|"
                      r"un serveur distant|une autre connexion)|de l'exterieur|from (?:the )?(?:internet|outside)|externally|"
                      r"\bscan externe|\bexternal scan|vu de l'exterieur")
INTERNAL_ORIGIN = re.compile(r"depuis (?:le |mon |notre )?(?:reseau (?:local|interne)|lan\b|meme reseau|vpn|la machine|le serveur lui-meme|"
                             r"localhost|l'interieur)|en interne|from (?:inside|the lan|the local network|the same network)|"
                             r"\binternal scan|\bscan interne")
TARGET_PUBLIC = re.compile(r"\bvps\b|serveur dedie|dedicated server|heberge|hosting|\bcloud\b|expose sur internet|sur internet|"
                           r"internet-facing|public-facing|adresse publique|public ip|ip publique")
TARGET_INTERNAL = re.compile(r"\bnas\b|reseau (?:local|interne|domestique|d'entreprise)|\blan\b|chez moi|a la maison|intranet|"
                             r"derriere (?:ma|la|le|mon) (?:box|routeur|nat|pare-feu)|internal network|home network|"
                             r"behind (?:my|the) (?:router|nat|firewall)|poste de travail|imprimante")
WANTED = {  # what the question says is meant to be reached -> dictionary IDs
    "web": (r"serveur web|site (?:web|internet)|web ?server|website|heberge (?:un|mon) site|blog", ("http", "https", "http-alt", "nginx", "apache")),
    "mail": (r"serveur (?:de )?(?:mails?|messagerie|courrier)|mail server", ("smtp", "submission", "smtps", "imap", "imaps", "pop3", "pop3s")),
    "dns": (r"serveur dns|dns server|serveur de noms|resolveur public", ("dns",)),
    "vpn": (r"serveur vpn|vpn server|wireguard|openvpn", ("openvpn", "wireguard", "ipsec")),
    "ssh": (r"(?:je|on|nous) (?:me |nous )?(?:connecte|connectons|administre)\w* en ssh|acces ssh (?:depuis|a distance)|bastion", ("ssh",)),
}
VULN_SAY = re.compile(r"\b(?:est|sont) (?:tres |donc )?(?:vulnerables?|compromis|pirates?)\b|\bfaille (?:averee|connue|critique|presente)\b|"
                      r"\ba ete (?:pirate|compromis|attaque)\b|\bis (?:vulnerable|compromised)\b")
CONDITION = re.compile(r"\b(?:si|s'il|s'ils|if|peut|peuvent|pourrait|pourraient|could|may|might|ne|n'|pas|jamais|never|not|eventuellement|"
                       r"possible|risque de|devrait|doit)\b")
INTERNET_SAY = re.compile(r"\b(?:est|sont|reste|restent|is|are)\s+(?:\w+\s+)?(?:joignables?|exposes?|accessibles?|reachable|exposed)\s+"
                          r"(?:depuis|sur|from|on)\s+(?:l')?internet")


_TOOLS = None


def tools():
    """The tcpcat dictionary (vint/tools.py), loaded once."""
    global _TOOLS
    if _TOOLS is None:
        from vint.tools import Tools
        _TOOLS = Tools("fr")
    return _TOOLS


def scope(addr):
    """local, internal, public, all (every interface) or None for an address."""
    a = (addr or "").strip().strip("[]").split("%")[0]
    if a in ("0.0.0.0", "::", "*", ""):
        return "all"
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return None
    if ip.is_loopback:
        return "local"
    if any(ip in n for n in INTERNAL_NETS if n.version == ip.version):
        return "internal"
    if ip.is_unspecified:
        return "all"
    return "public"  # documentation ranges too: they stand for public addresses in examples


def host_address(host):
    if not host:
        return None
    from vint.solve.scan import IPV4
    m = re.search(IPV4, host) or re.search(r"[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}", host)
    return m.group(0) if m else None


@dataclass
class Item:
    e: object  # vint.solve.scan.Entry
    card: dict = None  # the tcpcat dictionary's entry
    card_by: str = ""  # name, program, product, port
    ident: str = ""  # confirmed, declared, assumed, unknown
    ident_by: str = ""  # version, program
    exposure: str = ""  # internet, internet?, internal, local, all?, unknown
    intent: str = ""  # expected, restrict, unexpected, internal, local, check, unknown
    wanted: bool = False  # the question says it is meant to be reached
    vuln: str = "none"  # none, possible, reported
    act: bool = False  # a defensive recommendation applies
    insecure: bool = False
    ctx_address: str = ""
    members: list = None  # the entries it stands for, when alike ports are said together

    @property
    def label(self):
        return compress(self.members or [self.e])

    @property
    def count(self):
        return len(self.members or [self.e])

    @property
    def name(self):
        return self.name_in("fr")

    def name_in(self, lang):
        """The card's name in the answer's language."""
        if self.card:
            return (self.card["NameFR"] or self.card["Name"]) if lang == "fr" else (self.card["Name"] or self.card["NameFR"])
        return self.e.service or self.e.process or "?"

    @property
    def risk(self):
        return RISK.get((self.card or {}).get("Risk"), 0)

    def as_dict(self):
        return {"port": self.e.port, "proto": self.e.proto, "host": self.e.host, "service": self.e.service,
                "card": (self.card or {}).get("ID"), "card_by": self.card_by, "ident": self.ident, "exposure": self.exposure,
                "intent": self.intent, "wanted": self.wanted, "vuln": self.vuln, "act": self.act, "insecure": self.insecure}


@dataclass
class Context:
    items: list = field(default_factory=list)  # one per open entry
    groups: list = field(default_factory=list)  # alike items together ("8000-8010/tcp"), for what is said
    origin: str = "unknown"  # external, internal, local, unknown: where the scan was run from
    target: str = "unknown"  # public, internal, local, unknown: what the question says of the machine
    address: str = ""  # the one address the question gives for the machine, when the data gives none
    sockets: bool = False  # ss / netstat: the machine's own listening sockets
    missing: list = field(default_factory=list)  # (fr, en)
    hypotheses: list = field(default_factory=list)  # (fr, en)

    def as_dict(self):
        return {"origin": self.origin, "target": self.target, "sockets": self.sockets, "items": [i.as_dict() for i in self.items],
                "missing": [m[0] for m in self.missing], "hypotheses": [h[0] for h in self.hypotheses]}


def card_for(e):
    """(dictionary entry, how it was found) for an entry: by the program, the service name, the product, or the port."""
    from vint.solve.scan import PROCESS
    t = tools()
    tries = []
    if e.process:
        tries.append((PROCESS.get(e.process.lower(), e.process), "program"))
    if e.service and fold(e.service).rstrip("?") not in ("unknown", "tcpwrapped", ""):
        tries.append((e.service.rstrip("?").split("/")[-1], "name"))
    if e.version:
        tries.append((e.version.split()[0], "product"))
    for name, how in tries:
        c = t.lookup(name)
        if c:
            return c, how
    key = "UDP" if e.proto == "udp" else "Ports"
    by_port = [x for x in t.dict if e.port in (x.get(key) or [])]
    if by_port:
        return by_port[0], "port"
    return None, ""


def identification(e):
    if e.process:
        return "confirmed", "program"
    if e.service and (e.service.endswith("?") or fold(e.service) in ("unknown", "tcpwrapped")):
        return "unknown", ""
    if e.version:
        return "confirmed", "version"
    if e.service:
        return "declared", ""
    return "assumed", ""


def _origin(f, scan):
    if scan.sources and all(x in ("ss", "netstat") for x in scan.sources):
        return "local"
    if EXTERNAL.search(f):
        return "external"
    if INTERNAL_ORIGIN.search(f):
        return "internal"
    return "unknown"


def exposure(e, ctx):
    if e.bind:  # a socket: where it listens
        scopes = {scope(b) for b in e.bind}
        if "all" in scopes:
            return "internet?" if ctx.target == "public" else "internal" if ctx.target == "internal" else "all?"
        if "public" in scopes:
            return "internet?"
        if "internal" in scopes:
            return "internal"
        if "local" in scopes:
            return "local"
        return "unknown"
    sc = scope(host_address(e.host)) if host_address(e.host) else None
    sc = sc or (ctx.target if ctx.target != "unknown" else None)
    if sc == "local":
        return "local"
    if sc == "internal":
        return "internal"
    if ctx.origin == "external":
        return "internet"  # seen from the Internet: it answers there
    if sc == "public":
        return "unknown" if ctx.origin == "internal" else "internet?"
    return "unknown"


def context(scan, question, lang="fr"):
    """The Context of a scan's open ports, for the question (its text without the data)."""
    f = fold(question or "")
    ctx = Context(sockets=bool(scan.sources) and all(x in ("ss", "netstat") for x in scan.sources))
    ctx.origin = _origin(f, scan)
    said = EXTERNAL.sub(" ", INTERNAL_ORIGIN.sub(" ", f))  # "depuis le réseau local" says where the scan ran from, not the machine
    ctx.target = "public" if TARGET_PUBLIC.search(said) else "internal" if TARGET_INTERNAL.search(said) else "unknown"
    from vint.solve.scan import IPV4
    said = list(dict.fromkeys(re.findall(IPV4, question or "")))
    if len(said) == 1 and not any(host_address(e.host) for e in scan.entries) and not ctx.sockets and scope(said[0]):
        ctx.address = said[0]  # "j'ai scanné 203.0.113.7 :" and the rows have no address
        ctx.target = {"public": "public", "internal": "internal", "local": "local"}.get(scope(said[0]), ctx.target)
    wanted = {i for _, (rx, ids) in WANTED.items() if re.search(rx, f) for i in ids}
    for e in scan.entries:
        if e.state != "open" or e.clash:
            continue
        it = Item(e, ctx_address=ctx.address)
        it.card, it.card_by = card_for(e)
        it.ident, it.ident_by = identification(e)
        it.exposure = exposure(e, ctx)
        expo = (it.card or {}).get("Exposure")
        it.wanted = bool(it.card and (it.card["ID"] in wanted or fold(e.service or "") in wanted))
        it.insecure = bool(it.card and it.card.get("Insecure"))
        tests = [v for v in e.vulns if v["how"] == "test"]
        it.vuln = "reported" if tests else "possible" if e.vulns else "none"
        if it.exposure == "local":
            it.intent = "local"
        elif it.exposure == "internal":
            it.intent = "internal"
        elif it.card is None:
            it.intent = "unknown"
        elif it.exposure in ("internet", "internet?"):
            it.intent = "expected" if (expo == "public" or it.wanted) else "restrict" if expo == "restricted" else "unexpected"
        else:  # every interface, or a machine whose place is not known
            it.intent = "expected" if (expo == "public" or it.wanted) else "check"
        it.act = it.intent in ("unexpected", "restrict", "check") or it.vuln != "none" or (it.insecure and it.exposure != "local")
        ctx.items.append(it)
    ctx.groups = bunch(ctx.items)
    _missing(scan, ctx)
    return ctx


def compress(entries):
    """Ports said briefly: three or more consecutive ones as a span, "8000-8010/tcp, 9000/tcp"."""
    ports = sorted({e.port for e in entries})
    runs = []
    for p in ports:
        if runs and p == runs[-1][-1] + 1:
            runs[-1].append(p)
        else:
            runs.append([p])
    proto = entries[0].proto
    bits = []
    for r in runs:
        bits += [f"{r[0]}-{r[-1]}"] if len(r) >= 3 else [str(x) for x in r]
    return ", ".join(b + (f"/{proto}" if proto else "") for b in bits)


def bunch(items):
    """Items alike (machine, protocol, service, identification, exposure, intent, no vulnerability) as one, in order."""
    out, at = [], {}
    for i in items:
        e = i.e
        if e.vulns:
            out.append(i)
            continue
        key = (e.host, e.proto, (i.card or {}).get("ID"), e.service, e.version, e.process, tuple(e.bind), i.ident, i.exposure, i.intent, i.insecure)
        if key in at:
            at[key].members.append(e)
            continue
        g = Item(**{k: getattr(i, k) for k in i.__dataclass_fields__ if k != "members"}, members=[e])
        at[key] = g
        out.append(g)
    return out


def _missing(scan, ctx):
    items = ctx.groups
    m, h = ctx.missing, ctx.hypotheses
    public = [i for i in items if i.exposure == "internet?"]
    if ctx.origin == "unknown" and not ctx.sockets and any(i.exposure in ("internet?", "unknown") for i in items):
        m.append(("Origine du scan : je ne sais pas s'il a été lancé depuis Internet ou depuis le réseau interne ; l'exposition réelle en dépend.",
                  "Where the scan was run from: I do not know whether from the Internet or from inside; the real exposure depends on it."))
    if not any(host_address(e.host) for e in scan.entries) and not ctx.sockets and ctx.target == "unknown" and ctx.origin == "unknown":
        m.append(("Adresse de la machine : non donnée, je ne peux pas dire si elle est publique ou interne.",
                  "The machine's address: not given, I cannot tell whether it is public or internal."))
    nover = [i for i in items if i.ident == "declared"]
    if nover:
        m.append((f"Versions : aucune n'est donnée pour {', '.join(dict.fromkeys(i.e.service for i in nover))} ; ces services sont déclarés par l'outil (souvent d'après le seul numéro de port), pas confirmés.",
                  f"Versions: none given for {', '.join(dict.fromkeys(i.e.service for i in nover))}; these services are declared by the tool (often from the port number alone), not confirmed."))
    unknown = [i for i in items if i.ident == "unknown" or (i.ident == "assumed" and not i.card)]
    if unknown:
        m.append((f"Service non identifié sur {', '.join(i.label for i in unknown)}.",
                  f"No service identified on {', '.join(i.label for i in unknown)}."))
    if any(i.exposure == "all?" for i in items) or (ctx.sockets and any(i.exposure == "internet?" for i in items)):
        m.append(("Pare-feu : ces données ne montrent pas ses règles ; un port en écoute sur toutes les interfaces peut quand même être bloqué.",
                  "Firewall: its rules are not in this data; a port listening on every interface may still be blocked."))
    exposed = [i for i in items if i.intent in ("restrict", "unexpected", "check") and not i.wanted]
    if exposed:
        m.append((f"Intention : je ne sais pas si {', '.join(dict.fromkeys(i.name for i in exposed))} doi{'vent' if len(exposed) > 1 else 't'} être joignable{'s' if len(exposed) > 1 else ''}.",
                  f"Intent: I do not know whether {', '.join(dict.fromkeys(i.name_in('en') for i in exposed))} {'are' if len(exposed) > 1 else 'is'} meant to be reachable."))
    filtered = [e for e in scan.entries if e.state in ("filtered", "open|filtered")]
    items = ctx.items
    if filtered:
        m.append((f"Ports filtrés ({len(filtered)}) : aucune réponse, un pare-feu les bloque ; ils peuvent être ouverts derrière lui ou fermés.",
                  f"Filtered ports ({len(filtered)}): no answer, a firewall drops them; they may be open behind it, or closed."))
    if public:
        many = sum(i.count for i in public) > 1
        h.append((f"Hypothèse : {', '.join(i.label for i in public)} {'sont' if many else 'est'} probablement joignable{'s' if many else ''} depuis Internet "
                  + (("(adresse publique)" if ctx.address or any(host_address(i.e.host) for i in public) else "(la question parle d'une machine publique)")
                     + " ; à confirmer par un scan lancé de l'extérieur." if not ctx.sockets else "(écoute sur une adresse publique ou sur toutes les interfaces d'un serveur public) ; le pare-feu peut en décider autrement."),
                  f"Hypothesis: {', '.join(i.label for i in public)} {'are' if many else 'is'} probably reachable from the Internet; to confirm with a scan from outside."))
    if any(i.vuln == "possible" for i in items):
        h.append(("Hypothèse : les CVE listées d'après la version ne sont pas testées ; une version corrigée par la distribution peut garder le même numéro.",
                  "Hypothesis: CVEs listed from the version are not tested; a distribution's patched build may keep the same version number."))


# ------------------------------------------------------------------ what is said
EXPOSURE_FR = {"internet": "Internet (vu de l'extérieur)", "internet?": "Internet probable", "internal": "réseau interne",
               "local": "cette machine seulement", "all?": "toutes les interfaces", "unknown": "inconnue"}
EXPOSURE_EN = {"internet": "Internet (seen from outside)", "internet?": "probably the Internet", "internal": "internal network",
               "local": "this machine only", "all?": "every interface", "unknown": "unknown"}
IDENT_FR = {"confirmed": "confirmé", "declared": "déclaré", "assumed": "supposé", "unknown": "inconnu"}
IDENT_EN = {"confirmed": "confirmed", "declared": "declared", "assumed": "assumed", "unknown": "unknown"}
INTENT_FR = {"expected": "attendu", "restrict": "à restreindre", "unexpected": "inattendu", "internal": "interne",
             "local": "local", "check": "à vérifier", "unknown": "?"}
INTENT_EN = {"expected": "expected", "restrict": "to restrict", "unexpected": "unexpected", "internal": "internal",
             "local": "local", "check": "to check", "unknown": "?"}


def _t(lang, fr, en):
    return fr if lang == "fr" else en


def services_table(ctx, lang):
    hosts = len({i.e.host for i in ctx.groups}) > 1
    head = ([_t(lang, "Machine", "Host")] if hosts else []) + ["Port", "Service", _t(lang, "Identification", "Identification"),
                                                                _t(lang, "Exposition", "Exposure"), _t(lang, "Attendu ?", "Expected?")]
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for i in ctx.groups:
        svc = i.e.service or (f"{i.card['ID']} ({_t(lang, 'supposé', 'assumed')})" if i.card else _t(lang, "non indiqué", "not given"))
        ident = (IDENT_FR if lang == "fr" else IDENT_EN)[i.ident]
        if i.ident_by == "version" and i.e.version:
            ident += f" ({i.e.version[:40]})"
        elif i.ident_by == "program":
            ident += _t(lang, " (programme)", " (program)")
        expo = (EXPOSURE_FR if lang == "fr" else EXPOSURE_EN)[i.exposure]
        if i.e.bind:
            expo += f" ({', '.join(i.e.bind)})"
        cells = ([i.e.host or "—"] if hosts else []) + [i.label + (f" ({i.count} ports)" if i.count > 2 else ""), svc, ident, expo,
                                                         (INTENT_FR if lang == "fr" else INTENT_EN)[i.intent]]
        out.append("| " + " | ".join(c.replace("|", "\\|") for c in cells) + " |")
    return "\n".join(out)


def context_lines(ctx, scan, lang):
    """The context, as statements (text, origin)."""
    out = []
    items = ctx.groups
    if not items:
        return [(_t(lang, "Aucun port ouvert à interpréter.", "No open port to interpret."), "CALCULATED")]
    by = {}
    for i in items:
        by.setdefault(i.exposure, []).append(i)
    parts = [f"{(EXPOSURE_FR if lang == 'fr' else EXPOSURE_EN)[k]}{_t(lang, ' :', ':')} {', '.join(x.label for x in v)}" for k, v in by.items()]
    basis = []
    addrs = sorted({host_address(i.e.host) for i in items if host_address(i.e.host)}) or ([ctx.address] if ctx.address else [])
    for a in addrs[:4]:
        sc = scope(a)
        basis.append(_t(lang, f"{a} est une adresse {'publique' if sc == 'public' else 'interne' if sc == 'internal' else 'locale'}",
                        f"{a} is a{' public' if sc == 'public' else 'n internal' if sc == 'internal' else ' local'} address"))
    if ctx.sockets:
        basis.append(_t(lang, "ces ports sont les sockets en écoute de la machine elle-même (ss/netstat), pas un scan depuis le réseau",
                        "these are the machine's own listening sockets (ss/netstat), not a scan from the network"))
    if ctx.origin == "external":
        basis.append(_t(lang, "le scan a été lancé depuis l'extérieur", "the scan was run from outside"))
    elif ctx.origin == "internal":
        basis.append(_t(lang, "le scan a été lancé depuis le réseau interne : la vue depuis Internet peut être différente",
                        "the scan was run from inside: the view from the Internet may differ"))
    if ctx.target != "unknown" and not addrs:
        basis.append(_t(lang, f"la question parle d'une machine {'publique' if ctx.target == 'public' else 'du réseau interne'}",
                        f"the question speaks of a {'public' if ctx.target == 'public' else 'internal'} machine"))
    sep = _t(lang, " ; ", "; ")
    out.append((_t(lang, "**Exposition** — ", "**Exposure** — ") + sep.join(parts) + (f" ({sep.join(basis)})" if basis else "") + ".", "INFERRED"))
    groups = {}
    for i in items:
        groups.setdefault(i.ident, []).append(i)
    words = IDENT_FR if lang == "fr" else IDENT_EN
    why = {"confirmed": _t(lang, "version détectée ou programme connu", "version detected or program known"),
           "declared": _t(lang, "nom donné par l'outil, sans version", "name given by the tool, no version"),
           "assumed": _t(lang, "aucun nom dans les données : celui du registre pour ce port", "no name in the data: the registry's for this port"),
           "unknown": _t(lang, "l'outil ne l'a pas identifié", "the tool did not identify it")}
    out.append((_t(lang, "**Identification** — ", "**Identification** — ") + _t(lang, " ; ", "; ").join(
        f"{words[k]} ({why[k]}){_t(lang, ' :', ':')} {', '.join(x.label for x in v)}" for k, v in groups.items()) + ".", "INFERRED"))
    rep = [(i, v) for i in ctx.items for v in i.e.vulns if v["how"] == "test"]
    pos = [(i, v) for i in ctx.items for v in i.e.vulns if v["how"] != "test"]
    if not rep and not pos:
        out.append((_t(lang, "**Vulnérabilités** — aucune n'est établie par ces données : un port ouvert est une exposition, pas une faille.",
                       "**Vulnerabilities** — none is established by this data: an open port is an exposure, not a flaw."), "INFERRED"))
    else:
        bits = []
        if rep:
            bits.append(_t(lang, "signalées par un test de l'outil : ", "reported by a test of the tool: ") + ", ".join(f"{v['id']} ({i.e.label()})" for i, v in rep[:6]))
        if pos:
            bits.append(_t(lang, "possibles d'après la version, non testées : ", "possible from the version, not tested: ") + ", ".join(f"{v['id']} ({i.e.label()})" for i, v in pos[:6]))
        out.append((_t(lang, "**Vulnérabilités** — ", "**Vulnerabilities** — ") + _t(lang, " ; ", "; ").join(bits) + _t(lang, ". Vint ne les a pas vérifiées lui-même.", ". Vint did not check them itself."), "USER_INPUT"))
    say = []
    for k in ("expected", "restrict", "unexpected", "check", "internal", "local"):
        xs = [i for i in items if i.intent == k]
        if not xs:
            continue
        names = ", ".join(dict.fromkeys(f"{i.name_in(lang)} ({i.label})" for i in xs))
        say.append({"expected": _t(lang, f"faits pour être joints : {names}", f"made to be reached: {names}"),
                    "restrict": _t(lang, f"acceptables s'ils sont limités à des adresses connues : {names}", f"acceptable if limited to known addresses: {names}"),
                    "unexpected": _t(lang, f"ne devraient pas être joignables depuis Internet, configuration inattendue probable : {names}",
                                     f"should not be reachable from the Internet, probably an unexpected setting: {names}"),
                    "check": _t(lang, f"à ne pas laisser joignables depuis Internet, exposition à vérifier : {names}",
                                f"not to leave reachable from the Internet, exposure to check: {names}"),
                    "internal": _t(lang, f"normaux sur un réseau interne s'ils sont voulus : {names}", f"normal on an internal network if wanted: {names}"),
                    "local": _t(lang, f"joignables de cette machine seulement : {names}", f"reachable from this machine only: {names}")}[k])
    if say:
        out.append((_t(lang, "**Attendu ou inattendu** (d'après le dictionnaire tcpcat) — ", "**Expected or not** (from the tcpcat dictionary) — ") + _t(lang, " ; ", "; ").join(say) + ".", "RETRIEVED_FACT"))
    return out


def recommendations(ctx, scan, lang):
    """Defensive recommendations, each with what calls for it: [(text, basis)]."""
    out = []
    acts = sorted([i for i in ctx.groups if i.act], key=lambda i: (-(i.intent == "unexpected"), -(i.vuln == "reported"), -i.risk))
    for i in acts:
        c = i.card
        obs = _observed(i, lang)
        if i.vuln == "reported":
            ids = ", ".join(v["id"] for v in i.e.vulns if v["how"] == "test")
            out.append((_t(lang, f"**Corriger {i.name_in(lang)} ({i.label}) en priorité** : mettre à jour le logiciel ou appliquer le correctif de {ids}.",
                           f"**Fix {i.name_in(lang)} ({i.label}) first**: update the software or apply the fix for {ids}."),
                        _t(lang, f"{obs} ; un test de l'outil le signale vulnérable ({ids}).", f"{obs}; a test of the tool reports it vulnerable ({ids}).")))
        if c and i.intent in ("unexpected", "restrict", "check") or (c and i.insecure and i.exposure != "local"):
            hint = c["Hint"]["FR" if lang == "fr" else "EN"]
            why = c["Why"]["FR" if lang == "fr" else "EN"]
            verb = {"unexpected": _t(lang, "Fermer à Internet", "Close to the Internet"), "restrict": _t(lang, "Restreindre", "Restrict"),
                    "check": _t(lang, "Vérifier l'exposition de", "Check the exposure of")}.get(i.intent, _t(lang, "Sécuriser", "Secure"))
            expo = (EXPO_FR if lang == "fr" else EXPO_EN).get(c["Exposure"], c["Exposure"])
            dico = _t(lang, f"dictionnaire tcpcat : exposition « {expo} », risque si exposé « {RISK_FR.get(c['Risk'], c['Risk'])} » ; {why.rstrip('.')}",
                      f"tcpcat dictionary: exposure \"{expo}\", risk if exposed \"{c['Risk']}\"; {why.rstrip('.')}")
            clear = _t(lang, " ; protocole non chiffré", "; cleartext protocol") if i.insecure else ""
            out.append((f"**{verb} {i.name_in(lang)} ({i.label})** : {hint}" if lang == "fr" else f"**{verb} {i.name_in(lang)} ({i.label})**: {hint}", f"{obs}{clear} ; {dico}" if lang == "fr" else f"{obs}{clear}; {dico}"))
        if i.vuln == "possible":
            ids = ", ".join(v["id"] for v in i.e.vulns[:4])
            out.append((_t(lang, f"**Vérifier la version de {i.name_in(lang)} ({i.label})** : comparer {ids} à la version réellement installée, puis mettre à jour si elle est concernée.",
                           f"**Check {i.name_in(lang)}'s version ({i.label})**: compare {ids} with the version really installed, then update if affected."),
                        _t(lang, "l'outil liste ces CVE d'après la version annoncée, sans les avoir testées.",
                           "the tool lists these CVEs from the announced version, without testing them.")))
    if ctx.origin == "unknown" and not ctx.sockets and any(i.exposure in ("internet?", "unknown") and i.act for i in ctx.groups):
        out.append((_t(lang, "**Refaire le scan depuis Internet** (un autre réseau) pour savoir ce qui est réellement exposé.",
                        "**Scan again from the Internet** (another network) to know what is really exposed."),
                    _t(lang, "l'origine du scan n'est pas donnée : ce que voit Internet peut différer.", "the scan's origin is not given: what the Internet sees may differ.")))
    if any(i.ident == "declared" and i.act for i in ctx.items):
        out.append((_t(lang, "**Confirmer les services** avec une détection de version (nmap -sV).", "**Confirm the services** with version detection (nmap -sV)."),
                    _t(lang, "sans version, le nom du service vient souvent du seul numéro de port.", "without a version, the service name often comes from the port number alone.")))
    if any(i.exposure == "all?" and i.act for i in ctx.items):
        out.append((_t(lang, "**Vérifier le pare-feu** (ufw, nftables ou celui de l'hébergeur) pour les ports qui écoutent sur toutes les interfaces.",
                        "**Check the firewall** (ufw, nftables or the host's) for the ports listening on every interface."),
                    _t(lang, "un socket sur 0.0.0.0 ou :: accepte toute interface ; seul le pare-feu dit s'il est joignable de l'extérieur.",
                       "a socket on 0.0.0.0 or :: accepts any interface; only the firewall says whether it is reachable from outside.")))
    return out


def _observed(i, lang):
    e = i.e
    svc = e.service or (_t(lang, f"{i.card['ID']} supposé", f"{i.card['ID']} assumed") if i.card else _t(lang, "service non indiqué", "no service given"))
    if e.bind:
        where = ", ".join(e.bind)
        return _t(lang, f"observé : {i.label} ({svc}) écout{'ent' if i.count > 1 else 'e'} sur {where}", f"observed: {i.label} ({svc}) listen{'' if i.count > 1 else 's'} on {where}")
    a = host_address(e.host) or (i.ctx_address or None)
    where = {"internet": _t(lang, "répond depuis Internet", "answers from the Internet"),
             "internet?": _t(lang, f"est ouvert sur {'une adresse publique (' + a + ')' if a else 'une machine publique'}", f"is open on {'a public address (' + a + ')' if a else 'a public machine'}"),
             "internal": _t(lang, "est ouvert sur le réseau interne", "is open on the internal network"),
             "unknown": _t(lang, "est ouvert (exposition inconnue)", "is open (exposure unknown)")}.get(i.exposure, _t(lang, "est ouvert", "is open"))
    if i.count > 1:
        where = where.replace("est ouvert", "sont ouverts").replace("répond", "répondent").replace("is open", "are open").replace("answers", "answer")
    return _t(lang, f"observé : {i.label} ({svc}) {where}", f"observed: {i.label} ({svc}) {where}")


# ------------------------------------------------------------------ what the model wrote, checked against the data
def question_for(i, lang):
    """The question the model answers for one open port: its service and where it is reachable, nothing else (no
    address, no version, no banner)."""
    name = i.card["Name"] if i.card else (i.e.service or str(i.e.port))
    where = {"internet": _t(lang, "joignable depuis Internet", "reachable from the Internet"),
             "internet?": _t(lang, "probablement joignable depuis Internet", "probably reachable from the Internet"),
             "internal": _t(lang, "joignable sur mon réseau interne seulement", "reachable on my internal network only"),
             "local": _t(lang, "en écoute seulement sur 127.0.0.1", "listening on 127.0.0.1 only"),
             "all?": _t(lang, "en écoute sur toutes les interfaces", "listening on every interface"),
             "unknown": _t(lang, "ouvert", "open")}[i.exposure]
    return _t(lang, f"Le port {i.e.label()} ({name}) est {where} sur mon serveur. Est-ce un problème ?",
              f"Port {i.e.label()} ({name}) is {where} on my server. Is it a problem?")


def call_for(i):
    """The tool call that brings the item's card, as the model makes it."""
    if i.card_by == "port" or (i.card and i.e.port in (i.card.get("Ports") or []) and i.e.proto != "udp"):
        return f"port({i.e.port})"
    return f'service("{i.card["Name"]}")' if i.card else f"port({i.e.port})"


def consistent(text, i, scan, lang="fr"):
    """What, in the model's text about one port, contradicts the data or claims what the data does not show."""
    probs = []
    f = fold(text or "")
    names = [i.card[k] for k in ("Name", "NameFR", "ID") if i.card and i.card.get(k)] + list((i.card or {}).get("Aliases") or [])
    names += [x for x in (i.e.service, i.e.process, str(i.e.port)) if x]
    if not any(re.search(rf"(?<![\w-]){re.escape(fold(n))}(?![\w-])", f) for n in names if n):
        probs.append("never names the service or its port")
    for sent in re.split(r"(?<=[.!?;:,])\s+|\s+(?:mais|but|et|and)\s+", f):  # clause by clause: "si" holds in its own
        if re.search(rf"\b{i.e.port}\b[^.]*\b(?:est|is)\s+(?:ferme|filtre|closed|filtered)\b", sent) and not CONDITION.search(sent):
            probs.append(f"says {i.e.port} is closed or filtered, the data says open")
        if i.exposure in ("internal", "local") and INTERNET_SAY.search(sent) and not CONDITION.search(sent):
            probs.append("says it is reachable from the Internet, the data says it is not")
        if i.vuln == "none" and VULN_SAY.search(sent) and not CONDITION.search(sent):
            probs.append("claims a vulnerability the data does not show")
    for n, _st in re.findall(r"\bports?\s+(\d{1,5})(?:/(?:tcp|udp))?\s+(?:est|sont|is|are)\s+(ouvert|open)", f):
        if int(n) not in {e.port for e in scan.entries if e.state == "open"}:
            probs.append(f"says port {n} is open, the data does not")
    return list(dict.fromkeys(probs))
