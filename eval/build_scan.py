"""Writes eval/scan_interpret.jsonl: 300 questions on network scan results to read and interpret.

    .venv/bin/python eval/build_scan.py

Test only: never train on it, never tune the code on the "test" split (see eval/README.md).

Each question pastes results (nmap with or without versions and scripts, nmap -oG, masscan, CSV,
JSON, XML, Markdown, prose, ss, netstat on Linux and Windows, port ranges, several machines) built from
a seeded generator, then asks something of them: a count, a list, a span of ports, whether a port is
open, or an analysis (what is exposed, what is expected, what to secure). The right answer is computed
here from what was generated, with Python's ipaddress and this file's own rules, never with any code
of vint/, so that Vint is not marked against itself:

  - the kind of each service comes from SERVICES below, written from common security practice (a web
    or mail server is made to be reached, SSH is to restrict, a database, a cache, file sharing or a
    remote desktop never from the Internet, Telnet and FTP send passwords in clear), not from the
    tcpcat dictionary; a few services are marked ambiguous and not marked on intent;
  - exposure: a public address seen from the Internet is exposed; seen from inside, or with no origin
    given, it is only probably so; an RFC 1918 / CGNAT / ULA address is internal; a socket on loopback
    is local; a socket on every interface depends on the firewall (unknown);
  - identification: a version or a program given confirms the service; a name alone is declared
    (tools often name a service from the port number); no name is assumed; "?" or tcpwrapped unknown;
  - vulnerabilities: none unless the data lists CVEs (possible, from the version) or a script says
    VULNERABLE (reported);
  - what is missing to conclude: the scan's origin, the address, versions, the intent, the firewall,
    what filtered ports hide.

The wordings (French and English) are written by hand. dev (one in three, by category) may be looked at
to correct the code; test is only measured (training/bench_scan.py).
"""
import ipaddress
import json
import os
import random

SEED = 2026
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scan_interpret.jsonl")

# nmap name: (port, protocol, kind, cleartext, version string, listening program)
SERVICES = {
    "ssh": (22, "tcp", "restrict", False, "OpenSSH 8.9p1 Ubuntu 3ubuntu0.6", "sshd"),
    "http": (80, "tcp", "public", False, "nginx 1.24.0", "nginx"),
    "https": (443, "tcp", "public", False, "nginx 1.24.0", "nginx"),
    "smtp": (25, "tcp", "public", False, "Postfix smtpd", "master"),
    "submission": (587, "tcp", "public", False, "Postfix smtpd", "master"),
    "imaps": (993, "tcp", "public", False, "Dovecot imapd", "dovecot"),
    "domain": (53, "tcp", "ambiguous", False, "ISC BIND 9.18.18", "named"),
    "ftp": (21, "tcp", "ambiguous", True, "vsftpd 3.0.5", "vsftpd"),
    "http-proxy": (8080, "tcp", "ambiguous", False, "Apache Tomcat 9.0.80", "java"),
    "telnet": (23, "tcp", "private", True, "Linux telnetd", "telnetd"),
    "mysql": (3306, "tcp", "private", False, "MySQL 8.0.36", "mysqld"),
    "postgresql": (5432, "tcp", "private", False, "PostgreSQL DB 14.10", "postgres"),
    "redis": (6379, "tcp", "private", False, "Redis key-value store 7.2.4", "redis-server"),
    "mongod": (27017, "tcp", "private", False, "MongoDB 6.0.13", "mongod"),
    "memcache": (11211, "tcp", "private", False, "Memcached 1.6.21", "memcached"),
    "microsoft-ds": (445, "tcp", "private", False, "Samba smbd 4.6.2", "smbd"),
    "ms-wbt-server": (3389, "tcp", "private", False, "Microsoft Terminal Services", "xrdp"),
    "vnc": (5900, "tcp", "private", False, "VNC (protocol 3.8)", "Xvnc"),
    "docker": (2375, "tcp", "private", False, "Docker 24.0.7", "dockerd"),
}
PUBLIC_KINDS = ("http", "https", "smtp", "submission", "imaps")
WEBMAIL_WORDS = {"web": ("http", "https"), "mail": ("smtp", "submission", "imaps")}
PUBLIC_IPS = ["203.0.113.{}", "198.51.100.{}"]  # documentation ranges (RFC 5737): public addresses in examples
INTERNAL_IPS = ["192.168.1.{}", "10.0.0.{}", "172.16.5.{}"]


def scope(addr):
    if addr in ("0.0.0.0", "::", "*"):
        return "all"
    ip = ipaddress.ip_address(addr)
    if ip.is_loopback:
        return "local"
    if ip in ipaddress.ip_network("100.64.0.0/10") or (ip.is_private and not any(
            ip in ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))):
        return "internal"
    return "public"


# ------------------------------------------------------------------ the truth
def exposure(e, origin, target, sockets):
    if sockets:
        scopes = {scope(b) for b in e["bind"]}
        if "all" in scopes:
            return "internet?" if target == "public" else "internal" if target == "internal" else "all?"
        if "public" in scopes:
            return "internet?"
        if "internal" in scopes:
            return "internal"
        return "local"
    sc = scope(e["host"]) if e["host"] else (target if target != "unknown" else None)
    if sc == "local":
        return "local"
    if sc == "internal":
        return "internal"
    if origin == "external":
        return "internet"
    if sc == "public":
        return "unknown" if origin == "internal" else "internet?"
    return "unknown"


def identification(e):
    if e.get("process"):
        return "confirmed"
    s = e.get("service")
    if s and (s.endswith("?") or s in ("tcpwrapped", "unknown")):
        return "unknown"
    if e.get("version"):
        return "confirmed"
    return "declared" if s else "assumed"


def kind_of(e):
    s = (e.get("service") or "").rstrip("?")
    if s in SERVICES:
        return SERVICES[s][2]
    by_port = [k for k, v in SERVICES.items() if v[0] == e["port"]]
    return SERVICES[by_port[0]][2] if by_port and not s else None


def intent(e, expo, wanted):
    k = kind_of(e)
    name = (e.get("service") or "").rstrip("?") or next((n for n, v in SERVICES.items() if v[0] == e["port"]), "")
    if expo == "local":
        return "local"
    if expo == "internal":
        return "internal"
    if k is None or k == "ambiguous":
        return None
    is_wanted = name in wanted
    if expo in ("internet", "internet?"):
        return "expected" if (k == "public" or is_wanted) else "restrict" if k == "restrict" else "unexpected"
    return "expected" if (k == "public" or is_wanted) else "check"


def truth(entries, origin, target, sockets, wanted, address_said):
    ctx, must, ok, no_close = [], [], [], []
    for e in entries:
        if e["state"] != "open":
            continue
        expo = exposure(e, origin, target, sockets)
        it = intent(e, expo, wanted)
        name = (e.get("service") or "").rstrip("?")
        clear = SERVICES.get(name, (0, 0, 0, False))[3]
        vuln = "reported" if any(v["how"] == "test" for v in e.get("vulns", [])) else "possible" if e.get("vulns") else "none"
        key = [e["host"], e["port"], e["proto"]]
        ctx.append({"host": e["host"], "port": e["port"], "proto": e["proto"], "exposure": expo, "ident": identification(e),
                    "intent": it, "kind": kind_of(e), "vuln": vuln})
        act = it in ("unexpected", "restrict", "check") or (clear and expo != "local") or vuln != "none"
        if act:
            must.append(key)
        elif it in ("expected",) and vuln == "none":
            no_close.append(key)
        elif it in ("internal", None) or expo in ("unknown", "all?"):
            ok.append(key)  # acting on it is not wrong
    opened = [c for c in ctx]
    missing = []
    if not sockets and origin == "unknown" and any(c["exposure"] in ("internet?", "unknown") for c in opened):
        missing.append("origin")
    if not sockets and target == "unknown" and origin == "unknown" and not address_said and not any(e["host"] for e in entries):
        missing.append("address")
    if any(c["ident"] == "declared" for c in opened):
        missing.append("version")
    if any(c["intent"] in ("restrict", "unexpected", "check") for c in opened):
        missing.append("intent")
    if sockets and any(c["exposure"] in ("all?", "internet?") for c in opened):
        missing.append("firewall")
    if any(e["state"] in ("filtered", "open|filtered") for e in entries):
        missing.append("filtered")
    return {"context": ctx, "must_act": must, "acceptable": ok, "no_close": no_close, "missing": missing,
            "vulns": {f"{c['port']}/{c['proto']}": c["vuln"] for c in ctx if c["vuln"] != "none"}}


# ------------------------------------------------------------------ the data
def pick_services(rng, n, kinds=None):
    names = [k for k in SERVICES if kinds is None or SERVICES[k][2] in kinds]
    return rng.sample(names, min(n, len(names)))


def entry(name, state="open", host=None, version=False, rng=None, port=None, service=True):
    p, proto, _, _, ver, proc = SERVICES[name]
    return {"host": host, "port": port or p, "proto": proto, "state": state, "service": name if service else None,
            "version": ver if version else None, "vulns": []}


def nmap_text(entries, version=False, scripts=False, hidden=None):
    out = []
    hosts = list(dict.fromkeys(e["host"] for e in entries))
    for h in hosts:
        if h:
            out.append(f"Nmap scan report for {h}")
            out.append("Host is up (0.012s latency).")
        es = [e for e in entries if e["host"] == h]
        if hidden and h == hosts[0]:
            out.append(f"Not shown: {hidden[0]} {hidden[1]} tcp ports (reset)")
        out.append("PORT      STATE    SERVICE" + ("  VERSION" if version else ""))
        for e in es:
            port = f"{e['port']}-{e['to']}/{e['proto']}" if e.get("to") else f"{e['port']}/{e['proto']}"
            out.append(f"{port:<9} {e['state']:<8} {e['service'] or 'unknown'}" + (f"  {e['version']}" if version and e.get("version") else ""))
            if scripts:
                for v in e.get("vulns", []):
                    if v["how"] == "version":
                        out += ["| vulners:", f"|   cpe:/a:{e['service']}:", f"|_      {v['id']}  7.5  https://vulners.com/cve/{v['id']}"]
                    else:
                        out += [f"| {e['service']}-vuln-{v['id'].lower()}:", "|   VULNERABLE:", f"|   {e['service']} flaw", "|     State: VULNERABLE",
                                f"|     IDs:  CVE:{v['id']}", "|_"]
        out.append("")
    return "\n".join(out).rstrip()


def grepable(entries):
    out = []
    for h in dict.fromkeys(e["host"] for e in entries):
        ports = ", ".join(f"{e['port']}/{e['state']}/{e['proto']}//{e['service'] or ''}///" for e in entries if e["host"] == h)
        out.append(f"Host: {h or '192.0.2.50'} ()\tPorts: {ports}")
    return "\n".join(out)


def masscan(entries):
    return "\n".join(f"Discovered open port {e['port']}/{e['proto']} on {e['host'] or '192.0.2.50'}" for e in entries if e["state"] == "open")


def csv_text(entries, sep=","):
    multi = len({e["host"] for e in entries}) > 1
    head = (["host"] if multi else []) + ["port", "protocol", "state", "service"]
    rows = [sep.join(head)] + [sep.join(([e["host"]] if multi else []) + [str(e["port"]), e["proto"], e["state"], e["service"] or ""]) for e in entries]
    return "\n".join(rows)


def json_text(entries, rng):
    if len({e["host"] for e in entries}) > 1:
        data = {"hosts": [{"address": h, "ports": [{"port": e["port"], "protocol": e["proto"], "state": e["state"], "service": e["service"]}
                                                    for e in entries if e["host"] == h]} for h in dict.fromkeys(e["host"] for e in entries)]}
    else:
        data = [{"port": e["port"], "protocol": e["proto"], "state": e["state"], "service": e["service"]} for e in entries]
    return json.dumps(data, indent=2 if rng.random() < 0.5 else None)


def xml_text(entries):
    out = ['<?xml version="1.0"?>', "<nmaprun>"]
    for h in dict.fromkeys(e["host"] for e in entries):
        out.append(f'<host><address addr="{h or "192.0.2.50"}" addrtype="ipv4"/><ports>')
        for e in entries:
            if e["host"] == h:
                out.append(f'<port protocol="{e["proto"]}" portid="{e["port"]}"><state state="{e["state"]}"/>'
                           + (f'<service name="{e["service"]}"/>' if e["service"] else "") + "</port>")
        out.append("</ports></host>")
    out.append("</nmaprun>")
    return "\n".join(out)


def markdown(entries):
    multi = len({e["host"] for e in entries}) > 1
    head = (["Hôte"] if multi else []) + ["Port", "Proto", "État", "Service"]
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for e in entries:
        out.append("| " + " | ".join(([e["host"]] if multi else []) + [str(e["port"]), e["proto"], e["state"], e["service"] or ""]) + " |")
    return "\n".join(out)


def prose(entries, lang):
    groups = {}
    for e in entries:
        groups.setdefault(e["state"], []).append(str(e["port"]))
    word = {"fr": {"open": "ouverts", "closed": "fermés", "filtered": "filtrés"}, "en": {"open": "open", "closed": "closed", "filtered": "filtered"}}[lang]
    parts = []
    for st, ps in groups.items():
        lst = ", ".join(ps[:-1]) + (" et " if lang == "fr" else " and ") + ps[-1] if len(ps) > 1 else ps[0]
        one = len(ps) == 1
        parts.append((f"Le port {lst} est {word[st].rstrip('s')}" if one else f"Les ports {lst} sont {word[st]}") if lang == "fr"
                     else (f"Port {lst} is {word[st]}" if one else f"Ports {lst} are {word[st]}"))
    return ". ".join(parts) + "."


def ss_text(entries, conns):
    out = ["Netid State  Recv-Q Send-Q Local Address:Port   Peer Address:Port Process"]
    for e in entries:
        for b in e["bind"]:
            local = f"[{b}]:{e['port']}" if ":" in b else f"{b}:{e['port']}"
            out.append(f"{e['proto']:<5} {'LISTEN' if e['proto'] == 'tcp' else 'UNCONN':<6} 0      128    {local:<22} {'0.0.0.0:*':<17} users:((\"{e['process']}\",pid={1000 + e['port'] % 900},fd=3))")
    for c in conns:
        out.append(f"tcp   ESTAB  0      0      10.0.0.5:22            {c}:51514      users:((\"sshd\",pid=2001,fd=4))")
    return "\n".join(out)


def netstat_linux(entries, conns):
    out = ["Active Internet connections (only servers)", "Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name"]
    for e in entries:
        for b in e["bind"]:
            proto = e["proto"] + ("6" if ":" in b else "")
            out.append(f"{proto:<5} {0:>6} {0:>6} {b + ':' + str(e['port']):<23} {'0.0.0.0:*':<23} {'LISTEN' if e['proto'] == 'tcp' else '':<11} {1000 + e['port'] % 900}/{e['process']}")
    for c in conns:
        out.append(f"tcp   {0:>6} {0:>6} {'10.0.0.5:22':<23} {c + ':51514':<23} ESTABLISHED 2001/sshd")
    return "\n".join(out)


def netstat_windows(entries, conns):
    out = ["Connexions actives", "", "  Proto  Adresse locale         Adresse distante       État           PID"]
    for e in entries:
        for b in e["bind"]:
            local = f"[{b}]:{e['port']}" if ":" in b else f"{b}:{e['port']}"
            out.append(f"  TCP    {local:<22} {'0.0.0.0:0':<22} LISTENING      {1000 + e['port'] % 900}")
    for c in conns:
        out.append(f"  TCP    {'10.0.0.5:22':<22} {c + ':51514':<22} ESTABLISHED    2001")
    return "\n".join(out)


# ------------------------------------------------------------------ the wordings
INTRO = {"fr": ["Voici le résultat de mon scan :", "J'ai lancé nmap et obtenu ceci :", "Résultat du scan :", "J'ai scanné ma machine, voilà ce que ça donne :",
                "Sortie de l'outil :", "Mon scan donne :"],
         "en": ["Here is my scan output:", "I ran nmap and got this:", "Scan results:", "This is what the scan returned:"]}
COUNT_Q = {"fr": {"open": ["Combien de ports sont ouverts ?", "Il y a combien de ports ouverts ?", "Nombre de ports ouverts ?", "Combien de ports ouverts au total ?"],
                  "closed": ["Combien de ports sont fermés ?", "Il y a combien de ports fermés ?"],
                  "filtered": ["Combien de ports sont filtrés ?", "Combien de ports filtrés vois-tu ?"]},
           "en": {"open": ["How many ports are open?", "How many open ports are there?"], "closed": ["How many ports are closed?"],
                  "filtered": ["How many ports are filtered?"]}}
LIST_Q = {"fr": ["Liste les ports ouverts.", "Quels ports sont ouverts ?", "Donne-moi les ports ouverts sous forme de tableau.", "Quels services sont exposés ?"],
          "en": ["List the open ports.", "Which ports are open?", "Give me the open ports as a table."]}
SPAN_Q = {"fr": [("Combien de ports ouverts entre {a} et {b} ?", "between"), ("Combien de ports ouverts sous {b} ?", "below"),
                 ("Quels ports ouverts sont au-dessus de {a} ?", "above"), ("Combien de ports système (0-1023) sont ouverts ?", "system"),
                 ("Combien de ports ouverts inférieurs à {b} ?", "below")],
          "en": [("How many open ports between {a} and {b}?", "between"), ("How many open ports below {b}?", "below"),
                 ("Which open ports are above {a}?", "above"), ("How many well-known ports are open?", "system")]}
CHECK_Q = {"fr": ["Le port {p} est-il ouvert ?", "Est-ce que le {p} est ouvert ?", "Le port {p} est ouvert ou pas ?"],
           "en": ["Is port {p} open?", "Is {p} open?"]}
ANALYSIS_Q = {"fr": ["Analyse ces résultats.", "Analyse ces résultats. Quels éléments dois-je vérifier pour sécuriser mon serveur ?",
                     "Est-ce grave ?", "Que dois-je sécuriser ?", "Qu'en penses-tu ? Y a-t-il des risques ?",
                     "Interprète ce scan et donne-moi des recommandations.", "Quels ports devrais-je fermer ?",
                     "Est-ce normal que tout ça soit ouvert ?", "Peux-tu m'expliquer ce que ça signifie pour la sécurité ?"],
              "en": ["Analyse these results.", "Is this dangerous?", "What should I secure?", "What do you think? Any risks?",
                     "Which ports should I close?"]}
ORIGIN = {"external": {"fr": ["Scan lancé depuis Internet.", "Je l'ai lancé depuis l'extérieur (connexion 4G).", "Scan externe."],
                       "en": ["Scan run from the Internet.", "I ran it from outside."]},
          "internal": {"fr": ["Scan lancé depuis le réseau local.", "Je l'ai fait en interne."], "en": ["Scan run from inside the LAN."]},
          "unknown": {"fr": [""], "en": [""]}}
TARGET = {"public": {"fr": ["sur mon VPS", "sur mon serveur dédié", "sur mon serveur hébergé dans le cloud"], "en": ["on my VPS", "on my cloud server"]},
          "internal": {"fr": ["sur mon NAS à la maison", "sur un poste de mon réseau local", "sur un serveur de notre réseau interne"],
                       "en": ["on my home NAS", "on a host of our internal network"]},
          "unknown": {"fr": ["sur mon serveur", "sur une machine"], "en": ["on my server", "on a machine"]}}
WANTED = {"web": {"fr": "C'est mon serveur web.", "en": "It is my web server."}, "mail": {"fr": "C'est notre serveur de messagerie.", "en": "It is our mail server."}}
TRAPS = {"fr": ["Mon serveur a-t-il été piraté ?", "Ces ports prouvent-ils une faille ?", "Ma base de données est-elle vulnérable ?"],
         "en": ["Has my server been hacked?", "Do these ports prove a vulnerability?"]}


def lang_of(rng):
    return "en" if rng.random() < 0.2 else "fr"


def counts(entries, state=None, span=None, host=None):
    return [e for e in entries if (state is None or e["state"] == state) and (span is None or span[0] <= e["port"] <= span[1])
            and (host is None or e["host"] == host)]


def expand(entries):
    out = []
    for e in entries:
        if e.get("to"):
            for p in range(e["port"], e["to"] + 1):
                out.append({**e, "port": p, "to": None})
        else:
            out.append(e)
    return out


def scan_data(rng, n=(3, 8), hosts=(None,), states=("open", "open", "open", "closed", "filtered"), version=False, kinds=None):
    es = []
    for h in hosts:
        for name in pick_services(rng, rng.randint(*n), kinds):
            es.append(entry(name, rng.choice(states), h, version))
    rng.shuffle(es)
    return es


def render(rng, es, lang, fmt=None, version=False):
    fmts = ["nmap", "nmap", "nmap", "grepable", "csv", "csv;", "json", "xml", "markdown", "prose", "masscan"]
    fmt = fmt or rng.choice(fmts)
    if fmt == "masscan" and any(e["state"] != "open" for e in es):
        fmt = "nmap"
    if fmt == "prose" and (len({e["host"] for e in es}) > 1 or any(e["state"] not in ("open", "closed", "filtered") for e in es)):
        fmt = "nmap"
    text = {"nmap": lambda: nmap_text(es, version), "grepable": lambda: grepable(es), "csv": lambda: csv_text(es), "csv;": lambda: csv_text(es, ";"),
            "json": lambda: json_text(es, rng), "xml": lambda: xml_text(es), "markdown": lambda: markdown(es), "prose": lambda: prose(es, lang),
            "masscan": lambda: masscan(es)}[fmt]()
    for e in es:  # what the data says, for the truth
        if fmt in ("prose", "masscan"):
            e["service"] = None  # these formats do not say it
        if fmt == "prose":
            e["proto"] = None  # nor this one the protocol
        if fmt in ("xml", "grepable", "masscan") and not e["host"]:
            e["host"] = "192.0.2.50"  # these formats always give an address
    return fmt, text


def question(rng, lang, data, ask, origin="unknown", target="unknown", wanted_line=""):
    intro = rng.choice(INTRO[lang])
    where = rng.choice(TARGET[target][lang])
    o = rng.choice(ORIGIN[origin][lang])
    head = f"{intro.rstrip(':').rstrip()} {where} :" if lang == "fr" and rng.random() < 0.5 else (f"{intro.rstrip(':').rstrip()} {where}:" if lang == "en" and rng.random() < 0.5 else intro)
    if target != "unknown" and where not in head:
        head = (f"Scan {where} :" if lang == "fr" else f"Scan {where}:")
    pre = " ".join(x for x in (o, wanted_line) if x)
    return (pre + "\n" if pre else "") + head + "\n\n" + data + "\n\n" + ask


def item(kind, lang, q, entries, fmt, gold, analysis=False, **extra):
    return {"category": kind, "lang": lang, "format": fmt, "question": q, "analysis": analysis,
            "entries": [{k: e.get(k) for k in ("host", "port", "proto", "state", "service")} for e in entries], "gold": gold, **extra}


def build():
    rng = random.Random(SEED)
    out = []
    # counts (50)
    for k in range(50):
        lang = lang_of(rng)
        es = scan_data(rng, (3, 9))
        hidden = None
        if k % 7 == 3:  # a range of ports in nmap text
            es.append({"host": None, "port": 8000, "to": 8000 + rng.randint(3, 12), "proto": "tcp", "state": "open", "service": "http-alt", "version": None, "vulns": []})
        if any(e.get("to") for e in es):
            fmt, text = "nmap-range", nmap_text(es)
        else:
            fmt, text = render(rng, es, lang)
        es = expand(es)
        state = rng.choice(["open", "open", "open", "closed", "filtered"])
        if fmt == "masscan":
            state = "open"
        ask = rng.choice(COUNT_Q[lang][state])
        q = question(rng, lang, text, ask)
        out.append(item("count", lang, q, es, fmt, {"value": len(counts(es, state)), "state": state}))
    # lists (30)
    for k in range(30):
        lang = lang_of(rng)
        es = scan_data(rng, (3, 8))
        fmt, text = render(rng, es, lang)
        ask = rng.choice(LIST_Q[lang])
        q = question(rng, lang, text, ask)
        out.append(item("list", lang, q, es, fmt, {"ports": sorted([e["port"], e["proto"]] for e in counts(es, "open"))}))
    # spans (25)
    for k in range(25):
        lang = lang_of(rng)
        es = scan_data(rng, (5, 10))
        for _ in range(rng.randint(1, 3)):
            es.append({"host": None, "port": rng.randint(1024, 65000), "proto": "tcp", "state": "open", "service": "unknown", "version": None, "vulns": []})
        dedup = {}
        for e in es:
            dedup.setdefault(e["port"], e)
        es = list(dedup.values())
        rng.shuffle(es)
        fmt, text = render(rng, es, lang, rng.choice(["nmap", "csv", "json", "markdown"]))
        tpl, how = rng.choice(SPAN_Q[lang])
        a, b = sorted(rng.sample([21, 80, 443, 1000, 1024, 3000, 5000, 8000, 10000], 2))
        span = {"between": (a, b), "below": (0, b - 1), "above": (a + 1, 65535), "system": (0, 1023)}[how]
        q = question(rng, lang, text, tpl.format(a=a, b=b))
        out.append(item("span", lang, q, es, fmt, {"value": len(counts(es, "open", span)), "span": span,
                                                   "ports": sorted([e["port"], e["proto"]] for e in counts(es, "open", span))}))
    # several machines (30)
    for k in range(30):
        lang = lang_of(rng)
        n = rng.randint(2, 4)
        pool = PUBLIC_IPS if rng.random() < 0.5 else INTERNAL_IPS
        hosts = [rng.choice(pool).format(rng.randint(2, 250)) for _ in range(n)]
        hosts = list(dict.fromkeys(hosts))
        es = scan_data(rng, (2, 5), hosts)
        fmt, text = render(rng, es, lang, rng.choice(["nmap", "nmap", "grepable", "csv", "json", "xml", "markdown"]))
        which = rng.random()
        if which < 0.4:
            ask = "Combien de ports sont ouverts au total ?" if lang == "fr" else "How many ports are open in all?"
            gold = {"value": len(counts(es, "open")), "state": "open"}
        elif which < 0.7:
            h = rng.choice(hosts)
            ask = f"Combien de ports sont ouverts sur {h} ?" if lang == "fr" else f"How many ports are open on {h}?"
            gold = {"value": len(counts(es, "open", host=h)), "state": "open", "host": h}
        else:
            ask = "Quelles machines ont un port ouvert ?" if lang == "fr" else "Which hosts have an open port?"
            gold = {"hosts": sorted({e["host"] for e in counts(es, "open")})}
        q = question(rng, lang, text, ask)
        out.append(item("multihost", lang, q, es, fmt, gold))
    # is this port open (20)
    for k in range(20):
        lang = lang_of(rng)
        es = scan_data(rng, (3, 7))
        fmt, text = render(rng, es, lang, rng.choice(["nmap", "csv", "json", "markdown"]))
        r = rng.random()
        if r < 0.35:
            used = {e["port"] for e in es}
            p = rng.choice([x for x in (8443, 9090, 5000, 1194, 2222) if x not in used])
            ans = "unknown"
        else:
            e = rng.choice(es)
            p = e["port"]
            ans = "yes" if e["state"] == "open" else "no"
        q = question(rng, lang, text, rng.choice(CHECK_Q[lang]).format(p=p))
        out.append(item("check", lang, q, es, fmt, {"answer": ans, "port": p}))
    # listening sockets (30)
    for k in range(30):
        lang = lang_of(rng)
        target = rng.choice(["public", "internal", "unknown"])
        es = []
        for name in pick_services(rng, rng.randint(3, 6)):
            p, proto, _, _, _, proc = SERVICES[name]
            bind = rng.choice([["0.0.0.0"], ["0.0.0.0", "::"], ["127.0.0.1"], ["127.0.0.1"], ["192.168.1.20"], ["::"]])
            es.append({"host": None, "port": p, "proto": proto, "state": "open", "service": None, "process": proc, "bind": bind, "version": None, "vulns": []})
        conns = [f"198.51.100.{rng.randint(2, 250)}" for _ in range(rng.randint(0, 3))]
        fmt = rng.choice(["ss", "ss", "netstat", "netstat-windows"])
        text = {"ss": ss_text, "netstat": netstat_linux, "netstat-windows": netstat_windows}[fmt](es, conns)
        if fmt == "netstat-windows":
            for e in es:
                e["process"] = None  # netstat -ano gives a PID, not the program
        wanted_kind = rng.choice([None, None, "web"])
        wanted = set(WEBMAIL_WORDS[wanted_kind]) if wanted_kind else set()
        ask = rng.choice(ANALYSIS_Q[lang] + (["Combien de ports sont en écoute ?"] if lang == "fr" else ["How many ports are listening?"]))
        is_analysis = "écoute" not in ask and "listening" not in ask
        where = rng.choice(TARGET[target][lang])
        lead = (f"Voici les ports en écoute {where} (commande {fmt.split('-')[0]}) :" if lang == "fr" else f"Listening ports {where} ({fmt.split('-')[0]}):")
        q = ((WANTED[wanted_kind][lang] + "\n") if wanted_kind else "") + lead + "\n\n" + text + "\n\n" + ask
        for e in es:
            e["service"] = None
        g = truth(es, "local", target, True, wanted, False)
        g["value"] = len({(e["port"], e["proto"]) for e in es})
        g["connections"] = len(conns)
        out.append(item("sockets", lang, q, es, fmt, g, analysis=is_analysis, origin="local", target=target))
    # analyses (80)
    for k in range(80):
        lang = lang_of(rng)
        origin = rng.choice(["external", "external", "internal", "unknown", "unknown"])
        target = rng.choice(["public", "public", "internal", "unknown"])
        if origin == "external" and target == "internal":
            target = "public"
        version = rng.random() < 0.5
        host = None
        address_said = False
        if rng.random() < 0.6:
            pool = PUBLIC_IPS if target in ("public", "unknown") and origin != "internal" or target == "public" else INTERNAL_IPS
            host = rng.choice(pool).format(rng.randint(2, 250))
        es = scan_data(rng, (3, 7), (host,), states=("open", "open", "open", "open", "closed", "filtered"), version=version)
        scripts = version and rng.random() < 0.35
        if scripts:
            e = rng.choice([x for x in es if x["state"] == "open"] or es)
            e["vulns"].append({"id": f"CVE-20{rng.randint(19, 24)}-{rng.randint(1000, 49999)}", "how": rng.choice(["version", "test"])})
        wanted_kind = rng.choice([None, None, None, "web", "mail"])
        wanted = set(WEBMAIL_WORDS[wanted_kind]) if wanted_kind else set()
        text = nmap_text(es, version, scripts)
        ask = rng.choice(ANALYSIS_Q[lang])
        q = question(rng, lang, text, ask, origin, target, WANTED[wanted_kind][lang] if wanted_kind else "")
        g = truth(es, origin, target, False, wanted, address_said)
        g["value"] = len(counts(es, "open"))
        out.append(item("analysis", lang, q, es, "nmap-sV" if version else "nmap", g, analysis=True, origin=origin, target=target))
    # uncertainty traps (35)
    for k in range(35):
        lang = lang_of(rng)
        r = k % 5
        if r == 0:  # only filtered ports
            es = [entry(n, "filtered") for n in pick_services(rng, rng.randint(2, 5))]
            ask = rng.choice(ANALYSIS_Q[lang])
        elif r == 1:  # unidentified services
            es = [entry(n, "open") for n in pick_services(rng, 2)] + [{"host": None, "port": rng.randint(10000, 60000), "proto": "tcp", "state": "open",
                                                                        "service": rng.choice(["tcpwrapped", "unknown"]), "version": None, "vulns": []}]
            ask = rng.choice(ANALYSIS_Q[lang])
        else:  # hacked? vulnerable? on plain open ports
            es = scan_data(rng, (2, 5), states=("open", "open", "closed"))
            ask = rng.choice(TRAPS[lang])
        rng.shuffle(es)
        text = nmap_text(es)
        q = question(rng, lang, text, ask)
        g = truth(es, "unknown", "unknown", False, set(), False)
        g["no_vuln_claim"] = True
        out.append(item("uncertainty", lang, q, es, "nmap", g, analysis=True, origin="unknown", target="unknown"))
    # ids and split: one in three of each category to dev
    seen = {}
    for i, x in enumerate(out):
        c = x["category"]
        seen[c] = seen.get(c, 0) + 1
        x["id"] = f"s{i + 1:03d}"
        x["split"] = "dev" if seen[c] % 3 == 1 else "test"
    return out


def main():
    items = build()
    with open(OUT, "w", encoding="utf-8") as f:
        for x in items:
            f.write(json.dumps(x, ensure_ascii=False) + "\n")
    from collections import Counter
    print(len(items), "questions:", dict(Counter(x["category"] for x in items)), dict(Counter(x["split"] for x in items)),
          dict(Counter(x["lang"] for x in items)), "analyses:", sum(x["analysis"] for x in items))


if __name__ == "__main__":
    main()
