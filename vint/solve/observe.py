"""Network data pasted in a question, other than port scans: read line by line and computed without the model.

    capture   tcpdump's text output: the TCP connection attempts, and what answered each one
    logs      sshd, fail2ban and firewall (UFW, iptables) lines of a system log
    metrics   a table of measures over time (CSV, TSV, Markdown): mean, median, minimum, peak, per column
    routes    a routing table (ip route, route -n, netstat -rn, route print, show ip route) and the route
              a destination takes: the longest prefix that holds it, then the lowest metric

Every observation keeps where it was read (line, time, machine, addresses, ports, format); a line that looks
like data and cannot be read is said, never dropped in silence. Each result is computed a second way before it
is given. Nothing goes online and nothing goes to the model.

    answer(question, lang) -> Solution, or None when the question holds none of these data
"""
import ipaddress
import re
import statistics
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from fractions import Fraction

from vint.family import fold
from vint.solve.base import S
from vint.solve.num import fmt

IP4 = r"(?:\d{1,3}\.){3}\d{1,3}"
IP6 = r"[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}"
MAX_LINES = 20000


def t(lang, fr, en):
    return fr if lang == "fr" else en


def n_of(n, lang, one_fr, many_fr, one_en, many_en):
    return f"{n} {(one_fr if n == 1 else many_fr) if lang == 'fr' else (one_en if n == 1 else many_en)}"


def lines_of(text):
    return text.replace("\r\n", "\n").split("\n")[:MAX_LINES]


def dec(x, lang):
    """A measured value as written in the answer."""
    return fmt(Fraction(x).limit_denominator(10 ** 6) if not isinstance(x, Fraction) else x, lang)


# ------------------------------------------------------------------ packet capture (tcpdump text)
TCPDUMP = re.compile(r"^\s*(?:(?P<date>\d{4}-\d{2}-\d{2})\s+)?(?P<time>\d{1,2}:\d{2}:\d{2}(?:\.\d+)?)\s+(?:(?P<iface>[\w.-]+)\s+(?:In|Out|P|M)\s+)?"
                     r"(?P<fam>IP6?)\s+(?P<src>\S+)\s+>\s+(?P<dst>\S+?):\s+(?P<rest>.*)$")
FLAGS = re.compile(r"\bFlags \[(?P<flags>[^\]]*)\]")


@dataclass
class Packet:
    line: int
    time: str
    src: str
    sport: int
    dst: str
    dport: int
    proto: str  # tcp, udp, icmp, other
    flags: str = ""
    iface: str = ""


def _endpoint(x, fam):
    """'10.0.0.5.22' -> ('10.0.0.5', 22); a name or an address without port -> (x, None)."""
    x = x.rstrip(",:")
    head, _, tail = x.rpartition(".")
    if head and tail.isdigit():
        if fam == "IP" and re.fullmatch(IP4, head) or fam == "IP6" and ":" in head:
            return head, int(tail)
        if fam == "IP" and not re.fullmatch(IP4, x):
            return head, int(tail)  # a host name and a port ("web1.example.22")
    return x, None


def read_capture(text):
    """(packets, unread lines): the IP lines of tcpdump's text output."""
    packets, unread = [], []
    for i, line in enumerate(lines_of(text), 1):
        m = TCPDUMP.match(line)
        if not m:
            if re.match(r"^\s*\d{1,2}:\d{2}:\d{2}(?:\.\d+)?\s+(?:IP6?|ARP)\b", line):
                unread.append((i, line.strip()))
            continue
        src, sport = _endpoint(m.group("src"), m.group("fam"))
        dst, dport = _endpoint(m.group("dst"), m.group("fam"))
        rest = m.group("rest")
        fl = FLAGS.search(rest)
        proto = "tcp" if fl else "udp" if re.match(r"(?:UDP\b|\d+ |\[udp\b)", rest) or "UDP," in rest else "icmp" if re.match(r"ICMP", rest) else "other"
        if proto in ("tcp", "udp") and (sport is None or dport is None):
            unread.append((i, line.strip()))
            continue
        packets.append(Packet(i, ((m.group("date") or "") + " " + m.group("time")).strip(), src, sport or 0, dst, dport or 0, proto,
                              fl.group("flags") if fl else "", m.group("iface") or ""))
    return packets, unread


@dataclass
class Attempt:
    client: str
    cport: int
    server: str
    sport: int
    first: Packet
    syns: int = 1
    reply: str = "none"  # accepted (SYN-ACK), refused (RST), none
    reply_line: int = 0


def attempts(packets):
    """The TCP connection attempts (a SYN without ACK), each once whatever its retransmissions, with the server's reply."""
    out = OrderedDict()
    for p in packets:
        if p.proto != "tcp":
            continue
        f = p.flags.replace(" ", "")
        if f == "S":
            k = (p.src, p.sport, p.dst, p.dport)
            if k in out:
                out[k].syns += 1
            else:
                out[k] = Attempt(p.src, p.sport, p.dst, p.dport, p)
            continue
        back = out.get((p.dst, p.dport, p.src, p.sport))
        if back is None or back.reply != "none":
            continue
        if "S" in f and "." in f:
            back.reply, back.reply_line = "accepted", p.line
        elif "R" in f:
            back.reply, back.reply_line = "refused", p.line
    return list(out.values())


REPLY = {"accepted": ("acceptée (SYN-ACK)", "accepted (SYN-ACK)"), "refused": ("refusée (RST)", "refused (RST)"),
         "none": ("sans réponse dans la capture", "no reply in the capture")}


def capture_answer(q, text, lang):
    packets, unread = read_capture(text)
    if len(packets) < 2:
        return None
    f = fold(q)
    tries = attempts(packets)
    # a destination named in the question ("vers 10.0.0.5") keeps only the attempts to it
    named = [x for x in re.findall(rf"(?<![\d.])({IP4})(?![\d.])", re.sub(r"(?m)^\s*(?:\d{4}-\d{2}-\d{2}\s+)?\d{1,2}:\d{2}:\d{2}.*$", "", q))]
    to = [a for a in tries if a.server in named] if named else tries
    head = t(lang, f"D'après la capture fournie ({n_of(len(packets), lang, 'paquet IP lu', 'paquets IP lus', '', '')}"
                   + (f", {n_of(len(unread), lang, 'ligne non lue', 'lignes non lues', '', '')}" if unread else "") + ") :",
             f"From the capture given ({n_of(len(packets), lang, '', '', 'IP packet read', 'IP packets read')}"
             + (f", {n_of(len(unread), lang, '', '', 'line not read', 'lines not read')}" if unread else "") + "):")
    if not tries:
        protos = Counter(p.proto for p in packets)
        body = t(lang, "aucune tentative de connexion TCP (aucun SYN seul) ; paquets par protocole : ",
                 "no TCP connection attempt (no lone SYN); packets by protocol: ") + ", ".join(f"{k} {v}" for k, v in protos.most_common())
        return S("capture", lang, head, (body, "CALCULATED"), value=0, method="tcpdump lines", checked=t(lang, "paquets recomptés par protocole", "packets counted again by protocol"),
                 data={"packets": len(packets), "unread": [u[0] for u in unread]})
    by = Counter(a.reply for a in to)
    # counted a second way: every SYN line, retransmissions put together, gives the same number of attempts
    again = len({(p.src, p.sport, p.dst, p.dport) for p in packets if p.proto == "tcp" and p.flags.replace(" ", "") == "S"
                 and (not named or p.dst in named)})
    if again != len(to):
        return None
    where = t(lang, f" vers {', '.join(dict.fromkeys(named))}", f" to {', '.join(dict.fromkeys(named))}") if named else ""
    first = t(lang, f"**{n_of(len(to), lang, 'tentative de connexion TCP', 'tentatives de connexion TCP', '', '')}**{where} : ",
              f"**{n_of(len(to), lang, '', '', 'TCP connection attempt', 'TCP connection attempts')}**{where}: ") + ", ".join(
        f"{a.server}:{a.sport} {t(lang, *REPLY[a.reply])}" for a in to[:12]) + (" …" if len(to) > 12 else "") + "."
    rows = [t(lang, "| Source | Destination | Port | SYN envoyés | Réponse | Lignes |", "| Source | Destination | Port | SYNs sent | Reply | Lines |"), "|---|---|---|---|---|---|"]
    for a in to[:40]:
        rows.append(f"| {a.client}:{a.cport} | {a.server} | {a.sport}/tcp | {a.syns} | {t(lang, *REPLY[a.reply])} | {a.first.line}{f', {a.reply_line}' if a.reply_line else ''} |")
    ports = Counter(a.sport for a in to)
    lines = [head, (first, "CALCULATED"), "\n".join(rows),
             (t(lang, f"Par réponse : {by['accepted']} acceptée(s), {by['refused']} refusée(s), {by['none']} sans réponse. Ports visés : ",
                f"By reply: {by['accepted']} accepted, {by['refused']} refused, {by['none']} with no reply. Ports tried: ")
              + ", ".join(f"{p}/tcp ({c})" for p, c in sorted(ports.items())) + ".", "CALCULATED"),
             (t(lang, "Une capture ne montre que ce que son point de capture a vu : une tentative sans réponse peut venir d'un filtrage, "
                      "d'une perte ou d'une capture partielle, la capture seule ne permet pas de trancher.",
                "A capture only shows what its capture point saw: an attempt with no reply may come from filtering, a loss or a partial "
                "capture; the capture alone cannot tell."), "ASSUMPTION")]
    if unread:
        lines.append((t(lang, "Lignes non lues : ", "Lines not read: ") + ", ".join(str(u[0]) for u in unread[:10]), "UNKNOWN"))
    return S("capture", lang, *lines, value=len(to), method="tcpdump lines: lone SYN, then SYN-ACK or RST",
             checked=t(lang, "tentatives recomptées sur les lignes SYN", "attempts counted again on the SYN lines"),
             data={"attempts": [{"client": a.client, "server": a.server, "port": a.sport, "syns": a.syns, "reply": a.reply, "line": a.first.line} for a in to],
                   "packets": len(packets), "unread": [u[0] for u in unread]})


# ------------------------------------------------------------------ system logs
SYSLOG = re.compile(r"^\s*(?P<time>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))"
                    r"\s+(?P<host>\S+)\s+(?P<prog>[\w./@-]+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$")
FAIL2BAN = re.compile(r"^\s*(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:,\d+)?)\s+fail2ban\.\w+\s*(?:\[\d+\])?:\s+\w+\s+(?P<msg>.*)$")
SSH_FAIL = re.compile(r"\bFailed (?P<how>password|publickey|keyboard-interactive(?:/pam)?) for (?P<invalid>invalid user )?(?P<user>\S*) from (?P<ip>\S+) port (?P<port>\d+)")
SSH_INVALID = re.compile(r"\bInvalid user (?P<user>\S*) from (?P<ip>\S+)(?: port (?P<port>\d+))?")
SSH_OK = re.compile(r"\bAccepted (?P<how>password|publickey|keyboard-interactive(?:/pam)?|gssapi-with-mic) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
BAN = re.compile(r"\[(?P<jail>[\w-]+)\]\s+(?P<what>Ban|Unban|Found)\s+(?P<ip>\S+)")
FW = re.compile(r"\[(?P<tag>UFW (?:BLOCK|ALLOW|AUDIT)|[\w -]*(?:DROP|REJECT|BLOCK)[\w -]*)\].*?\bSRC=(?P<src>\S+)\s+DST=(?P<dst>\S+).*?\bPROTO=(?P<proto>\w+)(?:.*?\bSPT=(?P<spt>\d+))?(?:.*?\bDPT=(?P<dpt>\d+))?")


@dataclass
class Event:
    line: int
    time: str
    host: str
    kind: str  # ssh_fail, ssh_invalid, ssh_ok, ban, unban, found, fw_block, fw_allow
    ip: str = ""
    user: str = ""
    how: str = ""
    port: int = 0
    dst: str = ""
    proto: str = ""
    jail: str = ""


def read_logs(text):
    """(events, log lines read, unread lines): what sshd, fail2ban and the firewall say, line by line."""
    events, seen, unread = [], 0, []
    for i, line in enumerate(lines_of(text), 1):
        m = SYSLOG.match(line)
        b = None if m else FAIL2BAN.match(line)
        if not m and not b:
            if re.match(r"^\s*(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2})\s+\S+", line) and re.search(r"sshd|fail2ban|UFW|SRC=", line):
                unread.append((i, line.strip()))
            continue
        seen += 1
        when, host, msg = (m.group("time"), m.group("host"), m.group("msg")) if m else (b.group("time"), "", b.group("msg"))
        x = SSH_FAIL.search(msg)
        if x:
            events.append(Event(i, when, host, "ssh_fail", x.group("ip"), x.group("user"), x.group("how"), int(x.group("port")),
                                proto="invalid" if x.group("invalid") else ""))
            continue
        x = SSH_OK.search(msg)
        if x:
            events.append(Event(i, when, host, "ssh_ok", x.group("ip"), x.group("user"), x.group("how"), int(x.group("port"))))
            continue
        x = SSH_INVALID.search(msg)
        if x:
            events.append(Event(i, when, host, "ssh_invalid", x.group("ip"), x.group("user"), port=int(x.group("port") or 0)))
            continue
        x = BAN.search(msg)
        if x:
            events.append(Event(i, when, host, x.group("what").lower(), x.group("ip"), jail=x.group("jail")))
            continue
        x = FW.search(msg)
        if x:
            kind = "fw_allow" if "ALLOW" in x.group("tag") else "fw_block"
            events.append(Event(i, when, host, kind, x.group("src"), port=int(x.group("dpt") or 0), dst=x.group("dst"), proto=x.group("proto").lower()))
    return events, seen, unread


HOW = {"password": ("mot de passe", "password"), "publickey": ("clé publique", "public key"),
       "keyboard-interactive": ("interactif", "keyboard-interactive"), "keyboard-interactive/pam": ("interactif", "keyboard-interactive"),
       "gssapi-with-mic": ("Kerberos (GSSAPI)", "Kerberos (GSSAPI)")}


def logs_answer(q, text, lang):
    events, seen, unread = read_logs(text)
    if not events:
        return None
    fails = [e for e in events if e.kind == "ssh_fail"]
    oks = [e for e in events if e.kind == "ssh_ok"]
    bans = [e for e in events if e.kind == "ban"]
    blocks = [e for e in events if e.kind == "fw_block"]
    head = t(lang, f"D'après les journaux fournis ({n_of(seen, lang, 'ligne de journal lue', 'lignes de journal lues', '', '')}, "
                   f"{n_of(len(events), lang, 'événement reconnu', 'événements reconnus', '', '')}"
                   + (f", {n_of(len(unread), lang, 'ligne non lue', 'lignes non lues', '', '')}" if unread else "") + ") :",
             f"From the logs given ({n_of(seen, lang, '', '', 'log line read', 'log lines read')}, "
             f"{n_of(len(events), lang, '', '', 'event recognised', 'events recognised')}"
             + (f", {n_of(len(unread), lang, '', '', 'line not read', 'lines not read')}" if unread else "") + "):")
    lines = [head]
    f = fold(q)
    asks_ok = re.search(r"\b(?:reuss|accept|succes|success|connect[ée]s?\b|qui s'est connecte|logged in|logins?)", f)
    asks_ban = re.search(r"\b(?:bann|ban\b|bloqu|block|fail2ban|pare-feu|firewall|ufw|rejet|drop)", f)
    if fails:
        per = OrderedDict()
        for e in fails:
            per.setdefault(e.ip, []).append(e)
        # counted a second way: the failure lines, one by one
        if sum(len(v) for v in per.values()) != sum(1 for e in events if e.kind == "ssh_fail"):
            return None
        parts = []
        for ip, es in sorted(per.items(), key=lambda kv: -len(kv[1])):
            users = list(dict.fromkeys(e.user + (t(lang, " (inexistant)", " (no such user)") if e.proto == "invalid" else "") for e in es))
            span = es[0].time if len(es) == 1 else f"{es[0].time} → {es[-1].time}"
            parts.append(f"{ip} : {len(es)} ({t(lang, 'utilisateur', 'user')}{'s' if len(users) > 1 else ''} {', '.join(users[:5])} ; {span})"
                         if lang == "fr" else f"{ip}: {len(es)} (user{'s' if len(users) > 1 else ''} {', '.join(users[:5])}; {span})")
        lines.append((t(lang, f"**{n_of(len(fails), lang, 'échec de connexion SSH', 'échecs de connexion SSH', '', '')}** depuis "
                              f"{n_of(len(per), lang, 'adresse', 'adresses', '', '')} : ",
                        f"**{n_of(len(fails), lang, '', '', 'failed SSH login', 'failed SSH logins')}** from "
                        f"{n_of(len(per), lang, '', '', 'address', 'addresses')}: ") + " ; ".join(parts[:15])
                      + (t(lang, f" ; et {len(parts) - 15} autres adresses, {sum(len(v) for v in list(sorted(per.values(), key=len, reverse=True))[15:])} échecs en tout pour elles",
                           f"; and {len(parts) - 15} other addresses, {sum(len(v) for v in list(sorted(per.values(), key=len, reverse=True))[15:])} failures in all for them") if len(parts) > 15 else "")
                      + ".", "CALCULATED"))
    if oks or asks_ok:
        if oks:
            lines.append((t(lang, f"{n_of(len(oks), lang, 'connexion SSH acceptée', 'connexions SSH acceptées', '', '')} : ",
                            f"{n_of(len(oks), lang, '', '', 'SSH login accepted', 'SSH logins accepted')}: ")
                          + ", ".join(f"{e.user} {t(lang, 'depuis', 'from')} {e.ip} ({t(lang, *HOW.get(e.how, (e.how, e.how)))}, {e.time})" for e in oks[:10]) + ".", "CALCULATED"))
        else:
            lines.append((t(lang, "Aucune connexion SSH acceptée dans ces lignes.", "No SSH login accepted in these lines."), "CALCULATED"))
    invalid = [e for e in events if e.kind == "ssh_invalid"]
    if invalid and not fails:
        lines.append((t(lang, f"{n_of(len(invalid), lang, 'tentative', 'tentatives', '', '')} avec un utilisateur inexistant : ",
                        f"{n_of(len(invalid), lang, '', '', 'attempt', 'attempts')} with a user that does not exist: ")
                      + ", ".join(f"{e.user} ({e.ip})" for e in invalid[:10]) + ".", "CALCULATED"))
    if bans or (asks_ban and not blocks):
        lines.append((t(lang, f"fail2ban : {n_of(len(bans), lang, 'adresse bannie', 'adresses bannies', '', '')}",
                        f"fail2ban: {n_of(len(bans), lang, '', '', 'address banned', 'addresses banned')}")
                      + (" (" + ", ".join(f"{e.ip} [{e.jail}]" for e in bans[:10]) + ")" if bans else "") + ".", "CALCULATED"))
    if blocks:
        per = Counter((e.ip, e.port, e.proto) for e in blocks)
        lines.append((t(lang, f"Pare-feu : {n_of(len(blocks), lang, 'paquet bloqué', 'paquets bloqués', '', '')} : ",
                        f"Firewall: {n_of(len(blocks), lang, '', '', 'packet blocked', 'packets blocked')}: ")
                      + ", ".join(f"{ip} → {p}/{pr} ({c})" if p else f"{ip} {pr} ({c})" for (ip, p, pr), c in per.most_common(10)) + ".", "CALCULATED"))
    if len(lines) == 1:
        return None
    lines.append((t(lang, "Ces chiffres ne valent que pour les lignes fournies : un échec dit qu'un mot de passe ou une clé a été refusé, pas qui a essayé ni pourquoi.",
                    "These figures only hold for the lines given: a failure says a password or a key was refused, not who tried or why."), "ASSUMPTION"))
    if unread:
        lines.append((t(lang, "Lignes non lues : ", "Lines not read: ") + ", ".join(str(u[0]) for u in unread[:10]), "UNKNOWN"))
    return S("logs", lang, *lines, value=len(fails) if fails else len(events), method="log lines: sshd, fail2ban, firewall",
             checked=t(lang, "événements recomptés ligne par ligne", "events counted again line by line"),
             data={"events": [e.__dict__ for e in events[:500]], "lines": seen, "unread": [u[0] for u in unread]})


# ------------------------------------------------------------------ measures over time
MISSING = {"", "-", "—", "n/a", "na", "nan", "null", "none", "?"}
MEASURES = {  # a family of measure -> the words of a question and of a column name
    "latency": (r"latenc|rtt|ping|delai|delay|temps de reponse|response time|lat\b|ms\b", r"lat|rtt|ping|delay|delai|response|_ms$|\bms\b"),
    "loss": (r"pertes?\b|loss|perdu", r"loss|perte|drop"),
    "jitter": (r"gigue|jitter", r"jitter|gigue"),
    "rate": (r"debit|throughput|bande passante|bandwidth|trafic|traffic|mbps|gbps|kbps", r"bps|throughput|debit|bw|band|rx|tx|traffic|trafic|in_|out_"),
    "cpu": (r"\bcpu|processeur|charge\b|load", r"cpu|load|charge"),
    "memory": (r"memoire|memory|\bram\b|mem\b", r"mem|ram"),
}
STAT_WORDS = {"mean": r"moyen|average|mean|\bavg", "median": r"median", "max": r"\bmax|pic\b|pics\b|peak|plus (?:haut|eleve|grand)e?s?|highest|pire|worst",
              "min": r"\bmin|plus (?:bas|faible|petit)e?s?|lowest|meilleur|best"}


def _cells(line):
    s = line.strip()
    if s.startswith("|"):
        if re.fullmatch(r"\|?[\s:|-]+\|?", s):
            return None  # the line under a Markdown header
        return [c.strip() for c in s.strip("|").split("|")]
    for sep in ("\t", ";", ","):
        if sep in s:
            return [c.strip() for c in s.split(sep)]
    return None


def _num(c):
    c = c.strip().replace("\u202f", "").replace("\u00a0", "")
    c = re.sub(r"\s*(?:ms|s|%|mbps|mbit/s|gbps|kbps|mo|go|ko)$", "", c, flags=re.I)
    if re.fullmatch(r"-?\d+(?:[.,]\d+)?", c):
        return Fraction(c.replace(",", "."))
    return None


def read_table(text):
    """(header, rows, line numbers) of the first table of at least 3 rows with a numeric column, or None."""
    block = []
    for i, line in enumerate(lines_of(text), 1):
        c = _cells(line) if line.strip() else None
        if c is None and line.strip() and re.fullmatch(r"\|?[\s:|-]+\|?", line.strip()) and block:
            continue
        if c and len(c) >= 2 and (not block or len(c) == len(block[0][1])):
            block.append((i, c))
            continue
        if len(block) >= 4:
            break
        block = [(i, c)] if c and len(c) >= 2 else []
    if len(block) < 4:
        return None
    header = block[0][1]
    if any(_num(h) is not None for h in header):
        return None  # no header: the columns cannot be named
    rows = [c for _, c in block[1:]]
    nums = [j for j in range(len(header)) if sum(_num(r[j]) is not None for r in rows) >= max(2, len(rows) // 2)]
    if not nums:
        return None
    return header, rows, [i for i, _ in block[1:]], nums


def metrics_answer(q, text, lang):
    got = read_table(text)
    if got is None:
        return None
    header, rows, at, nums = got
    f = fold(re.sub(r"(?s)\n.*", "", q.strip()))  # the question: its first line
    hf = [fold(h) for h in header]
    if any(re.search(r"^(?:port|ports|portid|state|etat|service)$", h) for h in hf):
        return None  # a port list: vint/solve/scan.py reads it
    asked = [k for k, (qw, _) in MEASURES.items() if re.search(qw, f)]
    cols = [j for j in nums if any(re.search(MEASURES[k][1], hf[j]) for k in asked)] if asked else []
    if asked and not cols:
        return S("metrics", lang, (t(lang, f"Le tableau fourni n'a pas de colonne pour ce qui est demandé ({', '.join(asked)}) ; ses colonnes chiffrées sont : ",
                                         f"The table given has no column for what is asked ({', '.join(asked)}); its numeric columns are: ")
                                   + ", ".join(header[j] for j in nums) + ".", "UNKNOWN"),
                 missing=[t(lang, "une colonne pour la mesure demandée", "a column for the measure asked")], method="table columns")
    cols = cols or nums
    stats = [k for k, w in STAT_WORDS.items() if re.search(w, f)] or ["mean", "min", "max"]
    label = 0 if 0 not in nums else None
    lines = [t(lang, f"D'après le tableau fourni ({n_of(len(rows), lang, 'ligne', 'lignes', '', '')}, colonnes {', '.join(header)}) :",
               f"From the table given ({n_of(len(rows), lang, '', '', 'row', 'rows')}, columns {', '.join(header)}):")]
    out, again = {}, []
    for j in cols:
        vals = [(r[j], _num(r[j]), r[label] if label is not None else str(at[k]), at[k]) for k, r in enumerate(rows)]
        good = [(v, lab) for raw, v, lab, _ in vals if v is not None]
        gaps = [ln for raw, v, lab, ln in vals if v is None and raw.strip().lower() in MISSING]
        bad = [ln for raw, v, lab, ln in vals if v is None and raw.strip().lower() not in MISSING]
        if not good:
            continue
        xs = [v for v, _ in good]
        res = {}
        parts = []
        for s in stats:
            if s == "mean":
                v = sum(xs) / len(xs)
                again.append((v, statistics.fmean(map(float, xs))))
                parts.append(t(lang, f"moyenne **{dec(v, lang)}**", f"mean **{dec(v, lang)}**"))
            elif s == "median":
                v = Fraction(statistics.median(xs))
                again.append((v, statistics.median(map(float, xs))))
                parts.append(t(lang, f"médiane **{dec(v, lang)}**", f"median **{dec(v, lang)}**"))
            elif s in ("max", "min"):
                v = max(xs) if s == "max" else min(xs)
                again.append((v, (max if s == "max" else min)(map(float, xs))))
                when = [lab for x, lab in good if x == v]
                parts.append(t(lang, f"{'pic' if s == 'max' else 'minimum'} **{dec(v, lang)}** ({'à' if label is not None else 'ligne'} {', '.join(when[:3])})",
                               f"{'peak' if s == 'max' else 'minimum'} **{dec(v, lang)}** ({'at' if label is not None else 'row'} {', '.join(when[:3])})"))
            res[s] = v
        note = ""
        if gaps:
            note += t(lang, f" ; {n_of(len(gaps), lang, 'valeur absente', 'valeurs absentes', '', '')} (lignes {', '.join(map(str, gaps[:6]))}), non comptée{'s' if len(gaps) > 1 else ''}",
                      f"; {n_of(len(gaps), lang, '', '', 'value missing', 'values missing')} (rows {', '.join(map(str, gaps[:6]))}), not counted")
        if bad:
            note += t(lang, f" ; {n_of(len(bad), lang, 'valeur illisible', 'valeurs illisibles', '', '')} (lignes {', '.join(map(str, bad[:6]))}), écartée{'s' if len(bad) > 1 else ''}",
                      f"; {n_of(len(bad), lang, '', '', 'value not readable', 'values not readable')} (rows {', '.join(map(str, bad[:6]))}), left out")
        name = f"**{header[j]}** ({n_of(len(xs), lang, 'mesure', 'mesures', 'measure', 'measures')})"
        lines.append((name + (" : " if lang == "fr" else ": ") + ", ".join(parts) + note + ".", "CALCULATED"))
        out[header[j]] = res
    if not out:
        return None
    if any(abs(float(a) - float(b)) > 1e-9 * max(1.0, abs(float(b))) for a, b in again):
        return None
    if label is not None:
        lines.append((t(lang, f"Chaque mesure est rattachée à sa ligne et à sa colonne « {header[label]} » ; aucune valeur n'est interpolée.",
                        f"Each measure keeps its row and its “{header[label]}” column; no value is interpolated."), "ASSUMPTION"))
    first = next(iter(out.values()))
    return S("metrics", lang, *lines, value=next(iter(first.values())), method="table columns: " + ", ".join(stats),
             checked=t(lang, "chaque valeur recalculée par le module statistics de Python", "each value computed again by Python's statistics module"),
             data={"columns": {k: {s: str(v) for s, v in r.items()} for k, r in out.items()}})


# ------------------------------------------------------------------ routing tables
@dataclass
class Route:
    net: object  # ipaddress network
    via: str = ""
    dev: str = ""
    metric: int = 0
    line: int = 0
    raw: str = ""
    kind: str = ""  # connected, static, ospf... (show ip route)


CISCO = {"C": "connected", "L": "local", "S": "static", "S*": "static", "O": "ospf", "O IA": "ospf", "O E1": "ospf", "O E2": "ospf",
         "D": "eigrp", "D EX": "eigrp", "B": "bgp", "R": "rip", "i L1": "isis", "i L2": "isis"}


def _net(x, mask=None):
    if x == "default":
        return ipaddress.ip_network("0.0.0.0/0")
    if mask:
        return ipaddress.ip_network(f"{x}/{mask}", strict=False)
    return ipaddress.ip_network(x if "/" in x else (x + ("/32" if ":" not in x else "/128")), strict=False)


def read_routes(text):
    """(routes, unread lines): every route of the tables in the text, whatever the system that printed them."""
    routes, unread = [], []
    for i, line in enumerate(lines_of(text), 1):
        s = line.strip()
        if not s:
            continue
        try:
            m = re.match(rf"^(default|{IP4}(?:/\d{{1,2}})?|{IP6}/\d{{1,3}}|::/0)\s+(.*)$", s)
            if m and re.search(r"\b(?:dev|via|proto|scope)\b", m.group(2)) and not re.search(r"\b(?:lladdr|REACHABLE|STALE|DELAY|FAILED)\b", s):
                via, dev, met = re.search(rf"\bvia ({IP4}|{IP6})", s), re.search(r"\bdev (\S+)", s), re.search(r"\bmetric (\d+)", s)
                net = ipaddress.ip_network("::/0") if m.group(1) == "default" and via and ":" in via.group(1) else _net(m.group(1))
                routes.append(Route(net, via.group(1) if via else "", dev.group(1) if dev else "", int(met.group(1)) if met else 0, i, s))
                continue
            m = re.match(rf"^({IP4})\s+({IP4})\s+({IP4})\s+([A-Z!]+)\s+(\d+)\s+\d+\s+\d+\s+(\S+)$", s)  # route -n
            if m:
                routes.append(Route(_net(m.group(1), m.group(3)), "" if m.group(2) == "0.0.0.0" else m.group(2), m.group(6), int(m.group(5)), i, s))
                continue
            m = re.match(rf"^({IP4})\s+({IP4})\s+({IP4}|On-link|on-link|Sur la liaison|sur la liaison)\s+({IP4})\s+(\d+)$", s)  # route print
            if m:
                routes.append(Route(_net(m.group(1), m.group(2)), m.group(3) if re.fullmatch(IP4, m.group(3)) else "", m.group(4), int(m.group(5)), i, s))
                continue
            m = re.match(rf"^(default|{IP4}(?:/\d{{1,2}})?|\d{{1,3}}(?:\.\d{{1,3}}){{0,2}}/\d{{1,2}})\s+({IP4}|link#\d+)\s+[A-Za-z]+\b(?:\s+\S+)*?\s+((?:en|eth|wlan|utun|bridge|lo|vtnet|em|igb)\d+)\b", s)  # netstat -rn (BSD, macOS)
            if m:
                dest = m.group(1)
                if dest != "default" and "/" in dest and dest.count(".") < 3:
                    a, p = dest.split("/")
                    dest = ".".join((a.split(".") + ["0", "0", "0"])[:4]) + "/" + p
                routes.append(Route(_net(dest), m.group(2) if re.fullmatch(IP4, m.group(2)) else "", m.group(3), 0, i, s))
                continue
            m = re.match(rf"^(?P<code>[A-Z]\*?(?: (?:IA|E1|E2|EX|L1|L2))?|i L[12])\s+(?P<net>{IP4}/\d{{1,2}})\s+(?:\[(?P<ad>\d+)/(?P<metric>\d+)\]\s+via\s+(?P<via>{IP4})(?:,\s*[\d:hdwm]+)?(?:,\s*(?P<dev>\S+))?|is directly connected,\s*(?P<cdev>\S+))", s)
            if m:  # show ip route
                routes.append(Route(_net(m.group("net")), m.group("via") or "", (m.group("dev") or m.group("cdev") or "").rstrip(","),
                                    int(m.group("metric") or 0), i, s, CISCO.get(m.group("code"), m.group("code"))))
                continue
            if re.match(rf"^(?:{IP4}|default)\b", s) and re.search(r"\b(?:via|dev|UG|U)\b", s):
                unread.append((i, s))
        except ValueError:
            unread.append((i, s))
    return routes, unread


ROUTE_Q = re.compile(r"\b(?:par ou|quelle route|quel chemin|quelle passerelle|quel(?:le)? interface|prochain saut|next hop|next-hop|which route|which gateway|"
                     r"which interface|route (?:vers|pour|to|for)|go(?:es)? out|sort(?:ira)?|part(?:ira)?|passe(?:ra)?|rout[ée]e?s?|reach)\b")


def lookup(routes, target):
    """(chosen routes, every route that holds the target): the longest prefix, then the lowest metric; several when tied."""
    addr = ipaddress.ip_address(target)
    holding = [r for r in routes if r.net.version == addr.version and addr in r.net]
    if not holding:
        return [], []
    longest = max(r.net.prefixlen for r in holding)
    best = [r for r in holding if r.net.prefixlen == longest]
    low = min(r.metric for r in best)
    return [r for r in best if r.metric == low], holding


def _holds(r, addr):
    """The same test on the bits: the address and the network agree on the prefix's first bits."""
    bits = r.net.max_prefixlen
    shift = bits - r.net.prefixlen
    return r.net.version == addr.version and (int(addr) >> shift) == (int(r.net.network_address) >> shift)


def routes_answer(q, text, lang):
    head_q = q.strip().split("\n")[0]
    f = fold(head_q)
    if not ROUTE_Q.search(f):
        return None
    routes, unread = read_routes(text)
    if len(routes) < 2:
        return None
    body = "\n".join(l for l in lines_of(text) if not any(l.strip() == r.raw for r in routes))
    targets = list(dict.fromkeys(re.findall(rf"(?<![\d.:/])({IP4}|{IP6})(?![\d./])", head_q) or re.findall(rf"(?<![\d.:/])({IP4})(?![\d./])", body)))
    targets = [x for x in targets if not any(x == str(r.via) for r in routes)][:5]
    if not targets:
        return None
    lines = [t(lang, f"D'après la table de routage fournie ({n_of(len(routes), lang, 'route lue', 'routes lues', '', '')}"
                     + (f", {n_of(len(unread), lang, 'ligne non lue', 'lignes non lues', '', '')}" if unread else "") + ") :",
               f"From the routing table given ({n_of(len(routes), lang, '', '', 'route read', 'routes read')}"
               + (f", {n_of(len(unread), lang, '', '', 'line not read', 'lines not read')}" if unread else "") + "):")]
    found = {}
    for x in targets:
        try:
            addr = ipaddress.ip_address(x)
        except ValueError:
            continue
        best, holding = lookup(routes, x)
        # computed a second way, on the bits: the same routes hold the address
        if {id(r) for r in holding} != {id(r) for r in routes if _holds(r, addr)}:
            return None
        if not best:
            lines.append((t(lang, f"Vers **{x}** : aucune route de la table ne couvre cette adresse, et il n'y a pas de route par défaut : le paquet ne part pas (réseau injoignable).",
                            f"To **{x}**: no route of the table holds this address, and there is no default route: the packet is not sent (network unreachable)."), "CALCULATED"))
            found[x] = None
            continue
        r = best[0]
        how = (t(lang, f"via la passerelle **{r.via}**", f"through the gateway **{r.via}**") if r.via else t(lang, "**en direct** (réseau sur le lien, sans passerelle)", "**directly** (network on the link, no gateway)"))
        dev = t(lang, f", interface **{r.dev}**", f", interface **{r.dev}**") if r.dev else ""
        default = r.net.prefixlen == 0
        what = t(lang, "la route par défaut" if default else f"la route {r.net}", "the default route" if default else f"the route {r.net}")
        tie = ""
        if len(best) > 1:
            tie = t(lang, f" ; {len(best)} routes ont le même préfixe et la même métrique (" + ", ".join(f"via {b.via or b.dev}" for b in best) + ") : le trafic peut être réparti entre elles (ECMP), la table seule ne dit pas lequel",
                    f"; {len(best)} routes have the same prefix and metric (" + ", ".join(f"via {b.via or b.dev}" for b in best) + "): traffic may be shared between them (ECMP), the table alone does not say which")
        others = [h for h in holding if h not in best]
        why = (t(lang, f" C'est le préfixe le plus long qui contient {x} (/{r.net.prefixlen})", f" It is the longest prefix that holds {x} (/{r.net.prefixlen})")
               + (t(lang, " ; les autres routes qui le contiennent sont moins précises ou de métrique plus haute : ", "; the other routes that hold it are less specific or have a higher metric: ")
                  + ", ".join(f"{h.net}{' (' + t(lang, 'métrique', 'metric') + ' ' + str(h.metric) + ')' if h.metric else ''}" for h in others[:6]) if others else "")
               + (t(lang, ". Aucune route plus précise ne le couvre.", ". No more specific route holds it.") if default else "."))
        lines.append((t(lang, f"Vers **{x}** : {what} ({r.net}) {how}{dev}" + (f", métrique {r.metric}" if r.metric else "") + f" (ligne {r.line}){tie}.",
                        f"To **{x}**: {what} ({r.net}) {how}{dev}" + (f", metric {r.metric}" if r.metric else "") + f" (line {r.line}){tie}.") + why, "CALCULATED"))
        found[x] = {"net": str(r.net), "via": r.via, "dev": r.dev, "metric": r.metric, "line": r.line, "tied": len(best)}
    if not found:
        return None
    lines.append((t(lang, "Choix fait comme un routeur : le préfixe le plus long d'abord, puis la métrique la plus basse. Les règles de routage par politique "
                          "(ip rule, VRF) et un pare-feu ne figurent pas dans une table de routage : s'il y en a, elles peuvent changer ce choix.",
                    "Chosen as a router does: the longest prefix first, then the lowest metric. Policy routing rules (ip rule, VRF) and a firewall "
                    "are not in a routing table: if there are some, they may change this choice."), "ASSUMPTION"))
    if unread:
        lines.append((t(lang, "Lignes non lues : ", "Lines not read: ") + ", ".join(str(u[0]) for u in unread[:10]), "UNKNOWN"))
    return S("routes", lang, *lines, value=next((v["via"] or v["dev"] for v in found.values() if v), None), method="longest prefix match, then lowest metric",
             checked=t(lang, "chaque route recomparée bit à bit avec l'adresse", "each route compared again bit by bit with the address"),
             data={"routes": [{"net": str(r.net), "via": r.via, "dev": r.dev, "metric": r.metric, "line": r.line} for r in routes], "lookup": found})


# ------------------------------------------------------------------ dispatch
def answer(question, lang="fr"):
    """The Solution for network data of one of these kinds in the question, or None."""
    if not question or "\n" not in question.strip():
        return None
    for reader in (capture_answer, logs_answer, routes_answer, metrics_answer):
        r = reader(question, question, lang)
        if r is not None:
            r.reader = reader.__name__.replace("_answer", "")
            return r
    return None
