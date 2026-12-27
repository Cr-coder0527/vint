"""Firewall rules from a request, compiled for one tool, then read back and simulated.

    policy(question, subject)  what is asked: which ports are allowed, for whom, and whether the rest is refused
    compile(policy, tool)      the commands (ufw, firewalld, nftables, iptables, Windows)
    simulate(tool, text)       reads those commands back into rules, with none of compile's data, and decides on a
                               packet: (port, proto, source) -> True when it gets in
    proved(policy, tool, text) every port of the request, a trusted source, a stranger and ports nobody named, tried
                               on the simulation: the list of what differs from the request (empty: shown to the user)

Nothing is run: the commands are text for the user to read and apply. A rule set that would cut the user's own SSH
session is said before anything else."""
import ipaddress
import re
from dataclasses import dataclass, field

from vint.family import fold
from vint.host import subject as sub

TOOLS = [("ufw", r"\bufw\b"), ("firewalld", r"\bfirewalld\b|\bfirewall-cmd\b"), ("nftables", r"\bnft(?:ables)?\b"), ("iptables", r"\bip6?tables\b"),
         ("windows", r"\bwindows\b|\bpare-?feu windows\b|\bdefender\b|\bnetsh\b|\bpowershell\b")]
SHOWN = {"ufw": "ufw", "firewalld": "firewalld", "nftables": "nftables", "iptables": "iptables", "windows": "PowerShell"}
ALL_BUT = (r"\b(?:tout|tous)\b[^.?!]{0,40}\b(?:sauf|a part|excepte|hormis)\b|\b(?:n'autorise[rz]?|autorise[rz]?|laisse[rz]?|ouvrir|garder|accepte[rz]?|permettre) (?:que|uniquement|seulement|juste)\b|\bne (?:laisse[rz]?|garde[rz]?|autorise[rz]?|accepte[rz]?|laisser passer) (?:passer |ouverts? )?que\b"
           r"|\b(?:block|deny|drop|close|refuse) (?:everything|all|anything)\b[^.?!]{0,40}\b(?:except|but|other than|apart from)\b|\bonly (?:allow|open|accept|permit|let)\b|\ballow only\b|\bnothing but\b|\beverything (?:except|but)\b")
OPEN = r"\b(?:ouvr\w+|autoris\w+|laiss\w+|accept\w+|permettre|allow\w*|open(?:ing)?|permit\w*|let)\b"
SHUT = r"\b(?:ferm\w+|bloqu\w+|interdi\w+|refus\w+|coupe[rz]?(?= (?:le |l\'|les |tout|acces))|clos(?:e|ing)|block\w*|deny\w*|drop\w*|shut\w*)\b"
ONLY_FROM = (r"\b(?:seulement|uniquement|que|juste|only|just|exclusively)\s+(?:(?:pour|depuis|a|aux|par|for|from|to|by|accessible)\s+){1,2}|\b(?:limit\w+|restrein\w+|restrict\w*|reserv\w+)\b[^.?!]{0,40}?\b(?:a|aux|au|to|for|pour|from|depuis)\s+"
             r"|\b(?:depuis|from)\s+")
LIMIT = r"\b(?:limit\w+|restrein\w+|restrict\w*|reserv\w+)\b"
REST = r"\b(?:tout|tous|toute|le reste|everything|anything|all|the rest)\b"
STANDS = r"\b(?:est|sont|etait|semble|parait|reste|is|are|was|seems|stays)(?:[- ](?:il|elle|ils|elles|it|they|deja|bien|toujours|encore|already|still|not|pas))* (?:ouvert\w*|ferme\w*|bloque\w*|autorise\w*|interdit\w*|refuse\w*|open|closed|blocked|allowed|denied|refused)\b"
BROKEN = r"\b(?:lent\w*|slow\w*|coupures?|se coupe|drops? out|ne marche (?:pas|plus)|ne fonctionne (?:pas|plus)|doesn'?t work|does not work|panne|rame)\b|\bs'ouvr\w+|\bslow to open\b"
ADDRESS = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)(?![\d.])")
MY_LAN = r"\b(?:reseau (?:local|interne|prive|de la maison|du bureau)|lan|local network|home network|private network|office network)\b"
EXAMPLE_LAN = "192.168.1.0/24"
STRANGER = "203.0.113.77"  # documentation range: never a real client
UNNAMED = (21, 23, 25, 111, 445, 3306, 5432, 6379, 8080, 9200, 33333)  # tried when the rest is to be refused
HOWTO = r"\b(?:comment|commandes?|regles?|how (?:do|to|can)|commands?|rules?|donne|give me|montre|show me|ecris|write|configure\w*|config\w*|je (?:veux|voudrais|souhaite|dois)|i (?:want|need|would like)|peux-tu|tu peux|can you|aide|help)\b"


@dataclass
class Rule:
    allow: bool
    port: int
    proto: str = "tcp"
    source: str = ""  # an address or a network; "" for anyone
    name: str = ""


@dataclass
class Policy:
    rules: list = field(default_factory=list)
    refuse_rest: bool = False
    assumed_lan: bool = False
    tool: str = "ufw"
    said_tool: bool = False
    lockout: bool = False  # the rest is refused and SSH is not in the list


def tool(f, system=""):
    t = next((k for k, p in TOOLS if re.search(p, f)), "")
    return (t, True) if t else ({"windows": "windows", "rhel": "firewalld"}.get(system, "ufw"), False)


def policy(question, subject, lang="en"):
    """The Policy a message asks for, or None when it is not about letting ports in."""
    f = fold(question)
    named = next((k for k, p in TOOLS if re.search(p, f)), "") or re.search(r"\bpare-?feu\b|\bfirewall\b", f)
    all_but = re.search(ALL_BUT, f)
    asked = re.sub(STANDS, " ", f)  # "le port 22 est-il bloqué ?" asks for a state, not for a rule
    opens, shuts = re.search(OPEN, asked), re.search(SHUT, asked)
    if not named and re.search(BROKEN, f):
        return None  # "les pages sont lentes à s'ouvrir": a fault to find
    limits = re.search(LIMIT, f)
    if not (all_but or opens or shuts or limits) or not (named or re.search(HOWTO, f)):
        return None
    wanted_ports = [s for s in subject.services if s.port]
    if named or all_but:
        wanted_ports += _bare(f, {s.port for s in wanted_ports})
    if not wanted_ports:
        return None
    if re.search(r"\bpourquoi\b|\bwhy\b|\bfaut-il\b|\bdois-je\b|\bshould i\b|\best-ce que je dois\b|\best-ce qu.il faut\b|\bdifference\b|\best-ce (?:que c'est )?(?:grave|dangereux|risque)\b", f):
        return None  # asks for a reason or an opinion, not for rules
    if re.search(r"\bbox\b|\bredirection de ports?\b|\bport forward\w*|\bnat\b", f) and not named:
        return None  # a home router: no command of ours
    t, said = tool(f, subject.system)
    p = Policy(tool=t, said_tool=said)
    sources, m = [], re.search(ONLY_FROM, f)
    for a in ADDRESS.findall(f):
        try:
            net = ipaddress.ip_network(a, strict=False)
        except ValueError:
            return None  # an address that is none: the usual pipeline says so
        sources.append(str(net) if "/" in a else a)
    if not sources and (m and re.search(MY_LAN, f[m.start():]) or re.search(r"\b(?:au|du|to the|to my) " + MY_LAN[2:], f)):
        sources, p.assumed_lan = [EXAMPLE_LAN], True
    if len(sources) > 4 or limits and not sources and not all_but:
        return None  # limited to whom? not said
    # "only allow RDP from 10.0.0.0/8" limits that port; "block everything except..." refuses the rest
    p.refuse_rest = bool(all_but) and not (sources and not re.search(REST, f))
    named_services = wanted_ports
    if all_but:
        allow = True
    elif opens and shuts:  # "ferme le 3306 mais laisse le 22 ouvert": each port with the verb before it
        for s in named_services:
            before = [(x.start(), True) for x in re.finditer(OPEN, f) if x.start() < s.pos] + [(x.start(), False) for x in re.finditer(SHUT, f) if x.start() < s.pos]
            if not before:
                return None
            p.rules.append(Rule(max(before)[1], s.port, s.proto, "", s.name(lang)))
        return p
    else:
        allow = bool(opens) or bool(sources) or bool(limits)  # "bloque le 3306 sauf depuis 10.0.0.5" lets that address in
    for s in named_services:
        for src in sources or [""]:
            p.rules.append(Rule(allow, s.port, s.proto, src, s.name(lang)))
        if sources and not p.refuse_rest:
            p.rules.append(Rule(False, s.port, s.proto, "", s.name(lang)))  # the others are refused on this port
    p.lockout = p.refuse_rest and not any(r.allow and r.port == 22 or r.name in ("SSH", "OpenSSH") and r.allow for r in p.rules) and p.tool != "windows"
    return p


def _bare(f, known):
    """Numbers given as ports without the word, once the message is about a firewall: "except 80 and 443"."""
    rest = ADDRESS.sub(" ", f)
    out = []
    for m in re.finditer(r"(?<![\w./:-])(\d{2,5})(?:/(tcp|udp))?(?![\w.:/-])(?!\s*(?:%|minutes?|secondes?|seconds?|heures?|hours?|jours?|days?|machines?|serveurs?|servers?))", rest):
        n = int(m.group(1))
        if 0 < n < 65536 and n not in known and n not in [s.port for s in out]:
            e = sub.by_port(n, m.group(2) or "tcp")
            out.append(sub.Service(e["ID"] if e else f"port-{n}", n, m.group(2) or "tcp", e, True, m.start()))
    return out


# ------------------------------------------------------------------ the commands
def compile(p):  # noqa: A001 (what it does)
    return "\n".join(COMPILERS[p.tool](p))


def _ufw(p):
    out = ["sudo ufw default deny incoming", "sudo ufw default allow outgoing"] if p.refuse_rest else []
    limited = {(r.port, r.proto) for r in p.rules if r.allow and r.source}
    for r in p.rules:
        if not r.allow and (r.port, r.proto) in limited:
            # never "deny" here: ufw would put it in the place of an older "allow", ahead of the line that lets the
            # source in, and cut it off. Without its "allow", the port is refused by default.
            out.append(f"sudo ufw delete allow {r.port}/{r.proto}")
        elif r.source:
            out.append(f"sudo ufw {'allow' if r.allow else 'deny'} from {r.source} to any port {r.port} proto {r.proto}")
        else:
            out.append(f"sudo ufw {'allow' if r.allow else 'deny'} {r.port}/{r.proto}")
    return out + (["sudo ufw enable"] if p.refuse_rest else []) + ["sudo ufw status verbose"]


# firewalld opens a service by its name as well as by its port, and a fresh zone holds "ssh" (names: config/services)
FIREWALLD = {22: "ssh", 80: "http", 443: "https", 9090: "cockpit", 21: "ftp", 23: "telnet", 25: "smtp", 3000: "grafana", 3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc-server", 6379: "redis", 9200: "elasticsearch", 27017: "mongodb"}
FRESH = {"ssh": 22, "cockpit": 9090}


def _firewalld(p):
    out = ["sudo firewall-cmd --permanent --set-target=DROP"] if p.refuse_rest else []
    # what a zone allows by default and the request does not
    if p.refuse_rest:
        out += [f"sudo firewall-cmd --permanent --remove-service={s}" for s, port in FRESH.items() if not any(r.allow and not r.source and r.port == port for r in p.rules)]
    for r in p.rules:
        if r.source and r.allow:
            out.append(f"sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv{ipaddress.ip_network(r.source, strict=False).version}\" source address=\"{r.source}\" port port=\"{r.port}\" protocol=\"{r.proto}\" accept'")
        elif r.allow:
            out.append(f"sudo firewall-cmd --permanent --add-port={r.port}/{r.proto}")
        else:
            out.append(f"sudo firewall-cmd --permanent --remove-port={r.port}/{r.proto}")
            if r.port in FIREWALLD and r.proto == "tcp" and not p.refuse_rest:
                out.append(f"sudo firewall-cmd --permanent --remove-service={FIREWALLD[r.port]}")
    return out + ["sudo firewall-cmd --reload", "sudo firewall-cmd --list-all"]


def _nftables(p):
    if not p.refuse_rest and all(r.allow for r in p.rules):  # to let a port in, the chain that refuses it has to say so
        return [f"sudo nft insert rule inet filter input {_nft(r)}" for r in p.rules] + ["sudo nft list ruleset"]
    out = ["sudo nft add table inet vint", "sudo nft add chain inet vint input '{ type filter hook input priority 0; policy accept; }'",
           "sudo nft add rule inet vint input iif lo accept", "sudo nft add rule inet vint input ct state established,related accept"]
    if p.refuse_rest:
        out.append("sudo nft add rule inet vint input meta l4proto '{ icmp, ipv6-icmp }' accept")
    out += [f"sudo nft add rule inet vint input {_nft(r)}" for r in p.rules]
    if p.refuse_rest:  # last: until this line, nothing is cut
        out.append("sudo nft add chain inet vint input '{ policy drop; }'")
    return out + ["sudo nft list table inet vint"]


def _nft(r):
    src = f"ip{'6' if ':' in r.source else ''} saddr {r.source} " if r.source else ""
    return f"{src}{r.proto} dport {r.port} {'accept' if r.allow else 'drop'}"


def _iptables(p):
    lines = [f"-p {r.proto}{f' -s {r.source}' if r.source else ''} --dport {r.port} -j {'ACCEPT' if r.allow else 'DROP'}" for r in p.rules]
    if p.refuse_rest:
        out = ["sudo iptables -A INPUT -i lo -j ACCEPT", "sudo iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"]
        out += [f"sudo iptables -A INPUT {x}" for x in lines] + ["sudo iptables -P INPUT DROP"]
    else:  # in front of the rules already there, the last one put in first: read from the top, they are in the right order
        out = [f"sudo iptables -I INPUT {x}" for x in reversed(lines)]
    return out + ["sudo iptables -L INPUT -n -v --line-numbers"]


def _windows(p):
    # Windows refuses what no rule allows, and a blocking rule wins over every other one: "only from X" is an allowing
    # rule for X, never a blocking rule for the rest
    out = ["Set-NetFirewallProfile -All -DefaultInboundAction Block"] if p.refuse_rest else []
    limited = {(r.port, r.proto) for r in p.rules if r.allow and r.source}
    for r in p.rules:
        if not r.allow and (r.port, r.proto) in limited:
            continue
        out.append(f"New-NetFirewallRule -DisplayName \"Vint {'allow' if r.allow else 'block'} {r.port}\" -Direction Inbound -Protocol {r.proto.upper()} -LocalPort {r.port}" + (f" -RemoteAddress {r.source}" if r.source else "") + f" -Action {'Allow' if r.allow else 'Block'}")
    return out + [f"Get-NetFirewallPortFilter | Where-Object LocalPort -in {','.join(str(x) for x in sorted({r.port for r in p.rules}))} | Get-NetFirewallRule | Select-Object DisplayName, Enabled, Direction, Action"]


COMPILERS = {"ufw": _ufw, "firewalld": _firewalld, "nftables": _nftables, "iptables": _iptables, "windows": _windows}


# ------------------------------------------------------------------ the simulation
def _in(source, net):
    return not net or ipaddress.ip_address(source) in ipaddress.ip_network(net, strict=False)


def simulate(tool, text):
    """The commands read back: a function (port, proto, source) -> True (gets in), False (refused), None (no rule
    says: what the machine did before)."""
    rules, default = [], None
    windows = tool == "windows"
    fresh = {p: True for p in FRESH.values()} if tool == "firewalld" else {}  # what a new zone already lets in
    for line in text.splitlines():
        if tool == "ufw":
            if m := re.search(r"ufw default (deny|allow) incoming", line):
                default = m.group(1) == "allow"
            elif m := re.search(r"ufw (allow|deny) from (\S+) to any port (\d+) proto (\w+)", line):
                rules.append((m[1] == "allow", int(m[3]), m[4], m[2]))
            elif m := re.search(r"ufw delete allow (\d+)/(\w+)", line):  # nothing allows it any more: refused by default
                rules.append((False, int(m[1]), m[2], ""))
            elif m := re.search(r"ufw (allow|deny) (\d+)/(\w+)", line):
                rules.append((m[1] == "allow", int(m[2]), m[3], ""))
        elif tool == "firewalld":
            if "--set-target=DROP" in line:
                default = False
            elif m := re.search(r"--remove-service=(\S+)", line):
                fresh.pop(next((k for k, v in FIREWALLD.items() if v == m[1]), None), None)
            elif m := re.search(r"--add-port=(\d+)/(\w+)", line):
                rules.append((True, int(m[1]), m[2], ""))
            elif m := re.search(r"--remove-port=(\d+)/(\w+)", line):  # a zone refuses what it does not list
                rules.append((False, int(m[1]), m[2], ""))
            elif m := re.search(r'source address="(\S+)" port port="(\d+)" protocol="(\w+)" accept', line):
                rules.append((True, int(m[2]), m[3], m[1]))
        elif tool == "nftables":
            if m := re.search(r"policy (drop|accept);", line):
                default = False if m[1] == "drop" else default
            elif m := re.search(r"input (?:ip6? saddr (\S+) )?(tcp|udp) dport (\d+) (accept|drop)", line):
                rules.append((m[4] == "accept", int(m[3]), m[2], m[1] or ""))
        elif tool == "iptables":
            if m := re.search(r"-P INPUT (DROP|ACCEPT)", line):
                default = m[1] == "ACCEPT"
            elif m := re.search(r"-([AI]) INPUT -p (\w+)(?: -s (\S+))? --dport (\d+) -j (ACCEPT|DROP)", line):
                rules.insert(0 if m[1] == "I" else len(rules), (m[5] == "ACCEPT", int(m[4]), m[2], m[3] or ""))
        elif windows:
            if "-DefaultInboundAction Block" in line:
                default = False
            elif m := re.search(r"-Protocol (\w+) -LocalPort (\d+)(?: -RemoteAddress (\S+))? -Action (Allow|Block)", line):
                rules.append((m[4] == "Allow", int(m[2]), m[1].lower(), m[3] or ""))

    def decide(port, proto, source):
        if proto == "tcp" and fresh.get(port):
            return True
        hits = [r[0] for r in rules if r[1] == port and r[2] == proto and _in(source, r[3])]
        if hits:
            return all(hits) if windows else hits[0] if tool != "firewalld" else any(hits)
        if windows and any(r[1] == port and r[2] == proto and r[0] for r in rules):
            return False  # no rule allows this source: refused by default
        return default
    return decide


def wanted(p, port, proto, source):
    """What the request says of a packet, read from the policy itself."""
    same = [r for r in p.rules if r.port == port and r.proto == proto]
    if any(r.allow and _in(source, r.source) for r in same):
        return True
    if same:
        return False
    return False if p.refuse_rest else None


def proved(p, text):
    """What the simulation does differently from the request: [] when the commands do what is asked."""
    decide, wrong = simulate(p.tool, text), []
    sources = {STRANGER} | {str(next(ipaddress.ip_network(r.source, strict=False).hosts(), ipaddress.ip_network(r.source, strict=False).network_address)) for r in p.rules if r.source}
    tried = {(r.port, r.proto) for r in p.rules} | ({(x, "tcp") for x in UNNAMED} if p.refuse_rest else set())
    for port, proto in sorted(tried):
        for src in sorted(sources):
            if decide(port, proto, src) != wanted(p, port, proto, src):
                wrong.append((port, proto, src))
    return wrong, len(tried) * len(sources)
