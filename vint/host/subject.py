"""What a message is about, for the readers of vint/host: which service or port, reachable from where, on which
system. Read from the user's own words, then from their earlier messages when the question names nothing
("c'est risqué ?" after "j'ai un serveur avec grafana").

Services come from tcpcat's dictionary (vint/data/dictionary.json): their names, their aliases and their ports.
Nothing here is guessed by a model."""
import re
from dataclasses import dataclass, field

from vint.family import fold

LOOK_BACK = 6  # earlier messages of the user read for the subject of a short question

PLACES = [  # the first that matches wins: a tunnel or a loopback is said of a service that is not open to all
    ("vpn", r"\b(?:derriere|via|par|a travers|dans|sur|through|behind|over|inside) (?:un |une |le |mon |notre |a |an |the |my |our )?(?:vpn|wireguard|openvpn|tailscale|zerotier|tunnel)\b|\btunnel ssh\b|\bssh tunnel\b"),
    ("local", r"\b127\.0\.0\.1\b|\blocalhost\b|\bloopback\b|\ben local (?:seulement|uniquement)\b|\bseulement en local\b|\blocal only\b|\bsur ma (?:propre )?machine uniquement\b"),
    ("internet", r"\binternet\b|\bdepuis l'exterieur\b|\bde l'exterieur\b|\bsur le net\b|\ben ligne\b|\ba tout le monde\b|\btout le monde\b|\bau public\b|\bpublique?ment\b|\bip publique\b|\bvps\b|\bserveur dedie\b"
                 r"|\bcloud\b|\bfrom (?:the )?outside\b|\bto the world\b|\bworld\b|\bpublicly\b|\bpublic ip\b|\banyone\b|\beveryone\b|\b0\.0\.0\.0\b|\bdehors\b"),
    ("lan", r"\blan\b|\breseau (?:local|interne|prive|de la maison|de l'entreprise|d'entreprise|du bureau)\b|\ben interne\b|\bchez moi\b|\ba la maison\b|\bau bureau\b|\bma maison\b|\blocal network\b|\bhome network\b|\bprivate network\b"
            r"|\binternal(?:ly)?\b|\boffice network\b|\bat home\b|\bat the office\b|\bmon wifi\b|\bmy wi-?fi\b|\ben local\b"),
]
SYSTEMS = [("windows", r"\bwindows\b|\bpowershell\b|\bwin ?1[01]\b|\bcmd\b"), ("macos", r"\bmac\s?os\b|\bmacbook\b|\bimac\b|\bmon mac\b|\bmy mac\b|\bsur mac\b|\bon (?:a )?mac\b|\bosx\b"),
           ("rhel", r"\bcentos\b|\brhel\b|\bred ?hat\b|\bfedora\b|\balma(?:linux)?\b|\brocky\b"), ("ubuntu", r"\bubuntu\b"), ("debian", r"\bdebian\b|\braspbian\b|\braspberry\b|\bproxmox\b|\bmint\b"),
           ("linux", r"\blinux\b|\barch\b|\balpine\b|\bopensuse\b")]
GUARDS = {  # what the user says already protects the service
    "password": r"\bmots? de passe\b|\bmdp\b|\bpasswords?\b|\bauthentifi\w+|\bauthenticat\w+|\bidentifiants?\b",
    "key": r"\bcles? ssh\b|\bcle (?:publique|privee)\b|\bpar cle\b|\bavec (?:une |des )?cles?\b|\bssh keys?\b|\bkey[- ]based\b|\bkeys? only\b",
    "tls": r"\btls\b|\bssl\b|\bhttps\b|\bcertificats?\b|\bcertificates?\b|\bchiffre(?:e|es|s)?\b|\bencrypted\b",
    "source": r"\b(?:limite|limitee|restreint|restreinte|filtre|filtree|reserve|reservee|autorise|autorisee|accessible) (?:seulement |uniquement )?(?:a|aux|par|depuis|pour) (?:mon |mes |une |des |certaines |quelques |l'|la |les )?(?:ip|adresses?)\b"
              r"|\bwhitelist\w*|\bliste blanche\b|\ballow ?list\w*|\b(?:restricted|limited|filtered) (?:to|by) (?:my |a few |some |known |trusted )?(?:ips?|address\w*)\b",
}
# words of the dictionary's names that name something else in a sentence
NOT_NAMES = {"web", "server", "serveur", "api", "game", "source", "mail", "http server", "secure", "files", "remote", "consul", "vault", "nomad", "rust", "spegel", "agent", "proxy", "socks", "monitoring", "service", "database", "base de donnees",
             "windows", "tunnel", "vpn", "ai", "ia", "node", "queue", "cluster", "printer", "imprimante", "camera", "routeur", "router", "smart home", "caddy", "courier"}
KNOWN_AS = {"docker": "docker-api", "postgres": "postgresql", "mongo": "mongodb", "mosquitto": "mqtt", "samba": "smb", "bureau a distance": "rdp", "remote desktop": "rdp", "sql server": "mssql", "k8s": "kube-apiserver", "kubernetes": "kube-apiserver",
            "elastic": "elasticsearch", "apache2": "apache", "httpd": "apache", "sshd": "ssh", "wireguard": "wireguard", "openvpn": "openvpn", "maria db": "mariadb", "open webui": "open-webui", "home page": "http"}
PORT = re.compile(r"\b(?:ports?|port n[o°]?)\s*(?:tcp|udp)?\s*(?:n[o°]\s*)?(\d{1,5})\b|(?<![\d.:/])(\d{1,5})\s*/\s*(tcp|udp)\b|(?:(?<=[a-z\]])|(?<=\.\d)|(?<=\.\d\d)|(?<=\.\d\d\d)):(\d{2,5})\b"
                  r"|\b(?:le|du|au|mon|son|the|my)\s+(\d{2,5})\b(?!\s*(?:%|euros?|h\b|heures?|hours?|jours?|days?|ans?|years?|go\b|gb\b|mo\b|mb\b|ko\b|kb\b|ghz|mhz|g\b|metres?|m\b|personnes|people|machines|clients|postes|janvier|fevrier|mars|avril|mai|juin|juillet|aout|septembre|octobre|novembre|decembre)\b)")


@dataclass
class Service:
    id: str
    port: int = None  # the port the user gives it, else its usual one
    proto: str = "tcp"
    entry: dict = None  # its card in the dictionary; None for a port nothing known uses
    said_port: bool = False
    pos: int = 0

    def name(self, lang="fr"):
        if self.entry is None:
            return f"port {self.port}"
        return (self.entry["NameFR"] if lang == "fr" else self.entry["Name"]) or self.entry["Name"]

    @property
    def usual(self):
        return _usual(self.entry)[0] if self.entry else None


@dataclass
class Subject:
    services: list = field(default_factory=list)
    place: str = ""  # internet, lan, vpn, local, or "" when nothing says it
    guards: set = field(default_factory=set)
    system: str = ""
    earlier: bool = False  # the services come from an earlier message

    @property
    def one(self):
        return self.services[0] if self.services else None


_CACHE = {}


def dictionary():
    if "d" not in _CACHE:
        from vint.tools import Tools
        _CACHE["d"] = {e["ID"]: e for e in Tools("en", fmt=2).dict}
    return _CACHE["d"]


def _names():
    """[(name, id)], the longest first: "docker api" before "docker"."""
    if "n" not in _CACHE:
        out = dict(KNOWN_AS)
        for e in dictionary().values():
            for n in [e["Name"], e["NameFR"], e["ID"]] + (e["Aliases"] or []):
                for part in re.split(r"\s*[/(),]\s*", n or ""):
                    f = fold(part).strip()
                    if len(f) >= 3 and not f.isdigit() and f not in NOT_NAMES:
                        out.setdefault(f, e["ID"])
        _CACHE["n"] = sorted(out.items(), key=lambda x: -len(x[0]))
    return _CACHE["n"]


def _usual(e):
    """(port, protocol) an entry answers on; a product with none of its own (nginx) has its protocol's (HTTP)."""
    for x in (e, dictionary().get(e.get("Protocol") or "")):
        if x and (x["Ports"] or x["UDP"]):
            return (x["Ports"] or x["UDP"])[0], "tcp" if x["Ports"] else "udp"
    return None, "tcp"


def by_port(port, proto="tcp"):
    for e in dictionary().values():
        if port in ((e["UDP"] if proto == "udp" else e["Ports"]) or []):
            return e
    if proto == "tcp":
        return next((e for e in dictionary().values() if port in (e["UDP"] or [])), None)
    return None


def ports(f):
    """[(port, proto or "", position)] a message calls ports, in order."""
    out = []
    for m in PORT.finditer(f):
        p = next((int(g) for g in (m.group(1), m.group(2), m.group(4), m.group(5)) if g), 0)
        if 0 < p < 65536 and p not in [x[0] for x in out]:
            out.append((p, m.group(3) or "", m.start()))
    for m in re.finditer(r"\bports?\s+(\d{1,5}(?:\s*(?:,|et|and|&|ou|or)\s*\d{1,5})+)", f):  # "les ports 80, 443 et 22"
        for n in re.finditer(r"\d{1,5}", m.group(1)):
            p = int(n.group())
            if 0 < p < 65536 and p not in [x[0] for x in out]:
                out.append((p, "", m.start(1) + n.start()))
    return sorted(out, key=lambda x: x[2])


def services(text):
    """The services and ports a message names, in its order. A name and a port side by side are one service
    ("grafana sur le port 3000"); a tunnel or a VPN named as the way in is none."""
    f = fold(text)
    found, taken = [], []
    for name, sid in _names():
        for m in re.finditer(rf"(?<![\w-]){re.escape(name)}(?![\w-])", f):
            if any(a < m.end() and m.start() < b for a, b in taken):
                continue
            taken.append((m.start(), m.end()))
            if re.search(r"(?:tunnel|cles?|via|over|through|par|en) $", f[:m.start()]) and sid in ("ssh", "openvpn", "wireguard") or re.match(r" (?:tunnel|keys?)\b", f[m.end():]):
                continue  # "à travers un tunnel SSH": a way to reach a service
            e = dictionary().get(sid)
            if e and sid not in [s.id for s in found]:
                port, proto = _usual(e)
                found.append(Service(sid, port, proto, e, pos=m.start()))
    said = ports(f)
    for p, proto, pos in said:
        owner = next((s for s in found if s.entry and p in (s.entry["Ports"] or []) + (s.entry["UDP"] or [])), None)
        if owner is None and len(found) == 1 and len(said) == 1:
            owner = found[0]  # "ssh sur le port 2222"
        if owner is not None:
            owner.port, owner.said_port = p, True
            owner.proto = proto or ("udp" if owner.entry and p in (owner.entry["UDP"] or []) and p not in (owner.entry["Ports"] or []) else owner.proto)
            continue
        e = by_port(p, proto or "tcp")
        found.append(Service(e["ID"] if e else f"port-{p}", p, proto or ("udp" if e and p not in (e["Ports"] or []) else "tcp"), e, True, pos))
    return sorted(found, key=lambda s: s.pos)


def place(f):
    return next((k for k, p in PLACES if re.search(p, f)), "")


def system(f):
    return next((k for k, p in SYSTEMS if re.search(p, f)), "")


def read(question, history=(), inherit=True):
    """The Subject of a message; what it leaves out is taken from the user's last messages."""
    f = fold(question)
    s = Subject(services(question), place(f), {k for k, p in GUARDS.items() if re.search(p, f)}, system(f))
    if not inherit or not history:
        return s
    from vint.provenance import user_turns
    for told in reversed(user_turns([t for t in history if not (isinstance(t, dict) and t.get("memory"))])[-LOOK_BACK:]):
        ft = fold(told)
        if not s.system:
            s.system = system(ft)
        if s.services and not s.earlier:
            continue
        if not s.services:
            s.services = services(told)
            s.earlier = bool(s.services)
            if s.services and not s.place:
                s.place = place(ft)
            if s.services:
                s.guards |= {k for k, p in GUARDS.items() if re.search(p, ft)}
    return s
