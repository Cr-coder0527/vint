"""The level of explanation the user chose: beginner, technician (the default), administrator, expert.

What changes, on an answer the engine computed (status "calculated"; the model's own text is left as it is):
  beginner       the answer, then "In plain words": one sentence for each technical term the answer uses (at most 4)
  technician     the answer as it is
  administrator  the answer, then read-only commands to check it on a machine, chosen by the kind of calculation;
                 never a command that changes anything (vint/solve/diag safety rules)
  expert         the answer, then for an IPv4 address and prefix the address, the mask and the network in binary;
                 for other calculations the answer as it is (the same as technician)

Nothing is removed that says an assumption, a limit or a missing piece of data, at any level.
"""
import ipaddress
import re
import unicodedata

LEVELS = ("debutant", "technicien", "administrateur", "expert")
ALIASES = {"beginner": "debutant", "débutant": "debutant", "technician": "technicien", "administrator": "administrateur",
           "admin": "administrateur"}


def level_of(value):
    v = ALIASES.get(str(value or "").strip().lower(), str(value or "").strip().lower())
    return v if v in LEVELS else "technicien"


def fold(text):
    return unicodedata.normalize("NFKD", text or "").encode("ascii", "ignore").decode().lower()


# (pattern on the folded answer, French sentence, English sentence): written for this table, one idea each
GLOSSARY = [
    (r"\bmasque\b|\bmask\b|(?:\d|\s)/\d{1,2}\b", "Le masque (ou « /24 », « /26 »…) dit combien de bits de l'adresse désignent le réseau ; le reste désigne la machine. Plus le nombre après « / » est grand, plus le réseau est petit.",
     "The mask (or \"/24\", \"/26\"...) says how many bits of the address name the network; the rest names the machine. The larger the number after \"/\", the smaller the network."),
    (r"\bbroadcast\b|\bdiffusion\b", "L'adresse de broadcast sert à parler à toutes les machines du réseau à la fois ; on ne la donne à aucune machine.",
     "The broadcast address reaches every machine of the network at once; no machine is given it."),
    (r"\badresse (?:de )?reseau\b|\bnetwork address\b", "L'adresse réseau désigne le réseau lui-même ; on ne la donne à aucune machine.",
     "The network address names the network itself; no machine is given it."),
    (r"\bpasserelle\b|\bgateway\b", "La passerelle est le routeur par lequel une machine envoie tout ce qui sort de son réseau.",
     "The gateway is the router through which a machine sends everything that leaves its network."),
    (r"\bmtu\b", "La MTU est la taille maximale d'un paquet sur un lien.", "The MTU is the largest packet a link carries."),
    (r"\bmss\b", "La MSS est la quantité de données utiles qu'un segment TCP peut porter : la MTU moins les en-têtes IP et TCP.",
     "The MSS is how much useful data a TCP segment can carry: the MTU minus the IP and TCP headers."),
    (r"\becmp\b", "ECMP : quand plusieurs chemins ont le même coût, le trafic peut se répartir sur tous.",
     "ECMP: when several paths cost the same, traffic can be spread over all of them."),
    (r"\bcout\b|\bcost\b", "Le coût est un nombre que le protocole de routage additionne le long d'un chemin ; il garde le total le plus petit.",
     "The cost is a number the routing protocol adds up along a path; it keeps the smallest total."),
    (r"point unique de defaillance|points uniques de defaillance|single points? of failure", "Un point unique de défaillance est un équipement ou un lien sans secours : s'il tombe, des machines ne se joignent plus.",
     "A single point of failure is a device or a link without a backup: if it fails, some machines can no longer reach each other."),
    (r"\bdns\b", "Le DNS traduit les noms (comme exemple.fr) en adresses IP.", "DNS turns names (like example.com) into IP addresses."),
    (r"\blatence\b|\blatency\b|\brtt\b", "La latence est le temps que met un paquet pour aller d'un point à un autre (le RTT compte l'aller et le retour).",
     "Latency is the time a packet takes to go from one point to another (the RTT counts there and back)."),
    (r"\becart-type\b|\bstandard deviation\b", "L'écart-type dit à quel point les valeurs s'écartent de la moyenne : petit, elles sont proches ; grand, elles sont dispersées.",
     "The standard deviation says how far the values are from the mean: small, they are close; large, they are spread out."),
    (r"\bmediane\b|\bmedian\b", "La médiane est la valeur du milieu quand on range les valeurs dans l'ordre.", "The median is the middle value once the values are sorted."),
    (r"\bsyn\b", "SYN est le premier paquet d'une connexion TCP : la demande d'ouverture. SYN-ACK veut dire acceptée, RST refusée.",
     "SYN is the first packet of a TCP connection: the request to open it. SYN-ACK means accepted, RST refused."),
    (r"\bvlan\b", "Un VLAN découpe un même switch en plusieurs réseaux séparés.", "A VLAN splits one switch into several separate networks."),
    (r"\bdebit\b|\bthroughput\b|\bbandwidth\b", "Le débit est la quantité de données transmise par seconde.", "Throughput is the amount of data carried per second."),
    (r"\bports?\b", "Un port est le numéro qui désigne un service sur une machine (22 pour SSH, 443 pour HTTPS).",
     "A port is the number that names a service on a machine (22 for SSH, 443 for HTTPS)."),
]

# read-only checks by the engine's reader (vint/solve): nothing here changes a machine
CHECKS = {
    "addressing": ["ip -4 addr show", "ip route show"],
    "vlsm": ["ip -4 addr show", "ip route show"],
    "counts": ["ip -4 addr show"],
    "configuration": ["ip -4 addr show", "ip route show", "resolvectl status"],
    "routes": ["ip route get <destination>", "ip route show table all"],
    "network": ["traceroute -n <destination>", "ip route get <destination>"],
    "sizes": ["ip link show", "ping -M do -s <taille> -c 3 <hôte>"],
    "saturation": ["ip -s link show <interface>", "sar -n DEV 1 10"],
    "latency": ["ping -c 10 <hôte>", "mtr -rwc 20 <hôte>"],
    "jitter": ["ping -c 50 -i 0.2 <hôte>"],
    "loss_rate": ["ping -c 100 <hôte>", "ip -s link show <interface>"],
    "scan": ["ss -tlnp", "ss -ulnp"],
    "capture": ["tcpdump -n -c 200 -i <interface> 'tcp[tcpflags] & tcp-syn != 0'"],
    "logs": ["journalctl -u ssh --since today", "fail2ban-client status sshd"],
    "metrics": [],
}


def plain_words(text, lang, most=4):
    f = fold(text)
    out = []
    for pat, fr, en in GLOSSARY:
        if re.search(pat, f):
            out.append(fr if lang == "fr" else en)
        if len(out) == most:
            break
    return out


def binary(text):
    """The address, the mask and the network of the first IPv4 address with a prefix, bit by bit."""
    m = re.search(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})\s*/\s*(\d{1,2})(?!\d)", text or "")
    if not m:
        return []
    try:
        iface = ipaddress.ip_interface(f"{m.group(1)}/{m.group(2)}")
    except ValueError:
        return []
    def dotted(x, cut):
        b = format(int(x), "032b")
        b = b[:cut] + "|" + b[cut:] if 0 < cut < 32 else b
        out, n = "", 0
        for ch in b:
            out += ch
            if ch != "|":
                n += 1
                if n % 8 == 0 and n < 32:
                    out += "."
        return out
    p = iface.network.prefixlen
    rows = [("ip", iface.ip), ("mask", iface.network.netmask), ("net", iface.network.network_address)]
    width = max(len(str(v)) for _, v in rows)
    return [f"{str(v):<{width}}  {dotted(v, p)}" for _, v in rows]


def adapt_text(text, level, lang="fr", reader="", question=""):
    """The text of an answer for this level (see the module doc)."""
    level = level_of(level)
    if not text or level == "technicien":
        return text
    fr = lang == "fr"
    if level == "expert":
        bits = binary(question + " " + text) if reader in ("addressing", "counts", "vlsm", "configuration") else []
        return text if not bits else text.rstrip() + "\n\n" + ("En binaire :" if fr else "In binary:") + "\n```\n" + "\n".join(bits) + "\n```"
    if level == "debutant":
        words = plain_words(text, lang)
        if not words:
            return text
        return text.rstrip() + "\n\n" + ("En clair :" if fr else "In plain words:") + "\n" + "\n".join(f"- {w}" for w in words)
    cmds = CHECKS.get(reader or "", [])
    if not cmds:
        return text
    if not fr:
        cmds = [c.replace("<taille>", "<size>").replace("<hôte>", "<host>") for c in cmds]
    head = "À vérifier sur la machine (commandes en lecture seule, elles ne changent rien) :" if fr else "To check on the machine (read-only commands, they change nothing):"
    return text.rstrip() + "\n\n" + head + "\n" + "\n".join(f"- `{c}`" for c in cmds)


def adapt(segs, level, lang="fr", reader="", question=""):
    """The answer's segments with its first text adapted; the others (diagrams, tables) unchanged."""
    if level_of(level) == "technicien":
        return segs
    out, done = [], False
    for s in segs:
        if not done and "text" in s and s["text"].strip():
            s = dict(s, text=adapt_text(s["text"], level, lang, reader, question))
            done = True
        out.append(s)
    return out
