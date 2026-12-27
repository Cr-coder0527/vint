"""A network told as lists: its devices with their IPv4 addresses, its links, the traffic.

    Équipements :
    - PC1 : 192.168.10.130/26
    - Routeur R1 : 192.168.10.65
    - Internet
    Connexions :
    - PC1 vers R1
    - R1 vers Internet
    Trafic :
    - Départ : PC1
    - Destination : Internet

The devices joined directly, or through switches and access points, form one IPv4 segment; in each, a machine's
gateway (the one it declares, else the router of its segment) is checked by the settings diagnosis (vint/diag), the
same calculation as for a pasted ipconfig, and routers are checked against each other with ipaddress. A link that
cannot carry IPv4 because of a setting is drawn as a configuration error (red, not a failure), and the path is
computed without it. Nothing is guessed: a device with no address, or two addresses with no mask, are said
unchecked.
"""
import ipaddress
import re

from vint.solve import graph
from vint.solve.base import Solution, Statement, fold
from vint.topology import Topology, TopologyError

DEVICES_HEAD = r"(?:equipements?|appareils?|materiels?|machines?|noeuds?|devices?|equipment|hosts?|nodes?|inventaire|inventory)"
LINKS_HEAD = r"(?:connexions?|liaisons?|liens?|cablage|raccordements?|links?|connections?|cabling|wiring)"
TRAFFIC_HEAD = r"(?:trafic|traffic|flux|flows?)"
HEAD = re.compile(r"^\s*(?:#+\s*)?(?:\*\*)?([^:*\-•]{2,40}?)(?:\*\*)?\s*:\s*(?:\*\*)?\s*$")
BULLET = re.compile(r"^\s*(?:[-*•–]|\d+[.)])\s*")
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:\s*/\s*(\d{1,2}))?(?![\d.]*\d)(?:\s*(?:,\s*)?(?:masque|mask|netmask)\s*:?\s*(\d{1,3}(?:\.\d{1,3}){3}))?", re.I)
GATEWAY = re.compile(r"\b(?:passerelle|gateway|gw)\s*:?\s*(\d{1,3}(?:\.\d{1,3}){3})", re.I)
NAMED = re.compile(r"(?<![\w-])([A-Za-z][A-Za-z_-]*\d+[A-Za-z0-9_-]*|[A-Z]{2,}[A-Za-z0-9_-]*)(?![\w-])")
SOURCE = r"(?:depart|source|origine|de|from|start)"
TARGET = r"(?:destination|arrivee|cible|vers|to|target|dest)"
ROUTERS = ("router", "firewall", "box", "l3switch", "vpn", "modem")
MACHINES = ("computer", "server", "vm", "nas", "dns", "dhcp", "proxy", "phone")
L2 = ("switch", "ap", "lan")  # carry the frames: the machines on either side are in one IPv4 segment
OUTSIDE = ("internet", "cloud", "as")


def _section(line):
    m = HEAD.match(BULLET.sub("", line) if not BULLET.match(line) else "")
    if not m:
        return None
    f = fold(m.group(1)).strip()
    for name, rx in (("devices", DEVICES_HEAD), ("links", LINKS_HEAD), ("traffic", TRAFFIC_HEAD)):
        if re.fullmatch(rf"(?:les |the |des )?{rx}(?: \w+){{0,3}}", f):
            return name
    return "other"


def _addresses(text):
    out = []
    for m in IPV4.finditer(text):
        ip, p, mask = m.group(1), m.group(2), m.group(3)
        try:
            ipaddress.ip_address(ip)
            if mask:
                p = p or str(ipaddress.ip_network(f"0.0.0.0/{mask}").prefixlen)
            if p is not None and not 0 <= int(p) <= 32:
                continue
        except ValueError:
            continue
        out.append((ip, int(p) if p is not None else None))
    return out


def _device(line):
    """(id, type, addresses, gateway) of a line "Routeur R1 : 192.168.10.65/26", or None."""
    body = BULLET.sub("", line).strip().rstrip(".;")
    if not body:
        return None
    desc, rest = body, ""
    m = re.match(r"^(.*?)\s*(?::|=|—|–|\(|,)\s*(.*)$", body)
    if m and (_addresses(m.group(2)) or not _addresses(m.group(1))):
        desc, rest = m.group(1).strip(), m.group(2)
    gw = GATEWAY.search(rest)
    addrs = [a for a in _addresses(GATEWAY.sub(" ", rest))]
    desc = re.sub(r"\s+", " ", desc).strip(" -")
    if not desc or len(desc) > 40 or _addresses(desc):
        return None
    f = fold(desc)
    typ = None
    for t, rx in graph.DEVICES:
        if re.search(rf"(?<!\w)(?:{rx})(?!\w)", f):
            typ = t
            break
    names = [x for x in NAMED.findall(desc) if fold(x) not in ("ip", "ipv4", "lan", "wan", "dns", "dhcp", "nas", "vpn", "pc")]
    nid = names[-1] if names else desc
    if len(nid.split()) > 3:
        return None
    if typ is None or (typ == "router" and not re.search(r"rout|sieg|site|agence|office", f)):
        typ = graph.guess_type(nid) if graph.guess_type(nid) != "router" or typ is None else typ
    if fold(nid) in graph.NAMED:
        typ, nid = fold(nid), graph.NAMED[fold(nid)]
    return nid, typ, addrs, gw.group(1) if gw else None


def _mentions(line, ids):
    """The devices named in a line, in order of appearance (the longest name first where two overlap)."""
    found = []
    for nid in sorted(ids, key=len, reverse=True):
        for m in re.finditer(rf"(?<![\w-]){re.escape(nid)}(?![\w-])", line, re.I):
            if not any(a <= m.start() < b for a, b, _ in found):
                found.append((m.start(), m.end(), nid))
    return [n for _, _, n in sorted(found)]


def read(question, lang="fr"):
    """(topology, devices {id: (type, addresses, gateway)}, notes) of a network told as lists, or None."""
    lines = (question or "").replace("\r", "").split("\n")
    section, devices, link_lines, traffic, other = None, {}, [], [], []
    for raw in lines:
        if not raw.strip():
            continue
        head = _section(raw)
        if head:
            section = head
            continue
        if section == "devices":
            d = _device(raw)
            if d is None:
                return None  # a list we cannot read: the free-text reader tries
            nid, typ, addrs, gw = d
            if nid in devices:
                devices[nid] = (typ, devices[nid][1] + addrs, gw or devices[nid][2])
            else:
                devices[nid] = (typ, addrs, gw)
        elif section == "links":
            link_lines.append(raw)
        elif section == "traffic":
            traffic.append(raw)
        else:
            other.append(raw)
    if len(devices) < 2 or not link_lines:
        return None
    top = Topology()
    for nid, (typ, addrs, gw) in devices.items():
        node = top.add_node(nid, typ, nid)
        if addrs:
            node.props["ip"] = ", ".join(f"{ip}/{p}" if p is not None else ip for ip, p in addrs)
        if gw:
            node.props["gateway"] = gw
    unread = []
    for raw in link_lines:
        named = _mentions(raw, devices)
        if len(named) < 2:
            unread.append(BULLET.sub("", raw).strip())
            continue
        cost = re.search(r"\b(?:cout|cost|metrique|metric|poids|weight)\D{0,8}(\d{1,9})\b", fold(raw))
        for a, b in zip(named, named[1:]):
            if a != b and top.link(a, b) is None:
                try:
                    top.add_link(a, b, int(cost.group(1)) if cost else None)
                except TopologyError:
                    unread.append(BULLET.sub("", raw).strip())
    if not top.links:
        return None
    for raw in traffic:
        body = BULLET.sub("", raw)
        f = fold(body)
        named = _mentions(body, devices)
        if not named:
            continue
        if re.match(rf"\s*{SOURCE}\b", f) and len(named) == 1:
            top.source = named[0]
        elif re.match(rf"\s*{TARGET}\b", f) and len(named) == 1:
            top.target = named[0]
        elif len(named) >= 2:
            top.source, top.target = named[0], named[-1]
    return top, devices, unread


def _net(ip, p):
    return ipaddress.ip_network(f"{ip}/{p}", strict=False)


def _span(net, fr):
    if net.prefixlen >= 31:
        return f"{net}"
    lo, hi = net[1], net[-2]
    return (f"{net} (adresses utilisables de {lo} à {hi})" if fr else f"{net} (usable addresses {lo} to {hi})")


def _pair(aa, ab):
    """The best pair of addresses of two devices: (kind, ipa, pa, ipb, pb), kind ok, nomask or diff."""
    best = None
    for ipa, pa in aa:
        for ipb, pb in ab:
            if pa is None and pb is None:
                cand = ("nomask", ipa, pa, ipb, pb)
            else:
                same = (_net(ipa, pa) == _net(ipb, pb)) if pa is not None and pb is not None else \
                    _net(ipa, pa if pa is not None else pb) == _net(ipb, pa if pa is not None else pb)
                cand = ("ok" if same else "diff", ipa, pa, ipb, pb)
            rank = {"ok": 0, "nomask": 1, "diff": 2}[cand[0]]
            if best is None or rank < best[0]:
                best = (rank, cand)
    return best[1]


def _range(net, skip, fr):
    """"entre A et B" for a network's usable addresses, leaving out the ones given."""
    lo, hi = (net[0], net[-1]) if net.prefixlen >= 31 else (net[1], net[-2])
    skip = {ipaddress.ip_address(x) for x in skip}
    while lo in skip and lo < hi:
        lo += 1
    while hi in skip and hi > lo:
        hi -= 1
    if lo == hi:
        return (f"donc {lo}" if fr else f"so {lo}") if lo not in skip else ""
    inner = sorted(x for x in skip if lo < x < hi)
    but = (" sauf " if fr else " except ") + ", ".join(map(str, inner)) if inner else ""
    return (f"donc entre {lo} et {hi}{but}" if fr else f"so between {lo} and {hi}{but}")


def segments(top):
    """[(members [(device, its link into the segment)], the switches between them)]."""
    l2 = {n for n, d in top.nodes.items() if d.type in L2}
    seen, out = set(), []
    for start in l2:
        if start in seen:
            continue
        comp, todo = {start}, [start]
        while todo:
            n = todo.pop()
            for x in top.links:
                if n in x.ends:
                    m = next(iter(x.ends - {n}))
                    if m in l2 and m not in comp:
                        comp.add(m)
                        todo.append(m)
        seen |= comp
        members = {}
        for x in top.links:
            inside, outside = x.ends & comp, x.ends - comp
            if inside and outside:
                members.setdefault(next(iter(outside)), x)
        out.append((list(members.items()), sorted(comp)))
    for x in top.links:
        if not x.ends & l2:
            out.append(([(x.source, x), (x.target, x)], []))
    return out


class Finding_:
    """One result of the check: a line, and when it is an error the links it marks and how to mend it."""

    def __init__(self, state, line, links=(), issue="", finding=None, fixes=(), title=""):
        self.state, self.line, self.links, self.issue, self.finding, self.fixes, self.title = state, line, list(links), issue, finding, list(fixes), title


def gateway_finding(host, prefix, gw, lang):
    """The settings diagnosis of a machine and its gateway (vint/diag): the first certain or probable fault, or None."""
    from vint.diag import read as dread, reason, rules
    from vint.solve.base import Q
    q = Q(f"IP {host}/{prefix}, passerelle {gw}." if lang == "fr" else f"IP {host}/{prefix}, gateway {gw}.", lang)
    s, q2 = dread.settings(q)
    c = rules.check(q2, s)
    if c is None:
        return None
    reason.weigh(q2, c)
    found = [f for f in c.findings if f.level in ("certain", "probable")]
    return found[0] if found else None


def _move_host(host, hip, hp, router, rip, rp, lang):
    """The other way to mend a gateway outside the network: the machine moves into the router's network."""
    fr = lang == "fr"
    p = rp if rp is not None else hp
    if p is None or p > 30:
        return ""
    net = _net(rip, p)
    said = "" if rp is not None else (f" (masque de {router} non donné : je prends /{p}, celui de {host})" if fr else f" ({router}'s mask not given: I take /{p}, {host}'s)")
    span = _range(net, [rip], fr)
    return (f"Ou l'inverse : donner à {host} une adresse du réseau de {router}, {net}{said}, {span}, avec {rip} comme passerelle." if fr else
            f"Or the other way: give {host} an address in {router}'s network, {net}{said}, {span}, with {rip} as gateway.")


def analyse(top, devices, lang):
    fr = lang == "fr"
    out, flagged = [], set()
    addr = {n: devices[n][1] for n in devices}
    for members, switches in segments(top):
        via = (f" (via {', '.join(switches)})" if switches else "")
        names = [m for m, _ in members]
        link_of = dict(members)
        hosts = [m for m in names if devices[m][0] not in ROUTERS + OUTSIDE + L2]
        routers = [m for m in names if devices[m][0] in ROUTERS and addr[m]]
        outside = [m for m in names if devices[m][0] in OUTSIDE]
        if outside and not switches:
            other = [m for m in names if m not in outside]
            if other and not any(devices[o][0] in OUTSIDE for o in other):
                out.append(Finding_("unchecked", (f"{other[0]} – {outside[0]} : rien à vérifier, aucune adresse côté Internet n'est donnée pour {other[0]}." if fr else
                                                  f"{other[0]} – {outside[0]}: nothing to check, no Internet-side address is given for {other[0]}.")))
            continue
        for m in names:
            if not addr[m] and devices[m][0] not in OUTSIDE + L2:
                out.append(Finding_("unchecked", (f"{m} : aucune adresse donnée, non vérifié." if fr else f"{m}: no address given, not checked.")))
        for h in hosts:
            if not addr[h]:
                continue
            hip, hp = addr[h][0]
            gw = devices[h][2]
            owner = next((r for r in routers if any(ip == gw for ip, _ in addr[r])), None) if gw else None
            if gw and owner is None and routers and hp is not None and ipaddress.ip_address(gw) in _net(hip, hp):
                rs = (" ; " if fr else "; ").join(f"{r}{' : ' if fr else ': '}{', '.join(ip + (f'/{p}' if p is not None else '') for ip, p in addr[r])}" for r in routers)
                out.append(Finding_("error", (f"{h}{via} : ❌ sa passerelle {gw} n'est l'adresse d'aucun routeur relié ({rs})." if fr else
                                              f"{h}{via}: ❌ its gateway {gw} is the address of no router linked to it ({rs})."),
                                    [link_of[h]], "passerelle absente" if fr else "gateway missing",
                                    fixes=[(f"donner à {routers[0]} l'adresse {gw} sur ce réseau, ou mettre comme passerelle de {h} l'adresse de {routers[0]} dans {_net(hip, hp)}." if fr else
                                            f"give {routers[0]} the address {gw} on this network, or set as {h}'s gateway {routers[0]}'s address in {_net(hip, hp)}.")], title=h))
                continue
            target = owner or (routers[0] if routers else None)
            if target is None:
                others = [o for o in hosts if o != h and addr[o]]
                if others:
                    k, ipa, pa, ipb, pb = _pair(addr[h], addr[others[0]])
                    if k == "ok":
                        out.append(Finding_("ok", (f"{h} – {others[0]}{via} : ✅ même réseau, {_net(ipa, pa if pa is not None else pb)}." if fr else
                                                   f"{h} – {others[0]}{via}: ✅ same network, {_net(ipa, pa if pa is not None else pb)}.")))
                    elif k == "diff":
                        out.append(Finding_("error", (f"{h} – {others[0]}{via} : ❌ {ipa} et {ipb} ne sont pas dans le même réseau." if fr else
                                                      f"{h} – {others[0]}{via}: ❌ {ipa} and {ipb} are not in the same network."),
                                            [link_of[h]], "réseaux IPv4 différents" if fr else "different IPv4 networks"))
                continue
            rip, rp = next(((ip, p) for ip, p in addr[target] if ip == gw), None) or \
                next(((ip, p) for ip, p in addr[target] if hp is not None and ipaddress.ip_address(ip) in _net(hip, hp)), addr[target][0])
            if hp is None and rp is None:
                out.append(Finding_("unchecked", (f"{h} – {target}{via} : non vérifiée, aucun masque n'est donné pour {hip} ni pour {rip}." if fr else
                                                  f"{h} – {target}{via}: not checked, no mask is given for {hip} or {rip}.")))
                continue
            f = gateway_finding(hip, hp if hp is not None else rp, rip, lang)
            if f is None:
                net = _net(hip, hp if hp is not None else rp)
                note = "" if hp is not None and rp is not None else ((f" (masque de {target if rp is None else h} non donné : comparé avec /{net.prefixlen})" if fr else
                                                                       f" ({target if rp is None else h}'s mask not given: compared with /{net.prefixlen})"))
                if hp is not None and rp is not None and hp != rp:
                    note += (f" Les masques diffèrent (/{hp} et /{rp}) : à aligner." if fr else f" The masks differ (/{hp} and /{rp}): align them.")
                out.append(Finding_("ok", (f"{h} – {target}{via} : ✅ {hip} et sa passerelle {rip} sont dans le même réseau, {net}.{note}" if fr else
                                           f"{h} – {target}{via}: ✅ {hip} and its gateway {rip} are in the same network, {net}.{note}")))
                continue
            title = f.title.rstrip(".")
            title = title.replace("de la machine", f"de {h}") if fr else title.replace("the machine's", f"{h}'s")
            level = {"certain": ("erreur certaine", "certain error"), "probable": ("erreur probable", "probable error")}[f.level][0 if fr else 1]
            fixes = [re.sub(r"^\*\*(?:Solution|Fix)\*\* ?: ", "", x) for x in f.fix]
            other = _move_host(h, hip, hp, target, rip, rp, lang) if f.code == "gateway_outside" else ""
            if other:
                fixes = fixes[:1] + [other] + fixes[1:]
            issue = (("réseaux IPv4 différents" if fr else "different IPv4 networks") if f.code == "gateway_outside" else
                     ("passerelle invalide" if fr else "invalid gateway"))
            if f.code != "gateway_outside":
                flagged.add(rip)  # said here: not again as the router's own address
            out.append(Finding_("error", f"{h} – {target}{via} : ❌ {level} — {title}." if fr else f"{h} – {target}{via}: ❌ {level} — {title}.",
                                [link_of[h]], issue, f, fixes, f"{h} – {target}"))
        for i, r1 in enumerate(routers):
            for r2 in routers[i + 1:]:
                k, ipa, pa, ipb, pb = _pair(addr[r1], addr[r2])
                if k == "ok":
                    out.append(Finding_("ok", (f"{r1} – {r2}{via} : ✅ {ipa} et {ipb} sont dans le même réseau, {_net(ipa, pa if pa is not None else pb)}." if fr else
                                               f"{r1} – {r2}{via}: ✅ {ipa} and {ipb} are in the same network, {_net(ipa, pa if pa is not None else pb)}.")))
                elif k == "nomask":
                    out.append(Finding_("unchecked", (f"{r1} – {r2}{via} : non vérifiée, aucun masque n'est donné pour {ipa} ni pour {ipb}." if fr else
                                                      f"{r1} – {r2}{via}: not checked, no mask is given for {ipa} or {ipb}.")))
                else:
                    na, nb = _net(ipa, pa if pa is not None else pb), _net(ipb, pb if pb is not None else pa)
                    fixes = [(f"mettre les deux interfaces dans le même réseau : {r2} dans {na} ({_range(na, [ipa], fr)}), ou {r1} dans {nb} ({_range(nb, [ipb], fr)})." if fr else
                              f"put both interfaces in one network: {r2} in {na} ({_range(na, [ipa], fr)}), or {r1} in {nb} ({_range(nb, [ipb], fr)}).")]
                    out.append(Finding_("error", (f"{r1} – {r2}{via} : ❌ {ipa} est dans {na}, {ipb} dans {nb} : pas le même réseau, ils ne peuvent pas se parler directement." if fr else
                                                  f"{r1} – {r2}{via}: ❌ {ipa} is in {na}, {ipb} in {nb}: not the same network, they cannot talk directly."),
                                        sorted({id(link_of[r1]): link_of[r1], id(link_of[r2]): link_of[r2]}.values(), key=lambda x: top.links.index(x)),
                                        "réseaux IPv4 différents" if fr else "different IPv4 networks", fixes=fixes, title=f"{r1} – {r2}"))
    # each device's own addresses: network or broadcast, the same address twice
    for n, (_, addrs, _) in devices.items():
        for ip, p in addrs:
            if p is not None and p <= 30 and ip not in flagged:
                net = _net(ip, p)
                if ipaddress.ip_address(ip) in (net.network_address, net.broadcast_address):
                    what = ("l'adresse du réseau" if fr else "the network address") if ipaddress.ip_address(ip) == net.network_address else ("l'adresse de broadcast" if fr else "the broadcast address")
                    out.append(Finding_("error", (f"{n} : ❌ {ip}/{p} est {what} de {net}, pas une adresse d'équipement." if fr else
                                                  f"{n}: ❌ {ip}/{p} is {what} of {net}, not a device address."),
                                        [x for x in top.links if n in x.ends], "adresse invalide" if fr else "invalid address",
                                        fixes=[(f"donner à {n} une adresse de {net}, {_range(net, [], fr)}." if fr else f"give {n} an address of {net}, {_range(net, [], fr)}.")], title=n))
    owners = {}
    for n, (_, addrs, _) in devices.items():
        for ip, _p in addrs:
            owners.setdefault(ip, []).append(n)
    for ip, who in owners.items():
        if len(who) > 1:
            out.append(Finding_("error", (f"❌ {ip} est donnée à {' et '.join(who)} : conflit d'adresses." if fr else f"❌ {ip} is given to {' and '.join(who)}: address conflict."),
                                [x for x in top.links if x.ends & set(who[1:])], "conflit d'adresses" if fr else "address conflict",
                                fixes=[(f"une adresse différente pour {', '.join(who[1:])}." if fr else f"another address for {', '.join(who[1:])}.")], title=" / ".join(who)))
    return out


def answer(question, lang="fr"):
    """The Solution of a network told as lists, with its IPv4 check, or None."""
    got = read(question, lang)
    if got is None:
        return None
    top, devices, unread = got
    fr = lang == "fr"
    st = [Statement((f"Voici le synoptique : {len(top.nodes)} équipements et {len(top.links)} liaisons, comme tu les as listés." if fr else
                     f"Here is the diagram: {len(top.nodes)} devices and {len(top.links)} links, as you listed them."), "USER_INPUT")]
    if unread:
        st.append(Statement((f"Je n'ai pas su lire ces liaisons : **{' ; '.join(unread)}**." if fr else
                             f"I could not read these links: **{'; '.join(unread)}**."), "UNKNOWN"))
    checks = analyse(top, devices, lang)
    errors = []
    for c in checks:
        for x in c.links:
            if x.status != "down":
                x.status, x.issue = "down", c.issue
                errors.append(x)
    st.append(Statement("**Analyse IPv4 :**" if fr else "**IPv4 check:**", "CALCULATED"))
    for c in checks:
        st.append(Statement("- " + c.line, "UNKNOWN" if c.state == "unchecked" else "CALCULATED"))
    if not checks:
        st.append(Statement("- " + ("aucune adresse à comparer." if fr else "no address to compare."), "UNKNOWN"))
    for c in checks:
        f = c.finding
        if f is None:
            continue
        st.append(Statement(f"**{c.title}**", "CALCULATED"))
        if f.fact:
            st.append(Statement(("Démontré par le calcul : " if fr else "Shown by calculation: ") + f.fact, "CALCULATED"))
        open_ = [k for k in f.caveats if k.state == "open"]
        if f.level == "probable" and open_:
            st.append(Statement((f"Seule exception, d'où « probable » : {open_[0].text}." if fr else f"Only exception, hence “probable”: {open_[0].text}."), "ASSUMPTION"))
    if errors:
        red = ", ".join(f"{x.source} – {x.target}" for x in errors)
        st.append(Statement((f"En rouge sur le synoptique : **{red}** (erreur de configuration, pas une panne)." if fr else
                             f"In red on the diagram: **{red}** (a configuration error, not a failure)."), "CALCULATED"))
    elif any(c.state == "ok" for c in checks) and not any(c.state == "unchecked" for c in checks):
        st.append(Statement("Aucune erreur de configuration IPv4." if fr else "No IPv4 configuration error.", "CALCULATED"))
    if top.source and top.target:
        best = top.best()
        if best and best.reachable:
            st.append(Statement((f"Trafic {top.source} → {top.target} : il passe par {' → '.join(best.paths[0])}." if fr else
                                 f"Traffic {top.source} → {top.target}: it goes through {' → '.join(best.paths[0])}."), "CALCULATED"))
        else:
            was = graph.all_up(top).best()  # the path the errors cut: the first of its links that is red
            hops = {frozenset(pq) for path in (was.paths if was and was.reachable else []) for pq in zip(path, path[1:])}
            on = [x for x in errors if x.ends in hops] or errors
            why = (f" : la liaison {on[0].source} – {on[0].target} ne peut pas le porter" if fr else f": the {on[0].source} – {on[0].target} link cannot carry it") if on else ""
            st.append(Statement((f"**{top.source} ne joint pas {top.target}**{why}." if fr else f"**{top.source} cannot reach {top.target}**{why}."), "CALCULATED"))
    same = {}  # the same fix for several links is said once
    for c in checks:
        if c.state == "error" and c.fixes:
            same.setdefault(tuple(c.fixes), []).append(c.title)
    for fixes, titles in same.items():
        st.append(Statement((f"**Correction ({', '.join(titles)})** : " if fr else f"**Fix ({', '.join(titles)})**: ") + fixes[0], "CALCULATED"))
        st += [Statement(x, "CALCULATED") for x in fixes[1:]]
    data = {"links": [[x.source, x.target, x.cost] for x in top.links], "from": top.source, "to": top.target,
            "errors": [[x.source, x.target, x.issue] for x in errors],
            "unchecked": [c.line for c in checks if c.state == "unchecked"],
            "addresses": {k: v[1] for k, v in devices.items() if v[1]}}
    return Solution("graph", st, data=data, topology=top, simulation=graph.safe_simulation(top),
                    method="ipaddress per IPv4 segment, vint/diag for the gateways, Dijkstra",
                    checked="each network computed again from its address and mask", lang=lang)
