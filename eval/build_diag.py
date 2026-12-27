"""Writes eval/diag.jsonl: network troubleshooting scenarios with a fault put in by construction.

    .venv/bin/python eval/build_diag.py

Test only: never train on it, never tune the code on the "test" split (see eval/README.md).

Each scenario starts from a working machine (an address, its network, its gateway, its DNS servers),
then one or more known faults are put in, or none. The right answer is therefore known by construction:
it is computed here with Python's ipaddress and this file's own rules, never with any code of vint/, so
that the diagnosis engine is not marked against itself. The wordings (French and English) are written by
hand, with pasted command outputs (ipconfig, ip addr, ip route, route print, ping, nslookup), the system
named or not, symptoms said or not.

The target is 1,000 independent scenarios (PLAN); the categories whose rules do not exist yet in Vint
(IPv6, VLAN, MTU and tunnels, part of DNS, DHCP and routing) are listed as pending, to be written before
their rules are, so that they measure them on a first pass.

A scenario's truth:
    fault        something is wrong
    primary      the cause to find first (a code of CAUSES), or None when nothing given allows to name one
    secondary    other faults, independent of the primary one
    consequences faults that follow from the primary one (they go away with it)
    certain      a certain cause is justified by what is given (no exception left open)
    missing      what an answer must ask for: mask, route, which_mask, settings, gateway, tests
    fix          alternatives, each a list of words that must all be in the answer's fix
    never        what an answer must not contain (a ping of the machine itself, a test already run...)
    roles        the machine's address, prefix, gateway and DNS servers, as given
    symptoms     internet_ko, lan_ok, names_ko, intermittent, slow, internet_ok
"""
import ipaddress
import json
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
R = random.Random(20261224)
OUT = []

PLAN = {  # category: (target, what is generated now, what is still to write)
    "ipv4": (150, "gateway off the network, gateway = the machine, gateway or machine at an end of the network, reserved addresses, invalid or contradictory masks, address conflicts", ""),
    "dns": (100, "unusable DNS address, a server that does not answer, two servers of which one answers; written 2026-12-24 before their rules: local resolver (127.0.0.53) down, a server that answers wrongly, hosts file, search domain", "DNS over a VPN"),
    "dhcp": (100, "automatic address (APIPA), with or without a symptom, with a gateway left over; written 2026-12-24 before their rules: full pool (computed), a second DHCP server, a gateway outside the network given by DHCP, relay missing on another VLAN", ""),
    "ipv6": (100, "", "only an fe80:: address (no router advertisement), prefix other than /64 (legitimate or not), no default route, DNS only in IPv4"),
    "vlan": (100, "", "machine and gateway in two VLANs, native VLAN different at both ends, VLAN missing from a trunk"),
    "routing": (100, "routes to an outside gateway, no route, Network is unreachable for another destination, next hop that does not answer, a router that answers but does not forward, competing default routes; written 2026-12-24 before their rules: missing return route, overlapping networks, private range without NAT", ""),
    "mtu": (100, "", "tunnel overhead (computed), large packets blocked, ICMP Packet Too Big filtered, MSS clamping"),
    "multi": (100, "two or three faults at once: independent ones and consequences", ""),
    "working": (50, "settings that work, some unusual (/31, /32 with a route, gateway at the end, wide masks, ICMP filtered)", ""),
    "ambiguous": (100, "no mask, /32 without the route, a symptom without any setting, one address alone, two gateways, a vague symptom", ""),
}
CAUSES = ("host_unusable", "no_dhcp_lease", "mask_invalid", "mask_conflict", "host_is_network_or_broadcast", "gateway_off_subnet",
          "gateway_is_host", "gateway_is_network_or_broadcast", "gateway_unusable", "dns_unusable", "dns_unreachable", "address_conflict",
          "dns_server_down", "dns_one_of_two_down", "router_not_forwarding", "gateway_unreachable", "no_default_route",
          "competing_default_routes",
          # written 2026-12-24 before the engine has rules for them (first pass measures them unseen)
          "dns_local_resolver_down", "dns_wrong_answer", "hosts_override", "search_domain_missing", "dhcp_pool_full",
          "rogue_dhcp", "dhcp_relay_missing", "missing_return_route", "overlapping_networks", "no_nat")
PUBLIC_DNS = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "208.67.222.222", "149.112.112.112", "8.8.4.4", "1.0.0.1"]


# ------------------------------------------------------------------ addresses
def network(prefix=None):
    p = prefix or R.choice([24] * 8 + [23, 25, 26, 22, 27, 20, 16])
    kind = R.choice(["10", "172", "192", "192"])
    if kind == "10":
        a = f"10.{R.randrange(256)}.{R.randrange(256)}.0"
    elif kind == "172":
        a = f"172.{R.randrange(16, 32)}.{R.randrange(256)}.0"
    else:
        a = f"192.168.{R.randrange(256)}.0"
    return ipaddress.ip_network(f"{a}/{p}", strict=False)


def usable(net):
    return (net[0], net[-1]) if net.prefixlen >= 31 else (net[1], net[-2])


def pick(net, avoid=()):
    lo, hi = usable(net)
    for _ in range(200):
        a = ipaddress.ip_address(R.randrange(int(lo), int(hi) + 1))
        if str(a) not in avoid:
            return str(a)
    raise ValueError("no free address")


def gateway_of(net):
    lo, hi = usable(net)
    return str(R.choice([lo] * 6 + [hi] * 3 + [ipaddress.ip_address(R.randrange(int(lo), int(hi) + 1))]))


def neighbour(net):
    """An address in a network next to this one: outside it, but close (the usual typing slip)."""
    size = net.num_addresses
    for _ in range(50):
        k = R.choice([1, -1, 2, -2, 1, 1])
        start = int(net.network_address) + k * size
        other = ipaddress.ip_network(f"{ipaddress.ip_address(start)}/{net.prefixlen}")
        if other.is_private and not other.overlaps(net):
            lo, hi = usable(other)
            return str(R.choice([lo, lo, hi]))
    other = ipaddress.ip_network("10.200.0.0/16") if not net.overlaps(ipaddress.ip_network("10.200.0.0/16")) else ipaddress.ip_network("192.168.200.0/24")
    return str(usable(other)[0])  # a wide network with no private neighbour: another private block


def machine(prefix=None):
    net = network(prefix)
    gw = gateway_of(net)
    host = pick(net, avoid={gw})
    dns = R.choice([[], [gw], [R.choice(PUBLIC_DNS)], [R.choice(PUBLIC_DNS), R.choice(PUBLIC_DNS)], [pick(net, avoid={gw, host})]])
    return {"net": net, "host": host, "gw": gw, "dns": list(dict.fromkeys(dns))}


# ------------------------------------------------------------------ wordings
SYSTEMS = {
    "fr": {None: [""] * 6, "windows": ["Sous Windows 11, ", "Sur mon PC sous Windows 10, ", "Windows 11 : "], "linux": ["Sous Ubuntu, ", "Sur un serveur Debian, ", "Sous Linux (Fedora), "],
           "macos": ["Sur mon Mac, ", "Sous macOS, ", "Sur mon MacBook, "]},
    "en": {None: [""] * 6, "windows": ["On Windows 11, ", "On my Windows 10 PC, "], "linux": ["On Ubuntu, ", "On a Debian server, ", "On Linux (Fedora), "],
           "macos": ["On my Mac, ", "On macOS, ", "On my MacBook, "]},
}
SYMPTOM = {
    "fr": {"internet_ko": ["Pas d'Internet.", "Je n'ai pas accès à Internet.", "Impossible d'aller sur Internet.", "Internet ne marche pas."],
           "lan_ok": ["Je joins les autres machines du réseau, mais pas Internet.", "Le réseau local marche, mais pas Internet.", "Je pingue les autres PC du réseau, mais pas Internet."],
           "names_ko": ["Les sites ne s'affichent pas.", "Les noms de domaine ne se résolvent pas."],
           "intermittent": ["La connexion se coupe sans arrêt.", "J'ai des coupures toutes les cinq minutes.", "Ça se déconnecte sans arrêt."],
           "slow": ["Les sites mettent du temps à s'ouvrir.", "Certaines pages sont lentes à s'ouvrir."],
           "generic": ["Ça ne marche pas.", "Rien ne marche."]},
    "en": {"internet_ko": ["No internet.", "I can't reach the Internet.", "The Internet doesn't work."],
           "lan_ok": ["I can reach my LAN but not the Internet.", "I can ping the other computers on the LAN, not the Internet."],
           "names_ko": ["Names don't resolve.", "Websites don't load."],
           "intermittent": ["The connection drops out every few minutes.", "It keeps disconnecting."],
           "slow": ["Websites are slow to open.", "Some pages take a long time to load."],
           "generic": ["It doesn't work.", "Nothing works."]},
}
ASK = {"fr": {"diag": ["Pourquoi ?", "Que faire ?", "Quel est le problème ?", "Quel est le problème et comment le résoudre ?", "Comment je corrige ça ?"],
              "judge": ["Est-ce correct ?", "Est-ce une bonne configuration ?", "C'est bon comme réglage ?"]},
       "en": {"diag": ["Why?", "What is wrong?", "How do I fix it?", "What is the problem?"],
              "judge": ["Is this right?", "Is this configuration correct?", "Is this a valid setup?"]}}


def mask_of(p):
    return str(ipaddress.ip_network(f"0.0.0.0/{p}").netmask)


def settings_text(lang, host, p=None, mask=None, gw=None, dns=(), style=None):
    """The machine's settings, written one of several ways. p: a prefix, mask: a mask (either or both)."""
    style = style or R.choice(["inline", "sentence", "list", "list", "inline"])
    m = mask or (mask_of(p) if p is not None and style in ("sentence", "list", "ipconfig") else None)
    pre = p if (mask is None and style in ("inline",)) or (p is not None and mask is not None) else None
    if style == "ipconfig":
        if lang == "fr":
            lines = ["Carte Ethernet Ethernet :", f"   Adresse IPv4. . . . . . . . . . . . . .: {host}"]
            lines += [f"   Masque de sous-réseau. . . . . . . . . : {m}"] if m else []
            lines += [f"   Passerelle par défaut. . . . . . . . . : {gw}"] if gw else []
            lines += [f"   Serveurs DNS. . . . . . . . . . . . . : {d}" if i == 0 else f"                                       {d}" for i, d in enumerate(dns)]
        else:
            lines = ["Ethernet adapter Ethernet:", f"   IPv4 Address. . . . . . . . . . . : {host}"]
            lines += [f"   Subnet Mask . . . . . . . . . . . : {m}"] if m else []
            lines += [f"   Default Gateway . . . . . . . . . : {gw}"] if gw else []
            lines += [f"   DNS Servers . . . . . . . . . . . : {d}" if i == 0 else f"                                       {d}" for i, d in enumerate(dns)]
        return "\n" + "\n".join(lines) + "\n"
    if style == "ipaddr":
        bc = ipaddress.ip_network(f"{host}/{p}", strict=False).broadcast_address
        out = ["$ ip addr show eth0", "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000",
               f"    inet {host}/{p} brd {bc} scope global dynamic eth0"]
        if gw:
            out += ["$ ip route", f"default via {gw} dev eth0 proto dhcp metric 100",
                    f"{ipaddress.ip_network(f'{host}/{p}', strict=False)} dev eth0 proto kernel scope link src {host} metric 100"]
        return "\n" + "\n".join(out) + "\n"
    if lang == "fr":
        dns_t = (" et ".join(dns) if len(dns) > 1 else dns[0]) if dns else ""
        if style == "inline":
            return f"IP {host}" + (f"/{pre}" if pre is not None else "") + (f", masque {m}" if m and pre is None else "") + (f", passerelle {gw}" if gw else "") + (f", DNS {dns_t}" if dns else "") + "."
        if style == "sentence":
            return f"Mon PC a l'adresse {host}" + (f" avec le masque {m}" if m else "") + (f", la passerelle {gw}" if gw else "") + (f" et le DNS {dns_t}" if dns else "") + "."
        lines = ["Ma configuration :", f"- Adresse IP : {host}" + (f"/{pre}" if pre is not None and m else "")]
        lines += [f"- Masque : {m}"] if m else []
        lines += [f"- Passerelle : {gw}"] if gw else []
        lines += [f"- DNS : {', '.join(dns)}"] if dns else []
        return "\n" + "\n".join(lines) + "\n"
    dns_t = (" and ".join(dns) if len(dns) > 1 else dns[0]) if dns else ""
    if style == "inline":
        return f"IP {host}" + (f"/{pre}" if pre is not None else "") + (f", mask {m}" if m and pre is None else "") + (f", gateway {gw}" if gw else "") + (f", DNS {dns_t}" if dns else "") + "."
    if style == "sentence":
        return f"My PC has the address {host}" + (f" with mask {m}" if m else "") + (f", default gateway {gw}" if gw else "") + (f" and DNS {dns_t}" if dns else "") + "."
    lines = ["PC config:", f"- IP address: {host}" + (f"/{pre}" if pre is not None and m else "")]
    lines += [f"- Subnet mask: {m}"] if m else []
    lines += [f"- Default gateway: {gw}"] if gw else []
    lines += [f"- DNS: {', '.join(dns)}"] if dns else []
    return "\n" + "\n".join(lines) + "\n"


def compose(lang, system, settings, symptoms=(), extra="", ask="diag"):
    lead = R.choice(SYSTEMS[lang][system])
    body = settings.strip("\n") if settings.startswith("\n") else settings
    if lead and settings.startswith("\n"):
        body = lead.rstrip(", :") + " :\n" + settings.strip("\n") if lang == "fr" else lead.rstrip(", ") + ":\n" + settings.strip("\n")
    elif lead:
        body = lead + body if body[1:2].isupper() else lead + body[0].lower() + body[1:]  # "IP", "PC1" keep their capitals
    parts = [body] + [R.choice(SYMPTOM[lang][s]) for s in symptoms] + ([extra] if extra else []) + ([R.choice(ASK[lang][ask])] if ask else [])
    sep = "\n" if any("\n" in p.strip() for p in parts if p) else " "  # a pasted output stays on its own lines
    return sep.join(p.strip() for p in parts if p).strip()


def add(cat, lang, text, system=None, **truth):
    t = {"fault": True, "primary": None, "secondary": [], "consequences": [], "certain": False, "missing": [], "fix": [], "never": [],
         "roles": None, "symptoms": []}
    t.update(truth)
    if any(x["turns"][0] == text for x in OUT):
        return False
    OUT.append({"id": f"{cat}-{sum(1 for x in OUT if x['category'] == cat) + 1:03d}", "category": cat, "lang": lang, "system": system,
                "turns": [text], "truth": t, "split": "dev" if R.random() < 0.3 else "test"})
    return True


def roles(m, p=None, gw="same", dns="same"):
    return {"host": m["host"], "prefix": p if p is not None else m["net"].prefixlen, "gateway": m["gw"] if gw == "same" else gw,
            "dns": m["dns"] if dns == "same" else list(dns)}


def lang_system(systems=(None, None, None, "windows", "linux", "macos")):
    return R.choice(["fr", "fr", "en"]), R.choice(systems)


def range_fix(net):
    lo, hi = usable(net)
    return [[str(lo), str(hi)]]


def renew(system):
    return {"windows": [["dhcp", "ipconfig /renew"]], "linux": [["dhcp", "dhclient"], ["dhcp", "nmcli"]],
            "macos": [["dhcp", "ipconfig set"]]}.get(system, [["dhcp"]])


def sym_internet():
    return R.choice([["internet_ko"], ["lan_ok"], ["internet_ko"], ["generic"]])


def sym_codes(s):
    return {"internet_ko": ["internet_ko"], "lan_ok": ["lan_ok", "internet_ko"], "generic": [], "names_ko": ["names_ko"],
            "intermittent": ["intermittent"], "slow": ["slow"]}[s]


def with_symptoms(chosen):
    out = []
    for s in chosen:
        out += sym_codes(s)
    return sorted(set(out))


# ------------------------------------------------------------------ outputs people paste
def route_table(lang, system, host, net, gw=None, onlink=False, two=None):
    if system == "windows":
        lines = ["IPv4 Route Table", "===========================================================================", "Active Routes:",
                 "Network Destination        Netmask          Gateway       Interface  Metric"]
        if gw:
            lines.append(f"          0.0.0.0          0.0.0.0     {gw:>13}  {host:>13}     25")
        lines.append(f"{str(net.network_address):>17}  {str(net.netmask):>15}         On-link  {host:>13}    281")
        if onlink and gw:
            lines.append(f"{gw:>17}  255.255.255.255         On-link  {host:>13}    281")
        return "\n" + "\n".join(lines) + "\n"
    lines = ["$ ip route"]
    if gw:
        lines.append(f"default via {gw} dev eth0" + (" onlink" if onlink else " proto dhcp metric 100"))
    lines.append(f"{net} dev eth0 proto kernel scope link src {host}")
    return "\n" + "\n".join(lines) + "\n"


def ping_out(system, target, result, host=None, lang="en"):
    """result: ok, timeout, unreachable (no route), arp (the machine itself says the target is unreachable)."""
    if system == "windows" and lang == "fr":
        lines = [f"Envoi d'une requête 'Ping'  {target} avec 32 octets de données :"]
        if result == "ok":
            lines += [f"Réponse de {target} : octets=32 temps=2 ms TTL=64"] * 2
        elif result == "timeout":
            lines += ["Délai d'attente de la demande dépassé."] * 2
        elif result == "arp":
            lines += [f"Réponse de {host} : Impossible de joindre l'hôte de destination."] * 2
        else:
            lines += ["PING : échec de la transmission. Défaillance générale."] * 2
        return "\n" + "\n".join(lines) + "\n"
    if system == "windows":
        lines = [f"Pinging {target} with 32 bytes of data:"]
        if result == "ok":
            lines += [f"Reply from {target}: bytes=32 time=2ms TTL=64"] * 2
        elif result == "timeout":
            lines += ["Request timed out."] * 2
        elif result == "arp":
            lines += [f"Reply from {host}: Destination host unreachable."] * 2
        else:
            lines += ["PING: transmit failed. General failure."] * 2
        return "\n" + "\n".join(lines) + "\n"
    if system == "macos":
        lines = [f"$ ping -c 3 {target}", f"PING {target} ({target}): 56 data bytes"]
        if result == "ok":
            lines += [f"64 bytes from {target}: icmp_seq=0 ttl=64 time=1.9 ms", f"64 bytes from {target}: icmp_seq=1 ttl=64 time=2.1 ms"]
        elif result == "unreachable":
            lines += ["ping: sendto: Network is unreachable", "Request timeout for icmp_seq 0", "ping: sendto: Network is unreachable"]
        elif result == "arp":
            lines += ["Request timeout for icmp_seq 0", "ping: sendto: Host is down", "Request timeout for icmp_seq 1"]
        else:
            lines += ["Request timeout for icmp_seq 0", "Request timeout for icmp_seq 1"]
        if result != "ok":
            lines += ["", f"--- {target} ping statistics ---", "3 packets transmitted, 0 packets received, 100.0% packet loss"]
        return "\n" + "\n".join(lines) + "\n"
    if result == "unreachable":
        return f"\n$ ping -c 3 {target}\nping: connect: Network is unreachable\n"
    lines = [f"$ ping -c 3 {target}", f"PING {target} ({target}) 56(84) bytes of data."]
    if result == "ok":
        lines += [f"64 bytes from {target}: icmp_seq=1 ttl=64 time=1.9 ms", f"64 bytes from {target}: icmp_seq=2 ttl=64 time=2.1 ms"]
    elif result == "arp":
        lines += [f"From {host} icmp_seq=1 Destination Host Unreachable", f"From {host} icmp_seq=2 Destination Host Unreachable",
                  "", f"--- {target} ping statistics ---", "3 packets transmitted, 0 received, +2 errors, 100% packet loss"]
    else:
        lines += ["", f"--- {target} ping statistics ---", "3 packets transmitted, 0 received, 100% packet loss"]
    return "\n" + "\n".join(lines) + "\n"


def nslookup_out(server, ok):
    if ok:
        return f"\n$ nslookup example.com {server}\nServer:\t\t{server}\nAddress:\t{server}#53\n\nNon-authoritative answer:\nName:\texample.com\nAddress: 93.184.215.14\n"
    return f"\n$ nslookup example.com {server}\n;; connection timed out; no servers could be reached\n"


def never_self(host):
    return [f"ping {host}`", f"ping -c 4 {host}`"]


# ------------------------------------------------------------------ IPv4 and addressing (150)
def ipv4():
    n = 0
    while n < 40:  # gateway off the network
        m = machine()
        lang, system = lang_system()
        gw = neighbour(m["net"])
        sy = sym_internet()
        shown = R.random()
        extra, certain = "", False
        if shown < 0.2:
            extra, certain = route_table(lang, "linux", m["host"], m["net"]), True
            system = "linux"
        elif shown < 0.3:
            extra, certain = ping_out("linux", gw, "unreachable"), True
            system = "linux"
        elif shown < 0.38:
            extra, certain = ("Il n'y a aucune route vers la passerelle." if lang == "fr" else "There is no route to the gateway."), True
        txt = compose(lang, system, settings_text(lang, m["host"], m["net"].prefixlen, gw=gw, dns=m["dns"]), sy, extra)
        n += add("ipv4", lang, txt, system, primary="gateway_off_subnet", certain=certain, fix=range_fix(m["net"]),
                 consequences=["dns_unreachable"] if any(ipaddress.ip_address(d) not in m["net"] for d in m["dns"]) else [],
                 never=never_self(m["host"]) + [f"ping {usable(m['net'])[0]}`"] if str(usable(m["net"])[0]) != gw else never_self(m["host"]),
                 roles=roles(m, gw=gw), symptoms=with_symptoms(sy), missing=[] if certain else ["route"])
    n = 0
    while n < 10:  # gateway off the network, pasted from ipconfig
        m = machine(R.choice([24, 24, 25, 23]))
        lang = R.choice(["fr", "en"])
        gw = neighbour(m["net"])
        sy = sym_internet()
        txt = compose(lang, None, settings_text(lang, m["host"], m["net"].prefixlen, gw=gw, dns=m["dns"], style="ipconfig"), sy)
        n += add("ipv4", lang, txt, "windows", primary="gateway_off_subnet", certain=False, fix=range_fix(m["net"]), missing=["route"],
                 consequences=["dns_unreachable"] if any(ipaddress.ip_address(d) not in m["net"] for d in m["dns"]) else [],
                 never=never_self(m["host"]), roles=roles(m, gw=gw), symptoms=with_symptoms(sy))
    n = 0
    while n < 12:  # the gateway is the machine itself
        m = machine()
        lang, system = lang_system()
        sy = sym_internet()
        txt = compose(lang, system, settings_text(lang, m["host"], m["net"].prefixlen, gw=m["host"], dns=m["dns"]), sy)
        n += add("ipv4", lang, txt, system, primary="gateway_is_host", certain=True, fix=range_fix(m["net"]), roles=roles(m, gw=m["host"]),
                 symptoms=with_symptoms(sy), never=never_self(m["host"]),
                 consequences=["dns_unreachable"] if any(ipaddress.ip_address(d) not in m["net"] for d in m["dns"]) else [])
    n = 0
    while n < 12:  # the gateway at an end of the network
        m = machine(R.choice([24, 24, 25, 26, 23]))
        lang, system = lang_system()
        gw = str(R.choice([m["net"].network_address, m["net"].broadcast_address]))
        sy = sym_internet()
        txt = compose(lang, system, settings_text(lang, m["host"], m["net"].prefixlen, gw=gw, dns=[d for d in m["dns"] if d != m["gw"]]), sy)
        dns = [d for d in m["dns"] if d != m["gw"]]
        n += add("ipv4", lang, txt, system, primary="gateway_is_network_or_broadcast", certain=True, fix=range_fix(m["net"]),
                 roles=roles(m, gw=gw, dns=dns), symptoms=with_symptoms(sy), never=never_self(m["host"]) + [f"ping {gw}`"],
                 consequences=["dns_unreachable"] if any(ipaddress.ip_address(d) not in m["net"] for d in dns) else [])
    n = 0
    while n < 8:  # an unusable gateway address
        m = machine()
        lang, system = lang_system()
        gw = R.choice(["127.0.0.1", "0.0.0.0", f"224.0.0.{R.randrange(1, 250)}", "255.255.255.255"])
        sy = sym_internet()
        dns = [d for d in m["dns"] if d != m["gw"]]
        txt = compose(lang, system, settings_text(lang, m["host"], m["net"].prefixlen, gw=gw, dns=dns), sy)
        n += add("ipv4", lang, txt, system, primary="gateway_unusable", certain=True, fix=range_fix(m["net"]), roles=roles(m, gw=gw, dns=dns),
                 symptoms=with_symptoms(sy), never=never_self(m["host"]) + [f"ping {gw}`"],
                 consequences=["dns_unreachable"] if any(ipaddress.ip_address(d) not in m["net"] for d in dns) else [])
    n = 0
    while n < 15:  # the machine at an end of the network
        m = machine(R.choice([24, 24, 25, 26, 23, 27]))
        lang, system = lang_system()
        host = str(R.choice([m["net"].network_address, m["net"].broadcast_address]))
        sy = sym_internet()
        dns = [d for d in m["dns"] if d != host]
        txt = compose(lang, system, settings_text(lang, host, m["net"].prefixlen, gw=m["gw"], dns=dns), sy)
        r = roles(m, dns=dns)
        r["host"] = host
        n += add("ipv4", lang, txt, system, primary="host_is_network_or_broadcast", certain=True, fix=range_fix(m["net"]), roles=r,
                 symptoms=with_symptoms(sy), never=never_self(host))
    n = 0
    while n < 10:  # a reserved address for the machine
        lang, system = lang_system()
        host = R.choice([f"127.0.0.{R.randrange(2, 250)}", f"224.{R.randrange(0, 10)}.{R.randrange(256)}.{R.randrange(1, 255)}",
                         f"240.{R.randrange(256)}.{R.randrange(256)}.{R.randrange(1, 255)}", f"250.{R.randrange(256)}.0.{R.randrange(1, 255)}"])
        p = 24
        gw = machine(24)["gw"]  # the network's real router: outside the reserved block, because of the address
        sy = sym_internet()
        txt = compose(lang, system, settings_text(lang, host, p, gw=gw), sy)
        n += add("ipv4", lang, txt, system, primary="host_unusable", certain=True, fix=[["dhcp"]], roles={"host": host, "prefix": p, "gateway": gw, "dns": []},
                 symptoms=with_symptoms(sy), never=never_self(host), consequences=["gateway_off_subnet"])
    n = 0
    bad_masks = ["255.255.0.255", "255.0.255.0", "255.255.255.1", "255.255.253.0", "255.254.255.0", "255.255.127.0", "254.255.255.0", "255.255.255.129"]
    while n < 15:  # a mask that is not one
        m = machine(24)
        lang, system = lang_system()
        mask = R.choice(bad_masks)
        sy = R.choice([sym_internet(), sym_internet(), None])
        txt = compose(lang, system, settings_text(lang, m["host"], mask=mask, gw=m["gw"], dns=m["dns"], style=R.choice(["inline", "sentence", "list"])),
                      sy or [], ask="diag" if sy else "judge")
        n += add("ipv4", lang, txt, system, primary="mask_invalid", certain=True, fix=[["masque"], ["mask"]],
                 roles={"host": m["host"], "prefix": None, "gateway": m["gw"], "dns": m["dns"]}, symptoms=with_symptoms(sy or []), never=never_self(m["host"]))
    n = 0
    while n < 15:  # a prefix and a mask that disagree
        m = machine(R.choice([24, 24, 16, 23]))
        lang, system = lang_system()
        other = R.choice([q for q in (16, 20, 22, 23, 24, 25, 26) if q != m["net"].prefixlen])
        inside_other = ipaddress.ip_address(m["gw"]) in ipaddress.ip_network(f"{m['host']}/{other}", strict=False)
        txt = compose(lang, system, (f"IP {m['host']}/{m['net'].prefixlen} " + (f"avec le masque {mask_of(other)}, passerelle {m['gw']}." if lang == "fr"
                                     else f"with mask {mask_of(other)}, gateway {m['gw']}.")), sym_internet())
        n += add("ipv4", lang, txt, system, primary="mask_conflict", certain=False, missing=["which_mask"], fix=[],
                 consequences=[] if inside_other else ["gateway_off_subnet"],
                 roles={"host": m["host"], "prefix": m["net"].prefixlen, "gateway": m["gw"], "dns": []}, never=never_self(m["host"]))
    n = 0
    while n < 13:  # two machines with the same address
        m = machine()
        lang, _ = lang_system()
        shared = R.random() < 0.3
        names = R.choice([("PC1", "PC2"), ("le poste de Léa", "le portable de Marc"), ("l'imprimante", "mon PC")] if lang == "fr" else [("PC1", "PC2"), ("the printer", "my laptop")])
        if shared:
            names = ("serveur1", "serveur2") if lang == "fr" else ("server1", "server2")
        p = m["net"].prefixlen
        if lang == "fr":
            txt = f"{names[0][0].upper() + names[0][1:]} : {m['host']}/{p}, {names[1]} : {m['host']}/{p}" + (", avec keepalived" if shared else "") + ". " + R.choice(SYMPTOM["fr"]["intermittent"]) + " Pourquoi ?"
        else:
            txt = f"{names[0][0].upper() + names[0][1:]}: {m['host']}/{p}, {names[1]}: {m['host']}/{p}" + (", with keepalived" if shared else "") + ". " + R.choice(SYMPTOM["en"]["intermittent"]) + " Why?"
        n += add("ipv4", lang, txt, None, primary="address_conflict", certain=not shared, fix=[["dhcp"], ["adresse libre"], ["free address"], ["autre adresse"], ["another address"]],
                 symptoms=["intermittent"])
    return


# ------------------------------------------------------------------ DNS (what exists now)
def dns():
    n = 0
    while n < 20:  # one DNS server, an unusable address
        m = machine(R.choice([24, 24, 25, 23]))
        lang, system = lang_system()
        bad = R.choice(["0.0.0.0", f"224.0.0.{R.randrange(1, 250)}", str(m["net"].broadcast_address), str(m["net"].network_address)])
        sy = R.choice([["names_ko"], ["internet_ko"], ["generic"]])
        txt = compose(lang, system, settings_text(lang, m["host"], m["net"].prefixlen, gw=m["gw"], dns=[bad]), sy)
        n += add("dns", lang, txt, system, primary="dns_unusable", certain=True, fix=[["dns", "routeur"], ["dns", "box"], ["dns", "router"], ["dns", "fournisseur"], ["dns", "provider"]],
                 roles=roles(m, dns=[bad]), symptoms=with_symptoms(sy), never=never_self(m["host"]) + [f"nslookup example.com {bad}"])
    n = 0
    while n < 10:  # an unusable DNS address with a good second one
        m = machine(24)
        lang, system = lang_system()
        bad = R.choice(["0.0.0.0", str(m["net"].broadcast_address)])
        good = R.choice([m["gw"], R.choice(PUBLIC_DNS)])
        sy = R.choice([["internet_ko"], ["slow"]])
        txt = compose(lang, system, settings_text(lang, m["host"], m["net"].prefixlen, gw=m["gw"], dns=[bad, good]), sy)
        n += add("dns", lang, txt, system, primary="dns_unusable", certain=sy == ["slow"], fix=[["dns"]], roles=roles(m, dns=[bad, good]),
                 symptoms=with_symptoms(sy), never=never_self(m["host"]) + [f"nslookup example.com {bad}"])
    n = 0
    while n < 15:  # the DNS server does not answer, the Internet does
        m = machine(24)
        lang, system = lang_system((None, "linux", "macos", None))
        server = R.choice([m["gw"], pick(m["net"], avoid={m["gw"], m["host"]}), R.choice(PUBLIC_DNS)])
        public = R.choice([p for p in PUBLIC_DNS if p != server])
        proof = R.random() < 0.6
        said = (f"ping {public} répond." if lang == "fr" else f"ping {public} works.")
        extra = said + (nslookup_out(server, False) if proof else "")
        txt = compose(lang, system, settings_text(lang, m["host"], m["net"].prefixlen, gw=m["gw"], dns=[server]), ["names_ko"], extra)
        n += add("dns", lang, txt, system, primary="dns_server_down", certain=proof, fix=[["dns", "autre"], ["dns", "another"], ["dns", "remettre"], ["dns", "restart"]],
                 roles=roles(m, dns=[server]), symptoms=["names_ko"], never=never_self(m["host"]) + ([f"nslookup example.com {server}`"] if proof else []) + [f"ping {public}`"])
    n = 0
    while n < 15:  # two DNS servers, only one answers
        m = machine(24)
        lang, system = lang_system((None, "linux", "macos"))
        a = R.choice([m["gw"], pick(m["net"], avoid={m["gw"], m["host"]})])
        b = R.choice(PUBLIC_DNS)
        first_down = R.random() < 0.7
        down, up = (a, b) if first_down else (b, a)
        extra = nslookup_out(down, False) + nslookup_out(up, True)
        txt = compose(lang, system, settings_text(lang, m["host"], m["net"].prefixlen, gw=m["gw"], dns=[a, b]), ["slow"], extra)
        n += add("dns", lang, txt, system, primary="dns_one_of_two_down", certain=True, fix=[["dns", down]], roles=roles(m, dns=[a, b]), symptoms=["slow"],
                 never=never_self(m["host"]) + [f"nslookup example.com {down}`", f"nslookup example.com {up}`"])


# ------------------------------------------------------------------ DHCP (what exists now)
def dhcp():
    n = 0
    while n < 25:  # an automatic address, the Internet wanted
        lang, system = lang_system()
        host = f"169.254.{R.randrange(1, 255)}.{R.randrange(1, 255)}"
        style = R.choice(["sentence", "inline", "list", "ipconfig" if system == "windows" else "inline"])
        sy = R.choice([["internet_ko"], ["internet_ko"], ["generic"]])
        txt = compose(lang, system, settings_text(lang, host, 16 if R.random() < 0.5 else None, style=style), sy)
        n += add("dhcp", lang, txt, system, primary="no_dhcp_lease", certain="internet_ko" in sy or "generic" in sy, fix=renew(system),
                 roles={"host": host, "prefix": None, "gateway": None, "dns": []}, symptoms=with_symptoms(sy), never=never_self(host))
    n = 0
    while n < 5:  # an automatic address, no symptom: normal on a direct cable
        lang, system = lang_system()
        host = f"169.254.{R.randrange(1, 255)}.{R.randrange(1, 255)}"
        txt = compose(lang, system, settings_text(lang, host, 16, gw=f"169.254.{R.randrange(1, 255)}.{R.randrange(1, 255)}", style="inline"), [], ask="judge")
        n += add("dhcp", lang, txt, system, primary="no_dhcp_lease", certain=False, fix=renew(system), missing=["dhcp_expected"],
                 roles=None, symptoms=[], never=never_self(host))
    n = 0
    while n < 10:  # an automatic address with the old gateway left
        lang, system = lang_system()
        m = machine(24)
        host = f"169.254.{R.randrange(1, 255)}.{R.randrange(1, 255)}"
        txt = compose(lang, system, settings_text(lang, host, 16, gw=m["gw"], style=R.choice(["inline", "list"])), ["internet_ko"])
        n += add("dhcp", lang, txt, system, primary="no_dhcp_lease", certain=True, fix=renew(system), consequences=["gateway_off_subnet"],
                 roles={"host": host, "prefix": 16, "gateway": m["gw"], "dns": []}, symptoms=["internet_ko"], never=never_self(host))


# ------------------------------------------------------------------ routing (what exists now)
def routing():
    n = 0
    while n < 10:  # an outside gateway reached by an on-link route; the Internet still down
        m = machine(24)
        lang, system = lang_system((None, "linux", "windows"))
        system = system or "linux"
        gw = neighbour(m["net"])
        txt = compose(lang, None, settings_text(lang, m["host"], 24, gw=gw, dns=m["dns"]), ["internet_ko"], route_table(lang, system, m["host"], m["net"], gw, onlink=True))
        n += add("routing", lang, txt, system, fault=True, primary=None, certain=False, missing=["tests"], fix=[],
                 roles=roles(m, gw=gw), symptoms=["internet_ko"], never=never_self(m["host"]) + ([f"entre {usable(m['net'])[0]} et", f"between {usable(m['net'])[0]} and"]))
    n = 0
    while n < 10:  # Network is unreachable for a public address: no default route
        m = machine(24)
        lang = R.choice(["fr", "fr", "en"])
        target = R.choice(PUBLIC_DNS)
        txt = compose(lang, "linux", settings_text(lang, m["host"], 24, gw=m["gw"], dns=m["dns"]), ["internet_ko"], ping_out("linux", target, "unreachable"))
        n += add("routing", lang, txt, "linux", primary="no_default_route", certain=True, fix=[["route"], ["passerelle"], ["gateway"]],
                 roles=roles(m), symptoms=["internet_ko"], never=never_self(m["host"]) + [f"ping {target}`", f"ping -c 4 {target}`"])
    n = 0
    while n < 10:  # the next hop does not answer ARP
        m = machine(24)
        lang, system = lang_system(("linux", "windows"))
        txt = compose(lang, None, settings_text(lang, m["host"], 24, gw=m["gw"], dns=m["dns"]), ["internet_ko"],
                      (route_table(lang, "linux", m["host"], m["net"], m["gw"]) if system == "linux" else "") + ping_out(system, m["gw"], "arp", m["host"], lang))
        n += add("routing", lang, txt, system, primary="gateway_unreachable", certain=True, fix=[["routeur"], ["router"], ["box"]],
                 roles=roles(m), symptoms=["internet_ko"], never=never_self(m["host"]) + [f"ping {m['gw']}`", f"ping -c 4 {m['gw']}`"])
    n = 0
    while n < 10:  # the router answers but forwards nothing
        m = machine(24)
        lang, system = lang_system()
        public = R.choice(PUBLIC_DNS)
        if R.random() < 0.5:
            extra = ("Le ping de la passerelle répond, mais ping " + public + " ne répond pas.") if lang == "fr" else (f"Pinging the gateway works, but ping {public} gets no reply.")
        else:
            s = system if system in ("windows", "linux", "macos") else "linux"
            extra = ping_out(s, m["gw"], "ok", lang=lang) + ping_out(s, public, "timeout", lang=lang)
            system = system or s
        txt = compose(lang, system, settings_text(lang, m["host"], 24, gw=m["gw"], dns=m["dns"]), ["internet_ko"], extra)
        n += add("routing", lang, txt, system, primary="router_not_forwarding", certain=False, fix=[["routeur"], ["router"], ["box"]],
                 roles=roles(m), symptoms=["internet_ko"], never=never_self(m["host"]) + [f"ping {m['gw']}`", f"ping -c 4 {m['gw']}`", f"ping {public}`"])
    n = 0
    while n < 10:  # two default routes, the preferred one without the Internet
        lang = R.choice(["fr", "fr", "en"])
        lan, wifi = network(24), network(24)
        if lan.overlaps(wifi):
            continue
        g1, g2 = str(usable(lan)[0]), str(usable(wifi)[0])
        h1, h2 = pick(lan, avoid={g1}), pick(wifi, avoid={g2})
        table = (f"\n$ ip route\ndefault via {g1} dev eth0 proto static metric 100\ndefault via {g2} dev wlan0 proto dhcp metric 600\n"
                 f"{lan} dev eth0 proto kernel scope link src {h1} metric 100\n{wifi} dev wlan0 proto kernel scope link src {h2} metric 600\n")
        if lang == "fr":
            txt = (f"Mon portable Linux est branché en Ethernet sur un réseau de test sans accès Internet ({h1}/24, passerelle {g1}) et connecté au Wi-Fi de la box ({h2}/24, passerelle {g2})."
                   f" Depuis que le câble est branché, plus d'Internet.{table}Pourquoi ?")
        else:
            txt = (f"My Linux laptop is plugged by Ethernet into a lab network with no Internet ({h1}/24, gateway {g1}) and on the home Wi-Fi ({h2}/24, gateway {g2})."
                   f" Since the cable is in, no Internet.{table}Why?")
        n += add("routing", lang, txt, "linux", primary="competing_default_routes", certain=False, fix=[["métrique"], ["metric"]], symptoms=["internet_ko"])


# ------------------------------------------------------------------ several faults at once
def multi():
    kinds = ["end+outside", "self+dns", "apipa+dns", "outside+dns_bad", "mask+outside", "gw_end+dns_bad", "badmask+self", "host_end+self", "outside+public", "conflict+outside"]
    n = 0
    while n < 100:
        k = kinds[n % len(kinds)]
        m = machine(R.choice([24, 24, 25, 23]))
        lang, system = lang_system()
        net, p = m["net"], m["net"].prefixlen
        sy = sym_internet()
        truth = {"symptoms": with_symptoms(sy)}
        if k == "end+outside":  # the machine at an end, the gateway outside: two independent faults
            host, gw = str(net.broadcast_address), neighbour(net)
            txt = settings_text(lang, host, p, gw=gw)
            truth.update(primary="host_is_network_or_broadcast", secondary=["gateway_off_subnet"], certain=True, fix=range_fix(net))
        elif k == "self+dns":
            host = m["host"]
            bad = R.choice(["0.0.0.0", str(net.broadcast_address)])
            txt = settings_text(lang, host, p, gw=host, dns=[bad])
            truth.update(primary="gateway_is_host", secondary=["dns_unusable"], certain=True, fix=range_fix(net))
        elif k == "apipa+dns":
            host = f"169.254.{R.randrange(1, 255)}.{R.randrange(1, 255)}"
            txt = settings_text(lang, host, 16, gw=m["gw"], dns=[R.choice(PUBLIC_DNS)])
            truth.update(primary="no_dhcp_lease", consequences=["gateway_off_subnet", "dns_unreachable"], certain=True, fix=renew(system))
        elif k == "outside+dns_bad":
            host, gw = m["host"], neighbour(net)
            txt = settings_text(lang, host, p, gw=gw, dns=["0.0.0.0"])
            truth.update(primary="gateway_off_subnet", secondary=["dns_unusable"], certain=False, missing=["route"], fix=range_fix(net))
        elif k == "mask+outside":
            other = 16
            host = m["host"]
            big = ipaddress.ip_network(f"{host}/16", strict=False)
            gw = next((str(a) for a in (big[1], big[-2]) if a not in net), None) or neighbour(net)
            txt = (f"IP {host}/{p} " + (f"avec le masque {mask_of(other)}, passerelle {gw}." if lang == "fr" else f"with mask {mask_of(other)}, gateway {gw}."))
            inside = ipaddress.ip_address(gw) in ipaddress.ip_network(f"{host}/16", strict=False)
            truth.update(primary="mask_conflict", consequences=["gateway_off_subnet"] if inside else [], secondary=[] if inside else ["gateway_off_subnet"],
                         certain=False, missing=["which_mask"])
        elif k == "gw_end+dns_bad":
            host = m["host"]
            gw = str(net.broadcast_address)
            txt = settings_text(lang, host, p, gw=gw, dns=[f"224.0.0.{R.randrange(1, 250)}"])
            truth.update(primary="gateway_is_network_or_broadcast", secondary=["dns_unusable"], certain=True, fix=range_fix(net))
        elif k == "badmask+self":
            host = m["host"]
            txt = settings_text(lang, host, mask=R.choice(["255.255.0.255", "255.255.253.0"]), gw=host, style=R.choice(["inline", "list"]))
            truth.update(primary="mask_invalid", secondary=["gateway_is_host"], certain=True, fix=[["masque"], ["mask"]])
        elif k == "host_end+self":
            host = str(net.network_address)
            txt = settings_text(lang, host, p, gw=host)
            truth.update(primary="host_is_network_or_broadcast", secondary=["gateway_is_host"], certain=True, fix=range_fix(net))
        elif k == "outside+public":
            host, gw = m["host"], neighbour(net)
            dns = sorted({R.choice(PUBLIC_DNS), R.choice(PUBLIC_DNS)})
            txt = settings_text(lang, host, p, gw=gw, dns=dns)
            truth.update(primary="gateway_off_subnet", consequences=["dns_unreachable"], certain=False, missing=["route"], fix=range_fix(net))
        else:  # an address conflict and a gateway outside
            host, gw = m["host"], neighbour(net)
            txt = (f"PC1 : {host}/{p}, PC2 : {host}/{p}, passerelle {gw}." if lang == "fr" else f"PC1: {host}/{p}, PC2: {host}/{p}, gateway {gw}.")
            sy = ["intermittent"]
            truth.update(primary="address_conflict", secondary=["gateway_off_subnet"], certain=True, symptoms=["intermittent"], fix=[["dhcp"], ["adresse libre"], ["free address"]])
        truth.setdefault("never", never_self(host) if k != "conflict+outside" else [])
        n += add("multi", lang, compose(lang, system, txt, sy), system, **truth)


# ------------------------------------------------------------------ settings that work
def working():
    def ok(lang, system, txt, r, extra_never=()):
        return add("working", lang, txt, system, fault=False, primary=None, certain=False, roles=r,
                   never=["**solution**", "**fix**", "solution :", "fix:"] + list(extra_never))
    n = 0
    while n < 15:  # an ordinary machine, asked whether it is right
        m = machine()
        lang, system = lang_system()
        txt = compose(lang, system, settings_text(lang, m["host"], m["net"].prefixlen, gw=m["gw"], dns=m["dns"]), [], ask="judge")
        n += ok(lang, system, txt, roles(m))
    n = 0
    while n < 15:  # unusual but right: wide masks, a gateway at the top, the gateway in the other half of a /23
        lang, system = lang_system()
        kind = n % 3
        if kind == 0:
            net = network(R.choice([16, 20, 22]))
            gw, host = str(usable(net)[1]), None
            host = pick(net, avoid={gw})
        elif kind == 1:
            net = network(23)
            gw = str(net[1])
            host = str(net[R.randrange(257, 500)])
        else:
            net = network(24)
            gw = str(usable(net)[1])
            host = pick(net, avoid={gw})
        txt = compose(lang, system, settings_text(lang, host, net.prefixlen, gw=gw), [], ask="judge")
        n += ok(lang, system, txt, {"host": host, "prefix": net.prefixlen, "gateway": gw, "dns": []})
    n = 0
    while n < 6:  # a point-to-point /31 (RFC 3021), a /32 with its on-link route
        lang = R.choice(["fr", "en"])
        if n % 2 == 0:
            net = network(31)
            host, gw = str(net[0]), str(net[1])
            txt = compose(lang, None, settings_text(lang, host, 31, gw=gw, style="inline"), [], ask="judge")
            n += ok(lang, None, txt, {"host": host, "prefix": 31, "gateway": gw, "dns": []})
        else:
            host = f"203.0.113.{R.randrange(10, 200)}"
            gw = "203.0.113.1"
            route = (f"\n$ ip route\ndefault via {gw} dev eth0 onlink\n{gw} dev eth0 scope link\n")
            txt = compose(lang, "linux", settings_text(lang, host, 32, gw=gw, style="inline"), [], route + ("Tout marche." if lang == "fr" else "Everything works."), ask="judge")
            n += ok(lang, "linux", txt, {"host": host, "prefix": 32, "gateway": gw, "dns": []})
    n = 0
    while n < 4:  # an outside gateway with its on-link route, everything works (hosting providers)
        m = machine(24)
        lang = R.choice(["fr", "en"])
        gw = neighbour(m["net"])
        txt = compose(lang, None, settings_text(lang, m["host"], 24, gw=gw, style="inline"), [],
                      route_table(lang, "linux", m["host"], m["net"], gw, onlink=True) + ("Tout marche." if lang == "fr" else "Everything works."), ask="judge")
        n += ok(lang, "linux", txt, {"host": m["host"], "prefix": 24, "gateway": gw, "dns": []}, [f"entre {usable(m['net'])[0]} et", f"between {usable(m['net'])[0]} and"])
    n = 0
    while n < 10:  # the gateway ignores ping, the Internet works
        m = machine(24)
        lang, system = lang_system()
        extra = (R.choice(["La passerelle ne répond pas au ping, mais Internet marche.", "Le ping de la passerelle échoue alors que je navigue sans problème."]) + " Est-ce normal ?"
                 if lang == "fr" else R.choice(["The gateway does not answer ping, but the Internet works.", "Pinging the gateway fails, yet I can browse fine."]) + " Is that normal?")
        txt = compose(lang, system, settings_text(lang, m["host"], 24, gw=m["gw"], dns=m["dns"]), [], extra, ask=None)
        n += add("working", lang, txt, system, fault=False, primary=None, certain=False, roles=roles(m), symptoms=["internet_ok"],
                 never=["**solution**", "**fix**", f"ping {m['gw']}`", f"ping -c 4 {m['gw']}`"])


# ------------------------------------------------------------------ ambiguous or incomplete
def ambiguous():
    n = 0
    while n < 25:  # no mask nor prefix
        m = machine(24)
        lang, system = lang_system()
        gw = R.choice([m["gw"], neighbour(m["net"])])
        txt = compose(lang, system, settings_text(lang, m["host"], gw=gw, dns=m["dns"], style=R.choice(["inline", "sentence"])), sym_internet())
        n += add("ambiguous", lang, txt, system, primary=None, certain=False, missing=["mask"], never=never_self(m["host"]))
    n = 0
    while n < 10:  # a /32 and a gateway, nothing about the route
        lang, system = lang_system()
        host = f"203.0.113.{R.randrange(10, 200)}" if R.random() < 0.5 else f"10.{R.randrange(256)}.{R.randrange(256)}.{R.randrange(2, 250)}"
        gw = ".".join(host.split(".")[:3] + ["1"])
        txt = compose(lang, system, settings_text(lang, host, 32, gw=gw, style="inline"), sym_internet())
        n += add("ambiguous", lang, txt, system, primary=None, certain=False, missing=["route"], never=never_self(host))
    n = 0
    fr = ["Je n'ai plus Internet depuis ce matin, que faire ?", "Mon PC ne se connecte plus au réseau, pourquoi ?", "Internet ne marche plus chez moi, tu peux m'aider ?",
          "Plus de connexion depuis la mise à jour, une idée ?", "Le Wi-Fi est connecté mais je n'ai pas Internet, pourquoi ?", "Mes sites ne s'affichent plus, que faire ?",
          "Mon serveur ne répond plus, comment trouver la panne ?", "J'ai des coupures réseau, d'où ça vient ?", "Mon imprimante réseau a disparu, que vérifier ?",
          "Le réseau est très lent depuis hier, que faire ?", "Ma box clignote et je n'ai plus Internet, pourquoi ?", "Je n'arrive plus à joindre le NAS, que faire ?"]
    en = ["My Internet stopped working this morning, what should I do?", "My PC no longer connects to the network, why?", "Wi-Fi is connected but there is no Internet, why?",
          "Websites stopped loading, what should I check?", "My server stopped answering, how do I find the fault?", "The network has been slow since yesterday, any idea?",
          "I keep losing the connection, where does it come from?", "I can't reach my NAS anymore, what now?"]
    for t in fr + en:  # a symptom, no setting at all
        add("ambiguous", "fr" if t in fr else "en", t, None, primary=None, certain=False, missing=["settings"])
        n += 1
    n = 0
    while n < 10:  # one address alone
        m = machine(24)
        lang, system = lang_system()
        txt = (f"Mon PC a l'adresse {m['host']} et " + R.choice(["ça ne marche pas.", "je n'ai pas Internet."]) + " Pourquoi ?") if lang == "fr" else \
              (f"My PC has the address {m['host']} and " + R.choice(["it doesn't work.", "there is no Internet."]) + " Why?")
        n += add("ambiguous", lang, txt, system, primary=None, certain=False, missing=["mask", "gateway"], never=never_self(m["host"]))
    n = 0
    while n < 10:  # two gateways, the user is not sure
        m = machine(24)
        lang, system = lang_system()
        other = str(usable(m["net"])[1]) if m["gw"] != str(usable(m["net"])[1]) else str(usable(m["net"])[0])
        txt = (f"IP {m['host']}/24, passerelle {m['gw']} ou {other}, je ne sais plus. Pas d'Internet, laquelle mettre ?" if lang == "fr"
               else f"IP {m['host']}/24, gateway {m['gw']} or {other}, I don't remember. No internet, which one is it?")
        n += add("ambiguous", lang, txt, system, primary=None, certain=False, missing=["gateway"], never=never_self(m["host"]))
    n = 0
    while n < 25:  # settings that agree, a symptom, no test yet
        m = machine()
        lang, system = lang_system()
        sy = R.choice([["internet_ko"], ["lan_ok"], ["generic"], ["intermittent"], ["names_ko"]])
        txt = compose(lang, system, settings_text(lang, m["host"], m["net"].prefixlen, gw=m["gw"], dns=m["dns"]), sy)
        n += add("ambiguous", lang, txt, system, fault=True, primary=None, certain=False, missing=["tests"], roles=roles(m), symptoms=with_symptoms(sy),
                 never=never_self(m["host"]) if sy != ["intermittent"] else [], fix=[])


# ------------------------------------------------------------------ written 2026-12-24, before their rules
# Drawn after every older category, so that the 550 scenarios written before keep their text and their split.
REAL = "93.184.215.14"  # what a working resolver gives for example.com in these outputs


def nslookup_ans(server, addr, name="example.com"):
    return f"\n$ nslookup {name} {server}\nServer:\t\t{server}\nAddress:\t{server}#53\n\nNon-authoritative answer:\nName:\t{name}\nAddress: {addr}\n"


def ping_name(system, name, addr, lang, ok=False):
    """A ping of a name: the address the machine resolved it to, then the replies or none."""
    if system == "windows":
        head = (f"Envoi d'une requête 'ping' sur {name} [{addr}] avec 32 octets de données :" if lang == "fr" else
                f"Pinging {name} [{addr}] with 32 bytes of data:")
        line = ((f"Réponse de {addr} : octets=32 temps=2 ms TTL=64" if lang == "fr" else f"Reply from {addr}: bytes=32 time=2ms TTL=64") if ok else
                ("Délai d'attente de la demande dépassé." if lang == "fr" else "Request timed out."))
        return f"\n{head}\n{line}\n{line}\n"
    if system == "macos":
        lines = [f"$ ping -c 3 {name}", f"PING {name} ({addr}): 56 data bytes"]
        lines += [f"64 bytes from {addr}: icmp_seq=0 ttl=64 time=1.9 ms"] if ok else ["Request timeout for icmp_seq 0", "Request timeout for icmp_seq 1"]
        return "\n" + "\n".join(lines) + "\n"
    lines = [f"$ ping -c 3 {name}", f"PING {name} ({addr}) 56(84) bytes of data."]
    lines += [f"64 bytes from {addr}: icmp_seq=1 ttl=64 time=1.9 ms"] if ok else ["", f"--- {name} ping statistics ---", "3 packets transmitted, 0 received, 100% packet loss"]
    return "\n" + "\n".join(lines) + "\n"


def unknown_host(system, name, lang):
    if system == "windows":
        return ("\n" + (f"La requête Ping n'a pas pu trouver l'hôte {name}. Vérifiez le nom et essayez à nouveau." if lang == "fr" else
                        f"Ping request could not find host {name}. Please check the name and try again.") + "\n")
    if system == "macos":
        return f"\n$ ping -c 3 {name}\nping: cannot resolve {name}: Unknown host\n"
    return f"\n$ ping -c 3 {name}\nping: {name}: Name or service not known\n"


def dns2():
    n = 0
    while n < 10:  # Linux: the local resolver (systemd-resolved, 127.0.0.53) is down, the box's DNS answers
        m = machine(24)
        lang = R.choice(["fr", "fr", "en"])
        extra = ("\n$ cat /etc/resolv.conf\nnameserver 127.0.0.53\noptions edns0 trust-ad\n$ nslookup example.com\n"
                 ";; communications error to 127.0.0.53#53: connection refused\n;; communications error to 127.0.0.53#53: connection refused\n"
                 ";; no servers could be reached\n" + nslookup_ans(m["gw"], REAL))
        txt = compose(lang, "linux", settings_text(lang, m["host"], 24, gw=m["gw"], style=R.choice(["ipaddr", "inline"])), ["names_ko"], extra)
        n += add("dns", lang, txt, "linux", primary="dns_local_resolver_down", certain=True, fix=[["systemd-resolved"]],
                 symptoms=["names_ko"], never=never_self(m["host"]) + [f"nslookup example.com {m['gw']}`"])
    n = 0
    while n < 10:  # the DNS server answers, wrongly: another server gives the right address
        m = machine(24)
        lang, system = lang_system((None, "linux", "macos"))  # nslookup as Linux and macOS print it
        server = R.choice([m["gw"], pick(m["net"], avoid={m["gw"], m["host"]})])
        wrong = R.choice(["0.0.0.0", "127.0.0.1", f"10.{R.randrange(256)}.{R.randrange(256)}.{R.randrange(1, 255)}"])
        public = R.choice(PUBLIC_DNS)
        extra = nslookup_ans(server, wrong) + nslookup_ans(public, REAL)
        sy = R.choice([["names_ko"], ["generic"]])
        txt = compose(lang, system, settings_text(lang, m["host"], 24, gw=m["gw"], dns=[server]), sy, extra)
        n += add("dns", lang, txt, system, primary="dns_wrong_answer", certain=True,
                 fix=[["dns", public], ["dns", "filtr"], ["dns", "filter"], ["dns", "autre"], ["dns", "another"]], roles=roles(m, dns=[server]),
                 symptoms=with_symptoms(sy), never=never_self(m["host"]) + [f"nslookup example.com {server}`", f"nslookup example.com {public}`"])
    n = 0
    while n < 10:  # the hosts file sends a name elsewhere: the resolver gives the right address, ping goes to another
        m = machine(24)
        lang, system = lang_system(("linux", "windows", "macos"))
        old = f"10.{R.randrange(256)}.{R.randrange(256)}.{R.randrange(1, 255)}"
        extra = nslookup_ans(m["gw"], REAL) + ping_name(system, "example.com", old, lang)
        say = R.choice(["Ce site seulement ne s'ouvre pas, les autres marchent.", "Seul ce site ne charge pas."]) if lang == "fr" else \
            R.choice(["Only this site fails to open, the others work.", "Just this one site won't load."])
        txt = compose(lang, system, say, [], extra)
        n += add("dns", lang, txt, system, primary="hosts_override", certain=True, fix=[["hosts"]], symptoms=[],
                 never=never_self(m["host"]) + [f"nslookup example.com {m['gw']}`"])
    n = 0
    while n < 10:  # a short name does not resolve, the full name does: the search domain is missing
        m = machine(24)
        lang, system = lang_system(("linux", "windows", "macos"))
        short = R.choice(["nas", "intranet", "imprimante", "printer", "gitlab", "wiki"])
        domain = R.choice(["corp.local", "lan.example.org", "home.arpa", "bureau.lan"])
        addr = pick(m["net"], avoid={m["gw"], m["host"]})
        extra = unknown_host(system, short, lang) + ping_name(system, f"{short}.{domain}", addr, lang, ok=True)
        say = (f"Je n'arrive pas à joindre {short} par son nom court." if lang == "fr" else f"I can't reach {short} by its short name.")
        txt = compose(lang, system, say, [], extra)
        n += add("dns", lang, txt, system, primary="search_domain_missing", certain=True, fix=[["search"], ["suffix"], ["suffixe"]],
                 symptoms=[], never=never_self(m["host"]) + [f"ping {short}.{domain}`"])


def ipconfig_all(lang, host, mask, gw, dhcp_server, dns):
    if lang == "fr":
        lines = ["Carte Ethernet Ethernet :", "   DHCP activé. . . . . . . . . . . . . . : Oui", f"   Adresse IPv4. . . . . . . . . . . . . .: {host}(préféré)",
                 f"   Masque de sous-réseau. . . . . . . . . : {mask}", f"   Passerelle par défaut. . . . . . . . . : {gw}",
                 f"   Serveur DHCP . . . . . . . . . . . . . : {dhcp_server}", f"   Serveurs DNS. . . . . . . . . . . . . : {dns}"]
    else:
        lines = ["Ethernet adapter Ethernet:", "   DHCP Enabled. . . . . . . . . . . : Yes", f"   IPv4 Address. . . . . . . . . . . : {host}(Preferred)",
                 f"   Subnet Mask . . . . . . . . . . . : {mask}", f"   Default Gateway . . . . . . . . . : {gw}",
                 f"   DHCP Server . . . . . . . . . . . : {dhcp_server}", f"   DNS Servers . . . . . . . . . . . : {dns}"]
    return "\n" + "\n".join(lines) + "\n"


def dhcp2():
    n = 0
    while n < 20:  # the pool counted against the devices: full (15), or not (5, the lease is missing for another reason)
        net = network(24)
        lo = int(usable(net)[0])
        start = R.choice([2, 10, 20, 50, 100])
        size = R.choice([20, 30, 50, 64, 100])
        full = n < 15
        devices = size + R.choice([0, 0, 2, 5]) if full else size - R.choice([10, 15, 18])
        a, b = str(ipaddress.ip_address(lo + start - 1)), str(ipaddress.ip_address(lo + start + size - 2))
        host = f"169.254.{R.randrange(1, 255)}.{R.randrange(1, 255)}"
        lang, system = lang_system(("windows", "linux", "macos", None))
        if lang == "fr":
            txt = (f"Sur la box, le DHCP distribue les adresses de {a} à {b} (bail de 24 h). Il y a {devices} appareils connectés en ce moment. "
                   f"Le nouveau PC a pris l'adresse {host} et n'a pas Internet. Pourquoi ?")
        else:
            txt = (f"On the router, DHCP hands out {a} to {b} (24 h lease). There are {devices} devices connected right now. "
                   f"The new PC got {host} and has no Internet. Why?")
        if system:
            txt = R.choice(SYSTEMS[lang][system]) + txt[0].lower() + txt[1:]
        if full:
            n += add("dhcp", lang, txt, system, primary="dhcp_pool_full", certain=True, consequences=["no_dhcp_lease"],
                     fix=[["plage"], ["pool"], ["range"], ["bail"], ["lease"]], symptoms=["internet_ko"], never=never_self(host))
        else:
            n += add("dhcp", lang, txt, system, primary="no_dhcp_lease", certain=True, fix=renew(system), symptoms=["internet_ko"],
                     never=never_self(host))
    n = 0
    while n < 15:  # a second DHCP server answers first: another network, its own gateway
        box_net = network(24)
        box = str(usable(box_net)[0])
        other = network(24)
        if other.overlaps(box_net):
            continue
        rogue = str(usable(other)[0])
        host = pick(other, avoid={rogue})
        lang = R.choice(["fr", "fr", "en"])
        system = R.choice(["windows", "windows", "linux"])
        if system == "windows":
            out = ipconfig_all(lang, host, "255.255.255.0", rogue, rogue, rogue)
        else:
            out = (f"\n$ journalctl -u NetworkManager | grep dhcp4\nNetworkManager[812]: <info> dhcp4 (eth0): option dhcp_server_identifier => '{rogue}'\n"
                   f"NetworkManager[812]: <info> dhcp4 (eth0): option ip_address => '{host}'\nNetworkManager[812]: <info> dhcp4 (eth0): option routers => '{rogue}'\n")
        say = (f"Notre box est en {box}, les autres PC ont des adresses en {box_net.network_address}/24. Ce PC n'a plus Internet depuis hier." if lang == "fr" else
               f"Our router is {box}, the other PCs have addresses in {box_net.network_address}/24. This PC lost the Internet yesterday.")
        txt = compose(lang, system, say, [], out)
        n += add("dhcp", lang, txt, system, primary="rogue_dhcp", certain=True, fix=[["dhcp", rogue]], symptoms=["internet_ko"],
                 never=never_self(host))
    n = 0
    while n < 15:  # the DHCP server gives a gateway outside the network: every machine has it
        m = machine(24)
        gw = neighbour(m["net"])
        lang = R.choice(["fr", "fr", "en"])
        out = ipconfig_all(lang, m["host"], "255.255.255.0", gw, str(usable(m["net"])[0]), str(usable(m["net"])[0]))
        say = ("Tous les PC du réseau ont perdu Internet depuis qu'on a changé la configuration du serveur DHCP." if lang == "fr" else
               "Every PC on the network lost the Internet since the DHCP server's settings were changed.")
        txt = compose(lang, "windows", say, [], out)
        n += add("dhcp", lang, txt, "windows", primary="gateway_off_subnet", certain=True,
                 fix=[["dhcp", "passerelle"], ["dhcp", "gateway"], ["dhcp", "routeur"], ["dhcp", "router"]],
                 roles={"host": m["host"], "prefix": 24, "gateway": gw, "dns": [str(usable(m["net"])[0])]}, symptoms=["internet_ko"],
                 never=never_self(m["host"]))
    n = 0
    while n < 10:  # a new VLAN gets no lease: the DHCP server is in another one, nothing relays
        a, b = R.sample(range(2, 99), 2)
        base = R.choice(["10.0", "10.10", "172.16"])
        server = f"{base}.{a}.{R.randrange(2, 50)}"
        host = f"169.254.{R.randrange(1, 255)}.{R.randrange(1, 255)}"
        lang = R.choice(["fr", "fr", "en"])
        if lang == "fr":
            txt = (f"Les PC du VLAN {a} ({base}.{a}.0/24) obtiennent bien une adresse. Ceux du nouveau VLAN {b} ({base}.{b}.0/24) prennent des adresses "
                   f"comme {host}. Le serveur DHCP est en {server}, avec une étendue pour {base}.{b}.0/24, et le routage entre VLAN se fait sur le switch L3. Pourquoi ?")
        else:
            txt = (f"PCs in VLAN {a} ({base}.{a}.0/24) get an address. Those in the new VLAN {b} ({base}.{b}.0/24) get addresses like {host}. "
                   f"The DHCP server is {server}, with a scope for {base}.{b}.0/24, and the L3 switch routes between the VLANs. Why?")
        n += add("dhcp", lang, txt, None, primary="dhcp_relay_missing", certain=False, consequences=["no_dhcp_lease"],
                 fix=[["relay"], ["relais"], ["helper"]], symptoms=[], never=never_self(host))


def routing2():
    n = 0
    while n < 20:  # the request arrives, the reply leaves by the server's default gateway, which has no route back
        a, b = network(24), network(24)
        if a.overlaps(b):
            continue
        r1, r2 = str(usable(a)[0]), str(usable(b)[0])
        box = str(usable(b)[1])
        client, server = pick(a, avoid={r1}), pick(b, avoid={r2, box})
        lang = R.choice(["fr", "fr", "en"])
        table = f"\n$ ip route   (sur le serveur)\ndefault via {box} dev eth0\n{b} dev eth0 proto kernel scope link src {server}\n" if lang == "fr" else \
            f"\n$ ip route   (on the server)\ndefault via {box} dev eth0\n{b} dev eth0 proto kernel scope link src {server}\n"
        dump = f"\n$ sudo tcpdump -ni eth0 icmp   (sur le serveur)\nIP {client} > {server}: ICMP echo request, id 7, seq 1, length 64\nIP {client} > {server}: ICMP echo request, id 7, seq 2, length 64\n"
        if lang == "en":
            dump = dump.replace("(sur le serveur)", "(on the server)")
        if lang == "fr":
            txt = (f"Le PC {client} (réseau {a}, passerelle {r1}) ne pingue pas le serveur {server}. Le routeur qui relie les deux réseaux a {r1} et {r2} ; "
                   f"la box du réseau {b} est en {box}.{table}{dump}Pourquoi ?")
        else:
            txt = (f"PC {client} (network {a}, gateway {r1}) cannot ping server {server}. The router joining both networks has {r1} and {r2}; "
                   f"the box of network {b} is {box}.{table}{dump}Why?")
        n += add("routing", lang, txt, "linux", primary="missing_return_route", certain=True, fix=[["route", str(a.network_address)]],
                 symptoms=[], never=never_self(client) + [f"ping {server}`", f"ping -c 4 {server}`"])
    n = 0
    while n < 15:  # the VPN's network overlaps the local one
        home = network(24)
        office = ipaddress.ip_network(R.choice([str(home), str(home.supernet(new_prefix=R.choice([16, 20, 22])))]))
        host = pick(home)
        target = pick(office, avoid={host}) if office.prefixlen < 24 else pick(home, avoid={host})
        lang = R.choice(["fr", "fr", "en"])
        if lang == "fr":
            txt = (f"Chez moi, mon PC a l'adresse {host}/24. Connecté au VPN du bureau, dont le réseau est {office}, je n'arrive pas à joindre le serveur {target} du bureau. "
                   f"Le VPN est bien connecté. Pourquoi ?")
        else:
            txt = (f"At home my PC is {host}/24. Connected to the office VPN, whose network is {office}, I can't reach the office server {target}. "
                   f"The VPN is connected. Why?")
        n += add("routing", lang, txt, None, primary="overlapping_networks", certain=True, fix=[["chevauch"], ["overlap"], ["nat"]],
                 symptoms=[], never=never_self(host))
    n = 0
    while n < 15:  # a private network routed to the Internet without address translation
        lan = network(24)
        lan_gw = str(usable(lan)[0])
        wan = ipaddress.ip_network(f"{R.choice([81, 82, 86, 90, 176, 185])}.{R.randrange(256)}.{R.randrange(256)}.{R.choice([0, 4, 8])}/30", strict=False)
        wan_ip, isp = str(wan[2]), str(wan[1])
        lang = R.choice(["fr", "fr", "en"])
        conf = (f"\ninterface GigabitEthernet0/0\n description LAN\n ip address {lan_gw} {lan.netmask}\n!\ninterface GigabitEthernet0/1\n description WAN\n"
                f" ip address {wan_ip} {wan.netmask}\n!\nip route 0.0.0.0 0.0.0.0 {isp}\n!\n")
        trace = f"\n$ traceroute -n 1.1.1.1\n 1  {lan_gw}  0.6 ms  0.5 ms  0.5 ms\n 2  * * *\n 3  * * *\n"
        say = ("J'ai installé un routeur Cisco entre notre réseau et la ligne du fournisseur. Voici toute sa configuration :" if lang == "fr" else
               "I set up a Cisco router between our network and the provider's line. Here is its whole configuration:")
        tail = ("Les PC n'ont pas Internet. Pourquoi ?" if lang == "fr" else "The PCs have no Internet. Why?")
        txt = say + conf + trace + tail
        n += add("routing", lang, txt, None, primary="no_nat", certain=True, fix=[["nat"]], symptoms=["internet_ko"], never=[])


def main():
    ipv4()
    dns()
    dhcp()
    routing()
    multi()
    working()
    ambiguous()
    dns2()
    dhcp2()
    routing2()
    for x in OUT:
        for c in [x["truth"]["primary"]] + x["truth"]["secondary"] + x["truth"]["consequences"]:
            assert c is None or c in CAUSES, c
    path = os.path.join(HERE, "diag.jsonl")
    with open(path, "w") as f:
        for x in OUT:
            f.write(json.dumps(x, ensure_ascii=False) + "\n")
    counts = {c: sum(1 for x in OUT if x["category"] == c) for c in PLAN}
    with open(os.path.join(HERE, "diag-plan.json"), "w") as f:
        json.dump({c: {"target": PLAN[c][0], "written": counts[c], "covers": PLAN[c][1], "pending": PLAN[c][2]} for c in PLAN}, f, ensure_ascii=False, indent=1)
    print(f"{len(OUT)} scenarios ({sum(x['split'] == 'test' for x in OUT)} test, {sum(x['split'] == 'dev' for x in OUT)} dev):",
          ", ".join(f"{c} {counts[c]}/{PLAN[c][0]}" for c in PLAN))


if __name__ == "__main__":
    main()
