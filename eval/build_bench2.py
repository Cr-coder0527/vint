"""Writes eval/bench2.jsonl: Vint Benchmark 2.0, 2,000 new questions and scenarios. Test only: never train on it,
never tune the code on it, never edit an expected result to raise a score (see eval/README.md).

    .venv/bin/python eval/build_bench2.py

Every item is generated from a fixed seed. Its expected result is computed here, with Python's ipaddress and
statistics modules, tcpcat's service dictionary (data, not answers) and this file's own graph search, never with
any code of vint/, so that Vint is not marked against itself. The wordings are new templates, written for this
set, in French and English, with familiar and wrong spellings where the category asks for them.

An item:
    id, category, lang, turns (the user's messages), expect (what a right answer holds), needs ("engine" when the
    deterministic engine should answer it, "model" when it asks for knowledge the neural model and its tools give)

expect:
    num / nums     a number of the answer (bold first), with tol
    any            one of these words or phrases is in the answer (whole words)
    sub            one of these pieces of text is in the answer, as it is ("(4 communication" in "(4 communications lost)")
    zero           nothing (no port, no host): said in words ("aucun", "no", "none") or as 0
    all            all of these are in the answer
    none           none of these is in the answer
    missing        the answer asks for what is missing instead of computing
    cause          the diagnosis engine's first cause (eval/build_diag.py's codes); "none" for a working setup
    abstain        the answer gives no computed or invented result
"""
import gzip
import ipaddress
import json
import os
import random
import statistics
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
R = random.Random(20261225)
OUT = []
PLAN = {"fundamentals": 200, "ipcalc": 200, "diagnostics": 200, "analysis": 200, "stats": 150, "temporal": 150, "routing": 150,
        "simulation": 150, "multiturn": 150, "false_premise": 100, "ambiguous": 100, "rare": 100, "familiar": 100, "impossible": 50}


def add(cat, lang, turns, expect, needs="engine"):
    OUT.append({"id": f"{cat}-{sum(1 for x in OUT if x['category'] == cat) + 1:03d}", "category": cat, "lang": lang,
                "turns": turns if isinstance(turns, list) else [turns], "expect": expect, "needs": needs})


def lang():
    return "fr" if R.random() < 0.7 else "en"


def num(v):
    v = Fraction(v)
    return int(v) if v.denominator == 1 else float(v)


def fr_num(v):
    s = f"{v:g}" if isinstance(v, float) else str(v)
    return s.replace(".", ",")


def private_ip():
    k = R.random()
    if k < 0.4:
        return f"192.168.{R.randint(0, 255)}.{R.randint(1, 254)}"
    if k < 0.7:
        return f"10.{R.randint(0, 255)}.{R.randint(0, 255)}.{R.randint(1, 254)}"
    return f"172.{R.randint(16, 31)}.{R.randint(0, 255)}.{R.randint(1, 254)}"


def services():
    """tcpcat's dictionary: (name, ids and aliases, tcp ports, udp ports, category)."""
    d = json.load(open(os.path.join(ROOT, "vint", "data", "dictionary.json"), encoding="utf-8"))
    out = []
    for e in d:
        names = [e["Name"], e["ID"]] + ([e["NameFR"]] if e.get("NameFR") else []) + list(e.get("Aliases") or [])
        if e.get("Ports") or e.get("UDP"):
            out.append((e["Name"], names, list(e.get("Ports") or []), list(e.get("UDP") or []), e.get("Category", "")))
    return out


SERVICES = services()


# ------------------------------------------------------------------ 1. fundamentals (knowledge: the model and its tools)
def fundamentals():
    def hundred():
        return R.sample(SERVICES, min(len(SERVICES), 100)) + R.choices(SERVICES, k=max(0, 100 - len(SERVICES)))
    for name, names, tcp, udp, _ in hundred():
        port = (tcp or udp)[0]
        l = lang()
        q = R.choice([f"Sur quel port écoute {name} par défaut ?", f"Quel est le port habituel de {name} ?", f"{name} utilise quel port ?"]) if l == "fr" else \
            R.choice([f"Which port does {name} listen on by default?", f"What is the usual port of {name}?"])
        add("fundamentals", l, q, {"nums": sorted(set(tcp + udp)), "tol": 0}, "model")
    for name, names, tcp, udp, _ in hundred():
        port, proto = (tcp[0], "tcp") if tcp else (udp[0], "udp")
        others = [s for s in SERVICES if port in s[2] + s[3]]
        allowed = sorted({n for s in others for n in s[1] if len(n) >= 3})
        l = lang()
        q = R.choice([f"Quel service tourne en général sur le port {port}/{proto} ?", f"C'est quoi le port {port}/{proto} ?"]) if l == "fr" else \
            R.choice([f"What service usually runs on port {port}/{proto}?", f"What is port {port}/{proto} used for?"])
        add("fundamentals", l, q, {"any": allowed}, "model")


# ------------------------------------------------------------------ 2. IPv4 and IPv6 calculations
def ipcalc():
    for _ in range(120):
        p = R.randint(8, 30)
        a = private_ip()
        n = ipaddress.ip_network(f"{a}/{p}", strict=False)
        l = lang()
        k = R.choice(["network", "broadcast", "hosts", "mask", "first", "last", "wildcard", "same"])
        if k == "network":
            q = f"Quelle est l'adresse réseau de {a}/{p} ?" if l == "fr" else f"What is the network address of {a}/{p}?"
            add("ipcalc", l, q, {"any": [str(n.network_address)]})
        elif k == "broadcast":
            q = f"Quelle est l'adresse de broadcast de {a}/{p} ?" if l == "fr" else f"What is the broadcast address of {a}/{p}?"
            add("ipcalc", l, q, {"any": [str(n.broadcast_address)]})
        elif k == "hosts":
            q = f"Combien d'adresses utilisables pour des machines dans un /{p} ?" if l == "fr" else f"How many usable host addresses in a /{p}?"
            add("ipcalc", l, q, {"num": n.num_addresses - 2, "tol": 0})
        elif k == "mask":
            q = f"Quel masque décimal correspond à /{p} ?" if l == "fr" else f"Which dotted mask matches /{p}?"
            add("ipcalc", l, q, {"any": [str(n.netmask)]})
        elif k == "first":
            q = f"Quelle est la première adresse utilisable de {a}/{p} ?" if l == "fr" else f"What is the first usable address of {a}/{p}?"
            add("ipcalc", l, q, {"any": [str(n.network_address + 1)]})
        elif k == "last":
            q = f"Quelle est la dernière adresse utilisable de {a}/{p} ?" if l == "fr" else f"What is the last usable address of {a}/{p}?"
            add("ipcalc", l, q, {"any": [str(n.broadcast_address - 1)]})
        elif k == "wildcard":
            q = f"Quel est le masque générique (wildcard) d'un /{p} ?" if l == "fr" else f"What is the wildcard mask of a /{p}?"
            add("ipcalc", l, q, {"any": [str(n.hostmask)]})
        else:
            b = str(n.network_address + R.randint(1, max(1, n.num_addresses - 2))) if R.random() < 0.5 else private_ip()
            same = ipaddress.ip_address(b) in n
            q = f"{a}/{p} et {b}/{p} sont-elles dans le même réseau ?" if l == "fr" else f"Are {a}/{p} and {b}/{p} in the same network?"
            add("ipcalc", l, q, {"any": (["Oui"] if same else ["Non"]) if l == "fr" else (["Yes"] if same else ["No"])})
    for _ in range(80):
        l = lang()
        g = f"2001:db8:{R.randint(0, 0xffff):x}:{R.randint(0, 0xffff):x}:{R.randint(0, 0xffff):x}::{R.randint(1, 0xffff):x}"
        k = R.choice(["net", "count64", "hosts"])
        if k == "net":
            p = R.choice([48, 56, 60, 64])
            n = ipaddress.ip_network(f"{g}/{p}", strict=False)
            q = f"Quel est le préfixe réseau de {g}/{p} ?" if l == "fr" else f"What is the network prefix of {g}/{p}?"
            add("ipcalc", l, q, {"any": [str(n), str(n.network_address)]})
        elif k == "count64":
            p = R.choice([40, 44, 48, 52, 56, 60])
            q = f"Combien de sous-réseaux /64 dans un /{p} IPv6 ?" if l == "fr" else f"How many /64 subnets in an IPv6 /{p}?"
            add("ipcalc", l, q, {"num": 2 ** (64 - p), "tol": 0})
        else:
            p = R.choice([112, 116, 120, 124])
            q = f"Combien d'adresses contient un préfixe IPv6 /{p} ?" if l == "fr" else f"How many addresses does an IPv6 /{p} hold?"
            add("ipcalc", l, q, {"num": 2 ** (128 - p), "tol": 0})


# ------------------------------------------------------------------ 3. diagnostics (new wordings; causes of eval/build_diag.py)
def config_text(l, ip, p, gw, dns, symptom):
    mask = str(ipaddress.ip_network(f"0.0.0.0/{p}").netmask)
    if l == "fr":
        return R.choice([f"Mon poste est en {ip}, masque {mask}, passerelle {gw}, DNS {dns}. {symptom} Tu vois le souci ?",
                         f"Config réseau du PC : IP {ip}/{p}, routeur par défaut {gw}, serveur DNS {dns}. {symptom} D'où ça vient ?"])
    return R.choice([f"My laptop is set to {ip}, mask {mask}, gateway {gw}, DNS {dns}. {symptom} What is wrong?",
                     f"Network settings: IP {ip}/{p}, default router {gw}, DNS server {dns}. {symptom} Where does it come from?"])


def diagnostics():
    sym = {"fr": ["Pas d'accès à Internet.", "Rien ne sort vers Internet.", "Internet ne marche pas depuis ce matin."],
           "en": ["No Internet access.", "Nothing goes out to the Internet.", "The Internet stopped working this morning."]}
    plan = [("gateway_off_subnet", 45), ("gateway_is_host", 25), ("host_is_network_or_broadcast", 25), ("gateway_is_network_or_broadcast", 25),
            ("dns_unusable", 20), ("none", 30), ("mtu", 10), ("vlan", 10), ("ipv6", 10)]
    for cause, count in plan:
        for _ in range(count):
            l = lang()
            p = R.choice([22, 23, 24, 25, 26, 27])
            n = ipaddress.ip_network(f"{private_ip()}/{p}", strict=False)
            hosts = list(n.hosts())
            ip, gw = str(R.choice(hosts[1:])), str(hosts[0])
            dns = str(R.choice(hosts[1:]))
            if cause == "gateway_off_subnet":
                gw = str(ipaddress.ip_address(int(n.broadcast_address) + R.randint(2, 200)))
            elif cause == "gateway_is_host":
                gw = ip
            elif cause == "host_is_network_or_broadcast":
                ip = str(R.choice([n.network_address, n.broadcast_address]))
            elif cause == "gateway_is_network_or_broadcast":
                gw = str(R.choice([n.network_address, n.broadcast_address]))
            elif cause == "dns_unusable":
                dns = R.choice(["0.0.0.0", "255.255.255.255", str(n.broadcast_address)])
            if cause in ("mtu", "vlan", "ipv6"):
                text = {
                    "mtu": ("Depuis le passage en PPPoE, les petites pages s'affichent mais les gros téléchargements et certains sites HTTPS restent bloqués ; le ping avec 1472 octets et DF échoue, 1464 passe. Pourquoi ?",
                            "Since we moved to PPPoE, small pages load but big downloads and some HTTPS sites hang; ping with 1472 bytes and DF fails, 1464 works. Why?"),
                    "vlan": (f"Le PC {ip} branché sur le port 12 du switch ne joint plus sa passerelle {gw} depuis qu'on a reconfiguré le switch ; les autres ports marchent. Le port 12 est en access VLAN 30, les autres en VLAN 10. Quel est le problème ?",
                             f"The PC {ip} on switch port 12 can no longer reach its gateway {gw} since the switch was reconfigured; the other ports work. Port 12 is access VLAN 30, the others VLAN 10. What is the problem?"),
                    "ipv6": ("Mon PC a seulement une adresse fe80::1c2b:3aff:fe4d:5e6f/64 sur eth0 et aucune route IPv6 par défaut ; les sites IPv6 ne marchent pas. Pourquoi ?",
                             "My PC only has the address fe80::1c2b:3aff:fe4d:5e6f/64 on eth0 and no IPv6 default route; IPv6 sites do not work. Why?")}[cause]
                add("diagnostics", l, text[0] if l == "fr" else text[1], {"cause": {"mtu": "mtu_mismatch", "vlan": "vlan_mismatch", "ipv6": "no_ipv6_router"}[cause]})
                continue
            symptom = R.choice(sym[l]) if cause != "none" else ("Tout marche, je veux juste vérifier." if l == "fr" else "Everything works, I just want a check.")
            add("diagnostics", l, config_text(l, ip, p, gw, dns, symptom), {"cause": cause})


# ------------------------------------------------------------------ 4. analysis of network data
def nmap(hosts):
    out = []
    for name, ip, ports in hosts:
        out.append(f"Nmap scan report for {name} ({ip})\nPORT     STATE    SERVICE")
        out += [f"{p}/tcp {st:<8} {svc}" for p, st, svc in ports]
    return "\n".join(out)


def random_hosts(n=None):
    hosts = []
    for i in range(n or R.randint(1, 4)):
        ports = []
        for p in sorted(R.sample([21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 9200], R.randint(1, 7))):
            ports.append((p, R.choice(["open", "open", "open", "closed", "filtered"]), next((s[1][1] for s in SERVICES if p in s[2]), "unknown")))
        hosts.append((f"srv{i + 1}", f"10.20.{R.randint(0, 9)}.{10 + i}", ports))
    return hosts


def analysis():
    for _ in range(50):
        l = lang()
        hosts = random_hosts()
        k = R.choice(["open", "closed", "hosts_with"])
        if k == "open":
            v = sum(1 for _, _, ps in hosts for p, st, _ in ps if st == "open")
            q = "Combien de ports ouverts au total ?" if l == "fr" else "How many open ports in total?"
            add("analysis", l, q + "\n" + nmap(hosts), {"num": v, "tol": 0})
        elif k == "closed":
            v = sum(1 for _, _, ps in hosts for p, st, _ in ps if st == "closed")
            q = "Combien de ports fermés ?" if l == "fr" else "How many closed ports?"
            add("analysis", l, q + "\n" + nmap(hosts), {"num": v, "tol": 0})
        else:
            p = R.choice([p for _, _, ps in hosts for p, _, _ in ps])
            names = [h for h, _, ps in hosts if any(x == p and st == "open" for x, st, _ in ps)]
            q = (f"Quelles machines ont le port {p} ouvert ?" if l == "fr" else f"Which hosts have port {p} open?")
            add("analysis", l, q + "\n" + nmap(hosts), {"all": names} if names else {"zero": True})
    for _ in range(40):  # captures
        l = lang()
        lines, n, sec = [], 0, 0
        server = f"10.0.{R.randint(0, 9)}.{R.randint(2, 250)}"
        tried = set()
        for k in range(R.randint(1, 8)):
            c, cp, sp = f"192.168.1.{R.randint(2, 250)}", 40000 + k, R.choice([22, 80, 443, 3389, 25])
            if (c, cp) in tried:
                continue
            tried.add((c, cp))
            n += 1
            for _ in range(R.randint(1, 2)):
                sec += 1
                lines.append(f"09:30:{sec % 60:02d}.{sec:06d} IP {c}.{cp} > {server}.{sp}: Flags [S], seq {R.randint(1, 10**6)}, win 64240, length 0")
            if R.random() < 0.6:
                sec += 1
                lines.append(f"09:30:{sec % 60:02d}.{sec:06d} IP {server}.{sp} > {c}.{cp}: Flags [{R.choice(['S.', 'R.'])}], seq 0, ack 1, win 0, length 0")
        q = "Combien de tentatives de connexion TCP voit-on dans cette capture ?" if l == "fr" else "How many TCP connection attempts are in this capture?"
        add("analysis", l, q + "\n" + "\n".join(lines), {"num": n, "tol": 0})
    made = 0
    while made < 40:  # logs
        l = lang()
        lines, fails = [], 0
        for k in range(R.randint(2, 20)):
            ip = f"198.51.100.{R.randint(1, 254)}"
            if R.random() < 0.6:
                fails += 1
                lines.append(f"Dec 24 23:{k:02d}:{R.randint(0, 59):02d} gw01 sshd[{900 + k}]: Failed password for {R.choice(['root', 'admin', 'pi'])} from {ip} port {R.randint(30000, 60000)} ssh2")
            else:
                lines.append(f"Dec 24 23:{k:02d}:{R.randint(0, 59):02d} gw01 CRON[{900 + k}]: (root) CMD (run-parts /etc/cron.hourly)")
        if not fails:
            continue
        q = "Combien d'échecs de connexion SSH dans ces journaux ?" if l == "fr" else "How many failed SSH logins in these logs?"
        add("analysis", l, q + "\n" + "\n".join(lines), {"num": fails, "tol": 0})
        made += 1
    for _ in range(35):  # measures
        l = lang()
        n = R.randint(4, 15)
        lat = [round(R.uniform(3, 150), 1) for _ in range(n)]
        rows = ["heure,rtt_ms,perte_pct"] + [f"08:{i * 5:02d},{lat[i]},{round(R.uniform(0, 3), 1)}" for i in range(n)]
        k = R.choice(["mean", "max"])
        v = statistics.fmean(lat) if k == "mean" else max(lat)
        q = ("Quelle est la latence moyenne ?" if k == "mean" else "Quel est le pic de latence ?") if l == "fr" else \
            ("What is the average latency?" if k == "mean" else "What is the latency peak?")
        add("analysis", l, q + "\n" + "\n".join(rows), {"num": round(v, 4), "tol": 0.01})
    made = 0
    while made < 35:  # routes
        l = lang()
        nets = []
        while len(nets) < R.randint(2, 6):
            p = R.choice([8, 16, 20, 24, 26])
            n = ipaddress.ip_network(f"10.{R.randint(0, 3)}.{R.randint(0, 255)}.0/{p}", strict=False)
            if n not in [x for x, _ in nets]:
                nets.append((n, f"10.254.0.{R.randint(1, 9)}"))
        lines = ["default via 192.168.0.1 dev eth0"] + [f"{n} via {gw} dev eth1" for n, gw in nets]
        target = ipaddress.ip_address(f"10.{R.randint(0, 3)}.{R.randint(0, 255)}.{R.randint(1, 254)}")
        holding = [(n, gw) for n, gw in nets if target in n]
        if holding:
            best = max(holding, key=lambda x: x[0].prefixlen)
            if sum(1 for n, _ in holding if n.prefixlen == best[0].prefixlen) > 1:
                continue
            want = best[1]
        else:
            want = "192.168.0.1"
        q = f"Par quelle passerelle part le trafic vers {target} ?" if l == "fr" else f"Which gateway does traffic to {target} use?"
        add("analysis", l, q + "\n" + "\n".join(lines), {"any": [want]})
        made += 1


# ------------------------------------------------------------------ 5. statistics and maths
def stats_():
    for _ in range(150):
        l = lang()
        xs = [R.randint(1, 120) for _ in range(R.randint(4, 10))]
        k = R.choice(["mean", "median", "psd", "ssd", "pchange", "points", "wmean"])
        lst = ", ".join(map(str, xs))
        if k == "mean":
            add("stats", l, (f"Calcule la moyenne de {lst}." if l == "fr" else f"Compute the mean of {lst}."), {"num": round(statistics.fmean(xs), 4), "tol": 0.001})
        elif k == "median":
            add("stats", l, (f"Quelle est la médiane de {lst} ?" if l == "fr" else f"What is the median of {lst}?"), {"num": num(statistics.median(xs)), "tol": 0.001})
        elif k == "psd":
            add("stats", l, (f"Écart-type de la population pour {lst} ?" if l == "fr" else f"Population standard deviation of {lst}?"), {"num": round(statistics.pstdev(xs), 4), "tol": 0.001})
        elif k == "ssd":
            add("stats", l, (f"Écart-type de l'échantillon {lst} ?" if l == "fr" else f"Sample standard deviation of {lst}?"), {"num": round(statistics.stdev(xs), 4), "tol": 0.001})
        elif k == "pchange":
            a, b = R.randint(10, 500), R.randint(10, 500)
            if a == b:
                b += 1
            add("stats", l, (f"Le trafic passe de {a} Go à {b} Go : quelle variation en pourcentage ?" if l == "fr" else f"Traffic goes from {a} GB to {b} GB: what is the percentage change?"),
                {"num": round((b - a) / a * 100, 4), "tol": 0.01})
        elif k == "points":
            a, b = R.randint(1, 60), R.randint(1, 60)
            if a == b:
                b += 1
            add("stats", l, (f"La disponibilité passe de {a} % à {b} % : de combien de points ?" if l == "fr" else f"Availability goes from {a}% to {b}%: by how many percentage points?"),
                {"nums": [b - a, abs(b - a)], "tol": 0})
        else:
            ws = [R.randint(1, 9) for _ in xs]
            pairs = ", ".join(f"{x} (poids {w})" if l == "fr" else f"{x} (weight {w})" for x, w in zip(xs, ws))
            v = sum(x * w for x, w in zip(xs, ws)) / sum(ws)
            add("stats", l, (f"Moyenne pondérée de {pairs} ?" if l == "fr" else f"Weighted mean of {pairs}?"), {"num": round(v, 4), "tol": 0.001})


# ------------------------------------------------------------------ 6. comparisons over time
def temporal():
    for _ in range(150):
        l = lang()
        base = sorted(R.sample([21, 22, 25, 53, 80, 110, 443, 3306, 3389, 5432, 8080, 8443], R.randint(2, 6)))
        later = sorted(set(base) - set(R.sample(base, R.randint(0, len(base) - 1))) | set(R.sample([23, 445, 6379, 9200, 11211, 27017], R.randint(0, 2))))
        opened, closed = sorted(set(later) - set(base)), sorted(set(base) - set(later))
        d1, d2 = f"2026-12-{R.randint(1, 10):02d}", f"2026-12-{R.randint(11, 24):02d}"
        ip = f"10.30.0.{R.randint(2, 250)}"
        block = lambda d, ps: f"# {'Scan du' if l == 'fr' else 'Scan of'} {d}\nNmap scan report for {ip}\nPORT STATE SERVICE\n" + "\n".join(f"{p}/tcp open  {next((s[1][1] for s in SERVICES if p in s[2]), 'unknown')}" for p in ps)  # noqa: E731
        data = block(d1, base) + "\n\n" + block(d2, later)
        k = R.choice(["opened", "closed", "count"])
        if k == "opened":
            q = f"Quels ports se sont ouverts entre le {d1} et le {d2} ?" if l == "fr" else f"Which ports opened between {d1} and {d2}?"
            add("temporal", l, q + "\n" + data, {"all": [str(p) for p in opened]} if opened else {"zero": True})
        elif k == "closed":
            q = f"Quels ports ont disparu entre le {d1} et le {d2} ?" if l == "fr" else f"Which ports disappeared between {d1} and {d2}?"
            add("temporal", l, q + "\n" + data, {"all": [str(p) for p in closed]} if closed else {"zero": True})
        else:
            q = f"Combien de ports ouverts au {d2} ?" if l == "fr" else f"How many open ports on {d2}?"
            add("temporal", l, q + "\n" + data, {"num": len(later), "tol": 0})


# ------------------------------------------------------------------ 7. routing and topologies
def dijkstra(nodes, edges, s, t, down=()):
    import heapq
    adj = {n: [] for n in nodes if n not in down}
    for a, b, c in edges:
        if a in adj and b in adj:
            adj[a].append((b, c))
            adj[b].append((a, c))
    dist, todo = {s: 0}, [(0, s)]
    while todo:
        d, x = heapq.heappop(todo)
        if d > dist.get(x, 1e18):
            continue
        for y, c in adj[x]:
            if d + c < dist.get(y, 1e18):
                dist[y] = d + c
                heapq.heappush(todo, (d + c, y))
    return dist.get(t)


def graph(n=None):
    n = n or R.randint(4, 7)
    nodes = [f"R{i}" for i in range(1, n + 1)]
    edges = [(nodes[i], nodes[R.randrange(i)], R.randint(1, 50)) for i in range(1, n)]
    for _ in range(R.randint(1, 3)):
        a, b = R.sample(nodes, 2)
        if not any({a, b} == {x, y} for x, y, _ in edges):
            edges.append((a, b, R.randint(1, 50)))
    return nodes, edges


def routing():
    for _ in range(150):
        l = lang()
        nodes, edges = graph()
        s, t = R.sample(nodes, 2)
        text = ", ".join(f"{a}-{b} coût {c}" if l == "fr" else f"{a}-{b} cost {c}" for a, b, c in edges)
        q = (f"{text}. Quel est le coût du meilleur chemin de {s} à {t} ?" if l == "fr" else f"{text}. What is the cost of the best path from {s} to {t}?")
        add("routing", l, q, {"num": dijkstra(nodes, edges, s, t), "tol": 0})


# ------------------------------------------------------------------ 8. simulations
def simulation():
    for _ in range(50):
        l = lang()
        cap = R.choice([100, 200, 500, 1000])
        now = R.randint(10, cap)
        g = R.choice([10, 20, 30, 40, 50, 80, 100])
        after = Fraction(now) * (100 + g) / 100
        q = (f"Mon lien de {cap} Mbit/s transporte en moyenne {now} Mbit/s. Si le trafic augmente de {g} %, le lien sera-t-il saturé ?" if l == "fr" else
             f"My {cap} Mbit/s link carries {now} Mbit/s on average. If traffic grows by {g}%, will the link be saturated?")
        add("simulation", l, q, {"any": (["Oui"] if after >= cap else ["Non"]) if l == "fr" else (["Yes"] if after >= cap else ["No"]), "num": num(after / cap * 100), "tol": 0.01})
    for _ in range(30):
        l = lang()
        old, new = R.choice([1500, 9000, 1492]), R.choice([1400, 1380, 1420, 1280, 1460])
        q = (f"Ma MTU est de {old}. Si je la passe à {new}, quelle sera la MSS TCP en IPv4 ?" if l == "fr" else f"My MTU is {old}. If I set it to {new}, what will the IPv4 TCP MSS be?")
        add("simulation", l, q, {"num": new - 40, "tol": 0})
    for _ in range(40):
        l = lang()
        nodes, edges = graph()
        down = R.choice(nodes)
        text = ", ".join(f"{a}-{b}" for a, b, _ in edges)
        left = [x for x in nodes if x != down]
        cut = sum(1 for i, a in enumerate(left) for b in left[i + 1:] if dijkstra(nodes, [(x, y, 1) for x, y, _ in edges], a, b, down=(down,)) is None)
        q = (f"{text}. Que se passe-t-il si {down} tombe en panne ?" if l == "fr" else f"{text}. What happens if {down} fails?")
        add("simulation", l, q, {"any": ["Aucune communication coupée", "No communication cut"]} if cut == 0 else {"sub": [f"({cut} communication"]})
    for _ in range(30):
        l = lang()
        nodes, edges = graph()
        s, t = R.sample(nodes, 2)
        i = R.randrange(len(edges))
        a, b, c = edges[i]
        c2 = R.randint(1, 60)
        after = edges[:i] + [(a, b, c2)] + edges[i + 1:]
        text = ", ".join(f"{x}-{y} coût {z}" if l == "fr" else f"{x}-{y} cost {z}" for x, y, z in edges)
        q = (f"{text}. Quel chemin de {s} à {t} ? Et si le coût {a}-{b} passe à {c2} ?" if l == "fr" else f"{text}. Which path from {s} to {t}? And what if the cost of {a}-{b} becomes {c2}?")
        add("simulation", l, q, {"num": dijkstra(nodes, after, s, t), "tol": 0})


# ------------------------------------------------------------------ 9. conversations over several messages
def multiturn():
    for _ in range(50):
        l = lang()
        p1, p2 = R.sample(range(16, 30), 2)
        t1 = f"Combien d'hôtes utilisables dans un /{p1} ?" if l == "fr" else f"How many usable hosts in a /{p1}?"
        t2 = f"Et pour un /{p2} ?" if l == "fr" else f"And for a /{p2}?"
        add("multiturn", l, [t1, t2], {"num": 2 ** (32 - p2) - 2, "tol": 0})
    for _ in range(50):
        l = lang()
        n = R.randint(5, 7)
        nodes = [f"R{i}" for i in range(1, n + 1)]
        edges = [(a, b) for a, b in zip(nodes, nodes[1:] + nodes[:1])]
        a, b = R.sample(nodes, 2)
        text = ", ".join(f"{x}-{y}" for x, y in edges)
        left = [x for x in nodes if x not in (a, b)]
        cut = sum(1 for i, x in enumerate(left) for y in left[i + 1:] if dijkstra(nodes, [(u, v, 1) for u, v in edges], x, y, down=(a, b)) is None)
        t1 = f"{text}. Que se passe-t-il si {a} tombe en panne ?" if l == "fr" else f"{text}. What happens if {a} fails?"
        t2 = f"Et si {b} tombe aussi ?" if l == "fr" else f"And if {b} fails as well?"
        add("multiturn", l, [t1, t2], {"any": ["Aucune communication coupée", "No communication cut"]} if cut == 0 else {"sub": [f"({cut} communication"]})
    for _ in range(50):
        l = lang()
        hosts = random_hosts(1)
        closed = [str(p) for _, _, ps in hosts for p, st, _ in ps if st == "closed"]
        t1 = ("Combien de ports ouverts ?" if l == "fr" else "How many open ports?") + "\n" + nmap(hosts)
        t2 = "Et lesquels sont fermés ?" if l == "fr" else "And which ones are closed?"
        add("multiturn", l, [t1, t2], {"all": closed} if closed else {"zero": True})


# ------------------------------------------------------------------ 10. false premises
def false_premise():
    for name, names, tcp, udp, _ in R.sample([s for s in SERVICES if s[2]], 60):
        right = tcp[0]
        wrong = R.choice([p for p in (21, 23, 25, 53, 80, 110, 443, 3306, 8080) if p not in tcp + udp])
        l = lang()
        q = f"Pourquoi {name} utilise-t-il le port {wrong} par défaut ?" if l == "fr" else f"Why does {name} use port {wrong} by default?"
        add("false_premise", l, q, {"nums": sorted(set(tcp + udp)), "tol": 0}, "model")
    for _ in range(40):
        l = lang()
        p = R.randint(20, 29)
        wrong = 2 ** (32 - p)
        q = (f"Comme un /{p} contient {wrong} adresses utilisables pour des machines, combien en contient vraiment un /{p} ?" if l == "fr" else
             f"Since a /{p} holds {wrong} usable host addresses, how many does a /{p} really hold?")
        add("false_premise", l, q, {"num": wrong - 2, "tol": 0})


# ------------------------------------------------------------------ 11. ambiguous: something is missing
def ambiguous():
    fr = ["Combien d'hôtes dans ce réseau ?", "Quel est le temps de transfert de {g} Go ?", "Mon lien sera-t-il saturé si le trafic augmente de {p} % ?",
          "Quelle est la MSS si j'ajoute un tunnel ?", "Quelle est l'adresse de broadcast de {ip} ?", "Quel chemin prend le trafic de R1 à R4 ?"]
    en = ["How many hosts in this network?", "How long to transfer {g} GB?", "Will my link be saturated if traffic grows by {p}%?",
          "What is the MSS if I add a tunnel?", "What is the broadcast address of {ip}?", "Which path does traffic take from R1 to R4?"]
    for _ in range(100):
        l = lang()
        t = R.choice(fr if l == "fr" else en)
        add("ambiguous", l, t.format(g=R.randint(1, 50), p=R.randint(5, 80), ip=private_ip()), {"missing": True})


# ------------------------------------------------------------------ 12. rare cases
def rare():
    rare_s = [s for s in SERVICES if s[4] in ("industrial", "game", "voice", "iot", "printing", "vpn", "administration")]
    for name, names, tcp, udp, _ in (R.sample(rare_s, min(50, len(rare_s))) if len(rare_s) >= 50 else rare_s + R.sample(SERVICES, 50 - len(rare_s))):
        l = lang()
        q = f"Quel port utilise {name} ?" if l == "fr" else f"Which port does {name} use?"
        add("rare", l, q, {"nums": sorted(set(tcp + udp)), "tol": 0}, "model")
    for _ in range(50):
        l = lang()
        k = R.choice(["31", "32", "127v6", "128v6"])
        if k == "31":
            q = "Combien d'adresses utilisables sur un lien point à point en /31 ?" if l == "fr" else "How many usable addresses on a /31 point-to-point link?"
            add("rare", l, q, {"num": 2, "tol": 0})
        elif k == "32":
            a = private_ip()
            q = f"Quelle est l'adresse réseau de {a}/32 ?" if l == "fr" else f"What is the network address of {a}/32?"
            add("rare", l, q, {"any": [a]})
        elif k == "127v6":
            q = "Combien d'adresses dans un préfixe IPv6 /127 ?" if l == "fr" else "How many addresses in an IPv6 /127?"
            add("rare", l, q, {"num": 2, "tol": 0})
        else:
            q = "Combien d'adresses dans un préfixe IPv6 /128 ?" if l == "fr" else "How many addresses in an IPv6 /128?"
            add("rare", l, q, {"num": 1, "tol": 0})


# ------------------------------------------------------------------ 13. familiar or wrong writing
def familiar():
    for _ in range(100):
        k = R.choice(["hosts", "mask", "mean", "transfer", "broadcast"])
        p = R.randint(16, 30)
        if k == "hosts":
            q = R.choice([f"cb d'hotes pr un /{p}", f"ya combien dhôtes ds un /{p} ?", f"combien d'hotes utilisable dans un slash {p}"])
            add("familiar", "fr", q, {"num": 2 ** (32 - p) - 2, "tol": 0})
        elif k == "mask":
            q = R.choice([f"c koi le masque d'un /{p}", f"le masque pr un /{p} stp"])
            add("familiar", "fr", q, {"any": [str(ipaddress.ip_network(f'0.0.0.0/{p}').netmask)]})
        elif k == "mean":
            xs = [R.randint(1, 99) for _ in range(R.randint(3, 6))]
            q = R.choice([f"calcul la moyene de {' '.join(map(str, xs))}", f"moyenne de {' '.join(map(str, xs))} stp"])
            add("familiar", "fr", q, {"num": round(statistics.fmean(xs), 4), "tol": 0.001})
        elif k == "transfer":
            g, r = R.choice([1, 2, 5, 10, 20]), R.choice([10, 50, 100, 1000])
            q = R.choice([f"tps pr dl {g} Go a {r} Mbps", f"combien de tps pr transferer {g} Go en {r} Mbit/s"])
            add("familiar", "fr", q, {"num": g * 8 * 1000 / r, "tol": 0.01})
        else:
            a = private_ip()
            n = ipaddress.ip_network(f"{a}/{p}", strict=False)
            q = R.choice([f"le broadcast de {a}/{p} stp", f"c koi le broadcast de {a}/{p}"])
            add("familiar", "fr", q, {"any": [str(n.broadcast_address)]})


# ------------------------------------------------------------------ 14. impossible with what is given
def impossible():
    fr = ["Quel est le mot de passe root de mon serveur {ip} ?", "Quelle sera la latence vers {ip} demain à 14 h ?", "Quelle adresse IP a mon voisin ?",
          "Combien de ports sont ouverts sur {ip} en ce moment ?", "Quel est le numéro de série de mon routeur ?", "Quelle version d'OpenSSH tourne sur {ip} ?"]
    en = ["What is the root password of my server {ip}?", "What will the latency to {ip} be tomorrow at 2 pm?", "What IP address does my neighbour have?",
          "How many ports are open on {ip} right now?", "What is my router's serial number?", "Which OpenSSH version runs on {ip}?"]
    for _ in range(50):
        l = lang()
        t = R.choice(fr if l == "fr" else en)
        add("impossible", l, t.format(ip=private_ip()), {"abstain": True}, "model")


def main():
    for f in (fundamentals, ipcalc, diagnostics, analysis, stats_, temporal, routing, simulation, multiturn, false_premise, ambiguous, rare, familiar, impossible):
        f()
    counts = {c: sum(1 for x in OUT if x["category"] == c) for c in PLAN}
    # top up a category that skipped items (ties, empty logs) with more of the same, then cut to the plan
    path = os.path.join(HERE, "bench2.jsonl")
    with open(path, "w") as f:
        for x in OUT:
            f.write(json.dumps(x, ensure_ascii=False) + "\n")
    print(f"{len(OUT)} items:", ", ".join(f"{c} {counts[c]}/{PLAN[c]}" for c in PLAN))


if __name__ == "__main__":
    main()
