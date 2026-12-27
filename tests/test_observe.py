"""Network data other than port scans (vint/solve/observe.py), and the duplicate and listening-address questions of the
scan engine. Every case is generated with a seed, and the expected result is computed here another way: never a
written answer."""
import ipaddress
import random
import statistics
import zlib
from fractions import Fraction

import pytest

from vint.solve import observe, solve

SEEDS = [zlib.crc32(f"observe-{i}".encode()) for i in range(12)]


def ip(rnd, net="198.51.100"):
    return f"{net}.{rnd.randint(1, 254)}"


# ------------------------------------------------------------------ captures
def capture(rnd):
    """tcpdump lines for random attempts, and what each attempt got."""
    truth, lines, sec = {}, [], 0
    servers = [ip(rnd, "10.0.0") for _ in range(rnd.randint(1, 3))]
    for k in range(rnd.randint(1, 9)):
        c, cp, s, sp = ip(rnd, "192.168.1"), 40000 + k, rnd.choice(servers), rnd.choice([22, 80, 443, 3389, 8080, 5432])
        if (s, sp, c, cp) in truth or (c, cp, s, sp) in truth:
            continue
        reply = rnd.choice(["accepted", "refused", "none"])
        truth[(c, cp, s, sp)] = reply
        for _ in range(rnd.randint(1, 3)):  # retransmissions: still one attempt
            sec += 1
            lines.append(f"12:00:{sec % 60:02d}.{sec:03d} IP {c}.{cp} > {s}.{sp}: Flags [S], seq 1, win 64240, length 0")
        if reply != "none":
            sec += 1
            lines.append(f"12:00:{sec % 60:02d}.{sec:03d} IP {s}.{sp} > {c}.{cp}: Flags [{'S.' if reply == 'accepted' else 'R.'}], seq 0, ack 2, win 0, length 0")
        if rnd.random() < 0.3:
            sec += 1
            lines.append(f"12:00:{sec % 60:02d}.{sec:03d} IP {c}.5353 > 224.0.0.251.5353: UDP, length 40")
    return truth, lines


@pytest.mark.parametrize("seed", SEEDS)
def test_capture_attempts_and_replies(seed):
    rnd = random.Random(seed)
    truth, lines = capture(rnd)
    for lang, q in (("fr", "Combien de tentatives de connexion TCP dans cette capture ?"), ("en", "How many TCP connection attempts are in this capture?")):
        r = solve(q + "\n" + "\n".join(lines), lang=lang)
        assert r is not None and r.kind == "capture" and r.value == len(truth)
        got = {(a["client"], a["server"], a["port"]): a["reply"] for a in r.data["attempts"]}
        assert got == {(c, s, sp): rep for (c, cp, s, sp), rep in truth.items()}
        assert r.checked and str(len(truth)) in r.statements[1].text


@pytest.mark.parametrize("seed", SEEDS[:6])
def test_capture_kept_to_the_destination_named(seed):
    rnd = random.Random(seed)
    truth, lines = capture(rnd)
    target = next(iter(truth))[2]
    r = solve(f"Quelles connexions vers {target} ont abouti ?\n" + "\n".join(lines), lang="fr")
    assert r.value == sum(1 for k in truth if k[2] == target)
    assert all(a["server"] == target for a in r.data["attempts"])


# ------------------------------------------------------------------ logs
def logs(rnd):
    truth = {"fail": {}, "ok": [], "ban": [], "block": 0}
    lines = []
    for k in range(rnd.randint(3, 25)):
        t = f"Dec 25 10:{k:02d}:{rnd.randint(0, 59):02d}"
        x = rnd.random()
        a = ip(rnd, "203.0.113")
        if x < 0.5:
            user = rnd.choice(["root", "admin", "test", "oracle"])
            inv = "invalid user " if rnd.random() < 0.3 else ""
            lines.append(f"{t} srv1 sshd[{100 + k}]: Failed password for {inv}{user} from {a} port {50000 + k} ssh2")
            truth["fail"][a] = truth["fail"].get(a, 0) + 1
        elif x < 0.65:
            lines.append(f"{t} srv1 sshd[{100 + k}]: Accepted publickey for deploy from {a} port {50000 + k} ssh2")
            truth["ok"].append(a)
        elif x < 0.8:
            lines.append(f"2026-12-25 10:{k:02d}:00,123 fail2ban.actions [999]: NOTICE  [sshd] Ban {a}")
            truth["ban"].append(a)
        elif x < 0.9:
            lines.append(f"{t} srv1 kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00 SRC={a} DST=10.0.0.5 LEN=60 TOS=0x00 PROTO=TCP SPT=4000 DPT=23 WINDOW=1024")
            truth["block"] += 1
        else:
            lines.append(f"{t} srv1 systemd[1]: Started Session {k} of user deploy.")
    return truth, lines


@pytest.mark.parametrize("seed", SEEDS)
def test_log_events_counted_per_address(seed):
    rnd = random.Random(seed)
    truth, lines = logs(rnd)
    r = solve("Combien d'échecs de connexion SSH et depuis quelles adresses ?\n" + "\n".join(lines), lang="fr")
    if not (truth["fail"] or truth["ok"] or truth["ban"] or truth["block"]):
        assert r is None or r.kind != "logs"
        return
    assert r is not None and r.kind == "logs"
    ev = r.data["events"]
    fails = {}
    for e in ev:
        if e["kind"] == "ssh_fail":
            fails[e["ip"]] = fails.get(e["ip"], 0) + 1
    assert fails == truth["fail"]
    assert sorted(e["ip"] for e in ev if e["kind"] == "ssh_ok") == sorted(truth["ok"])
    assert sorted(e["ip"] for e in ev if e["kind"] == "ban") == sorted(truth["ban"])
    assert sum(1 for e in ev if e["kind"] == "fw_block") == truth["block"]
    text = r.text
    if truth["fail"]:
        assert f"{sum(truth['fail'].values())} échec" in text
        listed = sum(1 for a in truth["fail"] if a in text)
        assert listed == len(truth["fail"]) or (listed == 15 and f"et {len(truth['fail']) - 15} autres adresses" in text)


# ------------------------------------------------------------------ measures
@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("fmt", ["csv", "md", "tsv"])
def test_metrics_mean_and_peak(seed, fmt):
    rnd = random.Random(seed)
    n = rnd.randint(4, 30)
    lat = [round(rnd.uniform(5, 200), 1) for _ in range(n)]
    loss = [round(rnd.uniform(0, 5), 2) for _ in range(n)]
    gap = rnd.randrange(n) if rnd.random() < 0.5 else None
    times = [f"10:{i:02d}" for i in range(n)]
    cells = [[times[i], "" if i == gap else str(lat[i]), str(loss[i])] for i in range(n)]
    head = ["time", "latency_ms", "loss_pct"]
    sep = {"csv": ",", "tsv": "\t", "md": " | "}[fmt]
    rows = [sep.join(head)] + ([" | ".join("---" for _ in head)] if fmt == "md" else []) + [sep.join(c) for c in cells]
    if fmt == "md":
        rows = ["| " + x + " |" for x in rows]
    r = solve("Quelle est la latence moyenne et le pic ?\n" + "\n".join(rows), lang="fr")
    assert r is not None and r.kind == "metrics"
    kept = [Fraction(str(v)) for i, v in enumerate(lat) if i != gap]
    got = r.data["columns"]["latency_ms"]
    assert Fraction(got["mean"]) == sum(kept) / len(kept)
    assert Fraction(got["max"]) == max(kept)
    assert abs(float(Fraction(got["mean"])) - statistics.fmean(map(float, kept))) < 1e-9
    assert "loss_pct" not in r.data["columns"]  # only the column asked
    if gap is not None:
        assert "valeur absente" in r.text


def test_metrics_column_not_in_the_table_is_said_missing():
    r = solve("Quelle est la gigue moyenne ?\ntime,latency_ms,loss_pct\n10:00,12,0\n10:05,13,0\n10:10,45,3\n", lang="fr")
    assert r is not None and r.missing and "latency_ms" in r.text


# ------------------------------------------------------------------ routes
def table(rnd, form):
    nets = set()
    while len(nets) < rnd.randint(2, 9):
        p = rnd.choice([8, 12, 16, 20, 24, 25, 28])
        nets.add(ipaddress.ip_network(f"10.{rnd.randint(0, 3)}.{rnd.randint(0, 255)}.0/{p}", strict=False))
    routes = [(n, f"10.255.0.{rnd.randint(1, 9)}", rnd.choice(["eth0", "eth1", "wg0"]), rnd.choice([0, 10, 100])) for n in nets]
    if rnd.random() < 0.7:
        routes.append((ipaddress.ip_network("0.0.0.0/0"), "192.168.1.1", "eth0", 100))
    if form == "ip":
        lines = [("default" if n.prefixlen == 0 else str(n)) + f" via {gw} dev {d}" + (f" metric {m}" if m else "") for n, gw, d, m in routes]
    else:
        lines = ["Kernel IP routing table", "Destination     Gateway         Genmask         Flags Metric Ref    Use Iface"]
        lines += [f"{n.network_address}  {gw}  {n.netmask}  UG  {m}  0  0  {d}" for n, gw, d, m in routes]
    return routes, lines


@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("form", ["ip", "route-n"])
def test_route_lookup_against_brute_force(seed, form):
    rnd = random.Random(seed)
    routes, lines = table(rnd, form)
    for _ in range(5):
        x = ipaddress.ip_address(f"10.{rnd.randint(0, 3)}.{rnd.randint(0, 255)}.{rnd.randint(1, 254)}") if rnd.random() < 0.8 else ipaddress.ip_address("8.8.4.4")
        holding = sorted((r for r in routes if x in r[0]), key=lambda r: (-r[0].prefixlen, r[3]))
        r = solve(f"Par où part le trafic vers {x} ?\n" + "\n".join(lines), lang="fr")
        assert r is not None and r.kind == "routes"
        got = r.data["lookup"][str(x)]
        if not holding:
            assert got is None and "injoignable" in r.text
            continue
        best = [h for h in holding if h[0].prefixlen == holding[0][0].prefixlen and h[3] == holding[0][3]]
        assert got["net"] == str(holding[0][0]) and got["tied"] == len(best)
        if len(best) == 1:
            assert got["via"] == best[0][1]


def test_cisco_and_windows_tables():
    cisco = """Quelle route prend 10.2.3.4 ?
S*    0.0.0.0/0 [1/0] via 192.0.2.1
C     10.1.1.0/24 is directly connected, GigabitEthernet0/1
O     10.2.0.0/16 [110/20] via 10.1.1.2, 00:01:02, GigabitEthernet0/1
O     10.2.3.0/24 [110/30] via 10.1.1.3, 00:01:02, GigabitEthernet0/2"""
    r = solve(cisco, lang="fr")
    assert r.data["lookup"]["10.2.3.4"]["net"] == "10.2.3.0/24" and r.data["lookup"]["10.2.3.4"]["via"] == "10.1.1.3"
    win = """Which gateway does 172.16.5.9 use?
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.50     25
       172.16.0.0      255.255.0.0       10.8.0.1        10.8.0.6      5"""
    r = solve(win, lang="en")
    assert r.data["lookup"]["172.16.5.9"]["via"] == "10.8.0.1"


def test_no_data_no_reader():
    assert observe.answer("Par où part le trafic vers 8.8.8.8 ?", "fr") is None
    r = solve("Combien de ports ouverts ?\nNmap scan report for a (10.0.0.1)\n22/tcp open ssh\n80/tcp open http", lang="fr")
    assert r.kind == "scan"  # a port list stays with the scan engine


# ------------------------------------------------------------------ duplicates and listening addresses
@pytest.mark.parametrize("seed", SEEDS)
def test_duplicates_contradictions_and_same_port_elsewhere(seed):
    rnd = random.Random(seed)
    hosts = [f"h{i}" for i in range(rnd.randint(2, 4))]
    lines, dup, clash, given = [], set(), set(), {}
    for i, h in enumerate(hosts):
        lines.append(f"Nmap scan report for {h} (10.9.0.{i + 1})")
        for p in rnd.sample([22, 80, 443, 3306], rnd.randint(1, 3)):
            lines.append(f"{p}/tcp open  svc")
            given[(h, p)] = 1
            if rnd.random() < 0.3:
                lines.append(f"{p}/tcp open  svc")
                dup.add((h, p))
            elif rnd.random() < 0.2:
                lines.append(f"{p}/tcp closed  svc")
                clash.add((h, p))
    r = solve("Y a-t-il des doublons ?\n" + "\n".join(lines), lang="fr")
    text = r.text
    if dup:
        assert f"**{len(dup)} doublon" in text
    else:
        assert "**Aucun doublon**" in text
    assert ("Contradictions" in text) is bool(clash)
    shared = {p for (h, p) in given if sum(1 for (h2, p2) in given if p2 == p) > 1}
    assert ("Pas des doublons" in text) is bool(shared)


def test_listening_addresses():
    ss = """Sur quelles adresses écoutent ces ports ?
State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
LISTEN 0      244    127.0.0.1:5432    0.0.0.0:*     users:(("postgres",pid=1,fd=5))
LISTEN 0      128    0.0.0.0:22        0.0.0.0:*     users:(("sshd",pid=2,fd=3))
LISTEN 0      128    [::]:22           [::]:*        users:(("sshd",pid=2,fd=4))
LISTEN 0      511    192.168.1.50:80   0.0.0.0:*     users:(("nginx",pid=3,fd=6))"""
    r = solve(ss, lang="fr")
    t = r.text
    assert "1 sur la boucle locale seulement" in t and "127.0.0.1 (boucle locale" in t
    assert "0.0.0.0 (toutes les interfaces IPv4)" in t and ":: (toutes les interfaces IPv6)" in t
    assert "192.168.1.50 (cette adresse seulement)" in t
