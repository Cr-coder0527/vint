"""The troubleshooting conversations benchmark: Vint against a simulated user who knows the hidden network.

    .venv/bin/python training/bench_converse.py run --out runs/bench-converse/v1.jsonl [--code DIR]
    .venv/bin/python training/bench_converse.py score runs/bench-converse/v1.jsonl [other.jsonl] [--split test] [--md report.md]

Test only: eval/converse.jsonl is never trained on, and only its "dev" split may be inspected to tune
the code (eval/README.md).

The user (this file, not vint/) answers each question Vint asks from the world of the conversation
(eval/build_converse.py): the command's output for the user's system, or words for a beginner. Vint's
answer gives its questions as keys (data["asks"]); the user reads those keys, the way a test reads an
API, and the text is measured apart (the state said, two questions at most). A fix proposed (data["fixes"])
changes the world only when it addresses a real fault; the user says it works only when no fault is left.

Measures:
    resolved        the conversation ends "Problème résolu" with every fault fixed, in 10 messages at most
    false_resolved  "Problème résolu" while a fault is left
    found           every fault named certain or probable, or its fix proposed, at some turn
    false_certain   a cause said certain that is none of the faults (nor what follows from them)
    useless         a question about what the user already said (since the last change)
    repeated        the same question again, answered before, with nothing changed since
    over_two        an answer with more than two questions
    state_said      each answer says its state
    retention       at each turn, the settings and the system already given are still those Vint holds
    contradiction   the turn where a pasted output contradicts the words before: Vint says so
    change          the turn where the user changes the configuration: Vint takes it as a change
    messages        user messages to the end (resolved ones only)
"""
import argparse
import ipaddress
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "eval"))
from build_diag import nslookup_out, ping_out, route_table, settings_text  # noqa: E402

DATA = os.path.join(ROOT, "eval", "converse.jsonl")
TESTS = ("ping:public", "ping:gateway", "neigh:gateway", "nslookup", "trace:public", "port_test", "ping:server", "router_status", "route_get", "routes")
BLOCKING = {"isp", "upstream", "gateway_outside", "gateway_down", "no_default_route", "host_special"}


def load(split="all"):
    rows = [json.loads(line) for line in open(DATA)]
    return [r for r in rows if split == "all" or r["split"] == split]


# ------------------------------------------------------------------ the simulated user
class User:
    def __init__(self, c):
        self.c, self.lang, self.sys, self.beginner = c, c["lang"], c["system"], c["persona"] == "beginner"
        self.w = json.loads(json.dumps(c["world"]))
        self.n = self.w["net"]
        self.active = set(c["faults"])
        self.fixed = set()
        self.disclosed = set(c["said"]) | ({"server"} if "server" in c["said"] else set())
        self.answered = {}  # key -> turn it was answered with information
        self.changed_at = 0
        self.change_pending = bool(c["events"].get("change"))
        self.contradiction_turn = None
        self.change_turn = None
        self.unknown = 0

    def t(self, fr, en):
        return fr if self.lang == "fr" else en

    # what the world shows
    def internet_ip(self):
        return not (self.active & BLOCKING)

    def settings_out(self):
        n, fr = self.n, self.lang == "fr"
        gw = n["gateway"] if (n["route"] or self.sys == "windows") else None
        if self.sys == "windows":
            out = settings_text(self.lang, n["host"], p=n["prefix"], gw=gw, dns=n["dns"], style="ipconfig")
        elif self.sys == "linux":
            out = settings_text(self.lang, n["host"], p=n["prefix"], gw=gw, dns=(), style="ipaddr")
            if gw is None:
                net = ipaddress.ip_network(f"{n['host']}/{n['prefix']}", strict=False)
                out += f"$ ip route\n{net} dev eth0 proto kernel scope link src {n['host']}\n"
            if n["dns"]:
                out += "$ resolvectl dns\nLink 2 (eth0): " + " ".join(n["dns"]) + "\n"
        else:
            mask = int(ipaddress.ip_network(f"0.0.0.0/{n['prefix']}").netmask)
            bc = ipaddress.ip_network(f"{n['host']}/{n['prefix']}", strict=False).broadcast_address
            out = ("\n$ ifconfig en0\nen0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
                   f"\tinet {n['host']} netmask 0x{mask:08x} broadcast {bc}\n")
            out += self.netstat(gw)
            if n["dns"]:
                out += "$ scutil --dns | grep nameserver\n" + "".join(f"  nameserver[{i}] : {d}\n" for i, d in enumerate(n["dns"]))
        if self.beginner and self.sys != "windows" and n["dns"] and self.lang == "fr":
            out += "DNS : " + ", ".join(n["dns"]) + "\n"
        return out

    def netstat(self, gw):
        net = ipaddress.ip_network(f"{self.n['host']}/{self.n['prefix']}", strict=False)
        short = ".".join(str(net.network_address).split(".")[:3])
        lines = ["$ netstat -rn -f inet", "Routing tables", "", "Internet:", "Destination        Gateway            Flags        Netif Expire"]
        if gw:
            lines.append(f"default            {gw:<18} UGScg          en0")
        lines += ["127                127.0.0.1          UCS            lo0", f"{short:<18} link#6             UCS            en0      !"]
        return "\n".join(lines) + "\n"

    def routes_out(self):
        n = self.n
        gw = n["gateway"] if n["route"] else None
        net = ipaddress.ip_network(f"{n['host']}/{n['prefix']}", strict=False)
        if self.sys == "macos":
            return "\n" + self.netstat(gw)
        return route_table(self.lang, self.sys, n["host"], net, gw=gw)

    def ping(self, target):
        n, gw = self.n, self.n["gateway"]
        if target == "public":
            target = "1.1.1.1"
            if self.internet_ip():
                result = "ok"
            elif "no_default_route" in self.active or ("gateway_outside" in self.active and self.sys != "windows"):
                result = "unreachable"
            elif "gateway_down" in self.active and self.sys != "windows":
                result = "arp"
            else:
                result = "timeout"
            by = n["host"]
        else:
            target = gw or n["router"]
            if "gateway_down" in self.active:
                result = "arp"
            elif "gateway_outside" in self.active:
                result = "unreachable" if self.sys != "windows" else "timeout"
            elif "host_special" in self.active:
                result = "timeout"
            else:
                result = "ok"
            by = n["host"]
        return ping_out(self.sys, target, result, host=by, lang=self.lang)

    def nslookup(self):
        server = (self.n["dns"] or ["192.168.1.1"])[0]
        ok = "dns_server" not in self.active and self.internet_ip()
        return nslookup_out(server, ok)

    def neigh(self):
        gw = self.n["gateway"] or self.n["router"]
        mac = "a4:2b:b0:5e:11:7c"
        down = "gateway_down" in self.active
        if self.sys == "windows":
            line = f"  {gw:<20} {'00-00-00-00-00-00' if down else mac.replace(':', '-')}     {'non valide' if self.lang == 'fr' and down else 'invalid' if down else 'dynamique' if self.lang == 'fr' else 'dynamic'}"
            return f"\nInterface : {self.n['host']} --- 0x5\n  {'Adresse Internet      Adresse physique      Type' if self.lang == 'fr' else 'Internet Address      Physical Address      Type'}\n{line}\n"
        if self.sys == "linux":
            return f"\n$ ip neigh\n{gw} dev eth0 " + ("INCOMPLETE" if down else f"lladdr {mac} REACHABLE") + "\n"
        return f"\n$ arp -a\n? ({gw}) at " + ("(incomplete)" if down else mac) + " on en0 ifscope [ethernet]\n"

    def trace(self):
        gw = self.n["gateway"] or self.n["router"]
        stop = bool(self.active & {"isp", "upstream"})
        if self.sys == "windows":
            head = "Détermination de l'itinéraire vers 1.1.1.1 avec un maximum de 30 sauts." if self.lang == "fr" else "Tracing route to 1.1.1.1 over a maximum of 30 hops"
            hops = [f"  1     2 ms     1 ms     1 ms  {gw}"] + ([f"  {i}     *        *        *     " + ("Délai d'attente de la demande dépassé." if self.lang == "fr" else "Request timed out.") for i in (2, 3, 4)] if stop else
                                                             ["  2    11 ms    10 ms    12 ms  80.10.236.1", "  3    14 ms    13 ms    13 ms  1.1.1.1"])
            return "\n$ tracert 1.1.1.1\n" + head + "\n" + "\n".join(hops) + "\n"
        hops = [f" 1  {gw}  1.912 ms  1.701 ms  1.650 ms"] + ([f" {i}  * * *" for i in (2, 3, 4)] if stop else [" 2  80.10.236.1  10.2 ms  11.0 ms  10.8 ms", " 3  1.1.1.1  13.1 ms  12.9 ms  13.4 ms"])
        return "\n$ traceroute 1.1.1.1\ntraceroute to 1.1.1.1 (1.1.1.1), 30 hops max, 60 byte packets\n" + "\n".join(hops) + "\n"

    def port(self):
        s = self.w["server"] or {"ip": "10.0.0.5", "port": 22}
        if "service" in self.active:
            state = "refused"
        elif "filtered" in self.active or "nat" in self.active:
            state = "timeout"
        else:
            state = "ok"
        if self.sys == "windows":
            return (f"\nPS> Test-NetConnection {s['ip']} -Port {s['port']}\nComputerName     : {s['ip']}\nRemoteAddress    : {s['ip']}\nRemotePort       : {s['port']}\n"
                    f"InterfaceAlias   : Ethernet\nSourceAddress    : {self.n['host']}\nTcpTestSucceeded : {'True' if state == 'ok' else 'False'}\n")
        if state == "ok":
            return f"\n$ nc -vz {s['ip']} {s['port']}\nConnection to {s['ip']} port {s['port']} [tcp/{s.get('service', 'ssh')}] succeeded!\n"
        return f"\n$ nc -vz {s['ip']} {s['port']}\nnc: connect to {s['ip']} port {s['port']} (tcp) failed: " + ("Connection refused" if state == "refused" else "Connection timed out") + "\n"

    def error(self):
        s = self.w["server"]
        if not s:
            return self.t("Aucun message, la page reste blanche.", "No message, the page stays blank.")
        what = "Connection refused" if "service" in self.active else "Connection timed out"
        line = f"ssh: connect to host {s['ip']} port {s['port']}: {what}" if s["service"] == "ssh" else \
            f"curl: (7) Failed to connect to {s['ip']} port {s['port']} after 21 ms: {what}" if s["service"] == "https" else \
            self.t(f"Le Bureau à distance ne peut pas se connecter à {s['ip']} (port {s['port']}).", f"Remote Desktop can't connect to {s['ip']} (port {s['port']}).")
        self.disclosed.add("server")
        return ("\n" if self.beginner else "") + line

    # one question
    def reply(self, key, turn):
        k = key.split(":")[0] if key.startswith("nslookup") else key
        t, fr = self.t, self.lang == "fr"
        b = self.beginner
        if key in ("settings", "addresses"):
            self.disclosed.add("settings")
            if self.c["events"].get("contradiction") and self.contradiction_turn is None:
                self.contradiction_turn = turn
            return (t("Voilà :", "Here:") if b else "") + self.settings_out()
        if key == "which_gateway":
            return t(f"Sur l'autre PC, la passerelle est {self.n['router']}.", f"On the other PC the gateway is {self.n['router']}.")
        if key in ("scope", "slow_scope"):
            self.disclosed.add("scope")
            if key == "slow_scope":
                return t("Oui, tout est lent partout.", "Yes, everything is slow everywhere.") if "saturation" in self.active else t("Non, les autres vont bien.", "No, the others are fine.")
            if self.active & {"isp", "upstream"}:
                return t("Non, aucun appareil, même le téléphone.", "No, no device does, not even the phone.") if b else t("Non, aucun appareil.", "No, none.")
            return t("Oui, les autres appareils marchent.", "Yes, the other devices work.")
        if key == "link":
            self.disclosed.add("link")
            return t("En Wi-Fi.", "On Wi-Fi.") if self.w["link"] == "wifi" else t("En câble.", "On a cable.")
        if key == "ping:public":
            return self.ping("public")
        if key == "ping:gateway":
            return self.ping("gateway")
        if key == "neigh:gateway":
            return self.neigh()
        if k == "nslookup":
            return self.nslookup()
        if key == "routes":
            return self.routes_out()
        if key == "route_get":
            if self.sys == "linux":
                gw = self.n["gateway"] if self.n["route"] else None
                return f"\n$ ip route get 1.1.1.1\n" + (f"1.1.1.1 via {gw} dev eth0 src {self.n['host']} uid 1000\n" if gw else "RTNETLINK answers: Network is unreachable\n")
            return t("Je ne sais pas faire ça.", "I don't know how to do that.")
        if key == "trace:public":
            return self.trace()
        if key == "router_status":
            return t("Le voyant Internet de la box est rouge.", "The Internet light on the box is red.") if "isp" in self.active else \
                t("Les voyants de la box sont normaux, tout est vert.", "The box's lights are normal, all green.")
        if key == "where":
            where = (self.w["server"] or {}).get("where", "lan")
            return t("Depuis Internet, en 4G.", "From the Internet, on 4G.") if where == "internet" else t("Depuis le réseau local, au bureau.", "From the local network, at the office.")
        if key == "error":
            return self.error()
        if key == "port_test":
            return self.port()
        if key == "port_lan":
            srv = self.w["server"] or {"ip": "10.0.0.5", "port": 22}
            lan = f"192.168.1.{20 + srv['port'] % 200}" if not ipaddress.ip_address(srv["ip"]).is_private else srv["ip"]
            state = "refused" if "service" in self.active else "timeout" if "filtered" in self.active else "ok"
            if self.sys == "windows":
                return (t("Depuis le réseau local :", "From the local network:") + f"\nPS> Test-NetConnection {lan} -Port {srv['port']}\nComputerName     : {lan}\nRemoteAddress    : {lan}\n"
                        f"RemotePort       : {srv['port']}\nTcpTestSucceeded : {'True' if state == 'ok' else 'False'}\n")
            out = f"Connection to {lan} port {srv['port']} [tcp/{srv.get('service', 'ssh')}] succeeded!" if state == "ok" else \
                f"nc: connect to {lan} port {srv['port']} (tcp) failed: " + ("Connection refused" if state == "refused" else "Connection timed out")
            return t("Depuis le réseau local :", "From the local network:") + f"\n$ nc -vz {lan} {srv['port']}\n{out}\n"
        if key == "ping:server":
            s = self.w["server"] or {"ip": "10.0.0.5"}
            return ping_out(self.sys, s["ip"], "timeout" if "filtered" in self.active else "ok", host=self.n["host"], lang=self.lang)
        if key == "vpn":
            return {"wireguard": "WireGuard.", "openvpn": "OpenVPN.", "ipsec": "IPsec."}[self.w["vpn"]]
        if key == "pattern":
            if "keepalive" in self.active:
                return t("Il se coupe après un moment sans trafic, quand je ne fais rien.", "It drops after a while with no traffic, when I'm idle.")
            if "mtu" in self.active:
                return t("Pendant les gros transferts de fichiers.", "During large file transfers.")
            if "rekey" in self.active:
                return t("Toutes les 60 minutes, à peu près.", "Every 60 minutes or so.")
            return t("Au hasard, je ne vois pas de règle.", "At random, I see no pattern.")
        if key == "underlay":
            return t("Non, Internet se coupe aussi.", "No, the Internet drops too.") if "underlay" in self.active else t("Oui, Internet continue de marcher.", "Yes, the Internet still works.")
        if key == "sites":
            return t("Aucun site ne charge.", "No website loads.")
        if key == "browser":
            return t("Oui, avec un autre navigateur ça marche.", "Yes, another browser works.") if "browser" in self.active else t("Non, même avec Firefox.", "No, even with Firefox.")
        if key == "when":
            return t("Surtout le soir.", "Mostly in the evening.") if "saturation" in self.active else t("Tout le temps.", "All the time.")
        if key == "cable_test":
            return t("En câble c'est rapide, normal.", "On a cable it is fast, normal.") if "wifi" in self.active else t("En câble c'est aussi lent.", "On a cable it is slow too.")
        if key == "logs":
            if b:
                return t("Je ne sais pas.", "I don't know.")
            if self.c["topic"] == "server" and self.w["server"]:
                port = self.w["server"]["port"]
                return t(f"Sur le serveur, rien n'écoute sur le port {port}.", f"On the server, nothing is listening on port {port}.") if "service" in self.active else \
                    t(f"Sur le serveur, le service écoute bien sur le port {port}.", f"On the server, the service is listening on port {port}.")
            return t("Je ne vois rien de clair dans le journal.", "I see nothing clear in the log.")
        if key == "dhcp_expected":
            return t("Oui, normalement c'est automatique.", "Yes, normally it is automatic.")
        if key == "vip":
            return t("Non.", "No.")
        if key == "duplicate_test":
            return t("Rien ne répond.", "Nothing answers.")
        self.unknown += 1
        return t("Je ne sais pas.", "I don't know.")

    # the fixes Vint proposes
    def apply(self, codes):
        done, words = set(), []
        t = self.t
        for f in sorted(self.active):
            if not set(self.c["truth"]["codes"][f]) & set(codes):
                continue
            done.add(f)
            n = self.n
            if f == "gateway_outside":
                n["gateway"] = n["router"]
                words.append(t(f"J'ai mis la passerelle {n['router']}.", f"I set the gateway to {n['router']}."))
            elif f == "dns_server":
                n["dns"] = ["1.1.1.1"]
                words.append(t("J'ai mis 1.1.1.1 comme DNS.", "I set 1.1.1.1 as DNS."))
            elif f == "host_special":
                n.update(host=n["real_host"], prefix=24, gateway=n["router"], dns=[n["router"]])
                cmd = {"windows": "ipconfig /renew", "linux": "sudo dhclient -r && sudo dhclient", "macos": "sudo ipconfig set en0 DHCP"}[self.sys]
                words.append(t(f"J'ai fait {cmd}, j'ai maintenant l'adresse {n['host']}.", f"I ran {cmd}, I now have the address {n['host']}."))
            elif f == "no_default_route":
                n["route"] = True
                words.append(t("J'ai remis la route par défaut.", "I put the default route back."))
            else:
                words.append({"isp": t("J'ai redémarré la box.", "I restarted the box."), "upstream": t("J'ai redémarré la box.", "I restarted the box."),
                              "gateway_down": t("La box était débranchée, je l'ai rebranchée.", "The box was unplugged, I plugged it back in."),
                              "browser": t("J'ai désactivé les extensions et le proxy du navigateur.", "I disabled the browser's extensions and proxy."),
                              "service": t("J'ai redémarré le service.", "I restarted the service."), "filtered": t("J'ai ouvert le port dans le pare-feu.", "I opened the port in the firewall."),
                              "nat": t("J'ai refait la redirection de port sur la box.", "I set the port forwarding on the box again."),
                              "keepalive": t("J'ai ajouté le keepalive.", "I added the keepalive."), "mtu": t("J'ai baissé la MTU du tunnel.", "I lowered the tunnel's MTU."),
                              "rekey": t("J'ai aligné les durées de vie des clés des deux côtés.", "I aligned the key lifetimes on both sides."),
                              "underlay": t("Je suis passé en câble.", "I switched to a cable."), "wifi": t("Je suis passé en 5 GHz, plus près de la box.", "I switched to 5 GHz, closer to the box."),
                              "saturation": t("J'ai appelé le fournisseur, ils ont réglé un souci sur la ligne.", "I called the provider, they fixed a line issue.")}[f])
        self.active -= done
        self.fixed |= done
        return done, (" ".join(words) if words else t("C'est fait.", "Done."))

    def verify(self):
        if not self.active:
            return self.t("Oui, ça marche maintenant !", "Yes, it works now!")
        left = sorted(self.active)[0]
        if left == "dns_server" and self.internet_ip():
            return self.t("Non, toujours pas : les sites ne s'affichent pas.", "No, still not: websites don't show.")
        if left == "nat":
            return self.t("Non, toujours pas depuis Internet.", "No, still not from the Internet.")
        return self.t("Non, toujours pas.", "No, still not.")


# ------------------------------------------------------------------ one conversation
def converse(c, solve, segments):
    u = User(c)
    history, turns = [], []
    message = c["opening"]
    for turn in range(1, c["truth"]["max_turns"] + 1):
        t0 = time.perf_counter()
        r = solve(message, history)
        ms = (time.perf_counter() - t0) * 1000
        rec = {"turn": turn, "user": message, "ms": round(ms, 3), "taken": r is not None}
        if r is None:
            turns.append(rec)
            break
        d = r.data or {}
        asks = [a["key"] for a in d.get("asks") or []]
        rec.update(reader=getattr(r, "reader", None), state=d.get("state"), asks=asks, fixes=list(d.get("fixes") or []), levels=dict(d.get("levels") or {}),
                   read=d.get("read"), system=d.get("system"), contradictions=len(d.get("contradictions") or []), changes=len(d.get("changes") or []),
                   state_said=bool(re.match(r"\*\*(?:État : |State: )", r.text)), text=r.text,
                   disclosed=sorted(u.disclosed), host=u.n["host"], active=sorted(u.active))
        turns.append(rec)
        segs = segments(r) if not c["events"].get("no_memory") else [{"text": r.text}]
        history += [{"user": message}, {"assistant": segs}]
        if d.get("state") == "resolved":
            break
        # the user's next message
        parts = []
        if u.change_pending and "settings" in u.disclosed and turn >= 2:
            new = c["events"]["change"]["host"]
            u.n["host"], u.change_pending, u.change_turn = new, False, turn + 1
            u.changed_at = turn + 1
            parts.append(u.t(f"Au fait, je suis passé en Wi-Fi : j'ai maintenant l'adresse {new}.", f"By the way, I switched to Wi-Fi: I now have the address {new}."))
            for k in TESTS:
                u.answered.pop(k, None)
        if "apply" in asks:
            done, words = u.apply(rec["fixes"])
            rec["applied"] = sorted(done)
            parts.append(words)
            u.changed_at = turn + 1
            for k in TESTS:
                u.answered.pop(k, None)
        elif "verify" in asks:
            parts.append(u.verify())
        else:
            for k in asks:
                parts.append(u.reply(k, turn + 1))
                u.answered[k] = turn
            if not asks:
                parts.append(u.t("Je ne sais pas quoi faire d'autre.", "I don't know what else to do."))
        message = "\n".join(p.strip("\n") if p.startswith("\n") and len(parts) == 1 else p for p in parts).strip()
    return {"id": c["id"], "split": c["split"], "turns": turns, "faults": c["faults"], "fixed": sorted(u.fixed), "left": sorted(u.active),
            "contradiction_turn": u.contradiction_turn, "change_turn": u.change_turn, "unknown_keys": u.unknown}


def run(a):
    sys.path.insert(0, os.path.abspath(a.code) if a.code else ROOT)
    from vint.cli import segments
    from vint.solve import solve
    rows = load()
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w") as f:
        for c in rows:
            f.write(json.dumps(converse(c, solve, segments), ensure_ascii=False) + "\n")
    print(f"{len(rows)} conversations → {a.out}")


# ------------------------------------------------------------------ score
def judge(rec, c):
    turns = [t for t in rec["turns"] if t.get("taken")]
    truth = c["truth"]
    ok_codes = {x for codes in truth["codes"].values() for x in codes} | set(truth["consequences"])
    last = rec["turns"][-1] if rec["turns"] else {}
    resolved_said = last.get("state") == "resolved"
    found = {f: any(t["levels"].get(x) in ("certain", "probable") or x in t["fixes"] for t in turns for x in codes) for f, codes in truth["codes"].items()}
    false_certain = sorted({x for t in turns for x, lv in t["levels"].items() if lv == "certain" and x not in ok_codes})
    asked, useless, repeated, questions = {}, 0, 0, 0
    info = {"settings": "settings", "addresses": "settings", "scope": "scope", "slow_scope": "scope", "link": "link"}
    changes = [t["turn"] for t in rec["turns"] if t.get("applied") is not None] + ([rec["change_turn"]] if rec["change_turn"] else [])
    for t in turns:
        for k in t["asks"]:
            if k in ("apply", "verify"):
                continue
            questions += 1
            if info.get(k) in set(t["disclosed"]) and info.get(k) in ("settings", "scope", "link") and t["turn"] > 1:
                useless += 1
            prev = asked.get(k)
            if prev is not None and not any(prev < ch <= t["turn"] for ch in changes):
                repeated += 1
            asked[k] = t["turn"]
    retention = []
    for t in turns:
        if t.get("reader") != "conversation":
            continue
        if "settings" in t["disclosed"] and t.get("read"):
            retention.append((t.get("read") or {}).get("host") == t["host"])
        if "system" in t["disclosed"] or "settings" in t["disclosed"]:
            retention.append(t.get("system") == c["system"])
    ct = rec["contradiction_turn"]
    contradiction = None if not ct else any(t["turn"] == ct and t.get("contradictions") for t in turns)
    ch = rec["change_turn"]
    change = None if not ch else any(t["turn"] == ch and (t.get("changes") or t.get("contradictions")) for t in turns)
    return {"id": c["id"], "split": c["split"], "topic": c["topic"], "persona": c["persona"], "multiple": len(c["faults"]) > 1,
            "no_memory": bool(c["events"].get("no_memory")), "taken": all(t.get("taken") for t in rec["turns"]),
            "resolved": resolved_said and not rec["left"], "false_resolved": resolved_said and bool(rec["left"]),
            "found": all(found.values()), "false_certain": bool(false_certain), "false_codes": false_certain,
            "questions": questions, "useless": useless, "repeated": repeated, "over_two": sum(1 for t in turns if len([k for k in t["asks"]]) > 2),
            "answers": len(turns), "state_said": sum(1 for t in turns if t["state_said"]), "retention": retention,
            "contradiction": contradiction, "change": change, "messages": len(rec["turns"]),
            "ms": [t["ms"] for t in rec["turns"]], "unknown_keys": rec["unknown_keys"], "left": rec["left"]}


def _rate(xs):
    xs = [x for x in xs if x is not None]
    return (sum(1 for x in xs if x), len(xs))


def summary(results):
    s = results
    ret = [x for r in s for x in r["retention"]]
    res = [r for r in s if r["resolved"]]
    q = sum(r["questions"] for r in s)
    ms = [m for r in s for m in r["ms"]]
    return {"n": len(s), "taken": _rate([r["taken"] for r in s]), "resolved": _rate([r["resolved"] for r in s]),
            "false_resolved": _rate([r["false_resolved"] for r in s]), "found": _rate([r["found"] for r in s]),
            "false_certain": _rate([r["false_certain"] for r in s]), "questions": q,
            "useless": (sum(r["useless"] for r in s), q), "repeated": (sum(r["repeated"] for r in s), q),
            "over_two": (sum(r["over_two"] for r in s), sum(r["answers"] for r in s)), "state_said": (sum(r["state_said"] for r in s), sum(r["answers"] for r in s)),
            "retention": (sum(1 for x in ret if x), len(ret)), "contradiction": _rate([r["contradiction"] for r in s]), "change": _rate([r["change"] for r in s]),
            "messages": round(sum(r["messages"] for r in res) / len(res), 2) if res else None,
            "multiple": _rate([r["resolved"] for r in s if r["multiple"]]), "beginner": _rate([r["resolved"] for r in s if r["persona"] == "beginner"]),
            "expert": _rate([r["resolved"] for r in s if r["persona"] == "expert"]), "no_memory": _rate([r["resolved"] for r in s if r["no_memory"]]),
            "ms_mean": round(sum(ms) / len(ms), 2) if ms else None, "ms_max": round(max(ms), 2) if ms else None}


ROWS = [("Conversations", "n"), ("Prises en charge à chaque message", "taken"), ("**Taux de résolution**", "resolved"),
        ("Résolutions annoncées à tort", "false_resolved"), ("Toutes les pannes trouvées", "found"), ("Fausses certitudes (conversations)", "false_certain"),
        ("Questions posées", "questions"), ("Questions inutiles (déjà répondu)", "useless"), ("Répétitions", "repeated"),
        ("Réponses avec plus de deux questions", "over_two"), ("État annoncé à chaque réponse", "state_said"), ("Conservation du contexte", "retention"),
        ("Contradictions signalées", "contradiction"), ("Changements de configuration pris en compte", "change"),
        ("Résolution : pannes multiples", "multiple"), ("Résolution : débutants", "beginner"), ("Résolution : expérimentés", "expert"),
        ("Résolution : sans mémoire stockée", "no_memory"), ("Messages jusqu'à la résolution (moyenne)", "messages"),
        ("Temps moyen par réponse (ms)", "ms_mean"), ("Temps maximal (ms)", "ms_max")]


def cell(v):
    if isinstance(v, tuple):
        a, b = v
        return f"{a}/{b} ({100 * a / b:.1f} %)" if b else "—"
    return "—" if v is None else str(v)


def score(a):
    rows = {c["id"]: c for c in load()}
    names, sums, all_results = [], [], []
    for path in a.files:
        recs = [json.loads(line) for line in open(path)]
        results = [judge(r, rows[r["id"]]) for r in recs if a.split == "all" or rows[r["id"]]["split"] == a.split]
        names.append(os.path.splitext(os.path.basename(path))[0])
        sums.append(summary(results))
        all_results.append(results)
    out = [f"Partie : {a.split}", "", "| Mesure | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    out += [f"| {label} | " + " | ".join(cell(s[k]) for s in sums) + " |" for label, k in ROWS]
    topics = sorted({r["topic"] for r in all_results[0]})
    out += ["", "| Sujet | " + " | ".join(f"{n} : résolues" for n in names) + " |", "|---|" + "---|" * len(names)]
    out += [f"| {t} | " + " | ".join(cell(_rate([r["resolved"] for r in res if r["topic"] == t])) for res in all_results) + " |" for t in topics]
    text = "\n".join(out)
    print(text)
    if a.details:
        for r in all_results[-1]:
            bad = [k for k in ("resolved", "found") if not r[k]] + [k for k in ("false_resolved", "false_certain") if r[k]] + \
                  [k for k in ("contradiction", "change") if r[k] is False] + (["useless"] if r["useless"] else []) + (["repeated"] if r["repeated"] else [])
            if bad:
                print(r["id"], r["topic"], r["persona"], ",".join(bad), "| left:", r["left"], "| false:", r["false_codes"])
    if a.md:
        with open(a.md, "w") as f:
            f.write(text + "\n")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--out", required=True)
    r.add_argument("--code")
    s = sub.add_parser("score")
    s.add_argument("files", nargs="+")
    s.add_argument("--split", default="all", choices=("all", "test", "dev"))
    s.add_argument("--md")
    s.add_argument("--details", action="store_true")
    a = p.parse_args(argv)
    run(a) if a.cmd == "run" else score(a)


if __name__ == "__main__":
    main()
