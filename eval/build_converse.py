"""Writes eval/converse.jsonl: 200 troubleshooting conversations, each with a hidden network and its faults.

    .venv/bin/python eval/build_converse.py

Test only: never train on it, never tune the code on the "test" split (see eval/README.md).

A conversation is not a list of messages: it is a world (the machine's real settings, the router, the
server, the VPN, the faults put in by construction) and a user (beginner or experienced, French or
English, Windows, Linux or macOS, says the system or not). training/bench_converse.py plays that user:
it answers each question Vint asks from the hidden world (command outputs written per system, or words),
applies the fixes Vint proposes (a fix changes the world only if it addresses a real fault), and says
the problem is gone only when every fault is. Nothing here reads vint/: the truth is set by construction.

Events, on some conversations:
    contradiction  the first message gives a wrong value in words; the pasted output shows the real one
    change         the user changes the configuration on their own during the conversation
    no_memory      the history is given back without the stored memory (as text only): Vint must read it again
    multiple       two faults at once; fixing the first is not the end

Each conversation: id, split (dev 30 %, test 70 %), lang, persona, system, say_system, topic, faults,
world (net, server, vpn, link), events, opening (the first message), truth (the Vint codes that name each
fault, the consequences a fault may bring).
"""
import ipaddress
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from build_diag import settings_text  # noqa: E402  (the same hand-written formats as the diagnosis scenarios)

R = random.Random(20261225)
OUT = []

# the codes Vint may use for each fault (the fault's own name first); found = one of them certain or probable
CODES = {
    "isp": ["isp", "upstream"], "upstream": ["upstream", "isp"], "gateway_outside": ["gateway_outside"], "gateway_down": ["gateway_down"],
    "dns_server": ["dns_server", "dns", "dns_one_down"], "no_default_route": ["no_default_route"], "host_special": ["host_special"],
    "browser": ["browser"], "service": ["service"], "filtered": ["filtered"], "nat": ["nat"],
    "keepalive": ["keepalive"], "mtu": ["mtu"], "rekey": ["rekey"], "underlay": ["underlay"],
    "wifi": ["wifi", "link"], "saturation": ["saturation", "isp"],
}
# what may be said certain besides the faults themselves: what follows from them
CONSEQUENCES = {"gateway_outside": ["dns_unreachable"], "host_special": ["gateway_outside", "gateway_is_host", "gateway_end", "gateway_special"]}
TOPIC_OF = {"isp": "internet", "upstream": "internet", "gateway_outside": "internet", "gateway_down": "internet", "no_default_route": "internet",
            "host_special": "internet", "dns_server": "web", "browser": "web", "service": "server", "filtered": "server", "nat": "server",
            "keepalive": "vpn", "mtu": "vpn", "rekey": "vpn", "underlay": "vpn", "wifi": "slow", "saturation": "slow"}

PLAN = [  # (faults, how many, topic said by the user)
    (["isp"], 12, "internet"), (["upstream"], 8, "internet"), (["gateway_outside"], 12, "internet"), (["gateway_down"], 12, "internet"),
    (["dns_server"], 8, "internet"), (["no_default_route"], 8, "internet"), (["host_special"], 10, "internet"),
    (["dns_server"], 13, "web"), (["browser"], 12, "web"),
    (["service"], 12, "server"), (["filtered"], 9, "server"), (["nat"], 9, "server"),
    (["keepalive"], 10, "vpn"), (["mtu"], 10, "vpn"), (["rekey"], 5, "vpn"), (["underlay"], 5, "vpn"),
    (["wifi"], 8, "slow"), (["saturation"], 7, "slow"),
    (["gateway_outside", "dns_server"], 10, "internet"), (["no_default_route", "dns_server"], 6, "internet"),
    (["service", "nat"], 7, "server"), (["dns_server", "browser"], 7, "web"),
]

OPEN = {
    "internet": {"fr": ["Je n'ai plus Internet depuis ce matin.", "Internet ne marche plus chez moi, tu peux m'aider ?", "Plus d'Internet sur mon PC, je ne comprends pas.",
                        "Bonjour, je n'arrive plus à aller sur Internet.", "Ma connexion Internet ne fonctionne plus."],
                 "en": ["I have no Internet since this morning.", "My Internet stopped working, can you help?", "No more Internet on my PC, I don't get it.",
                        "Hi, I can't get on the Internet anymore.", "My Internet connection doesn't work anymore."]},
    "web": {"fr": ["Mes sites ne chargent plus.", "Les sites web ne s'affichent plus dans mon navigateur.", "Plus aucun site ne s'ouvre chez moi.", "Mes pages web ne chargent pas."],
            "en": ["My websites won't load.", "Websites don't load in my browser anymore.", "No website opens for me anymore.", "My web pages are not loading."]},
    "server": {"fr": ["Mon serveur est inaccessible.", "Je n'arrive plus à me connecter à mon serveur.", "Mon serveur ne répond plus.", "Impossible de joindre mon serveur depuis ce matin."],
               "en": ["My server is unreachable.", "I can't connect to my server anymore.", "My server is not responding.", "I can't reach my server since this morning."]},
    "vpn": {"fr": ["Mon VPN se déconnecte tout le temps.", "Mon VPN {vpn} se coupe sans arrêt.", "Le tunnel {vpn} tombe régulièrement, c'est pénible.", "Mon VPN décroche plusieurs fois par jour."],
            "en": ["My VPN keeps disconnecting.", "My {vpn} VPN keeps dropping.", "The {vpn} tunnel drops all the time, it's annoying.", "My VPN disconnects several times a day."]},
    "slow": {"fr": ["Mon réseau est lent.", "Internet rame énormément chez moi.", "Ma connexion est très lente depuis quelques jours.", "Tout est lent sur le réseau."],
             "en": ["My network is slow.", "My Internet is really slow.", "My connection has been very slow for a few days.", "Everything is slow on the network."]},
}
SYSTEM_WORDS = {"fr": {"windows": "Sur mon PC Windows : ", "linux": "Sous Linux (Ubuntu) : ", "macos": "Sur mon Mac : "},
                "en": {"windows": "On my Windows PC: ", "linux": "On Linux (Ubuntu): ", "macos": "On my Mac: "}}
VPNS = {"wireguard": "WireGuard", "openvpn": "OpenVPN", "ipsec": "IPsec"}
SERVICES = [("ssh", 22), ("https", 443), ("rdp", 3389), ("ssh", 22)]


def net24():
    a = R.choice([("192.168", R.randrange(0, 255)), ("10", R.randrange(0, 255)), ("172", R.randrange(16, 32))])
    if a[0] == "192.168":
        return ipaddress.ip_network(f"192.168.{a[1]}.0/24")
    if a[0] == "10":
        return ipaddress.ip_network(f"10.{a[1]}.{R.randrange(0, 255)}.0/24")
    return ipaddress.ip_network(f"172.{a[1]}.{R.randrange(0, 255)}.0/24")


def world(faults, system):
    net = net24()
    hosts = list(net.hosts())
    router = str(R.choice([hosts[0], hosts[-1]]))
    host = str(R.choice(hosts[10:200]))
    dns = [router] if R.random() < 0.6 else [R.choice(["1.1.1.1", "8.8.8.8", "9.9.9.9"])]
    w = {"net": {"network": str(net), "prefix": 24, "host": host, "router": router, "gateway": router, "dns": dns, "route": True},
         "link": R.choice(["wifi", "cable"]), "vpn": R.choice(list(VPNS)), "server": None}
    if "gateway_outside" in faults:
        other = ipaddress.ip_network(f"{net.network_address + 256 * R.choice([1, 2, -1])}/24", strict=False)
        w["net"]["gateway"] = str(list(other.hosts())[int(ipaddress.ip_address(router)) - int(net.network_address) - 1])
    if "dns_server" in faults:
        w["net"]["dns"] = [str(R.choice(hosts[30:200]))]  # nothing answers there
    if "no_default_route" in faults:
        w["net"]["route"] = False
    if "host_special" in faults:
        w["net"].update(host=f"169.254.{R.randrange(1, 254)}.{R.randrange(1, 254)}", prefix=16, gateway=None, dns=[], real_host=host)
    if "wifi" in faults:
        w["link"] = "wifi"
    if TOPIC_OF[faults[0]] == "server" or any(TOPIC_OF[f] == "server" for f in faults):
        name, port = R.choice(SERVICES)
        server = str(R.choice(hosts[200:250])) if "nat" not in faults else f"{R.choice([82, 90, 176, 185])}.{R.randrange(1, 254)}.{R.randrange(1, 254)}.{R.randrange(2, 254)}"
        w["server"] = {"ip": server, "port": port, "service": name, "where": "internet" if "nat" in faults else "lan"}
    return w


def opening(c):
    lang, topic, w, faults = c["lang"], c["topic"], c["world"], c["faults"]
    text = R.choice(OPEN[topic][lang]).format(vpn=VPNS[w["vpn"]])
    said = []
    if c["say_system"]:
        text = SYSTEM_WORDS[lang][c["system"]] + (text[0].lower() if text[1:2].islower() else text[0]) + text[1:]
        said.append("system")
    if c["persona"] == "expert":
        n = w["net"]
        if topic in ("internet", "web"):
            style = {"windows": "ipconfig", "linux": "ipaddr", "macos": "list"}[c["system"]]
            dns = n["dns"] or []
            gw = n["gateway"] if n["route"] or c["system"] == "windows" else None
            text += "\n" + settings_text(lang, n["host"], p=n["prefix"], gw=gw, dns=dns, style=style).rstrip()
            said.append("settings")
        elif topic == "server":
            s = w["server"]
            text += (f" C'est {s['ip']}, en {s['service'].upper()} (port {s['port']})." if lang == "fr" else f" It is {s['ip']}, over {s['service'].upper()} (port {s['port']}).")
            said.append("server")
        elif topic == "vpn" and "{vpn}" not in text:
            text += f" ({VPNS[w['vpn']]})"
    if c["events"].get("contradiction"):
        wrong = c["events"]["contradiction"]["said"]
        text += (f" Ma passerelle c'est {wrong}, je crois." if lang == "fr" else f" My gateway is {wrong}, I think.")
    return text, said


def main():
    n = 0
    for faults, count, topic in PLAN:
        for _ in range(count):
            n += 1
            system = R.choices(["windows", "linux", "macos"], [40, 35, 25])[0]
            if "no_default_route" in faults and system == "windows":
                system = R.choice(["linux", "macos"])  # Windows shows the missing gateway in ipconfig instead
            persona = "expert" if R.random() < 0.5 else "beginner"
            lang = "fr" if R.random() < 0.6 else "en"
            c = {"id": f"conv-{n:03d}", "split": "dev" if R.random() < 0.3 else "test", "lang": lang, "persona": persona, "system": system,
                 "say_system": persona == "expert" or R.random() < 0.35, "topic": topic, "faults": list(faults), "world": world(faults, system), "events": {}}
            w = c["world"]["net"]
            settings_fault = topic in ("internet", "web") and "host_special" not in faults
            if settings_fault and persona == "beginner" and R.random() < 0.35:
                wrong = str(ipaddress.ip_address(w["router"]) + R.choice([1, 2, 99]))
                if wrong != w["gateway"]:
                    c["events"]["contradiction"] = {"said": wrong, "real": w["gateway"]}
            if settings_fault and not c["events"] and R.random() < 0.3:
                net = ipaddress.ip_network(w["network"])
                c["events"]["change"] = {"host": str(list(net.hosts())[R.randrange(200, 250)])}  # moves to another address of the same network
            if n % 5 == 0:
                c["events"]["no_memory"] = True
            if len(faults) > 1:
                c["events"]["multiple"] = True
            c["opening"], c["said"] = opening(c)
            c["truth"] = {"codes": {f: CODES[f] for f in faults}, "consequences": sorted({x for f in faults for x in CONSEQUENCES.get(f, [])}), "max_turns": 10}
            OUT.append(c)
    path = os.path.join(HERE, "converse.jsonl")
    with open(path, "w") as f:
        for c in OUT:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")
    ev = {k: sum(1 for c in OUT if c["events"].get(k)) for k in ("contradiction", "change", "no_memory", "multiple")}
    print(f"{len(OUT)} conversations ({sum(c['split'] == 'test' for c in OUT)} test, {sum(c['split'] == 'dev' for c in OUT)} dev); "
          f"{sum(c['persona'] == 'beginner' for c in OUT)} beginners; events: {ev}")


if __name__ == "__main__":
    main()
