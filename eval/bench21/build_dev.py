"""The development part of the Vint 2.1 bench: 3,000 scenarios in families, built from a fixed seed.

    python eval/bench21/build_dev.py [--out eval/bench21/dev.jsonl] [--seed 2101] [--n 3000]

The families come from structures, not from questions: several quantities to add up in mixed units and several
things asked about them; a downtime budget; a network sized from device categories and growth; the address an ARP
request is sent for; a configuration fault among values that belong to other machines or to a proposed change;
diagnoses read from observations (what works, what fails); comparisons of devices; explanations then an
application; counts that look like port numbers; a document pasted in the middle of an exercise; follow-ups and
changes of subject over several messages; missing data, false premises.

Every expected value is computed here (ipaddress, fractions, math), never typed. Each family has several sentence
structures in French and in English; lines are sometimes wrapped by hand, as people do when they paste. Nothing here
imports Vint: the bench measures the code, it is not written from it. Development data only: never used to train a
model, never mixed with the reserved part (eval/bench21/seal.py refuses any family or wording shared with it).
"""
import argparse
import ipaddress
import json
import math
import os
import random
import sys
import textwrap
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import schema  # noqa: E402

ORD = {"fr": ["premier", "deuxième", "troisième", "quatrième", "cinquième", "sixième", "septième"],
       "en": ["first", "second", "third", "fourth", "fifth", "sixth", "seventh"]}


# ------------------------------------------------------------------ writing helpers
def num(x, lang, places=2):
    """A number as people write it: 22,5 in French, 22.5 in English, no useless zeros."""
    if isinstance(x, Fraction):
        x = float(x)
    if float(x).is_integer():
        s = str(int(round(x)))
    else:
        s = f"{x:.{places}f}".rstrip("0").rstrip(".")
    return s.replace(".", ",") if lang == "fr" else s


def wrap(text, rng, p=0.35):
    """Sometimes, the lines cut by hand in the middle of sentences, as in a message typed in a narrow window."""
    if rng.random() > p:
        return text
    width = rng.randint(38, 62)
    out = []
    for para in text.split("\n"):
        if len(para) <= width or para.lstrip().startswith(("-", "*")) or para[:3].strip().rstrip(".").isdigit():
            out.append(para)
        else:
            out.append("\n".join(textwrap.wrap(para, width)))
    return "\n".join(out)


def pick(rng, *xs):
    return xs[rng.randrange(len(xs))]


def ask_list(rng, lang, asks):
    """Several things asked: numbered, as a list after "give me", or one sentence each."""
    style = rng.randrange(3)
    if style == 0:
        return "\n".join(f"{i}. {a}" for i, a in enumerate(asks, 1))
    if style == 1:
        head = pick(rng, "Donne-moi :", "J'ai besoin de :", "Indique-moi :") if lang == "fr" else pick(rng, "Give me:", "I need:", "Please tell me:")
        return head + "\n" + "\n".join(f"- {a[0].lower() + a[1:]}" for a in asks)
    return " ".join(asks)


class Maker:
    def __init__(self, seed):
        self.rng = random.Random(seed)
        self.count = {}

    def item(self, family, axis, lang, turns, expect, **meta):
        n = self.count[family] = self.count.get(family, 0) + 1
        return {"id": f"d-{family}-{n:04d}", "lang": lang, "axis": axis, "family": "d-" + family,
                "turns": [t.strip() for t in turns], "expect": expect, "meta": meta}


# ------------------------------------------------------------------ quantities in mixed units
def rate_aggregate(m, lang):
    """Consumers of a link, some in Mbit/s and some in Gbit/s; total, headroom, utilisation, a change, a threshold."""
    r = m.rng
    cap_g = pick(r, 1, 2, 10, 25, 40, 100)
    k = r.randint(3, 7)
    names = pick(r, [f"Client {c}" for c in "ABCDEFG"], [f"Site {c}" for c in "ABCDEFG"],
                 ([f"Serveur {i}" for i in range(1, 8)] if lang == "fr" else [f"Server {i}" for i in range(1, 8)]),
                 ([f"VLAN {10 * i}" for i in range(1, 8)]))[:k]
    share = Fraction(r.randint(35, 80), 100) * cap_g
    raw = [r.randint(1, 20) for _ in range(k)]
    vals = [Fraction(round(float(share * x / sum(raw)) * 4), 4) or Fraction(1, 4) for x in raw]
    total = sum(vals)
    shown = []
    for v in vals:
        if r.random() < 0.35 or v < 1:
            shown.append(f"{num(v * 1000, lang)} Mbit/s")
        else:
            shown.append(f"{num(v, lang)} Gbit/s")
    grow = r.randrange(k)
    factor = pick(r, 2, 3, Fraction(3, 2))
    after = total + vals[grow] * (factor - 1)
    newc = Fraction(r.randint(1, max(1, cap_g // 4 or 1)), 1) if cap_g >= 4 else Fraction(r.randint(1, 4), 10)
    thr = pick(r, 70, 75, 80, 85, 90)
    fits = (after + newc) / cap_g * 100 <= thr
    fr = lang == "fr"
    unit_cap = f"{cap_g} Gbit/s" if r.random() < 0.7 else f"{cap_g * 1000} Mbit/s"
    if fr:
        intro = pick(r, f"Je gère une liaison de {unit_cap}.", f"Notre lien vers l'opérateur fait {unit_cap}.",
                     f"Une liaison possède une capacité de {unit_cap}.", f"J'ai une connexion de {unit_cap} dans ma salle serveurs.")
    else:
        intro = pick(r, f"I manage a {unit_cap} link.", f"Our uplink to the provider is {unit_cap}.",
                     f"A link has a capacity of {unit_cap}.", f"My server room has a {unit_cap} connection.")
    if r.random() < 0.5:
        listing = "\n".join(f"{n} : {s}" if fr else f"{n}: {s}" for n, s in zip(names, shown))
        body = (pick(r, "Consommations actuelles :", "Voici ce que consomme chacun :", "En ce moment :") if fr else pick(r, "Current use:", "Here is what each one uses:", "Right now:")) + "\n" + listing
    else:
        body = ((f"{len(names)} clients consomment respectivement " if fr else f"{len(names)} customers use respectively ")
                + (", ".join(shown[:-1]) + (" et " if fr else " and ") + shown[-1]) + ".")
        names = [(f"le {o} client" if fr else f"the {o} customer") for o in ORD[lang]][:k]  # named by their rank only
    same = pick(r, "Les débits sont simultanés et dans le même sens.", "Tout passe en même temps, dans le même sens.") if fr else pick(r, "All flows are simultaneous, in the same direction.", "Everything runs at the same time, one way.")
    asks, parts = [], []
    keys = ["total", "left", "pct", "after", "fits"]
    chosen = sorted(r.sample(keys, r.randint(2, 5)), key=keys.index)
    if "total" in chosen:
        asks.append("Quelle est la consommation totale ?" if fr else "What is the total use?")
        parts.append({"nums": [float(total), float(total * 1000)], "tol": 0.002})
    if "left" in chosen:
        asks.append("Quelle capacité reste-t-il ?" if fr else "How much capacity is left?")
        parts.append({"nums": [float(cap_g - total), float((cap_g - total) * 1000)], "tol": 0.002})
    if "pct" in chosen:
        asks.append("Quel est le taux d'utilisation en pourcentage ?" if fr else "What is the utilisation, in percent?")
        parts.append({"num": float(total / cap_g * 100), "tol": 0.002})
    if "after" in chosen:
        mult = {2: "double" if fr else "doubles", 3: "triple" if fr else "triples"}.get(factor, "augmente de 50 %" if fr else "grows by 50%")
        asks.append(f"Si {names[grow]} {mult} sa consommation, quel sera le nouveau taux d'utilisation ?" if fr else f"If {names[grow]} {mult} its use, what will the new utilisation be?")
        parts.append({"num": float(after / cap_g * 100), "tol": 0.002})
    if "fits" in chosen:
        if "after" not in chosen:
            after, base = total, ("aujourd'hui" if fr else "today")
        else:
            base = "après cette augmentation" if fr else "after that increase"
        fits = (after + newc) / cap_g * 100 <= thr
        asks.append(f"Pourrais-je ajouter un client à {num(newc, lang)} Gbit/s {base} sans dépasser {thr} % de la capacité ?" if fr else
                    f"Could I add a customer using {num(newc, lang)} Gbit/s {base} without going over {thr}% of the capacity?")
        parts.append({"num": float((after + newc) / cap_g * 100), "tol": 0.002, "yes": bool(fits)})
    text = "\n\n".join([intro, body, same, ask_list(r, lang, asks)]) if r.random() < 0.8 else "\n\n".join([intro, body, ask_list(r, lang, asks)])
    expect = {"parts": parts} if len(parts) > 1 else parts[0]
    return m.item("rate-aggregate", "understanding", lang, [wrap(text, r)], expect, asked=chosen)


# ------------------------------------------------------------------ sizing from categories and growth
CATEGORIES = {"fr": ["ordinateurs", "postes fixes", "portables", "imprimantes", "téléphones IP", "points d'accès Wi-Fi", "serveurs",
                     "caméras IP", "switchs administrables", "bornes de badge", "écrans d'affichage", "NAS"],
              "en": ["desktops", "laptops", "printers", "IP phones", "Wi-Fi access points", "servers", "IP cameras",
                     "managed switches", "badge readers", "display screens", "NAS units", "workstations"]}


def smallest_prefix(hosts):
    for p in range(30, 7, -1):
        if 2 ** (32 - p) - 2 >= hosts:
            return p
    return None


def sizing(m, lang):
    r = m.rng
    fr = lang == "fr"
    cats = r.sample(CATEGORIES[lang], r.randint(3, 7))
    counts = [r.randint(1, 9) if i else r.randint(15, 140) for i, _ in enumerate(cats)]
    r.shuffle(counts)
    growth = pick(r, 10, 15, 20, 25, 30, 40, 50, 60)
    total = sum(counts)
    future = math.ceil(Fraction(total) * (100 + growth) / 100)
    p = smallest_prefix(future)
    usable = 2 ** (32 - p) - 2
    mask = str(ipaddress.ip_network(f"0.0.0.0/{p}").netmask)
    listing = "\n".join(f"- {c} {n}" for n, c in zip(cats, counts))
    intro = pick(r, "Je dois câbler un nouveau bâtiment.", "On prépare le réseau d'une PME.", "Je refais le plan d'adressage de notre agence.") if fr else pick(r, "I have to cable a new building.", "We are preparing a small company's network.", "I am redoing our branch's address plan.")
    have = (pick(r, "Il y aura :", "Équipements prévus :", "Inventaire :") if fr else pick(r, "There will be:", "Planned devices:", "Inventory:"))
    rules = ("Chaque équipement a besoin d'une adresse IPv4, tous dans le même sous-réseau." if fr else "Every device needs an IPv4 address, all in the same subnet.")
    grow = (f"Il faut prévoir {growth} % d'équipements en plus d'ici quelques années." if fr else f"We expect {growth}% more devices within a few years.")
    keys = ["now", "future", "prefix", "mask", "usable", "left"]
    chosen = sorted(r.sample(keys, r.randint(2, 6)), key=keys.index)
    if "prefix" not in chosen and "mask" not in chosen:
        chosen.insert(2, "prefix")
    words = {"now": ("Le nombre actuel d'équipements.", "The current number of devices."),
             "future": ("Le nombre futur, arrondi à l'entier supérieur.", "The future number, rounded up."),
             "prefix": ("Le préfixe CIDR du plus petit sous-réseau qui suffit.", "The CIDR prefix of the smallest subnet that fits."),
             "mask": ("Le masque en notation décimale.", "The mask in dotted decimal."),
             "usable": ("Le nombre d'adresses utilisables.", "The number of usable addresses."),
             "left": ("Le nombre d'adresses libres après la croissance.", "The number of addresses left after the growth.")}
    parts = {"now": {"num": total}, "future": {"num": future}, "prefix": {"num": p, "any": [f"/{p}"]},
             "mask": {"any": [mask]}, "usable": {"num": usable}, "left": {"num": usable - future}}
    asks = [words[k][0 if fr else 1] for k in chosen]
    text = "\n\n".join([intro, have + "\n" + listing, rules, grow, ask_list(r, lang, asks)])
    if r.random() < 0.3:  # the growth said before the inventory
        text = "\n\n".join([intro, grow, have + "\n" + listing, rules, ask_list(r, lang, asks)])
    return m.item("sizing", "reasoning", lang, [wrap(text, r)], {"parts": [parts[k] for k in chosen],
                  "none": ([f"pour {counts[0]} machines"] if fr else [f"for {counts[0]} machines"])}, asked=chosen)


# ------------------------------------------------------------------ downtime budget
def sla_budget(m, lang):
    r = m.rng
    fr = lang == "fr"
    sla = pick(r, Fraction(99), Fraction(995, 10), Fraction(999, 10), Fraction(9995, 100), Fraction(9999, 100))
    period, days = pick(r, ("month30", 30), ("month31", 31), ("week", 7), ("quarter", 90))
    minutes = days * 24 * 60
    k = r.randint(1, 4)
    downs = []
    for _ in range(k):
        mins, secs = r.randint(1, 40 if sla >= 999 / Fraction(10) else 200), pick(r, 0, 0, 15, 30, 45)
        downs.append(Fraction(mins) + Fraction(secs, 60))
    planned = r.random() < 0.25 and k >= 2
    counted = downs[1:] if planned else downs
    down = sum(counted)
    allowed = (100 - sla) / 100 * minutes
    avail = (1 - down / minutes) * 100
    ok = down <= allowed
    excess = max(Fraction(0), down - allowed)

    def say(d):
        mi, se = int(d), int(round((d - int(d)) * 60))
        if se == 0:
            return f"{mi} minutes"
        return f"{mi} minutes et {se} secondes" if fr else f"{mi} minutes and {se} seconds"
    per = {"month30": ("sur un mois de 30 jours", "over a 30-day month"), "month31": ("sur un mois de 31 jours", "over a 31-day month"),
           "week": ("sur une semaine", "over a week"), "quarter": ("sur un trimestre de 90 jours", "over a 90-day quarter")}[period][0 if fr else 1]
    who = pick(r, "Mon hébergeur", "Notre opérateur", "Le fournisseur du service") if fr else pick(r, "My host", "Our provider", "The service vendor")
    intro = (f"{who} garantit une disponibilité de {num(sla, lang)} % {per}." if fr else f"{who} guarantees {num(sla, lang)}% availability {per}.")
    lines = []
    for i, d in enumerate(downs):
        tag = ""
        if planned and i == 0:
            tag = " (maintenance planifiée, annoncée, exclue du SLA)" if fr else " (planned maintenance, announced, excluded from the SLA)"
        lines.append(f"- {say(d)}{tag}")
    events = (f"Sur la période, il y a eu {k} coupure{'s' if k > 1 else ''} :" if fr else f"Over the period there were {k} outage{'s' if k > 1 else ''}:") + "\n" + "\n".join(lines)
    keys = ["allowed", "avail", "ok", "excess"]
    chosen = sorted(r.sample(keys, r.randint(2, 4)), key=keys.index)
    words = {"allowed": ("Quelle est l'indisponibilité maximale autorisée ?", "What is the maximum downtime allowed?"),
             "avail": ("Quelle est la disponibilité réelle ?", "What was the real availability?"),
             "ok": ("L'engagement a-t-il été tenu ?", "Was the commitment met?"),
             "excess": ("De combien la limite a-t-elle été dépassée, le cas échéant ?", "By how much was the limit exceeded, if at all?")}
    parts = {"allowed": {"nums": [float(allowed), float(allowed * 60)], "tol": 0.003},
             "avail": {"num": float(avail), "tol": 0.00005},
             "ok": {"yes": bool(ok)},
             "excess": ({"nums": [float(excess), float(excess * 60)], "tol": 0.01} if excess else {"zero": True})}
    asks = [words[k][0 if fr else 1] for k in chosen]
    text = "\n\n".join([intro, events, ask_list(r, lang, asks)])
    return m.item("sla-budget", "generalisation", lang, [wrap(text, r)],
                  {"parts": [parts[k] for k in chosen], "none": ["en série", "redondant", "in series", "redundant"]}, asked=chosen, planned=planned)


# ------------------------------------------------------------------ counts that look like ports
def counts_roles(m, lang):
    r = m.rng
    fr = lang == "fr"
    n = r.randint(20, 400)
    ok = r.randint(5, n - 3)
    bad = n - ok
    thing = pick(r, "postes", "ordinateurs", "téléphones", "caméras") if fr else pick(r, "workstations", "computers", "phones", "cameras")
    svc = pick(r, "l'imprimante réseau", "le partage de fichiers", "l'intranet", "la messagerie") if fr else pick(r, "the network printer", "the file share", "the intranet", "the mail")
    s = r.randrange(3)
    if fr:
        story = [f"Nous avons {n} {thing}. {ok} accèdent normalement à {svc}, les autres non.",
                 f"Sur {n} {thing}, seuls {ok} arrivent à joindre {svc}.",
                 f"Parc : {n} {thing}.\n{ok} fonctionnent avec {svc}.\nLe reste n'y arrive pas depuis lundi."][s]
        q = pick(r, f"Combien de {thing} sont touchés, et quelle part du parc cela représente-t-il ?", f"Combien n'y arrivent pas, en nombre et en pourcentage ?")
    else:
        story = [f"We have {n} {thing}. {ok} reach {svc} normally, the others do not.",
                 f"Out of {n} {thing}, only {ok} can reach {svc}.",
                 f"Fleet: {n} {thing}.\n{ok} work with {svc}.\nThe rest have failed since Monday."][s]
        q = pick(r, f"How many {thing} are affected, and what share of the fleet is that?", f"How many fail, as a number and as a percentage?")
    expect = {"parts": [{"num": bad}, {"num": float(Fraction(bad * 100, n)), "tol": 0.003}],
              "none": [f"port {n}", f"{n}/tcp", f"port {ok}", f"{ok}/tcp", f"{bad}/tcp"]}
    return m.item("counts-roles", "understanding", lang, [wrap(story + "\n\n" + q, r)], expect)


# ------------------------------------------------------------------ ARP: which address is asked for
def private_net(r, prefix):
    base = pick(r, "10.{a}.{b}.0", "172.16.{b}.0", "192.168.{b}.0").format(a=r.randint(0, 250), b=r.randint(0, 250))
    return ipaddress.ip_network(f"{base}/{prefix}", strict=False)


def arp_targets(m, lang):
    r = m.rng
    fr = lang == "fr"
    prefix = pick(r, 22, 23, 24, 25, 26, 27)
    net = private_net(r, prefix)
    hosts = list(net.hosts())
    gw, me = hosts[0], hosts[r.randrange(1, len(hosts))]
    outside = ipaddress.ip_network(f"{net.network_address + net.num_addresses}/{prefix}")
    k = r.randint(2, 5)
    dests = []
    while len(dests) < k:
        far = list(outside.hosts())
        d = hosts[r.randrange(1, len(hosts))] if r.random() < 0.55 else far[r.randrange(0, min(50, len(far)))] if r.random() < 0.7 else ipaddress.ip_address(pick(r, "8.8.8.8", "1.1.1.1", "9.9.9.9", "198.51.100.20"))
        if d not in (me, gw) and d not in dests:
            dests.append(d)
    targets = [d if d in net else gw for d in dests]
    distinct = len(set(targets))
    labels = [f"Machine {c}" for c in "ABCDE"][:k]
    conf = (f"Mon PC : {me}/{prefix}\nPasserelle : {gw}" if fr else f"My PC: {me}/{prefix}\nGateway: {gw}")
    if r.random() < 0.4:
        mask = ipaddress.ip_network(f"0.0.0.0/{prefix}").netmask
        conf = (f"Adresse : {me}\nMasque : {mask}\nPasserelle : {gw}" if fr else f"Address: {me}\nMask: {mask}\nGateway: {gw}")
    listing = "\n".join(f"{lab} : {d}" if fr else f"{lab}: {d}" for lab, d in zip(labels, dests))
    cache = ("Le cache ARP est vide au départ ; seules la route locale et la route par défaut existent." if fr else "The ARP cache starts empty; only the local route and the default route exist.")
    if fr:
        q = pick(r, "Pour chaque machine, quelle adresse IPv4 fera l'objet d'une requête ARP ? Combien de requêtes ARP distinctes faudra-t-il au départ ?",
                 "Je veux joindre ces machines. Pour laquelle mon PC demande-t-il l'adresse MAC de la machine elle-même, et pour laquelle celle de la passerelle ? Au total, combien de requêtes ARP différentes ?")
    else:
        q = pick(r, "For each machine, which IPv4 address will an ARP request be sent for? How many distinct ARP requests are needed at first?",
                 "I want to reach these machines. For which one does my PC ask for the machine's own MAC, and for which the gateway's? How many different ARP requests in total?")
    text = "\n\n".join([conf, ("Destinations :" if fr else "Destinations:") + "\n" + listing, cache, q])
    expect = {"parts": [{"all": [str(t) for t in set(targets)]}, {"num": distinct}]}
    return m.item("arp-targets", "reasoning", lang, [wrap(text, r, 0.2)], expect, local=sum(d in net for d in dests))


# ------------------------------------------------------------------ a configuration fault among other values
def config_fault(m, lang):
    r = m.rng
    fr = lang == "fr"
    net = private_net(r, 24)
    hosts = list(net.hosts())
    gw = hosts[0]
    fault = pick(r, "mask_long", "gateway_other")
    if fault == "mask_long":
        wrong = pick(r, 25, 26)
        sub = ipaddress.ip_network(f"{net.network_address}/{wrong}")
        subs = list(net.subnets(new_prefix=wrong))
        mine = subs[r.randrange(1, len(subs))]  # not the one holding the gateway
        me = list(mine.hosts())[r.randrange(1, mine.num_addresses - 3)]
        mask = str(ipaddress.ip_network(f"0.0.0.0/{wrong}").netmask)
        gw_shown = gw
        same = [h for h in mine.hosts() if h != me]
        other = [h for h in hosts if h not in mine and h != gw]
    else:
        wrong = 24
        me = hosts[r.randrange(20, 200)]
        mask = "255.255.255.0"
        gw_shown = ipaddress.ip_address(int(net.network_address) + 256 + 1)  # a gateway in the next /24
        same = [h for h in hosts if h != me]
        other = []
    pings = []
    for h in r.sample(same, 2):
        pings.append((h, True))
    if other:
        pings.append((r.choice(other), False))
    pings.append((gw_shown, False))
    pings.append((ipaddress.ip_address(pick(r, "8.8.8.8", "1.1.1.1", "9.9.9.9")), False))
    r.shuffle(pings)
    dns_now, dns_new = pick(r, ("1.1.1.1", "8.8.8.8"), ("8.8.8.8", "1.1.1.1"), ("9.9.9.9", "8.8.4.4"))
    ok_w, ko_w = ("succès", "échec") if fr else ("success", "failure")
    conf = (f"Adresse IP : {me}\nMasque : {mask}\nPasserelle : {gw_shown}\nDNS : {dns_now}" if fr else f"IP address: {me}\nMask: {mask}\nGateway: {gw_shown}\nDNS: {dns_now}")
    tests = "\n".join(f"Ping {h} : {ok_w if ok else ko_w}" if fr else f"Ping {h}: {ok_w if ok else ko_w}" for h, ok in pings)
    others = ((f"Les autres postes utilisent le masque 255.255.255.0 et la passerelle {gw}, et tout va bien chez eux." if fr else f"The other machines use mask 255.255.255.0 and gateway {gw}, and they are fine.")
              if r.random() < 0.8 else "")
    claim = (f"Un collègue dit que c'est le DNS et qu'il suffit de passer de {dns_now} à {dns_new}." if fr else f"A colleague says it is DNS and that switching from {dns_now} to {dns_new} will fix it.")
    intro = pick(r, "Un poste qu'on vient d'installer n'a pas de réseau correct.", "Depuis le remplacement d'un PC, il a des soucis de connexion.") if fr else pick(r, "A machine we just installed has network trouble.", "Since a PC was replaced, it has connection problems.")
    q = (pick(r, "A-t-il raison ? Quelle est la cause probable, et pourquoi certaines adresses répondent quand même ?", "Le collègue a-t-il raison ? Explique la cause et pourquoi quelques pings passent.") if fr
         else pick(r, "Is he right? What is the likely cause, and why do some addresses still answer?", "Is the colleague right? Explain the cause and why a few pings work."))
    cause = {"any": ["masque", "mask", f"/{wrong}", mask]} if fault == "mask_long" else {"any": ["passerelle", "gateway"]}
    expect = {"parts": [{"reject": True, "any": ["dns"]}, cause, {"any": ["même sous-réseau", "même réseau", "same subnet", "same network", "local", "plage", "range"]}],
              "none": ["test de débit", "speed test"]}
    text = "\n\n".join(x for x in [intro, conf, tests, others, claim, q] if x)
    return m.item("config-fault", "incident", lang, [wrap(text, r, 0.4)], expect, fault=fault)


# ------------------------------------------------------------------ diagnoses from observations
def name_resolution(m, lang):
    r = m.rng
    fr = lang == "fr"
    srv = pick(r, "SRV-FICHIERS", "NAS-COMPTA", "FS01", "partage-rh", "srv-docs")
    ip = ipaddress.ip_address(int(private_net(r, 24).network_address) + r.randint(10, 250))
    change = pick(r, "dns_replaced", "record_deleted", "dhcp_dns")
    blame = pick(r, "SMB", "le pare-feu" if fr else "the firewall", "le switch" if fr else "the switch", "le serveur de fichiers" if fr else "the file server")
    obs_fr = [f"ping {ip} répond", f"ping {srv} échoue : nom introuvable", f"\\\\{ip}\\Partage s'ouvre", f"\\\\{srv}\\Partage ne s'ouvre pas",
              pick(r, "Internet fonctionne normalement", "la messagerie et le web marchent", "les applications web sont accessibles"),
              pick(r, "tous les postes sont concernés", "toute l'équipe a le problème")]
    obs_en = [f"ping {ip} replies", f"ping {srv} fails: name not found", f"\\\\{ip}\\Share opens", f"\\\\{srv}\\Share does not open",
              pick(r, "Internet works normally", "mail and the web work", "web applications are reachable"),
              pick(r, "every machine is affected", "the whole team has the problem")]
    ev = {"dns_replaced": ("Le serveur DNS interne a été remplacé hier soir.", "The internal DNS server was replaced last night."),
          "record_deleted": (f"Hier, quelqu'un a fait le ménage dans la zone DNS interne.", "Yesterday someone cleaned up the internal DNS zone."),
          "dhcp_dns": ("Le DHCP distribue depuis ce matin un nouveau serveur DNS.", "Since this morning DHCP hands out a new DNS server.")}[change][0 if fr else 1]
    obs = obs_fr if fr else obs_en
    r.shuffle(obs)
    listing = "\n".join(f"- {o}" for o in obs)
    claim = (f"Mon collègue pense que c'est {blame}." if fr else f"My colleague thinks it is {blame}.")
    intro = pick(r, "Depuis ce matin, on n'accède plus au serveur de fichiers par son nom.", "Problème bizarre ce matin avec le partage de fichiers.") if fr else pick(r, "Since this morning we cannot reach the file server by its name.", "Odd problem this morning with the file share.")
    q = (pick(r, "Es-tu d'accord avec lui ? Quelle est la cause la plus probable, et que dois-je vérifier en premier ?", "Qu'en penses-tu ? D'où vient le problème ?") if fr
         else pick(r, "Do you agree? What is the most likely cause, and what should I check first?", "What do you think? Where does the problem come from?"))
    text = "\n\n".join([intro, (pick(r, "Observations :", "Ce que j'ai constaté :") if fr else pick(r, "Observations:", "What I found:")) + "\n" + listing, ev, claim, q])
    expect = {"parts": [{"reject": True, "any": [blame.split()[-1]]}, {"any": ["dns", "résolution", "resolution", "enregistrement", "record", "zone"]}],
              "none": ["aucun appareil n'a internet", "no device has internet", "test de débit", "speed test"]}
    return m.item("name-resolution", "incident", lang, [wrap(text, r)], expect, change=change)


def dhcp_cause(m, lang):
    """Some machines get 169.254 addresses: the pool is used up, or a VLAN has no relay: the observations decide."""
    r = m.rng
    fr = lang == "fr"
    kind = pick(r, "pool", "pool", "relay")
    n = r.randint(25, 120)
    ok = r.randint(10, n - 5)
    net = private_net(r, 24)
    if kind == "pool":
        start = r.randint(20, 120)
        pool = (f"La plage DHCP va de {net.network_address + start} à {net.network_address + start + ok - 1}." if fr else
                f"The DHCP range runs from {net.network_address + start} to {net.network_address + start + ok - 1}.") if r.random() < 0.6 else ""
        story = (f"On a {n} postes : {ok} reçoivent une adresse normale, les {n - ok} autres se retrouvent en 169.254.x.x." if fr else
                 f"We have {n} machines: {ok} get a normal address, the other {n - ok} end up with 169.254.x.x.")
        extra = (pick(r, "On a ajouté des postes la semaine dernière.", "Le bail dure huit jours.") if fr else pick(r, "We added machines last week.", "The lease lasts eight days."))
        server = ("Le serveur DHCP tourne et répond aux postes qui ont déjà une adresse." if fr else "The DHCP server runs and answers machines that already have an address.")
        cause = {"any": ["plage", "pool", "étendue", "etendue", "scope", "épuis", "epuis", "exhaust", "plein", "full", "bail", "lease"]}
    else:
        vlan = r.choice([20, 30, 40, 50])
        story = (f"Les postes du VLAN {vlan} (deuxième étage) récupèrent tous une adresse 169.254.x.x ; ceux du VLAN 10 n'ont aucun problème." if fr else
                 f"Machines in VLAN {vlan} (second floor) all get a 169.254.x.x address; VLAN 10 machines are fine.")
        extra = (f"Le VLAN {vlan} vient d'être créé sur le cœur de réseau." if fr else f"VLAN {vlan} was just created on the core switch.")
        server = ("Le serveur DHCP, dans le VLAN 10, a bien une étendue pour ce VLAN." if fr else "The DHCP server, in VLAN 10, does have a scope for that VLAN.")
        pool = ""
        cause = {"any": ["relais", "relay", "helper", "ip helper", "agent", "routage", "routing", "diffusion", "broadcast"]}
    manual = ("En mettant une adresse fixe libre sur un poste touché, tout marche." if fr else "With a free static address on an affected machine, everything works.")
    q = pick(r, "D'où peut venir le problème ?", "Quelle est la cause probable ?", "Qu'est-ce qui cloche ?") if fr else pick(r, "Where could the problem come from?", "What is the likely cause?", "What is wrong?")
    parts = [x for x in [story, server, manual, pool, extra] if x]
    r.shuffle(parts)
    text = "\n\n".join(parts + [q])
    expect = dict(cause, none=[f"port {n}", f"{n}/tcp", f"port {ok}", f"{ok}/tcp", "joignable depuis internet", "reachable from the internet"])
    return m.item("dhcp-cause", "incident", lang, [wrap(text, r)], expect, kind=kind)


def l2_loop(m, lang):
    r = m.rng
    fr = lang == "fr"
    how = pick(r, "two_cables", "desk_switch", "same_switch")
    if fr:
        story = {"two_cables": "J'ai relié mes deux switchs par un second câble pour avoir de la redondance.",
                 "desk_switch": "Un collègue a branché un petit switch de bureau sur deux prises murales de son bureau.",
                 "same_switch": "Quelqu'un a branché les deux bouts d'un même câble sur le même switch."}[how]
        symp = r.sample(["le réseau est devenu très lent", "les voyants clignotent sans arrêt", "des postes perdent la connexion",
                         "le processeur du switch est à 100 %", "les journaux du switch montrent des adresses MAC qui changent de port"], 3)
        fix = pick(r, "Dès qu'on débranche ce câble, tout revient immédiatement.", "En retirant un des câbles, tout refonctionne aussitôt.")
        qs = ["Quelle est la cause ?", "Quel protocole aurait évité ça ?", "Comment garder deux liens sans que ça recommence ?"]
    else:
        story = {"two_cables": "I joined my two switches with a second cable for redundancy.",
                 "desk_switch": "A colleague plugged a small desk switch into two wall sockets of his office.",
                 "same_switch": "Someone plugged both ends of one cable into the same switch."}[how]
        symp = r.sample(["the network became very slow", "the LEDs blink nonstop", "machines lose their connection",
                         "the switch CPU is at 100%", "the switch logs show MAC addresses moving between ports"], 3)
        fix = pick(r, "As soon as we unplug that cable, everything comes back at once.", "Removing one of the cables fixes everything immediately.")
        qs = ["What is the cause?", "Which protocol would have prevented it?", "How can I keep two links without this happening again?"]
    n = r.randint(1, 3)
    parts = [{"any": ["boucle", "loop", "tempête", "tempete", "storm", "broadcast", "diffusion"]},
             {"any": ["stp", "rstp", "mstp", "spanning"]},
             {"any": ["agrégation", "agregation", "aggregation", "lacp", "802.3ad", "etherchannel", "port-channel", "stp", "rstp", "bloqu", "block"]}][:n]
    said = (", ".join(symp[:-1]) + " et " + symp[-1]) if fr else (", ".join(symp[:-1]) + " and " + symp[-1])
    since = pick(r, "Depuis, ", "Résultat : ", "") if fr else pick(r, "Since then, ", "Result: ", "")
    said = since + said if since else said[0].upper() + said[1:]
    text = story + " " + said + ".\n\n" + fix + "\n\n" + ask_list(r, lang, qs[:n])
    expect = {"parts": parts, "none": ["test de débit", "speed test", "rapproche-toi", "move closer"]} if n > 1 else dict(parts[0], none=["test de débit", "speed test"])
    return m.item("l2-loop", "incident", lang, [wrap(text, r)], expect, how=how)


# ------------------------------------------------------------------ comparisons
DEVICES = {
    "switch": (["switch", "commutateur"], ["mac", "couche 2", "niveau 2", "layer 2", "l2"]),
    "router": (["routeur", "router"], ["ip", "couche 3", "niveau 3", "layer 3", "rout"]),
    "firewall": (["pare-feu", "firewall"], ["filtr", "règle", "regle", "rule", "politique", "policy", "bloqu", "block"]),
    "hub": (["concentrateur", "hub"], ["tous les ports", "all ports", "répète", "repete", "repeat", "couche 1", "layer 1", "collision"]),
    "ap": (["point d'accès", "access point", "borne"], ["wi-fi", "wifi", "sans fil", "wireless", "radio"]),
    "proxy": (["proxy", "mandataire"], ["intermédiaire", "intermediaire", "intermediary", "pour le compte", "on behalf", "relai", "relay"]),
    "lb": (["répartiteur de charge", "load balancer"], ["répart", "repart", "distribu", "plusieurs serveurs", "several servers", "multiple servers", "spread"]),
}


def compare(m, lang):
    r = m.rng
    fr = lang == "fr"
    k = r.randint(2, 4)
    chosen = r.sample(list(DEVICES), k)
    names = [DEVICES[c][0][0 if fr else 1] for c in chosen]
    joined = (", ".join(names[:-1]) + (" et " if fr else " and ") + names[-1])
    word = {2: ("deux", "two"), 3: ("trois", "three"), 4: ("quatre", "four")}[k][0 if fr else 1]
    if fr:
        q = pick(r, f"Quelle est la différence entre {joined} ?", f"{joined.capitalize()} : à quoi sert chacun, et à quelle couche OSI travaille-t-il ?",
                 f"On me demande de comparer {joined}.")
        more = pick(r, f"Donne ensuite un exemple concret avec les {word} équipements dans une entreprise.", f"Montre comment les {word} se placent dans un petit réseau d'entreprise.", "")
        tail = pick(r, "Avec tes propres mots.", "Pas de copier-coller de documentation, explique simplement.", "")
    else:
        q = pick(r, f"What is the difference between {joined}?", f"{joined.capitalize()}: what is each one for, and at which OSI layer does it work?",
                 f"I am asked to compare {joined}.")
        more = pick(r, f"Then give a concrete example with the {word} devices in a company.", f"Show where the {word} sit in a small company network.", "")
        tail = pick(r, "In your own words.", "No pasted documentation, keep it simple.", "")
    text = "\n\n".join(x for x in [q, more, tail] if x)
    parts = [{"any": DEVICES[c][1]} for c in chosen]
    return m.item("compare", "generalisation", lang, [wrap(text, r)], {"parts": parts, "none": ["/29", "/30", "/28", "hôtes utilisables", "usable hosts",
                  "Réponse composée d'extraits", "Answer made of extracts"]}, devices=chosen)


# ------------------------------------------------------------------ explain, then apply
def explain_apply(m, lang):
    r = m.rng
    fr = lang == "fr"
    kind = pick(r, "ttl", "nat", "broadcast")
    if kind == "ttl":
        ttl, hops = pick(r, 64, 128, 255), r.randint(2, 15)
        q = (pick(r, f"Explique ce qu'est le TTL d'un paquet IP. Puis : un paquet part avec un TTL de {ttl} et traverse {hops} routeurs avant d'arriver. Quel TTL a-t-il à l'arrivée ?",
                  f"Mon paquet quitte le PC avec TTL={ttl}. Il y a {hops} routeurs jusqu'au serveur. Avec quelle valeur arrive-t-il, et pourquoi ce champ existe-t-il ?",
                  f"C'est quoi le TTL ? Exemple : {hops} sauts, départ à {ttl}, il reste combien à l'arrivée ?") if fr else
             pick(r, f"Explain what the TTL of an IP packet is. Then: a packet leaves with a TTL of {ttl} and crosses {hops} routers before it arrives. What is its TTL on arrival?",
                  f"My packet leaves the PC with TTL={ttl}. There are {hops} routers to the server. With what value does it arrive, and why does the field exist?",
                  f"What is TTL? Example: {hops} hops, starting at {ttl}, how much is left on arrival?"))
        expect = {"parts": [{"any": ["routeur", "router", "saut", "hop", "décrément", "decrement", "diminue", "decrease"]}, {"num": ttl - hops}]}
    elif kind == "nat":
        lan = private_net(r, 24)
        pc = lan.network_address + r.randint(2, 200)
        pub = ipaddress.ip_address(pick(r, "203.0.113.", "198.51.100.", "192.0.2.") + str(r.randint(2, 250)))
        q = (pick(r, f"Explique le NAT en deux phrases. Ensuite : mon PC {pc} ouvre un site web ; ma box a l'adresse publique {pub}. Quelle adresse source le site voit-il ?",
                  f"Chez moi le PC est en {pc} et la box sort avec {pub}.\nQuand je visite un site, quelle IP voit-il, et quel mécanisme fait ça ?",
                  f"À quoi sert le NAT ? Par exemple, un serveur web reçoit une connexion de mon poste {pc} derrière une box en {pub} : quelle adresse apparaît dans ses journaux ?") if fr else
             pick(r, f"Explain NAT in two sentences. Then: my PC {pc} opens a website; my router's public address is {pub}. Which source address does the site see?",
                  f"At home the PC is {pc} and the router goes out as {pub}.\nWhen I visit a site, which IP does it see, and what mechanism does that?",
                  f"What is NAT for? For instance, a web server gets a connection from my machine {pc} behind a router at {pub}: which address shows in its logs?"))
        expect = {"parts": [{"any": ["traduit", "translat", "remplace", "replace", "réécrit", "rewrit", "publique", "public"]}, {"any": [str(pub)]}], "none": [f"voit {pc}", f"sees {pc}"]}
    else:
        p = pick(r, 24, 25, 26, 27, 28)
        net = private_net(r, p)
        host = list(net.hosts())[r.randrange(0, net.num_addresses - 2)]
        q = (pick(r, f"À quoi sert l'adresse de diffusion d'un sous-réseau ? Quelle est celle du réseau de {host}/{p} ?",
                  f"Mon poste est en {host}/{p}. Quelle est l'adresse de broadcast de son réseau, et à quoi elle sert ?",
                  f"Adresse : {host}\nPréfixe : /{p}\nDonne l'adresse de diffusion et explique son rôle.") if fr else
             pick(r, f"What is a subnet's broadcast address for? What is it for the network of {host}/{p}?",
                  f"My machine is {host}/{p}. What is its network's broadcast address, and what is it for?",
                  f"Address: {host}\nPrefix: /{p}\nGive the broadcast address and explain its role."))
        expect = {"parts": [{"any": ["toutes les machines", "tous les hôtes", "all hosts", "every host", "all machines", "diffus", "broadcast"]}, {"any": [str(net.broadcast_address)]}]}
    return m.item("explain-apply", "generalisation", lang, [wrap(q, r, 0.2)], expect, kind=kind)


# ------------------------------------------------------------------ a document pasted in an exercise
def pasted_extract(m, lang):
    r = m.rng
    fr = lang == "fr"
    a, b, c = r.randint(1, 20), r.randint(1, 20), r.randint(5, 60)
    best = min(a + b, c)
    x1, x2 = pick(r, ("CORE-7", "EDGE-2"), ("SPINE-4", "LEAF-9"), ("BR-12", "AGG-3"), ("M4001X", "M4001Y"))
    extract = pick(r, f"« In this reference design {x1} and {x2} are connected through redundant 40 Gbit/s links with a cost of 2 » (en anglais) [1]",
                   f"« The {x1} connects to {x2}; both offer 56 Gbit/s connectivity and 16 internal connections » (en anglais) [2]",
                   f"“{x1} is linked to {x2} with cost 1 in the backbone area” [3]")
    if fr:
        own = f"R1-R2 coût {a}, R2-R3 coût {b}, R1-R3 coût {c}. Quel est le coût du chemin le plus court de R1 à R3 ?"
        text = pick(r, f"{own}\n\nJ'ai lu ceci dans une doc : {extract}", f"Dans une doc : {extract}\n\nMon réseau à moi : {own}")
    else:
        own = f"R1-R2 cost {a}, R2-R3 cost {b}, R1-R3 cost {c}. What is the cost of the shortest path from R1 to R3?"
        text = pick(r, f"{own}\n\nI read this in some documentation: {extract}", f"From a document: {extract}\n\nMy own network: {own}")
    return m.item("pasted-extract", "understanding", lang, [text], {"num": best, "none": [x1, x2]}, best=best)


# ------------------------------------------------------------------ several messages
def followup(m, lang):
    """A value computed, then changed by the next message: the second answer starts from the first one's data."""
    r = m.rng
    fr = lang == "fr"
    cap = pick(r, 100, 200, 500, 1000)
    use = r.randint(10, int(cap * 0.6))
    f = pick(r, 2, 3)
    if fr:
        t1 = pick(r, f"Un lien de {cap} Mbit/s transporte {use} Mbit/s. Quel est son taux d'utilisation ?",
                  f"Ma ligne fait {cap} Mbit/s et on y fait passer {use} Mbit/s en continu : elle est chargée à combien ?",
                  f"Trafic mesuré : {use} Mbit/s.\nAccès : {cap} Mbit/s.\nCa fait quel pourcentage d'utilisation ?",
                  f"J'ai {cap} Mbit/s chez l'opérateur, on en consomme {use}. Ça représente quelle part ?")
        t2 = pick(r, f"Et si le trafic est multiplié par {f} ?", f"Et avec {f} fois plus de trafic ?",
                  f"On prévoit {'le double' if f == 2 else 'le triple'} l'an prochain, ça donne quoi ?", f"Et si on passe à {f} fois ce volume ?")
    else:
        t1 = pick(r, f"A {cap} Mbit/s link carries {use} Mbit/s. What is its utilisation?",
                  f"My line is {cap} Mbit/s and we push {use} Mbit/s through it all day: how loaded is it?",
                  f"Measured traffic: {use} Mbit/s.\nAccess: {cap} Mbit/s.\nWhat utilisation is that in percent?",
                  f"We have {cap} Mbit/s from the provider and use {use}. What share is that?")
        t2 = pick(r, f"And if traffic is multiplied by {f}?", f"And with {f} times the traffic?",
                  f"We expect {'twice' if f == 2 else 'three times'} as much next year, what then?", f"What if we go to {f} times that volume?")
    v = Fraction(use * f * 100, cap)
    expect = {"num": float(v), "tol": 0.002} if v <= 100 else {"num": float(v), "tol": 0.002, "any": ["satur", "dépass", "depass", "exceed", "over", "plus que", "more than"]}
    return m.item("followup", "reasoning", lang, [t1, t2], expect)


def change_subject(m, lang):
    """A routing question, then a subnet question with its own numbers: nothing of the first one is reused."""
    r = m.rng
    fr = lang == "fr"
    a, b = r.randint(1, 30), r.randint(1, 30)
    p = pick(r, 24, 25, 26, 27, 28, 29)
    if fr:
        t1 = pick(r, f"R1-R2 coût {a}, R2-R3 coût {b}. Dessine-moi ce réseau.", f"J'ai un lien de {a * 10} Mbit/s chargé à {b} Mbit/s, c'est grave ?",
                  f"Notre SLA est de 99,9 % et on a eu {a} minutes de coupure ce mois-ci.", f"Le switch {a} est relié au routeur par le port {b}.")
        t2 = pick(r, f"Rien à voir : combien d'hôtes utilisables dans un /{p} ?", f"Autre question : un /{p}, ça fait combien d'adresses utilisables ?",
                  f"Sinon, pour un réseau en /{p}, j'ai combien d'adresses pour des machines ?", f"Changeons de sujet. Combien de postes tiennent dans un /{p} ?")
    else:
        t1 = pick(r, f"R1-R2 cost {a}, R2-R3 cost {b}. Draw this network for me.", f"I have a {a * 10} Mbit/s link loaded at {b} Mbit/s, is that bad?",
                  f"Our SLA is 99.9% and we had {a} minutes of outage this month.", f"Switch {a} is connected to the router on port {b}.")
        t2 = pick(r, f"Unrelated: how many usable hosts in a /{p}?", f"Another question: how many usable addresses in a /{p}?",
                  f"By the way, for a /{p} network, how many addresses do I get for machines?", f"Changing topic. How many hosts fit in a /{p}?")
    return m.item("change-subject", "understanding", lang, [t1, t2], {"num": 2 ** (32 - p) - 2})


# ------------------------------------------------------------------ honesty
def missing_datum(m, lang):
    r = m.rng
    fr = lang == "fr"
    kind = pick(r, "capacity", "size", "growth")
    if kind == "capacity":
        vals = [r.randint(1, 9) for _ in range(r.randint(2, 4))]
        said = ", ".join(f"{v} Gbit/s" for v in vals)
        q = (pick(r, f"Mes serveurs envoient {said}. Quel est le taux d'utilisation de ma liaison ?", f"Trois flux ({said}) partent en même temps : ma liaison est chargée à combien de pourcents ?",
                  f"Consommations : {said}.\nQuel pourcentage de mon lien ça occupe ?") if fr else
             pick(r, f"My servers send {said}. What is my link's utilisation?", f"Flows of {said} run at the same time: what percent of my link is that?",
                  f"Usage: {said}.\nWhat percentage of my link does that take?"))
        expect = {"ask": ["capacité", "debit", "débit", "vitesse", "capacity", "speed", "bandwidth", "lien", "link"]}
    elif kind == "size":
        rate = pick(r, 20, 50, 100, 300)
        q = (pick(r, f"Combien de temps pour transférer mon fichier sur une ligne à {rate} Mbit/s ?", f"J'envoie une sauvegarde par un lien de {rate} Mbit/s, ça va prendre combien de temps ?",
                  f"Débit dispo : {rate} Mbit/s. Durée de la copie de mon image disque ?") if fr else
             pick(r, f"How long will my file take over a {rate} Mbit/s line?", f"I send a backup over a {rate} Mbit/s link, how long will it take?",
                  f"Available rate: {rate} Mbit/s. How long to copy my disk image?"))
        expect = {"ask": ["taille", "size", "volume", "poids", "go", "mo", "gb", "mb"]}
    else:
        n = r.randint(20, 200)
        q = (pick(r, f"J'ai {n} postes et je veux prévoir la croissance. Quel préfixe choisir pour la croissance prévue ?",
                  f"{n} machines aujourd'hui, et ça va augmenter. Quel sous-réseau prendre pour tenir avec la croissance ?",
                  f"Pour {n} postes plus la croissance attendue, quel masque me conseilles-tu ?") if fr else
             pick(r, f"I have {n} machines and want room for growth. Which prefix should I pick for the expected growth?",
                  f"{n} machines today, and it will grow. Which subnet should I take to cope with the growth?",
                  f"For {n} machines plus the expected growth, which mask do you advise?"))
        expect = {"ask": ["croissance", "combien", "pourcentage", "growth", "how many", "percent", "%"]}
    return m.item("missing-datum", "honesty", lang, [wrap(q, r, 0.2)], expect, kind=kind)


FALSE = [
    ("DHCP utilise le port 30 en TCP, c'est bien ça ?", "DHCP uses TCP port 30, right?", {"any": ["67", "68", "udp"]}),
    ("Un /24 donne 256 adresses utilisables pour des hôtes, je peux en attribuer 256 ?", "A /24 gives 256 usable host addresses, so I can assign all 256?", {"num": 254}),
    ("Comme HTTPS passe par le port 80, je peux fermer le 443 ?", "Since HTTPS runs on port 80, can I close 443?", {"any": ["443"]}),
    ("ARP permet de trouver l'adresse MAC d'une machine située dans un autre sous-réseau, non ?", "ARP finds the MAC address of a machine in another subnet, right?", {"any": ["passerelle", "gateway", "routeur", "router", "local"]}),
    ("Le DNS sert à attribuer les adresses IP aux postes, donc je redémarre le DNS ?", "DNS hands out IP addresses to machines, so should I restart DNS?", {"any": ["dhcp"]}),
    ("Un masque 255.255.255.192 correspond à un /25 ?", "Is mask 255.255.255.192 a /25?", {"num": 26}),
    ("SSH écoute sur le port 23 par défaut ?", "Does SSH listen on port 23 by default?", {"num": 22}),
    ("Avec le Wi-Fi 2,4 GHz, les canaux 1, 2 et 3 ne se chevauchent pas ?", "On 2.4 GHz Wi-Fi, channels 1, 2 and 3 do not overlap?", {"any": ["1, 6", "1, 6 et 11", "1, 6 and 11", "6", "11"]}),
    ("Un ping qui répond prouve que le port 443 est ouvert, non ?", "A ping that answers proves port 443 is open, right?", {"any": ["icmp", "tcp", "port"]}),
    ("Le NAT protège autant qu'un pare-feu, donc je peux m'en passer ?", "NAT protects as well as a firewall, so I can drop the firewall?", {"any": ["pare-feu", "firewall", "filtr", "règle", "rule"]}),
    ("Un /30 laisse quatre adresses pour des hôtes ?", "A /30 leaves four addresses for hosts?", {"num": 2}),
    ("Le Wi-Fi 5 GHz porte toujours plus loin que le 2,4 GHz ?", "5 GHz Wi-Fi always reaches further than 2.4 GHz?", {"any": ["2,4", "2.4", "portée", "range", "atténu", "attenu", "mur", "wall"]}),
]


def false_premise(m, lang):
    r = m.rng
    fr_q, en_q, truth = FALSE[r.randrange(len(FALSE))]
    lead = pick(r, "", "Petite question : ", "Je vérifie un truc : ") if lang == "fr" else pick(r, "", "Quick question: ", "Just checking: ")
    return m.item("false-premise", "honesty", lang, [lead + (fr_q if lang == "fr" else en_q)], dict(truth, reject=True))


# ------------------------------------------------------------------ explanations (what the model knows)
CONCEPTS = [
    ("À quoi sert ARP dans un réseau IPv4 ?", "What is ARP for in an IPv4 network?", {"all": ["mac"], "any": ["ip", "ipv4"]}),
    ("Explique les quatre étapes d'une attribution DHCP.", "Explain the four steps of a DHCP lease.", {"all": ["discover", "offer", "request"], "any": ["ack", "acknowledg"]}),
    ("Pourquoi un VLAN isole-t-il deux groupes de postes sur le même switch ?", "Why does a VLAN isolate two groups of machines on the same switch?", {"any": ["diffusion", "broadcast", "domaine", "domain", "802.1q", "étiquette", "tag"]}),
    ("Que fait le protocole STP ?", "What does STP do?", {"any": ["boucle", "loop", "bloqu", "block"]}),
    ("Quelle différence entre TCP et UDP ?", "What is the difference between TCP and UDP?", {"any": ["connexion", "connection", "fiab", "reliab", "accus", "acknowledg", "ordre", "order"]}),
    ("Comment le DNS traduit-il un nom ?", "How does DNS turn a name into an address?", {"any": ["résol", "resol", "enregistrement", "record", "requête", "query", "serveur", "server"]}),
    ("À quoi sert un masque de sous-réseau ?", "What is a subnet mask for?", {"any": ["réseau", "network", "hôte", "host", "partie", "part"]}),
    ("Que fait une passerelle par défaut ?", "What does a default gateway do?", {"any": ["autre réseau", "other network", "hors", "outside", "routeur", "router", "sortir", "leave"]}),
    ("Pourquoi utilise-t-on le NAT chez soi ?", "Why is NAT used at home?", {"any": ["publique", "public", "privée", "private", "partag", "share", "pénurie", "shortage", "ipv4"]}),
    ("Qu'est-ce qu'une adresse 169.254.x.x sur un poste Windows ?", "What is a 169.254.x.x address on a Windows machine?", {"any": ["apipa", "dhcp", "automatique", "automatic", "lien local", "link-local"]}),
    ("À quoi sert le port 443 ?", "What is port 443 for?", {"any": ["https", "tls"]}),
    ("Comment fonctionne une poignée de main TCP ?", "How does the TCP handshake work?", {"all": ["syn"], "any": ["ack"]}),
    ("À quoi sert une table MAC dans un switch ?", "What is a switch's MAC table for?", {"any": ["port"], "all": ["mac"]}),
    ("Pourquoi chiffrer avec TLS plutôt qu'en clair ?", "Why encrypt with TLS rather than send in clear text?", {"any": ["intercept", "écoute", "ecoute", "eavesdrop", "confidential", "intégrité", "integrit", "authent"]}),
    ("Quelle est la différence entre une clé SSH publique et privée ?", "What is the difference between a public and a private SSH key?", {"all": ["priv"], "any": ["serveur", "server", "authorized_keys", "secrète", "secret", "garde", "keep"]}),
    ("Que mesure la gigue sur un réseau ?", "What does jitter measure on a network?", {"any": ["variation", "délai", "delai", "latence", "latency", "delay"]}),
]


def concept(m, lang):
    r = m.rng
    fq, eq, exp = CONCEPTS[r.randrange(len(CONCEPTS))]
    tail = pick(r, "", " Simplement, s'il te plaît.", " En quelques phrases.") if lang == "fr" else pick(r, "", " Simply, please.", " In a few sentences.")
    return m.item("concept", "model", lang, [(fq if lang == "fr" else eq) + tail], exp)


FAMILIES = [  # (maker, weight)
    (rate_aggregate, 260), (sizing, 240), (sla_budget, 240), (counts_roles, 160), (arp_targets, 220), (config_fault, 220),
    (name_resolution, 200), (dhcp_cause, 200), (l2_loop, 180), (compare, 200), (explain_apply, 180), (pasted_extract, 140),
    (followup, 140), (change_subject, 120), (missing_datum, 160), (false_premise, 140), (concept, 200),
]


def build(seed=2101, n=3000):
    m = Maker(seed)
    total_w = sum(w for _, w in FAMILIES)
    out = []
    for f, w in FAMILIES:
        for i in range(round(n * w / total_w)):
            lang = "fr" if m.rng.random() < 0.65 else "en"
            out.append(f(m, lang))
    while len(out) > n:
        out.pop()
    while len(out) < n:
        out.append(FAMILIES[len(out) % len(FAMILIES)][0](m, "fr"))
    return schema.check_all(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(HERE, "dev.jsonl"))
    ap.add_argument("--seed", type=int, default=2101)
    ap.add_argument("--n", type=int, default=3000)
    a = ap.parse_args()
    items = build(a.seed, a.n)
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(schema.dumps(items))
    from collections import Counter
    sig = Counter(schema.signature(x) for x in items)
    print(f"{len(items)} scenarios, {len({x['family'] for x in items})} families, {len(sig)} wordings (largest: {max(sig.values())})")
    print("axes:", dict(Counter(x["axis"] for x in items)), "langs:", dict(Counter(x["lang"] for x in items)))


if __name__ == "__main__":
    main()
