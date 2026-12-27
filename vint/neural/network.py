"""A network described in sentences, read by an open model for Vint Atlas.

The model only reads: it lists the devices and the links, the ones that are said to be absent too, each with the words
of the message that say so. This file checks every one of them against the message, turns groups into devices, and
builds the topology. The drawing, the paths, the failures and their words stay the work of vint/topology.py and
vint/solve/graph.py, as for a network their own reader understood. Nothing drawn comes from the model alone: a device
or a link whose words are not in the message is refused, and said."""
import re
import time

from vint.family import fold
from vint.solve import graph, last_topology
from vint.solve.num import words_to_digits
from vint.topology import KINDS, MAX_LINKS, MAX_NODES, PROTOCOLS, TYPES, Topology, TopologyError

TOKENS = 1200
START = "The message, sentence by sentence:\n"  # else half of the reasoning is the rules, said again
THINK = 800  # measured on 24 descriptions never seen before: 19 drawn exactly with it, 12 without
MANY = 6  # beyond this, identical devices linked in the same way are written as one group
SORT = """You sort messages sent to a network assistant. Answer with one letter only.
A: the message tells which devices a network has and what is connected to what, whatever it is for (a drawing, a plan, a map, an inventory, a check), even with a wish, a story or a question beside it.
B: the message asks a question, an explanation, a calculation or advice, even if it names a few devices.
C: the message reports something that does not work or behaves strangely."""
RULES = """You read the description of a computer network. List the devices it describes and the links between them, one per line, nothing else.

DEVICE id | type | the few words of the message that name it
LINK id - id | the few words of the message that say it
LINK id - id | the few words of the message that say it | cost
TUNNEL id - id | the few words of the message that say it
PATH id - id
PROTOCOL name

Rules:
- You add nothing that the message does not say. The words are copied from the message, twelve at most.
- One line for each device: three servers are three DEVICE lines, with ids srv1, srv2, srv3, and every link has its own line. Only when more than {many} identical devices are linked in the same way are they one line, with their number after the id: DEVICE pc*24, then LINK pc - sw1.
- When the message gives a device a name (SW1, FW-Paris, Rook), its id is exactly that name alone. Otherwise choose a short id.
- Types: {types}. A printer, a laptop, a camera or another device with no type of its own is a computer; a hypervisor is a server; an Internet provider is internet; a core or distribution switch ("coeur", "core") is an l3switch.
- A place is not a device: a site, an office, a room, a desk, a floor, a rack, a zone, a DMZ, a LAN or a VLAN has no line when the devices in it are described. Two places that are linked are linked by their devices.
- What is said for each of several places or devices is listed for each of them: three rooms with two PCs each are six PCs.
- What runs inside a machine (virtual machines, containers) is linked to that machine.
- Only the network as it is in the end counts: not what existed before, not what is wished for later, and after a correction ("no, on the other one") only the corrected version.
- "on it", "behind it", "there" refer to the last device named that can carry what follows.
- Every device has at least one LINK or TUNNEL, unless the message says it is alone. A link that the message denies has no line at all.
- PATH only when the way from one device to another is asked.

Example. Message: Two routers, A1 and A2, joined by a GRE tunnel, each with its own switch. A NAS is plugged into the second switch, not into A2.
DEVICE A1 | router | Two routers, A1 and A2
DEVICE A2 | router | Two routers, A1 and A2
DEVICE sw1 | switch | its own switch
DEVICE sw2 | switch | its own switch
DEVICE nas | nas | A NAS
TUNNEL A1 - A2 | joined by a GRE tunnel
LINK A1 - sw1 | each with its own switch
LINK A2 - sw2 | each with its own switch
LINK nas - sw2 | A NAS is plugged into the second switch"""
AGAIN = """Compare these lines with the message again:
{why}
Write only the lines to add or to correct, in the same format, with words copied from the message. A DEVICE line with the same id replaces the first one; REMOVE id - id takes a link away, REMOVE id a device. Write NONE when the lines were right."""

REFUSED = {"fr": "Je n'ai pas dessiné ce que ton message ne dit pas : {what}.", "en": "I did not draw what your message does not say: {what}."}
READ_BY = {"fr": "Description lue par {title}, chaque équipement et chaque lien vérifiés dans ton message ; les calculs sont ceux de Vint.",
           "en": "Description read by {title}, each device and link checked against your message; the calculations are Vint's."}
ABSENT = {"fr": "Pas de lien entre {a} et {b}, comme tu le dis.", "en": "No link between {a} and {b}, as you say."}
NEGATED = (r"\b(?:ne|n')\s?(?:sont|est|soient|soit)?\b[^.;,\n]{0,30}\b(?:pas|plus|jamais|ni)\b|\bpas (?:sur|a|au|de lien|relie\w*|branche\w*|connecte\w*)\b|\bsans (?:\w+ )?(?:lien|liaison)\b|\b(?:aucune?|pas de) (?:\w+ )?(?:lien|liaison)\b"
           r"|\bnot (?:\w+ )?(?:linked|connected|plugged|wired|cabled)\b|\bno (?:[\w-]+ )?links?\b|\baucune? (?:\w+ )?(?:cable|trajet|connexion|tunnel)|\b(?:pas de|sans|no) (?:[\w-]+ )?(?:cable|trajet|connexion|connection|tunnel|wire)s?\b|\b(?:est|sont|is|are) (?:pas|not)\b|\bnever\b|\baren't\b|\bisn't\b")
DENIES = r"\b(?:pas|plus|jamais|ni|sans|aucun\w*|not|no|never|nor|without|isn t|aren t|don t|doesn t|non|rien)\b"
EACH = r"\bchacun\w*|\bchaque|\bdifferent\w*|\brespecti\w*|\beach\b|\bevery\b|\bown\b|\bdistinct\w*|\bpropre\b|\bpar\b|\bper\b|\bidenti\w+|\bboth\b"
OTHER = r"\b(?:autres?|other\w*|another|deuxiemes?|seconde?s?|troisiemes?|third|quatriemes?|fourth|2e|2eme|3e|3eme|dernier\w*|last)\b"
CORRECTED = r"\b(?:euh|je me suis (?:plante|trompe)\w*|non(?: pas)?|plutot|en fait|finalement|correction|je corrige|rectifi\w+|scratch that|no wait|wait|actually|sorry|i mean|my mistake|instead)\b"
JOINED = r"\b(?:reli|connect|branch|raccord|cabl|link|lien|liaison|plug|join|attach|interconnect|wire|tunnel|vpn|uplink|dess|monte|arriv|part|behind|derri|devant|entre(?!\w)|between|talk|send|feed)\w*|\bports?\b"
COMMON = set("""a an the of on in into to and or is are it its with from at by for this that there has have one le la les l un une des du de d au aux et ou est sont sur dans
a en vers avec par pour qui que ce cette ces son sa ses il elle y se s chez as each every chaque""".split())


def _flat(t):
    return re.sub(r"[^a-z0-9]+", " ", fold(words_to_digits(t))).strip()


def _stem(w):
    if len(w) == 3 and w[-1] == "s":
        return w[:-1]  # PCs, APs, VMs
    return w if len(w) < 4 or any(c.isdigit() for c in w) else re.sub(r"e$", "", re.sub(r"[sx]$", "", w))


def _near(a, b):
    """The same word, a plural or one slip of the keyboard apart; a name with a digit has to be exact."""
    if a == b or _stem(a) == _stem(b):
        return True
    if min(len(a), len(b)) < 5 or abs(len(a) - len(b)) > 1 or any(c.isdigit() for c in a + b):
        return False
    i = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    return a[i + 1:] == b[i + 1:] or a[i:] == b[i + 1:] or a[i + 1:] == b[i:] or (a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:])


def _words(t):
    w = _flat(t).split()
    return [x for x in w if x not in COMMON] or w


def _share(quote, text):
    """How much of a quote a piece of the message says, between 0 and 1."""
    q, t = _words(quote), _flat(text).split()
    return sum(any(_near(x, y) for y in t) for x in q) / len(q) if q else 0.0


def said(quote, question):
    """The words of a quote are together in the message, give or take a slip or a word: in a sentence or two."""
    s = [x for x in re.split(r"[.;!?\n]+(?!\d)", question) if x.strip()]
    return any(_share(quote, s[i]) >= 0.75 or _share(quote, " ".join(s[i:i + 2])) >= 0.9 for i in range(len(s)))


def clauses_of(text):
    """ "le nas est pas sur SW1 il est sur SW2" says two things."""
    return [c for c in re.split(r"[.;,!?\n]+(?!\d)|\b(?:mais|but|il est|elle est|ils sont|elles sont|c'est|it is|it's|they are)\b", text) if c.strip()]


def refuses(quote, question, names=()):
    """Whether the only clause that says the quote says it with a negation. `names` of the link's ends: a clause of the
    quote that names one of them without denying anything is enough."""
    if any(n and re.search(rf"(?<![\w-]){re.escape(fold(n))}(?![\w-])", fold(c)) for c in clauses_of(quote) if not re.search(NEGATED, fold(c)) for n in names) and len(clauses_of(quote)) > 1:
        return False
    hold = [c for c in clauses_of(question) if _share(quote, c) >= 0.75]
    return bool(re.search(NEGATED, fold(quote)) and "," not in quote or hold and all(re.search(NEGATED, fold(c)) for c in hold))


ASKED = (r"\b(?:sketch|draw|diagram|picture|map out|schemas?|schematise\w*|synoptique|topologi\w*|topology|dessin\w*|trace[rz]?|en image|visualis\w*|represent\w*|plan (?:du|de mon|de notre|of))\b")
NAMED = r"\b[A-Z]{1,4}-?\d{1,3}\b"


def wants(question, problem, history=()):
    """A message that may tell a new network, that the exact reader left or read with gaps: something assumed, a
    negation, a device it could not place. The model then says itself whether it is one (its first word). A list of links
    with their names and costs is read exactly already."""
    f = fold(question)
    if len(question) > 6000:
        return False
    drawn = last_topology(history)
    if drawn is not None and not (getattr(problem, "reader", "") == "network" and problem.data.get("context") == "new" or graph.retold(question, drawn)):
        return False  # a question on the network already drawn, or a change to it: the exact engine keeps its thread
    if problem is not None and problem.data.get("networks"):
        return False  # several networks, told apart and read link by link
    if problem is None or getattr(problem, "reader", "") != "network":
        spoken = len(re.findall(rf"\b(?:{graph.DEVICE})\b", f)) + len(re.findall(NAMED, question))
        if problem is not None and (re.search(r"\d+\.\d+\.\d+|(?<!\w)/\d{1,3}\b|::", question) or spoken < 4):
            return False  # an exercise on addresses that names a few devices
        return spoken >= (2 if re.search(graph.DRAW, f) or re.search(ASKED, f) else 3) and bool(re.search(JOINED, f))
    if problem.topology is None:
        return False
    if unread(problem.topology, question):
        return True
    names = {n.id.lower() for n in problem.topology.nodes.values()}
    told = {w.lower() for w in re.findall(NAMED, question)}
    prose = not graph.pairs_in(question) and not (len(f.split()) <= 14 and any(re.search(p, f) for _, p in graph.SHAPES))  # "un anneau de 4 routeurs" is exact
    return bool(problem.data.get("gaps")) or prose or bool(re.search(NEGATED, f)) or bool(told - names)


def unread(top, question):
    """Whether the exact reader left a kind of device the message speaks of, or made up the names of what it links."""
    f, types = fold(question), {INSTEAD.get(n.type, n.type) for n in top.nodes.values()}
    kinds = [(m.group(), INSTEAD.get(t, t)) for t, p in graph.DEVICES + MORE if t not in PLACES and t not in ("internet", "cloud") for m in re.finditer(rf"\b(?:{p})\b", f)]
    left = [w for w, t in kinds if t not in types and not re.fullmatch(WHERE, w) and not any(re.search(rf"\b(?:{p})\b", w) and INSTEAD.get(x, x) in types for x, p in graph.DEVICES + MORE)]
    shaped = any(re.search(p, f) for _, p in graph.SHAPES)
    own = [n.id for n in top.nodes.values() if re.fullmatch(r"[A-Z]", n.id) and not re.search(rf"(?<![\w'-]){n.id}(?![\w'])", question)]
    return bool(left) or bool(own) and not shaped


LINE = re.compile(r"^\W*(DEVICE|LINK|TUNNEL|NOLINK|REMOVE|COST|PATH|PROTOCOL)\b[ :]*(.+)$", re.M)


def parse(text, question, before=None, doubt=()):
    """{"devices", "links", "path", "protocol"} of the lines the model wrote, added to those of `before`. Told to look
    again, it also takes away what was right: only what was in `doubt` goes, links as pairs and devices by their id."""
    d = before or {"devices": {}, "links": [], "path": None, "protocol": ""}
    for what, rest in LINE.findall(text):
        x = [p.strip() for p in rest.split("|")]
        ends = [re.sub(r"\*\d+$", "", e.strip()) for e in re.split(r"\s+(?:-+>?|–|→|<->)\s+", x[0], maxsplit=1)]
        if what == "DEVICE" and len(x) >= 2:
            name, _, n = x[0].partition("*")
            if len(ends) == 2:
                continue  # a link written as a device
            new, old = {"type": x[1].lower(), "count": int(n) if n.strip().isdigit() else 1, "quote": x[2] if len(x) > 2 else ""}, d["devices"].get(name.strip())
            if old is None or said(new["quote"], question) or not said(old["quote"], question):
                d["devices"][name.strip()] = new
        elif what == "PROTOCOL":
            d["protocol"] = x[0]
        elif what == "REMOVE":
            if len(ends) == 2 and frozenset(ends) in doubt:
                d["links"] = [k for k in d["links"] if set(k["ends"]) != set(ends)]
            elif len(ends) == 1 and ends[0] in doubt and d["devices"].pop(ends[0], None):
                d["links"] = [k for k in d["links"] if ends[0] not in k["ends"]]
        elif len(ends) != 2 or ends[0] == ends[1] or what == "NOLINK":
            continue
        elif what == "PATH":
            d["path"] = ends
        elif what == "COST":
            if len(x) >= 2 and x[1].isdigit():
                d["links"].append({"ends": ends, "kind": "physical", "quote": "", "cost": int(x[1])})
        else:
            cost = next((int(re.search(r"\d+", v).group()) for v in x[2:] if re.fullmatch(r"(?:cost\s*)?\d+", v, re.I)), None)
            old = next((k for k in d["links"] if set(k["ends"]) == set(ends)), None)
            if old is not None:  # written again: the words that hold are kept
                cost = cost if cost is not None else old["cost"]
                x = x[:1] + [old["quote"]] if len(x) < 2 or not said(x[1], question) and said(old["quote"], question) else x
                d["links"].remove(old)
            d["links"].append({"ends": ends, "kind": "tunnel" if what == "TUNNEL" else "physical", "quote": x[1] if len(x) > 1 else "", "cost": cost})
    return d


def check(d, question):
    """({id: device}, links, refused): what the message says, and the rest, which is refused. d["doubt"]: the links and
    the devices of the rest."""
    doubt = d["doubt"] = set()
    text = _flat(question)
    numbers = {int(v) for v in re.findall(r"\b\d{1,4}\b", text)}
    devices, links, refused = {}, [], []
    for name, x in list(d["devices"].items())[:MAX_NODES]:
        called = spelled(name, question) if x["count"] <= 1 else ""
        typ, noun = kind(x["quote"] or x["type"], x["type"], bool(called))
        if not (called or x["quote"] and (said(x["quote"], question) or noun and said(re.sub(ONE_MORE, " ", fold(x["quote"])), question)) or not x["quote"] and noun and re.search(rf"\b(?:{noun})\b", fold(question))):
            refused.append(x["quote"][:60] or name)
            doubt.add(name)
            continue
        if absent({"name": called, "noun": "" if called else noun}, question):
            doubt.add(name)
            continue  # said not to be there: neither drawn nor missing
        if not called and x["count"] <= 1:
            other = name_in(x["quote"], noun, question)
            called = other if other and other not in d["devices"] and other not in [v["name"] for v in devices.values()] else ""
        devices[name] = {"type": typ, "count": max(1, x["count"]), "name": called, "label": called or label(x["quote"], noun) or name, "quote": x["quote"], "noun": noun, "id": name}
    for x in d["links"][:MAX_LINKS]:
        for e in x["ends"]:  # a device with a link but no line of its own: "LINK nas - SW2"
            like = re.sub(r"[\W\d_]+$", "", e.lower())
            if e not in devices and e not in d["devices"] and x["quote"] and said(x["quote"], question):
                typ, noun = kind(like, "")
                called = spelled(e, question)
                if absent({"name": called, "noun": "" if called else noun}, question):
                    continue
                kin = next((v for k, v in devices.items() if not called and not v["name"] and re.sub(r"[\W\d_]+$", "", k.lower()) == like and re.search(r"\d$", k)), None)
                if kin:  # pc7, after pc1 to pc6: one more of them
                    devices[e] = {**kin, "count": 1, "id": e}
                elif called or like in ("internet", "cloud", "box") or noun and re.search(rf"\b(?:{noun})\b", fold(question)):
                    typ = "internet" if like == "internet" else "cloud" if like == "cloud" else graph.guess_type(e) if called and not noun else typ
                    devices[e] = {"type": typ, "count": 1, "name": called, "label": called or label(x["quote"], noun) or like.capitalize(), "quote": x["quote"], "noun": noun, "id": e}
        if any(e not in devices for e in x["ends"]):
            continue  # its device was refused, and said
        a, b = x["ends"]
        if frozenset((a, b)) in denied(question, devices):
            continue  # said by the drawing itself: "no link between them, as you say"
        one, two = devices[a], devices[b]
        own = set(_words(" ".join((one["quote"], one["name"], a, two["quote"], two["name"], b))))
        speaks = own & set(_words(x["quote"])) or beside(x["quote"], (one, two), question) or re.search(JOINED, fold(x["quote"])) or any(re.search(rf"\b(?:{p})\b", fold(x["quote"])) for t, p in graph.DEVICES if t in (one["type"], two["type"]))
        holds = x["quote"] and said(x["quote"], question) and not refuses(x["quote"], question, (one["name"], two["name"])) and speaks
        if holds and links_others(x["quote"], (a, b), devices) and not together(one, two, question):
            holds = False
        if made_up(x["quote"], question):
            holds = False
        if holds or (not x["quote"] or not made_up(x["quote"], question) and (inside(one, two) or one["name"] and two["name"])) and together(one, two, question):
            links.append({"a": a, "b": b, "kind": x["kind"], "cost": x["cost"] if x["cost"] in numbers else None, "quote": _flat(x["quote"])})
        else:
            refused.append(f"{one['label']} – {two['label']}")
            doubt.add(frozenset((a, b)))
    # "DNS and DHCP run on the server Mimosa": services of one machine, no machines of their own
    for k in [k for k, v in devices.items() if _flat(v["label"]) in SERVICES]:
        mine = [x for x in links if k in (x["a"], x["b"])]
        host = devices[mine[0]["b"] if mine[0]["a"] == k else mine[0]["a"]] if len(mine) == 1 else None
        if host and host["type"] in ("server", "vm", "nas", "router", "box", "firewall", "computer") and any(re.search(RUNS, fold(c)) and re.search(rf"\b{re.escape(_flat(devices[k]['label']))}\b", _flat(c)) for c in re.split(r"[.;!?\n]", question)):
            links.remove(mine[0])
            devices.pop(k)
            d["devices"].pop(k, None)
            d["links"] = [x for x in d["links"] if k not in x["ends"]]
    # one written for several that have one each: "York and Hull each have a router with a single access point"
    for k in [k for k, v in devices.items() if not v["name"] and v["count"] == 1 and v["noun"]]:
        mine = [x for x in links if k in (x["a"], x["b"])]
        whose = [x["b"] if x["a"] == k else x["a"] for x in mine]
        if len(mine) > 1 and len({x["quote"] for x in mine}) == 1 and len({devices[o]["type"] for o in whose}) == 1 and (
                has_its_own(devices[k], mine[0]["quote"], question) or per_place(devices[k], devices[whose[0]], question)):
            for i, x in enumerate(mine[1:], 2):
                devices[f"{k}~{i}"] = {**devices[k], "id": f"{k}~{i}"}
                x["a" if x["a"] == k else "b"] = f"{k}~{i}"
    # listed twice, by its name and without it: "the odd one out is Rook"
    tied = {e for x in links for e in (x["a"], x["b"])}
    for k in [k for k, v in devices.items() if not v["name"] and k not in tied]:
        if any(o["name"] and o["type"] == devices[k]["type"] and spelled(o["name"], devices[k]["quote"] + " .") for i, o in devices.items() if i != k):
            devices.pop(k)
            d["devices"].pop(k, None)
    # "a printer on the switch, and an access point straight on the box": these last words are the access point's
    for x in list(links):
        for k, host in ((x["a"], x["b"]), (x["b"], x["a"])):
            mine = devices[k]
            if mine["name"] or not mine["noun"] or mine["type"] not in ("computer", "phone", "nas", "ap", "vm", "server") or sum(k in (y["a"], y["b"]) for y in links) < 2 or x not in links:
                continue
            rivals = [o for y in links if y is not x and y["quote"] == x["quote"] and host in (y["a"], y["b"]) for o in (y["a"], y["b"]) if o != host and devices[o]["type"] != mine["type"]]
            for c in re.split(r"[.,;!?\n]+(?!\d)", question):
                if rivals and _share(x["quote"], c) >= 0.9 and where(mine, c) is None and any(where(devices[o], c) is not None for o in rivals):
                    links.remove(x)
                    break
    # so many of them: the message gives the number, names them, speaks of another one, or gives one to each of others
    alike = {}
    for k, v in devices.items():
        if not v["name"] and v["quote"]:
            alike.setdefault((_flat(v["quote"]), v["type"]), []).append(k)
    for (quote, _), ks in alike.items():
        n = max(numbers_of(devices[ks[0]], quote), default=0)
        by = {(frozenset((x["a"], x["b"])) - {ks[0]}, x["quote"]) for x in links if ks[0] in (x["a"], x["b"])}
        n -= max((sum(devices[o]["name"] != "" and devices[o]["type"] == devices[ks[0]]["type"] and x["quote"] == q and {o} | host == {x["a"], x["b"]} for x in links for o in (x["a"], x["b"]))
                  for host, q in by), default=0)  # "the two client VMs", one of them called Essai: one more
        if len(ks) == 1 and devices[ks[0]]["count"] == 1 and 1 < n <= 200 and not re.search(ONE_OF, quote if not (m := re.search(rf"\b(?:{_flat_pattern(devices[ks[0]]['noun'])})\b", quote)) else quote[:m.end()]):
            k = ks[0]
            devices[k]["count"] = n  # "three web servers" on one line are three of them
            for x in [x for x in links if k not in (x["a"], x["b"]) and x["quote"] == quote]:
                o, host = (x["a"], x["b"]) if devices[x["a"]]["type"] == devices[k]["type"] else (x["b"], x["a"])
                if devices[o]["type"] == devices[k]["type"] and not devices[o]["name"] and _flat(devices[o]["quote"]) != quote and sum(o in (y["a"], y["b"]) for y in links) > 1 \
                        and any({k, host} == {y["a"], y["b"]} for y in links):
                    links.remove(x)  # "L41 to a switch with two PCs": not the PC of the words before
    for (quote, _), ks in alike.items():
        n = sum(devices[k]["count"] for k in ks)
        if n < 2:
            continue
        if not so_many(n, quote, devices[ks[0]], devices, question, numbers):
            refused.append(f"{n} × {devices[ks[0]]['label']}")
            doubt.update(ks)
            keep = max([1] + [m for m in numbers_of(devices[ks[0]], question) if m < n])  # "the two PCs": two of them stay
            devices[ks[0]]["count"] = keep if len(ks) == 1 else 1
            for k in ks[keep:]:
                devices.pop(k)
            links = [x for x in links if x["a"] in devices and x["b"] in devices]
    # "of the five servers, four are on both switches, the odd one out is Rook", written as five and Rook
    for (quote, typ), ks in alike.items():
        ks = [k for k in ks if k in devices]
        named = [k for k, v in devices.items() if v["name"] and v["type"] == typ]
        total = max(numbers_of(devices[ks[0]], question), default=0) if ks else 0
        if named and total > len(named) and sum(devices[k]["count"] for k in ks) == total and total - len(named) in numbers and any(
                re.search(PART, fold(x)) and total in numbers_of(devices[ks[0]], x) for x in re.split(r"[.;!?\n]+(?!\d)", question)):
            if len(ks) == 1:
                devices[ks[0]]["count"] = total - len(named)
            for k in sorted(ks, key=lambda k: sum(k in (x["a"], x["b"]) for x in links))[:len(named)] if len(ks) > len(named) else []:
                devices.pop(k)
                links = [x for x in links if k not in (x["a"], x["b"])]
    # the same total, listed beside its parts: already counted
    tied = {e for x in links for e in (x["a"], x["b"])}
    for k in [k for k, v in devices.items() if not v["name"] and k not in tied]:
        if 1 < devices[k]["count"] <= sum(v["count"] for i, v in devices.items() if i in tied and v["type"] == devices[k]["type"]):
            devices.pop(k)
            d["devices"].pop(k, None)
    return devices, links, refused


PER = r"\b(?:par|per|chaque|each|every) (?:site|salle|etage|batiment|bureau|agence|magasin|classe|baie|rack|piece|aile|zone|room|floor|building|office|branch|shop|store|classroom|cabinet|wing|site|school|ecole|lab|labo|atelier|workshop)s?\b"
REQUEST = graph.DRAW + r"|\b(?:can|could|would) you\b|\bplease\b|\b(?:peux|pourrais|pouvez|pourriez)[- ](?:tu|vous)\b|\bsketch\b|\bmerci de\b"
LIKEWISE = r"\b(?:aussi|egalement|de meme|pareil|too|also|as well|likewise)\b"


ONE_MORE = r"\b(?:one of (?:the )?|(?:the )?(?:other|first|second|third|last)|une? des|l'autre|(?:le |la )?(?:premiere?|deuxieme|seconde?|troisieme|derniere?))\b"  # "the other laptop", of "the two laptops"
PART = r"\b(?:of (?:the|these|our|my)|parmi|sur (?:les|nos|mes)|dont|including|sauf|except|odd one out)\b"


ONE_OF = r"\b(?:1|one|un|une) (?:des|of)\b|\bl (?:1|un|une) des\b|\b(?:the other(?! (?:\d|two|three|four))|another|(?:l|un|une) autre|first|second|third|last|premiere?|deuxieme|troisieme|derniere?)\b(?! (?:\d|two|three))"  # one of several, not all of them


def has_its_own(d, quote, question):
    around = _flat(next((x for x in re.split(r"[.;!?\n]+(?!\d)", question) if _share(quote, x) >= 0.75), ""))
    return bool(re.search(EACH, around) and re.search(rf"\b(?:with|has|have|avec|a(?= (?:son|sa|leur|1|un|une)\b)|ont|possede\w*|dispose\w*) (?:(?:its|their|son|sa|leur) )?(?:own |propre )?(?:a |an |1 |one )?(?:single |seule? |propre |own )?(?:(?!\d)\w+ )?(?:{_flat_pattern(d['noun'])})\b", around))


def per_place(d, host, question):
    """"Per room, one small switch with three PCs and an access point": as many access points as switches."""
    if not host["noun"]:
        return False
    one = rf"\b(?:1|un|une|a|an|one|single) (?:\w+ )?(?:{_flat_pattern(d['noun'])})\b"
    for f in map(_flat, re.split(r"[.;!?\n]+(?!\d)", question)):
        for x in re.finditer(one, f) if re.search(PER, f) else ():
            for y in re.finditer(rf"\b(?:{_flat_pattern(host['noun'])})\b", f):
                # "one firewall, which serves a switch per floor", "per floor a switch linked to a router": the switch
                # is per floor, not what it hangs from
                if x.start() > y.start():
                    from_it = not re.search(rf"\b(?:(?:a|vers|depuis) (?:1|un|une)|(?:to|into|from) (?:1|a|an|one|single)) (?:\w+ )?(?:{_flat_pattern(d['noun'])})$", f[:x.end()])
                else:
                    between = f[x.end():y.start()]
                    from_it = not re.search(JOINED, between) and not re.search(r"\b(?:qui|which|that|vers|to|aliment\w+|serv(?:es?|ing)|sur|on|from|depuis)\b", between)
                if from_it:
                    return True
    return False


def numbers_of(d, question):
    """The numbers the message gives before a device's word: "les deux PC", "un petit switch"."""
    noun = _flat_pattern(d["noun"])
    found = re.findall(rf"\b(\d+|un|une|le|la|l|a|an|the|same|single) (?:\w+ )?((?:{noun}))\b", _flat(question)) if noun else []
    return {1 if re.match(r"\D", n) else int(n) for n, *w in found if n not in ("the", "same") or not w[0].endswith("s")}


def so_many(n, quote, d, devices, question, numbers):
    """Whether the message has n of these devices: the number before their word, one for each of others, another one."""
    told = numbers_of(d, question)
    noun = d["noun"]
    around = fold(" ".join(x for x in re.split(r"[.;!?\n]+(?!\d)", question) if _share(quote, x) >= 0.75 or noun and re.search(rf"\b(?:{noun})\b", fold(x))) or question)
    if n in told or re.search(OTHER, around):
        return True
    if re.search(EACH, around):
        types = {}
        for v in devices.values():
            types[v["type"]] = types.get(v["type"], 0) + v["count"]
        return n in numbers or n in {i * j for i in numbers for j in numbers if i > 1 and j > 1} or n in [c for t, c in types.items() if t != d["type"]]
    return not told and (n in numbers or n == 2 and bool(re.search(r"\b(?:pair|paire|couple|both)\b", around)))


def _flat_pattern(noun):
    """A device's word, as _flat writes it: no hyphen nor apostrophe."""
    return noun.replace("wi-?fi", "wi ?fi").replace("-", " ").replace("'", " ")


def spelled(name, question):
    """A device's name as the message writes it: "sw1" is its SW1. "" when it is no name there."""
    m = re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", question) or re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", question, re.I)
    if not m:
        return ""
    if re.search(r"[A-Z].*[A-Z0-9]|[a-z][A-Z]|\d", m.group()):
        return m.group()
    # a word with a capital that does not start a sentence: "the server called Rook"
    names = [x.group() for x in re.finditer(rf"(?<![\w-]){re.escape(name)}(?![\w-])", question, re.I) if x.group()[0].isupper() and re.search(r"[^\s.!?:;][\"'«“(]*\s+$|['’]$", question[:x.start()])]
    return names[0] if names and fold(names[0]) not in ("internet",) else ""


MORE = [("server", r"hyperviseurs?|hypervisors?"), ("l3switch", r"(?:switch(?:s|es)? (?:de )?)?(?:coeurs?|cores?)(?: switch(?:es)?)?(?: de reseau)?"), ("computer", r"desktops?|cameras?|copieurs?|photocopieurs?|capteurs?|sensors?|onduleurs?|badgeuses?|automates?"),
        ("ap", r"bornes?|antennes?|aps?"), ("firewall", r"fortinets?|fortigates?|pfsense|opnsense|stormshields?|sonicwalls?|watchguards?|palo ?alto")]
INSTEAD = {"hypervisor": "server", "hyperviseur": "server", "host": "server", "printer": "computer", "camera": "computer", "core": "l3switch", "gateway": "router", "isp": "internet", "as": "internet", "container": "vm"}


def kind(quote, typ, named=False):
    """(type, pattern of its word): the message's own word decides when its quote has one kind of device only."""
    f = fold(quote)
    typ = INSTEAD.get(typ, typ)
    if not f:
        return typ if typ in TYPES else "computer", next((p for t, p in graph.DEVICES if t == typ), "")
    if typ not in TYPES:  # "mini-switch", "borne Wi-Fi"
        typ = next((INSTEAD.get(t, t) for t, p in MORE + graph.DEVICES if re.search(rf"\b(?:{p})\b", fold(typ))), typ)
    found = [(INSTEAD.get(t, t), p) for t, p in MORE + graph.DEVICES if t not in PLACES - {"as"} and re.search(rf"\b(?:{p})\b", f)]
    if not named and found and (typ not in TYPES or len(f.split()) <= 5) and typ not in [t for t, _ in found] and len({t for t, _ in found}) == 1:
        typ = found[0][0]
    typ = typ if typ in TYPES else "computer"
    return typ, next((p for t, p in found if t == typ), "")


SERVICES = {"dns", "dhcp", "ntp", "web", "http", "smtp", "mail", "ldap", "ad", "ftp", "samba", "smb", "radius", "syslog", "snmp", "vpn", "proxy", "nfs", "iis", "nginx", "apache"}
RUNS = r"\b(?:tourn\w*|heberg\w*|installe\w*|assure\w*|fait office|runs?|running|hosts?|hosted|provides?|same (?:machine|box|server)|meme (?:machine|serveur))\b"


def inside(a, b):
    return {a["type"], b["type"]} == {"vm", "server"}


def where(d, t):
    """Where a device is spoken of in `t`, by its name or its word; None when it is not."""
    m = re.search(rf"(?<![\w-]){re.escape(d['name'])}(?![\w-])", t) if d["name"] else d["noun"] and re.search(rf"\b(?:{d['noun']})\b", fold(t))
    return m.start() if m else None


def speaks_of_a_link(clause, names):
    """"R1 et R3 ne sont pas reliés", "the NAS is not on SW1"; never "R1 et R3 ne sont pas en panne"."""
    f = fold(clause)
    return bool(re.search(JOINED, f) or re.search(r"\bexiste\w*|\bexists?\b", f) or any(re.search(rf"\b(?:sur|on|onto|into|a|au|to|chez|behind|via|avec|with)\s+(?:le |la |l'|the )?(?:\w+ )?{re.escape(fold(n))}(?![\w-])", f) for n in names))


def links_others(quote, ends, devices):
    """Whether these words link two other devices, by their names: "R1 is linked to R2" proves nothing about FW1."""
    at = sorted((w, k) for k, d in devices.items() if d["name"] and (w := where(d, quote)) is not None)
    said_pairs = [{x[1], y[1]} for x, y in zip(at, at[1:]) if re.search(JOINED, fold(quote[x[0]:y[0]]))]
    return bool(said_pairs) and set(ends) not in said_pairs and not set(ends) <= {k for _, k in at}


def absent(d, question):
    """Whether the message only speaks of this device to say that there is none: "there is no firewall FW1", "sans NAS"."""
    f, words = fold(question), "|".join(x for x in (re.escape(fold(d["name"])) if d["name"] else "", d["noun"]) if x)
    if not words:
        return False
    all_of = [m.start() for m in re.finditer(rf"(?<![\w-])(?:{words})(?![\w-])", f)]
    none = [m for m in re.finditer(rf"\b(?:no |pas (?:de |d')|aucune? |sans |without (?:any |a )?|not (?:any|a) |plus (?:de |d'))\s*(?:\w+ )?(?:{words})(?![\w-])(?:\s+(?:{words})(?![\w-]))?", f)]
    return bool(none) and all(any(m.start() <= i < m.end() for m in none) for i in all_of)


def denied(question, devices):
    """Pairs of devices that the message says are not linked: "A and B are not linked", "it is on A, not on B"."""
    out, before = set(), ""
    for clause in re.split(r"[.;,\n]", question):
        but = re.split(r"\b(?:sauf|excepte|hormis|a part|except(?: for| between)?|but not|apart from|other than)\b", fold(clause), maxsplit=1)
        if len(but) == 2 and re.search(JOINED, but[0]):  # "every pair has a link except Buis and Dahlia"
            pair = [k for k, d in devices.items() if d["name"] and re.search(rf"(?<![\w-]){re.escape(fold(d['name']))}(?![\w-])", but[1])]
            if len(pair) == 2:
                out.add(frozenset(pair))
        named = [k for k, d in devices.items() if d["name"] and where(d, clause) is not None]
        for part in clauses_of(clause):  # "the nas is not on SW1, it is on SW2" denies nothing between the two switches
            pair = [k for k in named if where(devices[k], part) is not None]
            if len(pair) == 2 and re.search(NEGATED, fold(part)) and speaks_of_a_link(part, [devices[k]["name"] for k in pair]):
                out.add(frozenset(pair))
        if len(named) != 2 and re.match(r"\s*(?:et |and |but |mais )?(?:pas|not|non|never|jamais)\b", fold(clause)):
            at = {k: where(d, before) for k, d in devices.items() if where(d, before) is not None}
            to = re.match(r"\W*(?:(?:et|and|but|mais) )?\w+ (?:sur|a|au|aux|dans|avec|on|to|into|in|with|from)\b", fold(clause))
            not_on = [k for k, d in devices.items() if where(d, clause) is not None and (to or d["name"])]  # "the tunnel joins A to B, not the routers"
            first = [k for k, v in at.items() if v == min(at.values()) and len(before[:v].split()) <= 4]  # the clause's own subject
            if len({devices[k]["noun"] or k for k in not_on}) == 1:
                out |= {frozenset((k, n)) for k in first for n in not_on if k != n}
        before = clause
    return out


NO_NAME = {"poe", "ip", "vpn", "dmz", "lan", "wan", "vlan", "wifi", "wi-fi", "dns", "dhcp", "nas", "pc", "vm", "san", "web", "http", "internet", "sip", "voip", "ap", "l2", "l3", "ipsec", "gre", "usb", "iot"}


def name_in(quote, noun, question):
    """The name the message puts right after a device's word: "switch WebLeaf", "serveur DNS Castor"."""
    m = noun and re.search(rf"\b(?:{noun})\b", fold(quote))
    if not m or len(fold(quote)) != len(quote):
        return ""
    after = re.match(r"(?:\s+(?:[a-zà-ÿ-]+|DNS|DHCP|VPN|PoE))?\s+[\"'«“(]?\s?([A-ZÀ-Ý][\w-]*|\w*\d[\w-]*)", quote[m.end():])
    name = after.group(1) if after else ""
    return name if name and not name.isdigit() and fold(name) not in NO_NAME and not re.match(r"\s+(?:de|du|des|d|of|at|in|to|a|à|au|aux|et|and|sur|on|from|vers|for)\b", quote[m.end():]) and name in question else ""


def made_up(quote, question):
    """Whether the word that links, in a quote, is nowhere in the message: "vBleu and vVert are linked by the VM"."""
    have = _flat(question).split()
    return any(not any(_near(w, h) or w[:4] == h[:4] for h in have) for w in _flat(quote).split() if re.fullmatch(r"(?:reli|connect|branch|raccord|interconnect|link|attach|join|wire|cabl|plug)\w*|lie?e?s?", w))


def beside(quote, ends, question):
    """Whether the sentence these words come from names one of the link's ends: "côté bureaux au commutateur Interne"."""
    return any(_share(quote, t) >= 0.75 and any(where(e, t) is not None for e in ends) for t in re.split(r"[.;!?\n]+(?!\d)", question) if t.strip())


def together(a, b, question):
    """One sentence of the message speaks of both devices, by their names or their words, without denying anything."""
    return any(where(a, t) is not None and where(b, t) is not None and not re.search(DENIES, _flat(t)) for t in re.split(r"[.;\n]", question))


def label(quote, noun):
    """What to write under a device: the words the message calls it by, in the singular: "ticket tent switch",
    "PC de capture"."""
    m = noun and re.search(rf"\b(?:{noun})\b", fold(quote))
    if not m or len(fold(quote)) != len(quote):
        return ""
    before = []
    for w in reversed(re.split(r"[,.;:(]", quote[:m.start()])[-1].split()):
        if len(before) == 2 or fold(w) in COMMON | PLAIN or not re.fullmatch(r"[\w-]+", w) or w[0].isdigit() or words_to_digits(w) != w:
            break
        before.insert(0, w)
    after = re.match(r"\s+(?:de la |de l['’]|de |du |des |d['’])[\w-]+(?: \d+)?", quote[m.end():])
    head = re.sub(r"\w[\w-]*", lambda w: w.group() if len(w.group()) < 4 else re.sub(r"(?<=ch)es$|(?<!s)s$|(?<=eu)x$", "", w.group()), quote[m.start():m.end()])
    return " ".join(before + [head + (after.group() if after else "")])[:40]


PLAIN = set("""own propre same seul seule single unique other autre our my mon ma mes notre nos your their leur leurs its his her three two four five deux trois quatre cinq six
first second third premier deuxieme all both les has had have no only just""".split())


def _ids(devices):
    """{entry: [device ids]}: the names given, else the kind and a number, never twice the same."""
    taken, out = {v["name"] for v in devices.values() if v["name"]}, {}
    for k, v in devices.items():
        ids, i = [v["name"]] if v["name"] else [], 0
        while len(ids) < v["count"]:
            i += 1
            p = graph.PREFIX.get(v["type"], "N")
            name = p if i == 1 and v["count"] == 1 and p in ("Internet", "Box", "Cloud", "Modem") else f"{p}{i}"
            if name not in taken:
                taken.add(name)
                ids.append(name)
        out[k] = ids
    return out


def _pairs(x, ids):
    a, b = ids[x["a"]], ids[x["b"]]
    return list(zip(a, b)) if len(a) == len(b) and re.search(EACH, x["quote"]) else [(m, n) for m in a for n in b]


def build(d, question):
    """(Topology, Turn, [what was refused], [pairs said absent]) of the model's reading; ValueError when it makes no network."""
    devices, links, refused = check(d, question)
    if len(devices) < 2 or sum(v["count"] for v in devices.values()) > MAX_NODES:
        raise ValueError("no network")
    ids, top, turn = _ids(devices), Topology(), graph.Turn()
    turn.new = True
    turn.asks.add("draw")
    p = d["protocol"].upper()
    if p in PROTOCOLS and re.search(rf"\b{re.escape(p)}\b", question, re.I):
        top.protocol = p
    same = {}
    for k, v in devices.items():
        same[v["label"]] = same.get(v["label"], 0) + v["count"]
    seen = {}
    for k, v in devices.items():
        for n in ids[k]:
            seen[v["label"]] = i = seen.get(v["label"], 0) + 1
            top.add_node(n, v["type"], n if v["name"] else f"{v['label']}{f' {i}' if same[v['label']] > 1 else ''}"[:60])
    absent = {frozenset((m, n)) for x in denied(question, devices) for a, b in [tuple(x)] for m in ids[a] for n in ids[b]}
    for x in links:
        for a, b in _pairs(x, ids):
            if a != b and frozenset((a, b)) not in absent and top.link(a, b) is None:
                top.add_link(a, b, cost=x["cost"], kind=x["kind"])
    turn.unknown, turn.left = [], alone(top)[:8]
    if d["path"] and all(e in ids for e in d["path"]):
        top.source, top.target = (ids[e][0] for e in d["path"])
        if top.source != top.target:
            turn.asks.add("path")
    return top, turn, refused, absent


def alone(top):
    return [top.nodes[n].label for n in top.nodes if not any(n in x.ends for x in top.links)]


WHERE = r"sieges?.*|headquarters|hq|sites?|villes?|cities|noeuds?|nodes?|equipements?|devices?|agences?|offices?|succursales?|branches|spokes|clients?|hosts?|postes?"
PLACES = {"lan", "vpn", "as", "pop", "datacenter", "dns", "dhcp"}  # a place, a service or a way to link: often no device of its own
TIED = r"\b(?:reli|connect|branch|raccord|cabl|link|plug|join|attach|interconnect|wire)\w*"


# a wish, a plan, or what the message itself leaves out: not part of what is described
APART = (r"\b(?:j'aimerais|je voudrais|on aimerait|on voudrait|on envisage\w*|on prevoit|il est prevu|prevoyons|l'an prochain|l'annee prochaine|plus tard|un jour|a terme|hors (?:du|de ce) (?:schema|plan|dessin|perimetre)|"
         r"i'd (?:love|like)|we'd (?:love|like)|would (?:love|like) to|we (?:plan|hope|intend) to|is planned|next (?:year|season|month|quarter)|some day|someday|later on|"
         r"leave [^.;]{0,40} out|not (?:to be )?(?:shown|drawn)|ignore\w*|out of (?:the|this) (?:diagram|drawing|picture|map|scope))\b")


def described_part(question):
    """The message without its sentences about wishes and plans; whole when nothing else is left of it."""
    parts = re.split(r"(?<=[.!?;])\s+", question)
    kept = [x for x in parts if not re.search(APART, fold(x))]
    return " ".join(kept) if len(" ".join(kept).split()) >= 8 else question


def forgotten(top, d, question):
    """What the message speaks of and no line does: kinds of devices, and words that link."""
    question = described_part(question)
    f, types, labels = fold(question), {n.type for n in top.nodes.values()}, " ".join(_flat(n.label) for n in top.nodes.values())
    from vint.solve.wiring import NEAR
    kin = lambda typ: typ in types or bool(set(NEAR.get(typ, ())) & types)  # "un serveur de fichiers NAS1": a nas is that server
    out = [m.group() for typ, pat in graph.DEVICES + MORE if typ not in PLACES and (not kin(typ) or typ == "computer") for m in re.finditer(rf"\b(?:{pat})\b", f)]
    boxes = types & {"box", "modem", "router"}
    out = [w for w in dict.fromkeys(out) if not re.fullmatch(WHERE, w) and not (boxes and re.fullmatch(r"(?:box|modem|routeur)(?: internet)?|internet (?:box|router|modem)", w))
           and not (w == "internet" and boxes and not re.search(r"(?<!box )(?<!modem )(?<!routeur )(?<!router )(?<!acces )(?<!connexion )(?<!fournisseur )\binternet\b(?! (?:box|router|modem|provider|access|connection))", f)) and not all(any(_near(x, y) for y in labels.split()) for x in _flat(w).split())
           and not any(re.search(rf"\b(?:{p})\b", w) and t in types for t, p in graph.DEVICES)]
    used = " ".join(x["quote"] for x in d["links"] + list(d["devices"].values()))
    clauses = [c for c in re.split(r"[,.;:!?]", question) if (ms := list(re.finditer(TIED, fold(c)))) and not re.search(DENIES, _flat(c)) and not re.search(REQUEST, fold(c)) and not (len(ms) == 1 and any(len(_words(x["quote"])) > 1 and _share(x["quote"], c) >= 0.9 for x in d["links"]))
               and all(_share(" ".join(c[m.start():].split()[1:5]) or c[m.start():], used) < 0.75 and _share(" ".join(c[m.start():].split()[:4]), used) < 0.75 for m in ms)]
    return out, [c.strip()[:80] for c in clauses]


def twice(links, devices):
    """A computer, a printer, a nas... with several links that the same words are given for: one of them may be a guess."""
    out, ends = [], {}
    for x in links:
        for a, b in ((x["a"], x["b"]), (x["b"], x["a"])):
            if devices[a]["type"] in ("computer", "phone", "nas", "ap", "vm"):
                ends.setdefault((a, x["quote"]), set()).add(b)
    for (a, _), others in ends.items():
        if len(others) > 1:
            out.append(f"{a} is linked to {' and to '.join(sorted(others))} with the same words: one for both, or one for each of them?")
    for x in links:  # "the box is linked to the Internet, and the firewall too": to the Internet, not to the box
        if re.search(LIKEWISE, x["quote"]) and not re.search(JOINED, x["quote"]) and not all(devices[e]["name"] and _flat(devices[e]["name"]) in x["quote"] or devices[e]["noun"] and re.search(rf"\b(?:{_flat_pattern(devices[e]['noun'])})\b", x["quote"]) for e in (x["a"], x["b"])):
            out.append(f"{x['a']} is linked to {x['b']} by \"{x['quote']}\": these words say the same thing as the words just before them; what are those linked to?")
    return out


def uneven(links, devices, question):
    """Devices the message says are alike, one of which has what the others lack: "three rooms, identical"."""
    if not re.search(PER + r"|\bidenti\w+|\beach\b|\bchaque\b|\bchacun\w*|\balike\b|\bpareil\w*", fold(question)):
        return []
    alike, out = {}, []
    for k, v in devices.items():
        if not v["name"] and v["quote"]:
            alike.setdefault((_flat(v["quote"]), v["type"]), []).append(k)
    for ks in alike.values():
        n = {k: sum(k in (x["a"], x["b"]) for x in links) for k in ks}
        most = max(ks, key=n.get)
        poor = [k for k in ks if n[k] * 2 < n[most]]
        if len(ks) > 1 and n[most] > 2 and len(poor) == len(ks) - 1:
            out.append(f"{', '.join(poor)}: fewer links than {most}; if the message says they are alike, write the devices and the links of each one")
    return out


def missed(top, question):
    """Named devices of the message that are not on the drawing: the reading is not complete."""
    have = {_flat(n.id) for n in top.nodes.values()} | {_flat(n.label) for n in top.nodes.values()}
    return [w for w in dict.fromkeys(re.findall(NAMED, question)) if _flat(w) not in have and not re.match(r"(?:RFC|IPV|WPA|VLAN)-?\d", w)]


def told(brain, question, seed=None, beat=None, until=None):
    """Whether the message tells a network, by the model: a fault or a question that names a few devices does not."""
    f = fold(question)
    if re.search(graph.DRAW, f) or re.search(ASKED, f):
        return True  # asked in so many words
    text, num = brain.run.generate([{"role": "system", "content": SORT}, {"role": "user", "content": question}], think=False, think_budget=0, max_tokens=4, temp=0.0, top_p=1.0, top_k=0, seed=seed,
                                   on_text=beat, max_seconds=until - time.time() if until else None)
    brain.numbers.append(num)
    return text.strip()[:1].upper() == "A"


def by_id(text, top):
    """The devices named by the drawing's ids: "le switch des quais" is SW2, "le routeur" is R1 when there is only one."""
    f = fold(text)
    if len(f) != len(text):
        return text
    spots = []
    for n in top.nodes.values():
        if n.label and _flat(n.label) != _flat(n.id):
            spots += [(m.start(), m.end(), n.id) for m in re.finditer(rf"(?<![\w-]){re.escape(fold(n.label))}(?![\w-])", f)]
    for typ, pat in MORE + graph.DEVICES:
        alone_of = [n.id for n in top.nodes.values() if INSTEAD.get(n.type, n.type) == INSTEAD.get(typ, typ)]
        if len(alone_of) == 1:
            # "le routeur R1": the word goes with the name that follows
            spots += [(m.start(), m.end(), alone_of[0]) for m in re.finditer(rf"\b(?:{pat})\b(?!\s+(?:{'|'.join(re.escape(fold(i)) for i in top.nodes)})\b)", f)]
    out, at = "", 0
    for a, b, i in sorted(spots, key=lambda x: (x[0], -x[1])):
        if a >= at:
            out, at = out + text[at:a] + i, b
    return out + text[at:]


def asked(top, question, lang):
    """The question that comes with a description ("que se passe-t-il si le routeur tombe ?"), solved by the exact
    engine on the network just read; None when there is none, or when it would change what was described."""
    from vint import solve
    from vint.solve import netops
    parts = [x for x in re.split(r"(?<=[.?!])\s+", question) if "?" in x or graph.hypothetical(x)]
    todo = netops.asked_in(question)  # the numbered items and the orders too: "simule la panne de R4"
    r = netops.answer(by_id(todo, top), [], lang, top=top) if todo else None
    if r is not None and set(r.topology.nodes) <= set(top.nodes):
        r.knowledge = " ".join(r.left)
        return r
    if not parts:  # "dessine-le, puis dis-moi si un équipement est un point unique de défaillance." asks without a "?"
        parts = [o.text for o in netops.plan(question) if o.what == "ask" and set(o.asks) - {"draw"}]
    if not parts:
        return None
    r = solve.network(by_id(" ".join(parts), top), [{"user": "", "assistant": [{"topology": top.to_dict()}]}], lang)
    same = r is not None and r.topology is not None and set(r.topology.nodes) <= set(top.nodes) and {frozenset(x.ends) for x in r.topology.links} <= {frozenset(x.ends) for x in top.links}
    return r if same else None


def read(brain, question, lang, seed=None, think=0, beat=None, until=None):
    """The Solution of a network described in sentences, or None when the model's reading does not stand. Raises
    vint.neural.client.EngineError when the model cannot run. `beat` is called while it writes (the page's Stop button
    raises there), `until` is when the answer's time is spent."""
    from vint.solve.base import Statement
    question = question.replace("’", "'").replace("‘", "'").replace("\u00a0", " ").replace("\u202f", " ")
    messages = [{"role": "system", "content": RULES.format(types=", ".join(TYPES), many=MANY)}, {"role": "user", "content": question}]
    d, top, refused, lost, doubt, stood = None, None, [], [], set(), None
    for attempt in range(3):
        budget = 0 if attempt else think
        if until and time.time() >= until:
            break
        text, num = brain.run.generate(messages, think=bool(budget), think_budget=budget, think_start=START if budget else "", max_tokens=TOKENS, temp=0.0, top_p=1.0, top_k=0, seed=seed,
                                       on_text=beat, max_seconds=until - time.time() if until else None)
        brain.numbers.append(num)
        text = text.split("</think>", 1)[-1].strip()
        d = parse(text, question, d, doubt)
        try:
            top, turn, refused, absent = build(d, question)
        except (TopologyError, ValueError):
            top = None
        if top is None or not top.links:
            why, free = ["there are no devices with links between them"], []
        else:
            kinds, clauses = forgotten(top, d, question)
            lost = list(dict.fromkeys(missed(top, question) + kinds))
            stood = (top, turn, refused, absent, lost)
            devices, links, _ = check(d, question)
            ids = _ids(devices)
            free = [k for k, v in ids.items() if not any(set(v) & set(x.ends) for x in top.links)]
            why = [f"the message speaks of one only, or gives another number: {w}" if " × " in w else f"the message does not say this: {w}" for w in refused] + [f"no DEVICE line for: {w}" for w in lost]
            why += [f"{', '.join(free)}: no LINK line; what does the message link it to, or what does it run in?"] if free else []
            why += [f"no line for what these words say: {w}" for w in clauses] + twice(links, devices) + uneven(links, devices, question)
            doubt = set(d.get("doubt") or ()) | {frozenset(x["ends"]) for x in d["links"] if any(x["ends"][0] + " is linked" in w or x["ends"][1] + " is linked" in w for w in why)}
            told_now = described_part(question)
            wished = [x for x in re.split(r"(?<=[.!?;])\s+", question) if x not in told_now]
            if planned := [k for k, v in devices.items() if where(v, question) is not None and where(v, told_now) is None
                           or wished and not v["name"] and any(_share(v["quote"], x) >= 0.75 for x in wished) and not said(v["quote"], told_now)
                           and not (v["noun"] and re.search(rf"\b(?:the|le|la|l'|les|this|that|ce|cet|cette) ?(?:\w+ )?(?:{v['noun']})\b", fold(told_now)))]:  # "a port of our router", then "into the router"
                doubt |= set(planned)
                why.append(f"{', '.join(planned)}: the message only wishes for it, plans it or leaves it out; REMOVE it with its links, unless the message asks to draw it")
            if not attempt and (m := re.search(CORRECTED, fold(question))):
                doubt |= {frozenset(x["ends"]) for x in d["links"] if _share(x["quote"], question[max(0, m.start() - 60):m.start()]) >= 0.75}
                why.append(f"the message corrects itself (\"{question[max(0, m.start() - 40):m.end() + 60].strip()}\"): only the last version counts")
        if not why or attempt and (why == before or not free and not any("is linked" in w or "fewer links" in w for w in why)):
            break  # a third pass only for a device the second one left with no link, or with one too many
        before = why
        messages += [{"role": "assistant", "content": text}, {"role": "user", "content": AGAIN.format(why="\n".join(f"- {w}" for w in why[:12]))}]
    if stood is None:
        return None
    top, turn, refused, absent, lost = stood  # the last reading that makes a network
    r = graph.answer(top, turn, lang)
    fr = "fr" if lang == "fr" else "en"
    then = asked(top, question, lang)
    if then is not None:
        then.statements = r.statements[:1] + then.statements
        r = then
    for a, b in sorted({tuple(sorted(x)) for x in absent if len(x) == 2})[:4]:
        r.statements.insert(1, Statement(ABSENT[fr].format(a=a, b=b), "USER_INPUT"))
    if refused:
        r.statements.append(Statement(REFUSED[fr].format(what=", ".join(dict.fromkeys(refused))), "UNKNOWN"))
    if lost:
        r.statements.append(Statement((f"Je n'ai pas su placer : **{', '.join(lost)}**." if fr == "fr" else f"I could not place: **{', '.join(lost)}**."), "UNKNOWN"))
    r.statements.append(Statement(READ_BY[fr].format(title=brain.engine_info.title), "INFERRED"))
    r.reader = "network"
    r.read_by = brain.id
    return r
