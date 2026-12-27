"""Troubleshooting over several messages, the way a network technician leads it.

At each message: read what is new (settings, pasted outputs, answers to the last questions, what the user
changed, whether it works now), merge it into the conversation's memory (vint/diag/session.py), weigh
every cause again, say what changed and what contradicts what was said before, then ask the most useful
next checks, two at most. The state is always said: not enough information, diagnosis in progress,
probable cause, confirmed cause, fix proposed, checking the fix, problem solved. A problem is solved only
when the user says it works again: never because a fix was proposed or applied, nor because one test passes.

    turn(question, history, lang)   the answer of a troubleshooting turn, or None (the usual pipeline then)
    adopt(question, r, history)     a first answer of the settings check (vint/diag), with its state and memory
    from_history(history)           the memory: the last one stored with an answer, or read again

Nothing here calls the model or goes online; every statement says where it comes from.
"""
import ipaddress
import re
from dataclasses import replace

from vint.chat_format import detect_lang
from vint.diag import read, reason, render, rules, systems, topics
from vint.diag.read import WORKING
from vint.diag.session import Session
from vint.family import fold
from vint.solve import netcalc as N
from vint.solve.base import Q, S, Statement

RANK = {"certain": 0, "probable": 1, "possible": 2, "excluded": 3}
LEVEL_WORDS = {"certain": ("très probable", "very likely"), "probable": ("probable", "likely"), "possible": ("possible", "possible"), "excluded": ("écartée par les observations", "ruled out by the observations")}
WORKS = (r"\b(?:ca|cela|tout|internet|le reseau|la connexion|le vpn|le site|le serveur|les sites|la page|it|everything|the internet|the vpn|the site|the server|the sites|the network)\s+"
         r"(?:re)?(?:marche|fonctionne|marchent|fonctionnent|passe|charge|chargent|tient|works|is working|is back|loads|load|holds)\b"
         r"|\bca remarche\b|\bc'est (?:bon|regle|repare|resolu|revenu|reparti|rapide)\b(?!\s*\?)|\b(?:probleme )?resolu\b(?!\s*\?)|\bproblem (?:is )?solved\b"
         r"|\b(?:it'?s|everything'?s|everything is|that) (?:working|fixed|back|solved)\b|\bthat fixed it\b|\bworks now\b|\bje (?:re)?navigue\b|\bplus (?:de|aucune) coupures?\b"
         r"|\bno more (?:drops|disconnects|cuts)\b|\bit'?s fast\b|\bnickel\b|\bimpeccable\b|\bparfait\b(?!\s*\?)")
NOT_WORKS = (r"\btoujours pas\b|\btoujours (?:le meme|la meme|pareil|lent|coupe|rien|aussi|bloque)|\bpareil\b|\bpas mieux\b|\brien n'a change\b|\bn'a rien (?:change|donne|fait)\b"
             r"|\bne (?:marche|fonctionne|passe|charge|tient)(?:nt)? (?:toujours |encore )?(?:pas|plus)\b|\bencore (?:coupe|lent|en panne)\b|\bca recommence\b|\bc'est revenu\b"
             r"|\bstill (?:not|no|doesn'?t|does not|the same|broken|down|slow|dropping|failing)\b|\bno change\b|\bsame (?:thing|problem|result)\b|\bdidn'?t (?:help|work|fix|change)\b"
             r"|\bdoes ?n'?t work\b|\bnot working\b|\bhappened again\b")
APPLIED = (r"\bc'est fait\b|\bje l'ai (?:re)?(?:branche|allume|demarre|lance|mis|fait|change|corrige|ouvert|ferme|active|desactive|installe|configure|modifie|ajoute|retire|supprime|deplace)e?s?\b|\bj'ai (?:bien )?(?:re)?(?:fait|change|modifie|mis|remplace|corrige|applique|retire|supprime|enleve|ajoute|demarre|lance|branche|nouvele|baisse|monte|desactive|active|vide|installe|deplace|configure|ouvert|ferme|aligne|appele|redemarre)\b"
           r"|\bje l'ai (?:fait|change|mis|corrige|redemarre)\b|\bdone\b|\bi (?:did|changed|set|fixed|applied|removed|added|restarted|rebooted|replaced|renewed|lowered|raised|disabled|enabled|cleared|moved|plugged)\b|\bapplied\b")
# These actions also occur while gathering information. Count them as a fix only
# when answering a proposal, and still require an affirmative report of the action.
APPLY_REPLY = (r"\bje suis passee? (?:en|a|au|sur)\b"
               r"|\bi(?: have|'ve)? (?:opened|closed|aligned|restored|configured|switched (?:to|over)|put\b[^.!?\n]{1,60}\bback)\b"
               r"|\bi ran (?:sudo )?(?:dhclient|ipconfig (?:/renew|set))\b")
UNCERTAIN_FIX = (r"\b(?:pas sur|pas certain|peut-etre|je crois|je pense|j'ai essaye|j'ai tente|pas fait|pas applique)\b"
                 r"|\b(?:not sure|not certain|maybe|i think|i tried|i did not|i didn't|haven't|not applied|not done)\b")
CHANGED = r"\bj'ai (?:change|modifie|mis|remis|remplace|corrige)\b|\bje (?:mets|change|remplace)\b|\bmaintenant (?:la|le|l'|les|j'ai)\b|\bdesormais\b|\bi (?:changed|set|replaced|fixed)\b|\bnow (?:the|my|i)\b"
CORRECTED = r"\ben fait\b|\bplutot\b|\bje me suis trompe\b|\bje me trompe\b|\bcorrection\b|\bpardon\b|\berreur de ma part\b|\bactually\b|\bi meant\b|\bsorry\b|\bmy mistake\b"
HYPOTHETICAL = r"^\s*(?:et si|what if|and if|et avec|and with)\b"
OUTPUT = r"\binet \d|\bipv4 address\b|\badresse ipv4\b|\bnetmask\b|\bdefault via\b|\bpasserelle par defaut\s*[.:]|\bdefault gateway\s*[.:]|\bdestination\s+gateway\b"
OBSERVED = ("error", "browser", "cable_test", "listen")  # what a fix may change: asked again after it
STALE = 12  # history entries (six exchanges) with no troubleshooting answer: the troubleshooting is over
LOGIC = r"\bsi\b[^.?!]{0,80}\balors\b|\bif\b[^.?!]{0,80}\bthen\b|\bpeut-on (?:en )?conclure\b|\bcan (?:we|one) conclude\b|\bdoes it follow\b"  # a logic exercise, not a fault
UNSURE = r"^\s*(?:je (?:ne )?sais pas|aucune idee|j'en sais rien|pas sur|i don'?t know|no idea|not sure|comment (?:je fais|faire|on fait)|how do i)\b"


# ------------------------------------------------------------------ entry points
def carry_on(question, history, lang):
    """A message in a troubleshooting under way: the answer, or None (another subject, or no troubleshooting)."""
    sess = from_history(history, lang)
    return go_on(sess, Q(question, lang)) if sess is not None else None


def start(question, lang, history=()):
    """A problem told with no settings to check ("je n'ai plus Internet", "mon VPN se coupe"), when no
    exact reader took the message: the first questions, or None."""
    q = Q(question, lang)
    topic = topics.detect(q.fold)
    if topic is None or re.search(LOGIC, q.fold):
        return None
    return step(Session(lang=q.lang, topic=topic), q, read.settings(q), start=True)


def turn(question, history, lang):
    """carry_on, else start (for the measures and the tests: the solver calls them around its readers)."""
    r = carry_on(question, history, lang)
    if r is None:
        from vint.diag import configuration
        q = Q(question, lang)
        c = configuration(q)
        r = adopt(question, c, history, lang) if c is not None else start(question, lang)
    return r


def adopt(question, r, history=(), lang=None):
    """A first answer of the settings check, as it is, with the state of the troubleshooting and its memory."""
    q = Q(question, lang or r.lang)
    old = from_history(history, lang) if history else None
    sess = Session(lang=q.lang, topic=topics.detect(q.fold) or "settings")
    if old is not None:
        sess.resolved = old.resolved  # what was solved earlier in the conversation stays known
    parsed = read.settings(q)
    n = merge(sess, parsed[0], q)
    if parsed[0].symptom and (r.data or {}).get("hypotheses") and _can_seed(sess, "internet_ko"):
        sess.symptoms["internet_ko"] = {"turn": sess.turn, "words": ""}  # the check found the message reports a fault
    causes, _ = think(sess, q, parsed[1])
    status = state(sess, n, causes)
    asks = choose(sess, causes, status)
    if status == "fix":
        sess.fixes += [{"turn": sess.turn, "code": x.code, "title": x.title} for x in causes if x.level == "certain" and x.fix and x.role != "consequence"]
    record(sess, causes, status, asks)
    sess.pending = ["apply"] if status == "fix" else asks
    r.statements.insert(0, Statement(*_state(sess)))
    r.diagnosis = sess.to_dict()
    r.data.update({"state": status, "asks": [{"key": k, "kind": kind(k)} for k in sess.pending], "turn": sess.turn,
                   "fixes": [x["code"] for x in sess.fixes], "topic": sess.topic})
    return r


def from_history(history, lang=None):
    """The memory stored with the last troubleshooting answer, or read again from the user's messages."""
    history = list(history or [])
    recent = history[-STALE:]
    for t in reversed(recent):
        a = t.get("assistant")
        for seg in reversed(a) if isinstance(a, list) else []:
            if isinstance(seg, dict) and isinstance(seg.get("diagnosis"), dict):
                return Session.from_dict(seg["diagnosis"])
    if any(isinstance(t.get("assistant"), list) and any(isinstance(x, dict) and "diagnosis" in x for x in t["assistant"]) for t in history):
        return None  # a troubleshooting stored earlier, then the conversation went elsewhere
    users = [str(t["user"]) for t in recent if "user" in t]

    def problem(u):
        q = Q(u, detect_lang(u, lang or "fr"))
        return topics.detect(q.fold) or set(read.settings(q)[0].symptoms) - set(WORKING)
    if not any(problem(u) for u in users):
        return None  # nothing in these messages is a problem to troubleshoot
    from vint.diag import configuration
    sess = None
    for u in users:  # read again, as they came: the same memory as if it had been stored
        lu = detect_lang(u, lang or "fr")
        r = go_on(sess, Q(u, lu)) if sess is not None else None
        if r is None:
            c = configuration(Q(u, lu))
            r = adopt(u, c, [], lu) if c is not None else start(u, lu)
        if r is not None and r.diagnosis:
            sess = Session.from_dict(r.diagnosis)
    return sess


def _language(sess, q):
    """The conversation's language: a message of pasted outputs keeps it; enough words of the other one change it."""
    if q.lang == sess.lang:
        return q
    words = [w for line in q.raw.split("\n") if not re.search(r"\d+\.\d+\.\d+|[$#>:]\s|\b(?:ping|bytes|octets|icmp|nc|ssh|curl)\b", line, re.I)
             for w in re.findall(r"[a-zà-ÿ']+", line.lower())]
    return q if len(words) >= 5 and detect_lang(" ".join(words), sess.lang) == q.lang else Q(q.raw, sess.lang)


def _follow_up(sess, q):
    """Keep the original reply windows separate from evidence of a fix."""
    words = len(q.fold.split())
    if "apply" in sess.pending and words <= 40:
        return True
    if set(sess.pending) - {"apply", "verify"} and words <= 25:
        return True
    # A question, quote or tentative report can still refer to the current
    # check. Use the unmasked words for routing only, never as observations.
    cues = (APPLIED, WORKS, NOT_WORKS, *topics.SUBJECTS.values())
    return any(q.has(rx) for rx in cues) or bool(topics.facts(q.fold)) or read.mentions_check(q)


def go_on(sess, q):
    """A message in a troubleshooting already started; None when it is about something else."""
    q = _language(sess, q)
    if re.search(HYPOTHETICAL, q.fold) or re.search(topics.KNOWLEDGE, q.fold) and not re.search(topics.OWN, q.fold):
        return None  # "et si...", "c'est quoi le NAT ?": the usual pipeline, the memory stays
    parsed = read.settings(q)
    s = parsed[0]
    if re.match(r"^(?:si je|if i)\b", q.fold) and (not s.symptoms or re.search(LOGIC, q.fold)):
        return None  # keep the conversation only when a symptom survives the condition
    new_topic = topics.detect(q.fold)
    if (re.match(r"^(?:pourquoi (?:le|la|les)|why (?:does|do|is|are) the)\b", q.fold)
            and not (new_topic or s.symptoms or s.observations or re.search(topics.OWN, q.fold))):
        return None  # an unrelated question such as "why is port 22 dangerous?"
    probe = Session.from_dict(sess.to_dict())
    n = merge(probe, s, q)
    whole = s.hosts and (s.gateways or s.masks or any(p is not None for _, p in s.hosts))
    if whole and not (n.applied or any(q.has(rx) for rx in (CHANGED, CORRECTED, APPLIED, OUTPUT))
                      or set(sess.pending) & {"settings", "addresses"}):
        return None  # a whole new set of settings, not a change: a new question (adopted afterwards)
    if n.empty and not new_topic:
        if sess.pending and re.search(UNSURE, q.fold):
            return step(sess, q, parsed, unsure=True)
        if sess.status != "resolved" and _follow_up(sess, q):
            return step(sess, q, parsed, unclear=True)  # an answer not understood: ask again, in other words
        return None
    if sess.status == "resolved" and not (n.still or new_topic or set(s.symptoms) - set(WORKING) or n.results or n.facts):
        return None
    if new_topic and new_topic != sess.topic and (sess.status == "resolved" or sess.topic in (None, "settings") or not (n.results or n.facts)):
        if sess.status == "resolved" or sess.topic not in (None, "settings"):
            fresh(sess)
        sess.topic = new_topic
    elif sess.status == "resolved":
        fresh(sess)  # it came back, or another fault on the same subject
    return step(sess, q, parsed, start=bool(new_topic and sess.turn == 0))


def fresh(sess):
    """A new problem in the same conversation: what was solved stays, the reasoning starts again."""
    sess.asked, sess.pending, sess.fixes, sess.applied, sess.tried = {}, [], [], [], {}
    sess.hypotheses, sess.confirmed, sess.excluded, sess.reopened = {}, [], {}, []
    sess.facts = {k: v for k, v in sess.facts.items() if k in ("server", "port", "vpn", "link")}
    sess.status, sess.cause = "insufficient", None
    for v in sess.symptoms.values():
        v["fixed"] = True


# ------------------------------------------------------------------ what a message brings
class Notes:
    def __init__(self):
        self.learned, self.changes, self.contradictions = [], [], []
        self.works = self.still = self.applied = self.passed = False
        self.facts, self.results = {}, []

    @property
    def empty(self):
        return not (self.learned or self.changes or self.contradictions or self.works or self.still or self.applied or self.facts or self.results)


def _settings_of(s):
    out = {}
    defaults = {r.via for r in s.routes if r.dest == "default" and r.via}
    if not s.gateways and len(defaults) == 1 and len(s.hosts) == 1:
        out["gateway"] = defaults.pop()  # `ip route`, `netstat -rn`: the default route is the gateway
    if len(s.hosts) == 1:
        out["host"] = s.hosts[0][0]
        if s.hosts[0][1] is not None:
            out["prefix"] = s.hosts[0][1]
    if len(s.gateways) == 1:
        out["gateway"] = s.gateways[0][0]
    if len(s.masks) == 1:
        out["mask"] = s.masks[0]
    if s.dns:
        out["dns"] = list(dict.fromkeys(s.dns))
    return out


NAMES = {"host": ("adresse", "address"), "prefix": ("préfixe", "prefix"), "mask": ("masque", "mask"), "gateway": ("passerelle", "gateway"), "dns": ("DNS", "DNS")}


def _show(k, v):
    if k == "prefix" and v is not None:
        return f"/{v} ({ipaddress.ip_network(f'0.0.0.0/{v}').netmask})"
    return ", ".join(v) if isinstance(v, list) else str(v)


def merge(sess, s, q):
    """Put what the message tells into the memory; say what is new, what changed, what contradicts."""
    n, f = Notes(), read.assertions(q.fold)
    sess.turn += 1
    sess.lang = q.lang
    pasted = bool(re.search(OUTPUT, f)) or bool(s.observations) or s.routes_table
    said_change = bool(re.search(CHANGED, f))
    corrected = bool(re.search(CORRECTED, f))
    uncertain = bool(re.search(UNCERTAIN_FIX, f))
    application_rx = APPLIED + "|" + APPLY_REPLY if "apply" in sess.pending else APPLIED
    application = None if uncertain else re.search(application_rx, f)
    applied_words = application is not None
    # the system
    if s.system and s.system != sess.system:
        if sess.system and pasted:
            n.contradictions.append(q.t(f"tu m'avais parlé de {systems.NAMES[sess.system]}, ce que tu colles vient de {systems.NAMES[s.system]} : je retiens {systems.NAMES[s.system]}",
                                        f"you mentioned {systems.NAMES[sess.system]}, what you paste comes from {systems.NAMES[s.system]}: I keep {systems.NAMES[s.system]}"))
            sess.system = s.system
        elif not sess.system:
            n.learned.append(q.t(f"système : {systems.NAMES[s.system]}", f"system: {systems.NAMES[s.system]}"))
            sess.system = s.system
    # the settings
    new = _settings_of(s)
    if len(s.gateways) > 1 and not sess.settings.get("gateway"):
        sess.facts["gateways"] = [g for g, _ in s.gateways]
        n.learned.append(q.t("deux passerelles possibles : ", "two possible gateways: ") + q.t(" ou ", " or ").join(sess.facts["gateways"]))
    if "mask" in new and "prefix" not in new and N.is_mask(new["mask"]) is not None and (sess.settings.get("prefix") is not None or not new.get("host")):
        new["prefix"] = N.is_mask(new.pop("mask"))  # "en fait le masque c'est 255.255.0.0": the prefix said another way
        sess.settings.pop("mask", None)
    if sess.topic == "server" and set(new) == {"host"} and not sess.settings:
        sess.facts.setdefault("server", new.pop("host"))  # "ssh 192.168.1.40": the server, not this machine
    if new.get("host") and sess.settings.get("host") and new["host"] != sess.settings["host"] and "prefix" not in new and "mask" not in new:
        p = sess.settings.get("prefix")
        same = p is not None and ipaddress.ip_address(new["host"]) in ipaddress.ip_network(f"{sess.settings['host']}/{p}", strict=False)
        for k in ("prefix", "mask"):
            if k in sess.settings and same:
                new.setdefault(k, sess.settings[k])  # another address in the same network: the mask stays
            elif not same:
                sess.settings.pop(k, None)  # another network (a DHCP lease after an automatic address): the mask is to be read again
    changed = [(k, sess.settings[k], new[k]) for k in ("host", "prefix", "mask", "gateway", "dns") if k in new and k in sess.settings and sess.settings[k] != new[k]]
    for k, old, val in changed:
        applied = said_change or applied_words or bool(sess.fixes)
        sess.changes.append({"turn": sess.turn, "what": k, "before": old, "after": val, "said": applied})
        if corrected and not pasted:
            n.contradictions.append(q.t(f"tu corriges : {NAMES[k][0]} {_show(k, val)} et non {_show(k, old)}", f"you correct it: {NAMES[k][1]} {_show(k, val)}, not {_show(k, old)}"))
        elif applied:
            n.changes.append(q.t(f"{NAMES[k][0]} : {_show(k, old)} → {_show(k, val)}", f"{NAMES[k][1]}: {_show(k, old)} → {_show(k, val)}"))
        else:
            n.contradictions.append(q.t(f"tu m'avais indiqué {NAMES[k][0]} {_show(k, old)}, je lis maintenant {_show(k, val)}" + (" dans ce que tu colles : je retiens cette valeur, la configuration réelle" if pasted else " : je retiens la plus récente"),
                                        f"you gave me {NAMES[k][1]} {_show(k, old)}, I now read {_show(k, val)}" + (" in what you paste: I keep that value, the real configuration" if pasted else ": I keep the latest")))
            sess.contradictions.append({"turn": sess.turn, "fact": k, "before": old, "after": val})
    what = {k for k, _, _ in changed}
    if "prefix" in what and "mask" in sess.settings and "mask" not in new:
        sess.settings.pop("mask")
    if "mask" in what and "prefix" in sess.settings and "prefix" not in new:
        sess.settings.pop("prefix")
    added = {k: v for k, v in new.items() if k not in sess.settings}
    if added and not sess.settings.get("host") and new.get("host"):
        bits = [new["host"] + (f"/{new['prefix']}" if "prefix" in new else "")] + ([q.t(f"masque {new['mask']}", f"mask {new['mask']}")] if "mask" in new else []) \
            + ([q.t(f"passerelle {new['gateway']}", f"gateway {new['gateway']}")] if "gateway" in new else []) + ([f"DNS {', '.join(new['dns'])}"] if "dns" in new else [])
        n.learned.append(q.t("réglages lus" + (" dans ce que tu colles" if pasted else "") + " : ", "settings read" + (" in what you paste" if pasted else "") + ": ") + ", ".join(bits))
    elif added:
        n.learned.append(", ".join(f"{q.t(*NAMES[k])} {_show(k, v)}" for k, v in added.items()))
    if added and applied_words and (sess.settings or sess.results):
        n.changes += [q.t(f"{NAMES[k][0]} {_show(k, v)}", f"{NAMES[k][1]} {_show(k, v)}") for k, v in added.items()]
        n.learned = [x for x in n.learned if not x.startswith(("réglages", "settings", "DNS", "passerelle", "gateway"))]
        sess.changes += [{"turn": sess.turn, "what": k, "before": None, "after": v, "said": True} for k, v in added.items()]
        changed = changed or [(k, None, v) for k, v in added.items()]
    if changed and {k for k, _, _ in changed} <= {"dns"}:
        for r in sess.results:
            if r["test"] == "dns":
                r["version"] = -1  # another DNS server: only the name lookups made before are out of date
    elif changed:
        sess.version += 1  # another address, mask or gateway: every test made before is out of date
    sess.settings.update(new)
    # the routes
    if s.routes_table:
        sess.routes = [vars(r) for r in s.routes]
        sess.routes_known = s.routes_known
        if s.no_gateway_route:
            sess.facts["no_gateway_route"] = True
        else:
            sess.facts.pop("no_gateway_route", None)
        sess.routes_table = s.routes_table
        each = []
        for r in s.routes:
            if r.dest != "default":
                continue
            desc = q.t("route par défaut via ", "default route via ") + (r.via or r.dev)
            if r.via and r.dev and not re.fullmatch(r"[\d.]+", r.dev):
                desc += f" ({r.dev})"
            if r.metric is not None:
                desc += q.t(f", métrique {r.metric}", f", metric {r.metric}")
            each.append(desc)
        missing = q.t("aucune route par défaut", "no default route") if s.routes_known else q.t("extrait partiel", "partial output")
        n.learned.append(q.t("table de routage : ", "routing table: ") + (", ".join(each) or missing))
    # the results: kept with the configuration they were made on
    for o in s.observations:
        rec = {"turn": sess.turn, "version": sess.version, "test": o.test, "target": o.target, "ok": o.ok, "unreachable": o.unreachable,
               "no_arp": o.no_arp, "by": o.by, "hops": o.hops, "port": o.port, "detail": o.detail, "public": _public(o.target)}
        before = [r for r in sess.current_results() if r["test"] == o.test and r["target"] == o.target and r["ok"] != o.ok]
        if before and not (changed or applied_words):
            n.contradictions.append(q.t(f"ce test vers {o.target} donnait l'inverse tout à l'heure, sans changement de ta part : la panne va et vient, ou autre chose a changé",
                                        f"this test to {o.target} gave the opposite earlier, with no change on your side: the fault comes and goes, or something else changed"))
        sess.results.append(rec)
        n.results.append(rec)
        n.learned.append(_said(q, o, sess.settings.get("host")))
    # the symptoms
    for code, words in s.symptoms.items():
        if code not in sess.symptoms or sess.symptoms[code].get("fixed") or not sess.symptoms[code]["words"]:
            sess.symptoms[code] = {"turn": sess.turn, "words": words}
            if code not in WORKING:
                n.learned.append(q.t("symptôme : ", "symptom: ") + _symptom(q, code))
    # the facts, and the short replies to the last questions
    got = topics.facts(f)
    yesno = [k for k in sess.pending if kind(k) == "yesno"]
    for line in f.split("\n"):  # "Oui, avec un autre navigateur ça marche." under a pasted output: the yes/no answer
        if yesno and len(line.split()) <= 12 and re.search(topics.YES + "|" + topics.NO, line):
            got = {**topics.reply(line, yesno[0]), **got}
            break
    if "error" in got and not (sess.topic == "server" or sess.topic == "web" and got["error"] in ("name", "tls", "http5")):
        got.pop("error")

    server = sess.facts.get("server") or ""
    if got.get("where") == "lan" and re.match(r"\d+\.\d+\.\d+\.\d+$", server) and not topics._private(server) \
            and any(r["test"] == "port" and topics._private(r["target"]) for r in n.results):
        got.pop("where")  # "depuis le réseau local :" heads a test of the server's local address, not where the user is
    for key in sess.pending:  # an open question answered in its own words ("rien de clair dans le journal"): answered all the same
        if kind(key) == "text" and key not in got and not s.observations and len(f.split()) >= 4 and not re.search(UNSURE, f):
            got[key] = "other"
    for k, v in got.items():
        if k in sess.facts and sess.facts[k] != v:
            n.contradictions.append(q.t(f"tu avais dit « {_fact(q, k, sess.facts[k])} », maintenant « {_fact(q, k, v)} » : je retiens la seconde",
                                        f"you had said “{_fact(q, k, sess.facts[k])}”, now “{_fact(q, k, v)}”: I keep the latter"))
            sess.contradictions.append({"turn": sess.turn, "fact": k, "before": sess.facts[k], "after": v})
            if k in ("scope", "link", "where"):
                sess.version += 1  # another situation: what was ruled out is weighed again
        elif k not in sess.facts and v != "other" and not (k == "error" and any(r["test"] == "port" for r in n.results)):
            n.learned.append(_fact(q, k, v))
        sess.facts[k] = v
        n.facts[k] = v
    m = re.search(r"\bport (\d{1,5})\b|\b(?:ssh|rdp|https?)\b", f)
    if m and "port" not in sess.facts:
        sess.facts["port"] = m.group(1) or {"ssh": "22", "rdp": "3389", "http": "80", "https": "443"}[m.group(0)]
    if "server" not in sess.facts:
        for o in s.observations:
            if o.test in ("port", "ping") and not _public(o.target) and o.target not in (sess.settings.get("gateway"), "gateway"):
                sess.facts["server"] = o.target
        ip = next((ip for role, ip, _ in s.roles if role in ("host", None)), None)
        if ip and sess.topic == "server" and not new.get("gateway") and "server" not in sess.facts:
            sess.facts["server"] = ip
    if (applied_words or what & {"host", "gateway", "mask", "prefix"}) and not s.routes_table:
        sess.facts.pop("no_gateway_route", None)
        sess.routes, sess.routes_known, sess.routes_table = [], False, False  # the table shown before is no longer the machine's
    # the flow: applied, works, still
    n.applied = not uncertain and (applied_words or bool(changed and said_change and set(sess.pending) & {"apply", "verify"}))
    n.still = bool(re.search(NOT_WORKS, f) or (sess.applied or n.applied) and
                   re.search(r"\b(?:persiste|persists|toujours en panne|still fails|still drops|still disconnects)\b", f))
    works = bool(re.search(WORKS, f)) and not re.search(r"\bne (?:marche|fonctionne|charge|passe)|\bnot work|\bdoes ?n'?t\b", f)
    partial = bool(re.search(r"\bmais\b|\bbut\b|\bpar contre\b|\bhowever\b", f))
    broken_now = set(s.symptoms) - set(WORKING)
    if (n.applied or sess.applied) and broken_now & {"internet_ko", "names_ko"}:
        n.still = True
    if "internet_ok" in s.symptoms and not broken_now and "internet_ko" in sess.symptoms and not sess.symptoms["internet_ko"].get("fixed") and sess.turn > 1:
        works = True
    for code in s.symptoms:
        if code.endswith(("_ok", "_ko")):
            opposite = code[:-2] + ("ko" if code.endswith("_ok") else "ok")
            if opposite in sess.symptoms and opposite not in s.symptoms:
                sess.symptoms[opposite]["fixed"] = True
    if works and (got or s.observations) and not set(sess.pending) & {"verify", "apply"}:
        works = False  # "en câble c'est rapide": the answer to a test, not the problem gone
    n.works = works and (not (n.still or broken_now) or partial)
    if n.works and (n.still or broken_now) and partial:
        n.still = True  # "Internet marche, mais les sites ne chargent toujours pas": not solved
    new_facts = n.facts.keys()
    if n.applied:
        sess.version += 1
        # Evidence in an application report may precede the change ("it failed, then I restarted").
        if application:
            new_facts = new_facts & topics.facts(f[application.end():]).keys()
            if n.results:
                # Preserve line breaks when re-reading command output after the change.
                marker = re.search(application_rx, read.assertions(fold(q.raw)))
                after = read.settings(Q(q.raw[marker.end():], q.lang))[0].observations if marker else []
                n.results = [r for o, r in zip(s.observations, n.results) if o in after]
        for r in n.results:
            r["version"] = sess.version
        for k in set(OBSERVED) - new_facts:
            sess.facts.pop(k, None)
        since = sess.applied[-1]["turn"] if sess.applied else 0
        codes = sorted({x["code"] for x in sess.fixes if x["turn"] > since})
        sess.applied.append({"turn": sess.turn, "codes": codes, "facts_after": []})
        for code in codes:
            sess.tried.pop(code, None)
    if sess.applied:
        last = sess.applied[-1]
        last["facts_after"] = sorted(set(last.get("facts_after", [])) | new_facts)
    if sess.symptoms.get("internet_ko", {}).get("words") == "" and _internet_works(sess):
        sess.symptoms["internet_ko"]["fixed"] = True
    after_fix = sess.applied[-1]["turn"] if sess.applied else 0
    n.passed = (bool(sess.fixes or sess.applied) and not n.still and not any(t > after_fix for t in sess.failing)
                and any(_verifies(sess, r) for r in n.results))  # "toujours pas d'Internet" since the fix: one ping is no proof
    if n.still:
        sess.failing.append(sess.turn)
    return n


def _public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _verifies(sess, r):
    """A test that shows the original complaint gone: a public address answers, a name resolves, the port opens."""
    if not r["ok"]:
        return False
    sym = {k for k, v in sess.symptoms.items() if not v.get("fixed")}
    if r["test"] == "ping" and r["public"] and ("internet_ko" in sym or sess.topic == "internet"):
        return True
    if r["test"] == "dns" and ("names_ko" in sym or sess.topic == "web"):
        return True
    return r["test"] == "port" and sess.topic == "server"


def _said(q, o, host):
    """A result in plain words, as read: nothing beyond what the output shows."""
    t = o.target if o.target != "gateway" else q.t("la passerelle", "the gateway")
    if o.test == "ping":
        if o.unreachable:
            return q.t(f"ping de {t} : « Network is unreachable », aucune route", f"ping of {t}: “Network is unreachable”, no route")
        if o.no_arp:
            who = q.t("ta machine elle-même", "your machine itself") if o.by in (None, host) else o.by
            return q.t(f"ping de {t} : « Destination Host Unreachable » dit par {who}", f"ping of {t}: “Destination Host Unreachable” said by {who}")
        return q.t(f"ping de {t} : " + ("il répond" if o.ok else "pas de réponse"), f"ping of {t}: " + ("it answers" if o.ok else "no answer"))
    if o.test == "dns":
        via = "" if o.target == "dns" else q.t(f" via {o.target}", f" through {o.target}")
        return q.t(f"nslookup{via} : " + ("réponse obtenue" if o.ok else "échec"), f"nslookup{via}: " + ("answer received" if o.ok else "failure"))
    if o.test == "arp":
        return q.t(f"table ARP : {t} " + ("a une adresse physique (MAC)" if o.ok else "sans adresse physique (incomplète)"), f"ARP table: {t} " + ("has a physical (MAC) address" if o.ok else "has no physical address (incomplete)"))
    if o.test == "trace":
        last = next((h for h in reversed(o.hops or []) if h), None)
        return q.t(f"traceroute vers {t} : " + ("destination atteinte" if o.ok else f"plus de réponse après {last}" if last else "aucune réponse"),
                   f"traceroute to {t}: " + ("destination reached" if o.ok else f"no answer after {last}" if last else "no answer at all"))
    if o.test == "port":
        st = q.t("ouvert", "open") if o.ok else {"refused": q.t("connexion refusée", "connection refused"), "timeout": q.t("délai dépassé", "timed out")}.get(o.detail, q.t("échec", "failed"))
        return q.t(f"port {o.port} de {t} : {st}", f"port {o.port} of {t}: {st}")
    if o.test == "router":
        return q.t("box : " + ("voyants normaux" if o.ok else "connexion Internet coupée"), "box: " + ("lights normal" if o.ok else "Internet connection down"))
    return f"{o.test} {t}"


def _symptom(q, code):
    return {"internet_ko": q.t("pas d'Internet", "no Internet"), "names_ko": q.t("les noms ne se résolvent pas", "names do not resolve"),
            "intermittent": q.t("coupures", "drops"), "slow": q.t("lenteur", "slowness"), "lan_ok": q.t("le réseau local marche", "the local network works"),
            "internet_ok": q.t("Internet marche", "the Internet works")}.get(code, code)


FACT_WORDS = {
    ("scope", "all"): ("tous les appareils sont touchés", "every device is affected"), ("scope", "one"): ("seule cette machine est touchée", "only this machine is affected"),
    ("link", "wifi"): ("en Wi-Fi", "on Wi-Fi"), ("link", "cable"): ("en câble", "on a cable"),
    ("pattern", "idle"): ("coupure après un moment sans trafic", "drops after a while with no traffic"), ("pattern", "transfer"): ("coupure pendant les gros transferts", "drops during large transfers"),
    ("pattern", "regular"): ("coupure à intervalle régulier", "drops at a regular interval"), ("pattern", "random"): ("coupures au hasard", "drops at random"),
    ("underlay", "down"): ("Internet se coupe aussi", "the Internet drops too"), ("underlay", "up"): ("Internet reste disponible", "the Internet stays up"),
    ("where", "lan"): ("test depuis le réseau local", "test from the local network"), ("where", "internet"): ("test depuis Internet", "test from the Internet"),
    ("sites", "some"): ("seulement certains sites", "only some sites"), ("sites", "all"): ("aucun site", "no site"),
    ("browser", "works"): ("un autre navigateur (ou curl) fonctionne", "another browser (or curl) works"), ("browser", "fails"): ("un autre navigateur échoue aussi", "another browser fails too"),
    ("when", "evening"): ("lent surtout le soir", "slow mostly in the evening"), ("when", "always"): ("lent tout le temps", "slow all the time"),
    ("cable_test", "fast"): ("rapide en câble", "fast on a cable"), ("cable_test", "slow"): ("lent aussi en câble", "slow on a cable too"),
    ("error", "refused"): ("connexion refusée", "connection refused"), ("error", "timeout"): ("délai dépassé", "timed out"), ("error", "name"): ("nom introuvable", "name not found"),
    ("listen", "yes"): ("le service écoute sur le serveur", "the service listens on the server"), ("listen", "no"): ("rien n'écoute sur le serveur", "nothing listens on the server"),
    ("error", "tls"): ("erreur de certificat", "certificate error"), ("error", "http5"): ("erreur 5xx du serveur", "server 5xx error"),
}


def _fact(q, k, v):
    w = FACT_WORDS.get((k, v))
    if w:
        return q.t(*w)
    if k == "vpn":
        return "VPN " + ({"wireguard": "WireGuard", "openvpn": "OpenVPN", "ipsec": "IPsec"}.get(v) or q.t("d'un éditeur", "from a vendor"))
    return f"{k} : {v}" if q.fr else f"{k}: {v}"


# ------------------------------------------------------------------ the causes
class Cause:
    def __init__(self, code, title, level, why="", fix=None, ask="", source="topic", role="", fact=""):
        self.code, self.title, self.level, self.why, self.fix, self.ask = code, title, level, why, fix or [], ask
        self.source, self.role, self.fact = source, role, fact


SEED = {"internet": "internet_ko", "web": "internet_ko", "slow": "slow"}  # the symptom a subject brings, for the settings' checks


def _internet_works(sess):
    return ("internet_ok" in sess.symptoms and not sess.symptoms["internet_ok"].get("fixed")
            or any(r["ok"] and r.get("public") and r["test"] in ("ping", "trace", "port")
                   for r in sess.current_results()))


def _can_seed(sess, code):
    active = {k for k, v in sess.symptoms.items() if not v.get("fixed")}
    if active - set(WORKING):
        return False
    if code == "internet_ko":
        return not _internet_works(sess)
    return True


def _settings_object(sess):
    st = sess.settings
    host, prefix, mask, gw, dns = st.get("host"), st.get("prefix"), st.get("mask"), st.get("gateway"), st.get("dns") or []
    roles = [("host", host, prefix)] + ([("gateway", gw, None)] if gw else []) + ([("mask", mask, None)] if mask else []) + [("dns", d, None) for d in dns]
    obs = [read.Observation(r["test"], r["target"], r["ok"], r.get("unreachable", False), r.get("no_arp", False), r.get("by"), r.get("hops"), r.get("port"), r.get("detail", ""))
           for r in sess.current_results()]
    active = {k: v["words"] for k, v in sess.symptoms.items() if not v.get("fixed")}
    if active.get("internet_ko") == "" and _internet_works(sess):
        active.pop("internet_ko")
    if sess.topic in SEED and _can_seed(sess, SEED[sess.topic]):
        active[SEED[sess.topic]] = ""
    if ("internet_ko" in active and "names_ok" not in active and not any(o.test == "dns" and o.ok for o in obs)
            and any(o.test == "ping" and o.ok and _public(o.target) for o in obs)):
        active.setdefault("names_ko", "")  # the traffic goes out, and still "no Internet": what is left is the names
    return read.Settings(roles, [(host, prefix)], [(gw, None)] if gw else [], list(dns), [mask] if mask else [], True,
                         bool(set(active) - set(WORKING)), False, symptoms=active, routes=[read.Route(**r) for r in sess.routes],
                         routes_known=sess.routes_known, routes_table=sess.routes_table,
                         no_gateway_route=sess.facts.get("no_gateway_route", False), observations=obs, system=sess.system)


def think(sess, q, blanked=None):
    """Every cause again, from the whole memory: a list of Cause, best first, and the settings' Check."""
    out, c = [], None
    topic = sess.topic if sess.topic in topics.HYPOTHESES else None
    s = _settings_object(sess)
    if sess.settings.get("host"):
        words = " ".join(v["words"] for v in sess.symptoms.values() if not v.get("fixed") and v["words"])
        qq = Q((words + " " + (blanked.raw if blanked is not None else "")).strip() or "?", q.lang)
        c = rules.check(qq, s)
        if c is not None:
            reason.weigh(qq, c)
            for f in c.findings:
                why = next((k.because for k in f.caveats if k.state == "holds"), "") or f.follows or f.detail
                ask = next((k.ask for k in f.caveats if k.state == "open" and k.ask), "")
                out.append(Cause(f.code, f.title, f.level, why=why, fix=f.fix, ask=ask, source="settings", role=f.role, fact=f.fact))
            if topic in (None, "internet", "web"):
                for h in c.hypotheses:
                    why = h.follows if h.level == "excluded" else h.detail
                    out.append(Cause(h.code, h.title, h.level, why=why, fix=h.fix, ask=h.ask, source="settings"))
            _scope(sess, q, out)
    # A routing table or an unreachable public destination can also be reported without a host address.
    target = next((o.target for o in s.observations if o.unreachable and _public(o.target)
                   and o.target != sess.settings.get("gateway")), None)
    if ((target or s.missing_default)
            and (topic in ("internet", "web", None) or "internet_ko" in s.symptoms)
            and not any(x.code == "no_default_route" for x in out)
            and not str(sess.settings.get("host", "")).startswith("169.254.")):
        h = reason.default_route(q, s, sess.settings.get("gateway"), target)
        out.insert(0, Cause(h.code, h.title, h.level, why=h.detail, fix=h.fix, ask=h.ask, source="settings", role="primary"))
    if topic and not (c is not None and topic == "internet" and c.hypotheses) and not any(x.code == "no_default_route" and x.level == "certain" for x in out):
        for code, title, evidence, asks, fix in topics.HYPOTHESES[topic]:
            if c is not None and topic == "web" and code in ("dns", "no_internet"):
                continue  # the settings' own checks weigh them, with the commands' results
            if c is not None and topic == "internet" and code == "machine":
                continue
            # Keep exclusions, but re-evaluate support for a failed fix using only
            # observations made since application, even if persistence was reported later.
            recent = sess
            if code in sess.tried:
                attempt = next((a for a in reversed(sess.applied) if code in a["codes"]), None)
                if attempt:
                    recent = replace(sess, facts={k: sess.facts[k] for k in attempt.get("facts_after", []) if k in sess.facts},
                                     results=[r for r in sess.results if r["turn"] >= attempt["turn"]])
            effects = [(e, w) for cond, e, w in evidence if cond(sess if e == "exclude" else recent)]
            no = next((w for e, w in effects if e == "exclude"), None)
            yes = next((w for e, w in effects if e == "confirm"), None)
            sup = [w for e, w in effects if e == "support"]
            level = "excluded" if no else "certain" if yes else "probable" if sup else "possible"
            why = q.t(*(no or yes or sup[0])) if (no or yes or sup) else ""
            if code in sess.tried and level == "possible":
                why = q.t("la correction n'a pas suffi : à vérifier de nouveau", "the fix was not enough: to check again")
            ask = next((k for k in asks if askable(sess, k)), "")
            fixes = [q.t(f"**Correction** : {fix[0]}.", f"**Fix**: {fix[1]}.")] if fix and level in ("certain", "probable") else []
            out.append(Cause(code, q.t(*title), level, why=why, fix=fixes, ask=ask))
    out.sort(key=lambda x: (RANK[x.level], {"primary": 0, "secondary": 1, "": 1, "consequence": 2}.get(x.role, 3)))
    return out, c


def _scope(sess, q, causes):
    """Whether the other devices have Internet weighs on the box and its connection."""
    scope = sess.facts.get("scope")
    for x in causes:
        if x.code == "upstream" and scope == "all" and x.level == "possible":
            x.level, x.why = "probable", q.t("aucun appareil n'a Internet", "no device has Internet")
        elif x.code == "upstream" and scope == "one" and x.level in ("possible", "probable"):
            x.level, x.why = "excluded", q.t("les autres appareils ont Internet : la box et sa connexion marchent", "the other devices have Internet: the box and its connection work")


# ------------------------------------------------------------------ the questions
def known(sess, key):
    """Whether the memory already holds what a question asks."""
    st, res = sess.settings, sess.current_results()
    gw = st.get("gateway")
    if key == "settings":
        return bool(st.get("host"))
    if key == "addresses":
        return bool(st.get("host")) and bool(st.get("mask") or st.get("prefix") is not None) and bool(st.get("gateway"))
    if key == "which_gateway":
        return bool(st.get("gateway"))
    if key == "ping:gateway":
        return any(r["test"] == "ping" and r["target"] in (gw, "gateway") for r in res)
    if key == "ping:public":
        return any(r["test"] == "ping" and r["public"] for r in res)
    if key == "neigh:gateway":
        return any(r["test"] == "arp" and r["target"] == gw for r in res)
    if key.startswith("nslookup"):
        server = key.split(":", 1)[1]
        return any(r["test"] == "dns" and (server == "default" or r["target"] in (server, "dns")) for r in res)
    if key == "routes":
        return sess.routes_known
    if key == "trace:public":
        return any(r["test"] == "trace" for r in res)
    if key == "router_status":
        return any(r["test"] == "router" for r in res)
    if key == "port_test":
        return any(r["test"] == "port" for r in res)
    if key == "ping:server":
        return any(r["test"] == "ping" and r["target"] == sess.facts.get("server") for r in res)
    if key == "port_lan":
        return any(r["test"] == "port" and topics._private(r["target"]) for r in res) or sess.facts.get("where") == "lan"
    if key == "slow_scope":
        return "scope" in sess.facts
    return key in sess.facts


def kind(key):
    return (topics.QUESTIONS.get(key) or {}).get("kind") or ("yesno" if key in ("dhcp_expected", "vip") else "action" if key in ("apply", "verify") else "command")


def askable(sess, key, again=False):
    """Not known yet; not asked yet, unless the configuration changed since or a fix was applied (or, with
    `again`, asked once and left unanswered)."""
    if known(sess, key) or text_of(sess, key) is None:
        return False
    asked = sess.asked.get(key) or []
    if not asked:
        return True
    last = max(asked)
    if any(c["turn"] > last for c in sess.changes) or any(a["turn"] > last for a in sess.applied):
        return True
    return again and len(asked) < 2


def text_of(sess, key):
    fr = sess.lang == "fr"
    t = lambda a, b: a if fr else b  # noqa: E731
    st, system = sess.settings, sess.system
    gw = st.get("gateway")
    spec = topics.QUESTIONS.get(key)
    if spec:
        return spec["text"](sess, fr)
    if key == "addresses":
        return topics.QUESTIONS["settings"]["text"](sess, fr)
    if key == "ping:gateway" and gw:
        return t(f"Que donne {systems.per_system(system, 'ping', fr, target=gw)} ? (la passerelle répond-elle ?)", f"What does {systems.per_system(system, 'ping', fr, target=gw)} give? (does the gateway answer?)")
    if key == "neigh:gateway" and gw:
        return t(f"Regarde la table des voisins : {systems.per_system(system, 'neighbours', fr)}. {gw} y a-t-il une adresse physique (MAC) ? Colle la ligne.",
                 f"Look at the neighbour table: {systems.per_system(system, 'neighbours', fr)}. Does {gw} have a physical (MAC) address there? Paste the line.")
    if key == "routes":
        return t(f"Colle la table de routage : {systems.per_system(system, 'routes', fr)}.", f"Paste the routing table: {systems.per_system(system, 'routes', fr)}.")
    if key == "route_get":
        c = systems.per_system(system, "route_get", fr, target="1.1.1.1")
        return t(f"Que donne {c} ? (la route vraiment utilisée)", f"What does {c} give? (the route really used)") if c else None
    if key == "trace:public":
        if system not in (None,) + systems.DESKTOPS:
            return None
        c = systems.per_system(system, "trace", fr, target="1.1.1.1")
        return t(f"Que donne {c} ? (où le trafic s'arrête)", f"What does {c} give? (where the traffic stops)")
    if key == "router_status":
        return t("Regarde la box ou le routeur : le voyant Internet (ou sa page d'état) indique-t-il une connexion coupée ?",
                 "Look at the box or router: does the Internet light (or its status page) show the connection down?")
    if key.startswith("nslookup:"):
        server = key.split(":", 1)[1]
        cmd = "nslookup example.com" + ("" if server == "default" else f" {server}")
        return t(f"Que donne `{cmd}` ? (la résolution des noms)", f"What does `{cmd}` give? (name resolution)")
    if key == "which_gateway":
        a, b = (sess.facts.get("gateways") or ["?", "?"])[:2]
        return t(f"Les deux ({a} et {b}) sont des adresses valides du réseau : seule celle du routeur marche, et elle ne se devine pas. Regarde la passerelle d'un appareil qui a Internet ({systems.per_system(system, 'routes', fr)}), ou l'adresse indiquée sur la box ou sa page d'administration.",
                 f"Both ({a} and {b}) are valid addresses of the network: only the router's works, and it cannot be guessed. Look at the gateway of a device that has Internet ({systems.per_system(system, 'routes', fr)}), or the address shown on the box or its admin page.")
    if key == "dhcp_expected":
        return t("La machine doit-elle recevoir son adresse automatiquement (DHCP) ?", "Should the machine get its address automatically (DHCP)?")
    if key == "vip":
        return t("Cette adresse est-elle une adresse virtuelle partagée exprès (VRRP, keepalived) ?", "Is that address a virtual address shared on purpose (VRRP, keepalived)?")
    if key == "duplicate_test" and st.get("host"):
        return t(f"Débranche cette machine, puis fais `ping {st['host']}` depuis une autre : si quelque chose répond, l'adresse est déjà prise.",
                 f"Unplug this machine, then run `ping {st['host']}` from another one: if something answers, the address is taken.")
    return None


def choose(sess, causes, status):
    """The next checks, two at most and one yes/no at most: those of the likeliest causes still open."""
    if status in ("resolved", "fix", "verifying"):
        return []
    open_ = [x for x in causes if x.level != "excluded" and x.role != "consequence"]
    wanted = []
    st = sess.settings
    if sess.facts.get("gateways") and not st.get("gateway"):
        wanted.append("which_gateway")
    elif st.get("host") and not (st.get("prefix") is not None or st.get("mask")) or st.get("host") and not st.get("gateway") and sess.topic in ("internet", "web", "settings"):
        wanted.append("addresses")  # half the settings: the rest first, it decides everything else
    for x in open_:
        if x.level == "certain" and x.fix:
            continue
        if x.ask:
            wanted.append(x.ask)
        if x.source == "topic":
            spec = next((a for c, _, _, a, _ in topics.HYPOTHESES.get(sess.topic, []) if c == x.code), [])
            wanted += [k for k in spec if k != x.ask]
    if not sess.settings.get("host") and sess.topic in ("internet", "web") and not any(x.level == "certain" for x in open_) and sess.facts.get("scope") != "all":
        wanted.append("settings")  # every device affected: this machine's settings are not the question
    if not open_:
        wanted.append("logs" if sess.topic in ("vpn", "server", "slow") else "settings")
    wanted = list(dict.fromkeys(wanted))
    keys = [k for k in wanted if askable(sess, k)] or [k for k in wanted if askable(sess, k, again=True)]
    if not keys and not any(x.level in ("certain", "probable") and x.fix for x in open_):
        usual = {"internet": ["ping:public", "ping:gateway", "routes", "nslookup:default"], "web": ["ping:public", "nslookup:default", "browser"],
                 "settings": ["ping:public", "ping:gateway", "routes", "nslookup:default"], "server": ["port_test", "ping:server", "logs"],
                 "vpn": ["logs"], "slow": ["cable_test", "logs"]}.get(sess.topic, [])
        keys = [k for k in usual if askable(sess, k)]
    out, yesno = [], 0
    for k in keys:
        if kind(k) == "yesno":
            if yesno:
                continue
            yesno += 1
        out.append(k)
        if len(out) == 2:
            break
    return out


# ------------------------------------------------------------------ the state
def state(sess, n, causes):
    if n.works and not n.still:
        return "resolved"
    main = [x for x in causes if x.role != "consequence" and x.level != "excluded"]
    certain = [x for x in main if x.level == "certain"]
    if any(x.fix and x.source == "settings" and x.role in ("primary", "secondary") for x in certain):
        return "fix"  # a setting wrong by calculation stays wrong whatever was applied
    if (n.applied or n.passed) and not n.still:
        return "verifying"
    # A failed fix does not block a different cause confirmed by subsequent tests.
    failed = sess.applied[-1]["codes"] if n.still and sess.applied else ()
    if any(x.fix and x.code not in failed for x in certain):
        return "fix"
    if certain:
        return "confirmed"
    if any(x.level == "probable" for x in main):
        return "probable"
    if not (sess.settings or sess.facts or sess.results) or not main:
        return "insufficient"
    return "running"


def record(sess, causes, status, asks):
    sess.excluded = {x.code: {"why": x.why, "version": sess.version} for x in causes if x.level == "excluded"}
    sess.confirmed = sorted({x.code for x in causes if x.level == "certain"})
    sess.hypotheses = {x.code: x.level for x in causes}
    top = next((x for x in causes if x.level != "excluded" and x.role != "consequence"), None)
    sess.cause = top.code if top else None
    sess.status = status
    for k in asks:
        sess.asked.setdefault(k, []).append(sess.turn)
    sess.pending = list(asks)


# ------------------------------------------------------------------ one message
SETTING_CODES = ("gateway", "host", "mask", "dns_invalid", "conflict", "no_default", "routes")


def step(sess, q, parsed, start=False, unsure=False, unclear=False):
    """Merge the message, weigh everything again, and answer."""
    s, blanked = parsed
    before = dict(sess.hypotheses)
    excluded_before = dict(sess.excluded)
    n = merge(sess, s, q)
    if n.still and sess.applied:
        for code in sess.applied[-1]["codes"]:
            if not code.startswith(SETTING_CODES):
                sess.tried.setdefault(code, sess.turn)
    causes, c = think(sess, q, blanked)
    levels = {x.code: x.level for x in causes}
    sess.titles.update({x.code: x.title for x in causes})
    if n.changes:  # a setting changed, and the error it made is gone: that change fixed it
        gone = [code for code, lvl in before.items() if lvl in ("certain", "probable") and code.startswith(SETTING_CODES) and levels.get(code) in (None, "excluded")]
        sess.fixes += [{"turn": sess.turn, "code": code, "title": sess.titles.get(code, code), "by": "change"} for code in gone]
        if sess.applied and sess.applied[-1]["turn"] == sess.turn:
            sess.applied[-1]["codes"] = sorted(set(sess.applied[-1]["codes"]) | set(gone))
    # An unclassified answer to a proposed fix calls for a check, without
    # recording an application or invalidating the evidence already gathered.
    verify = unclear and bool(set(sess.pending) & {"apply", "verify"})
    status = "verifying" if verify else state(sess, n, causes)
    if status == "resolved":
        done = {code for a in sess.applied for code in a["codes"]} - {code for code in sess.tried if levels.get(code) == "excluded"}
        done |= {x["code"] for x in sess.fixes if x.get("by") == "change"} - set(sess.tried)
        if not done and n.applied:
            done = {x.code for x in causes if x.level in ("certain", "probable") and x.role != "consequence"}
            done = {sorted(done, key=lambda code: RANK[levels[code]])[0]} if done else set()
            sess.fixes += [{"turn": sess.turn, "code": x.code, "title": x.title} for x in causes if x.code in done]
        sess.resolved.append({"turn": sess.turn, "codes": sorted(done), "topic": sess.topic})
        for v in sess.symptoms.values():
            v["fixed"] = True
    reopened = [code for code, e in excluded_before.items() if levels.get(code) not in (None, "excluded") and e.get("version", 0) < sess.version]
    sess.reopened = reopened
    asks = choose(sess, causes, status)
    if unclear and not asks:
        asks = [k for k in sess.pending if k not in ("apply", "verify") and len(sess.asked.get(k) or []) < 2][:2]  # once more, not forever
    proposed = []
    if status == "probable" and not asks:
        fixes = [x for x in causes if x.level == "probable" and x.fix and x.role != "consequence"]
        if fixes:
            status, proposed = "fix", fixes[:1]  # nothing left to check: the likeliest cause's fix is the next step
    elif status == "fix":
        proposed = [x for x in causes if x.level == "certain" and x.fix and x.role != "consequence"]
        done = {c for a in sess.applied for c in a["codes"]}
        if proposed and n.applied and all(x.code in done for x in proposed) and not (n.results or n.changes or s.routes_table):
            status, proposed = "verifying", []  # the same fix again, just applied, with nothing new shown: check it instead
    if status == "running" and not asks:
        status = "insufficient"
    sess.fixes += [{"turn": sess.turn, "code": x.code, "title": x.title} for x in proposed]
    sess.asked_before = list(sess.pending)
    if unsure:
        for k in sess.pending:
            sess.asked.setdefault(k, []).append(sess.turn)  # "je ne sais pas": not asked a third time
    record(sess, causes, status, asks)
    sess.pending = ["apply"] if status == "fix" else ["verify"] if status == "verifying" else asks
    r = _render(sess, q, n, causes, proposed, sess.pending, before, reopened, start, unsure, unclear)
    r.reader = "conversation"
    r.diagnosis = sess.to_dict()
    active = [x for x in causes if x.level != "excluded"]
    r.data.update({"state": status, "cause": sess.cause, "levels": levels, "confirmed": sess.confirmed, "excluded": sorted(sess.excluded),
                   "reopened": reopened, "asks": [{"key": k, "kind": kind(k)} for k in sess.pending], "fixes": [x.code for x in proposed],
                   "topic": sess.topic, "system": sess.system, "turn": sess.turn, "contradictions": n.contradictions, "changes": n.changes,
                   "read": {"host": sess.settings.get("host"), "prefix": sess.settings.get("prefix"), "gateway": sess.settings.get("gateway"), "dns": sess.settings.get("dns") or []},
                   "symptoms": sorted(k for k, v in sess.symptoms.items() if not v.get("fixed")),
                   "roles": {x.code: x.role for x in active if x.role}, "problems": [x.code for x in causes if x.role],
                   "hypotheses": {x.code: x.level for x in causes if not x.role}, "consequences": [x.code for x in causes if x.role == "consequence"]})
    return r


# ------------------------------------------------------------------ the answer
def _state(sess):
    return (f"**État : {sess.label()}**" if sess.lang == "fr" else f"**State: {sess.label()}**", "INFERRED")


LABEL = {"certain": ("Cause très probable", "Very likely cause"), "probable": ("Cause probable", "Likely cause"), "possible": ("Piste possible", "Possible cause")}  # vint/certainty.py
START = {"internet": ("Cherchons pourquoi Internet ne passe plus. D'abord, situer la panne.", "Let us find out why the Internet is gone. First, where the fault is."),
         "server": ("Cherchons pourquoi le serveur ne répond pas. D'abord, ce que voit le client.", "Let us find out why the server does not answer. First, what the client sees."),
         "vpn": ("Cherchons pourquoi le VPN se coupe. La façon dont il se coupe en dit déjà beaucoup.", "Let us find out why the VPN drops. How it drops already tells a lot."),
         "web": ("Cherchons pourquoi les sites ne chargent pas : la connexion, les noms (DNS) ou le navigateur.", "Let us find out why websites do not load: the connection, the names (DNS) or the browser."),
         "slow": ("Cherchons d'où vient la lenteur : le Wi-Fi, la ligne ou l'appareil.", "Let us find where the slowness comes from: the Wi-Fi, the line or the device.")}


def _render(sess, q, n, causes, proposed, asks, before, reopened, start, unsure, unclear=False):
    lang, out = q.lang, [_state(sess)]
    if start and sess.topic in START:
        out.append((q.t(*START[sess.topic]), "INFERRED"))
    if unsure:
        out.append((q.t("Pas de souci, voici comment faire :", "No problem, here is how:") if set(asks) & set(sess.asked_before) else
                    q.t("D'accord, on fait sans.", "All right, we do without it."), "INFERRED"))
    if unclear and sess.status != "verifying":
        out.append((q.t("Je n'ai pas su lire ta réponse : je repose la question autrement, ou colle directement le résultat de la commande.",
                        "I could not read your answer: here is the question again, or paste the command's output as it is."), "UNKNOWN"))
    if n.learned:
        out.append((q.t("Noté : ", "Noted: ") + " ; ".join(dict.fromkeys(n.learned)) + ".", "USER_INPUT"))
    for x in n.changes:
        out.append((q.t("Changement : ", "Change: ") + x + q.t(". Les tests faits avant portaient sur l'ancienne configuration : je ne m'en sers plus.",
                                                              ". The tests run before were about the old configuration: I no longer use them."), "USER_INPUT"))
    for x in n.contradictions:
        out.append((q.t("**Attention** : ", "**Note**: ") + x + ".", "INFERRED"))
    if sess.status == "resolved":
        last = sess.resolved[-1]["codes"] if sess.resolved else []
        named = dict(sess.titles) | {x["code"]: x.get("title") for x in sess.fixes if x.get("title")}
        titles = [named[c] for c in last if named.get(c)]
        after_fix = sess.applied[-1]["turn"] if sess.applied else 0
        left = titles and any(t > after_fix for t in sess.failing) and not n.applied
        out.append((q.t("Tu confirmes que ça fonctionne de nouveau.", "You confirm it works again."), "USER_INPUT"))
        if titles:
            out.append((q.t("Cause traitée : ", "Cause dealt with: ") + " ; ".join(dict.fromkeys(t.rstrip(".") for t in titles)) + ".", "INFERRED"))
            if left:
                out.append((q.t("Après cette correction, ça ne marchait pas encore, et rien d'autre n'a été changé depuis à ma connaissance : la dernière partie s'est réglée sans que je sache comment. Si ça revient, note ce qui a changé juste avant.",
                                "After that fix it still did not work, and nothing else was changed since as far as I know: the last part sorted itself out without my knowing how. If it comes back, note what changed just before."), "UNKNOWN"))
        elif sess.fixes and not (sess.changes or sess.applied):
            out.append((q.t("Je ne sais pas quelle action a réglé le problème.", "I don't know which action fixed the problem."), "UNKNOWN"))
        elif not (sess.fixes or sess.changes or sess.applied):
            out.append((q.t("Je ne sais pas ce qui l'a réparé : rien de ce qu'on a vu n'a été changé. Si ça recommence, garde les sorties des commandes.",
                            "I do not know what fixed it: nothing we saw was changed. If it happens again, keep the commands' outputs."), "UNKNOWN"))
        else:
            out.append((q.t("Je ne sais pas exactement ce qui l'a réparé : la correction essayée n'avait rien changé. Si ça recommence, note ce qui a changé juste avant.",
                            "I do not know exactly what fixed it: the fix tried had changed nothing. If it happens again, note what changed just before."), "UNKNOWN"))
        out.append((q.t("Si le problème revient, dis-le-moi : je garde tout ce qu'on a vérifié.", "If it comes back, tell me: I keep everything we checked."), "INFERRED"))
        return S("diagnosis", lang, *out, value="resolved", data={})
    gone = [x.title for x in causes if sess.tried.get(x.code) == sess.turn]
    if gone:
        out.append((q.t("La correction n'a pas suffi pour « ", "The fix was not enough for “") + q.t(" », « ", "”, “").join(t.rstrip(".") for t in gone)
                    + q.t(" » : soit elle n'a pas pris, soit une autre panne s'y ajoute. Je revérifie, et je regarde les autres pistes.",
                          "”: either it did not take, or another fault adds to it. I check again, and look at the other leads."), "INFERRED"))
    main = [x for x in causes if x.level != "excluded" and x.role != "consequence"]
    if sess.status == "verifying":
        codes = sess.applied[-1]["codes"] if sess.applied and not unclear else []
        titles = [x.title for x in causes if x.code in codes]
        if titles:
            out.append((q.t("Correction appliquée pour : ", "Fix applied for: ") + " ; ".join(t.rstrip(".") for t in titles) + ".", "USER_INPUT"))
        main = [x for x in main if x.level == "certain" and x.source == "settings"]  # what the calculation still shows wrong
    strong = [x for x in main if x.level in ("certain", "probable")]
    shown = strong if any(x.level == "certain" for x in main) else strong + [x for x in main if x.level == "possible"][:max(0, 3 - len(strong))]
    for x in shown:
        was = before.get(x.code)
        change = q.t(f" (avant : {LEVEL_WORDS[was][0]})", f" (before: {LEVEL_WORDS[was][1]})") if was and was != x.level else ""
        out.append((f"**{q.t(*LABEL[x.level])} — {render.cap(x.title.rstrip('.'))}**{change}" + (f" — {x.why.rstrip('.')}" if x.why else "") + ".",
                    "INFERRED" if x.level == "certain" else "ASSUMPTION"))
        if x.fact and x.source == "settings":
            out.append((q.t("Démontré par le calcul : ", "Shown by calculation: ") + render.low(x.fact), "CALCULATED"))
        if x in proposed or (x.level == "certain" and x.fix and sess.status in ("fix", "confirmed")):
            out += render._fixes(q, x.fix)
    for x in causes:
        if x.role == "consequence" and x.level != "excluded":
            out.append((f"**{q.t('Conséquence', 'Consequence')} — {render.cap(x.title.rstrip('.'))}**" + (f" : {x.why.rstrip('.')}" if x.why else "") + ".", "INFERRED"))
    for x in causes:
        if x.level == "excluded" and before.get(x.code) != "excluded" and x.why and x.code not in sess.tried:
            out.append((f"{q.t('Écarté', 'Ruled out')} — {x.title} : {x.why.rstrip('.')}.", "INFERRED"))
    for code in reopened if sess.status != "verifying" else []:
        x = next((y for y in causes if y.code == code), None)
        if x:
            out.append((q.t(f"Je réexamine — {x.title} : la situation a changé depuis qu'on l'avait écartée.", f"Looking again — {x.title}: the situation changed since it was ruled out."), "INFERRED"))
    if not main and sess.status != "verifying":
        out.append((q.t("Je n'ai pas encore de piste solide : il me faut quelques informations.", "I have no solid lead yet: I need some information."), "UNKNOWN"))
    if asks:
        lines = []
        for k in asks:
            if k == "apply":
                lines.append(q.t("Applique la correction ci-dessus, puis dis-moi si ça fonctionne (ou colle le résultat d'un test).", "Apply the fix above, then tell me whether it works (or paste a test's output)."))
            elif k == "verify":
                test = _verify_test(sess)
                if n.passed:
                    lines.append(q.t("Le test passe. Si tout fonctionne aussi de ton côté, dis-le-moi : je ne considère pas le problème réglé avant ta confirmation.",
                                     "The test passes. If everything works on your side too, tell me: I do not count the problem as solved before you confirm."))
                else:
                    lines.append(q.t("Vérifie maintenant : " + (f"{test}, puis dis-moi si " if test else "dis-moi si ") + "le problème a disparu. Je ne le considère pas réglé avant ta confirmation.",
                                     "Check now: " + (f"{test}, then tell me whether " if test else "tell me whether ") + "the problem is gone. I do not count it as solved before you confirm."))
            else:
                lines.append(text_of(sess, k))
        out.append((q.t("**Prochaine étape** :", "**Next step**:") + "\n" + "\n".join(f"{i}. {x}" for i, x in enumerate(lines, 1)), "UNKNOWN"))
    return S("diagnosis", lang, *out, value=sess.cause, data={})


def _verify_test(sess):
    fr = sess.lang == "fr"
    if sess.topic in ("internet", "settings"):
        return systems.per_system(sess.system, "ping", fr, target="1.1.1.1")
    if sess.topic == "web":
        return "`nslookup example.com`" + (" puis ouvre un site" if fr else " then open a website")
    if sess.topic == "server" and sess.facts.get("server"):
        return topics._port(sess.system, sess.facts.get("server"), sess.facts.get("port"), fr)
    if sess.topic == "vpn":
        return "reconnecte le VPN et laisse-le tourner dans les conditions où il se coupait" if fr else "reconnect the VPN and leave it running in the conditions where it dropped"
    if sess.topic == "slow":
        return "refais un test de débit" if fr else "run a speed test again"
    return ""
