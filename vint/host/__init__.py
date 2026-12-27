"""The user's own machine and services: what they can do, see, or leave open.

answer(question, history, lang) reads five kinds of message and returns a Solution (vint/solve/base.py), or None and
the usual pipeline goes on:

    firewall rules     "bloquer tout sauf ssh et https": compiled, read back and simulated (wall.py)      calculated
    a setting          "changer le port de ssh", "mettre un mot de passe à redis" (conf.py)              guided
    a look             "quel programme écoute sur le port 3000 ?" (look.py)                              guided
    what Vint cannot   "quelle version tourne sur mon serveur ?", "combien d'attaques demain ?"
    know               (knowable.py): said first, then how to see it                                     unseen
    a verdict          "VNC ouvert sur Internet, c'est grave ?" (verdict.py)                             judged

The service of a short follow-up ("c'est risqué ?", "comment je le protège ?") is the one the user spoke of before
(subject.py). No model, no network, nothing run: the commands are for the user to read and launch."""
import re

from vint.family import fold
from vint.host import conf, knowable, look, subject, verdict, wall
from vint.solve.base import Solution, Statement

MAX = 600
SYSTEM_TITLE = {"linux": "Linux", "macos": "macOS", "windows": "Windows", "any": ("Depuis une autre machine", "From another machine"), "outside": ("Depuis une autre machine", "From another machine")}
PROTECT = r"\b(?:proteg\w*|securis\w*|durcir|blinder|protect\w*|secure|harden\w*|lock (?:it )?down)\b"
HOW = r"\b(?:comment|how|que faire|quoi faire|what (?:do|should|can) i|aide|help|je (?:veux|voudrais|dois)|i (?:want|need)|conseils?|tips)\b"
TELLS = r"^\s*(?:(?:salut|bonjour|hello|hi|hey|coucou|bon|alors|ok|donc|so)[ ,!.]+)*(?:j'ai|on a|nous avons|chez moi j'ai|j'heberge|je fais tourner|j'utilise|je gere|mon (?:serveur|vps|nas|pc|raspberry)[^.?!]{0,30}\b(?:a|fait tourner|heberge|utilise)|i have|i(?:'ve| have) got|we have|i run|i(?:'m| am) running|i host|i use|my (?:server|vps|nas|pc)[^.?!]{0,30}\b(?:has|runs?|hosts?))\b"
TROUBLE = r"\b(?:marche|fonctionne|plante|erreur|panne|lent|lente|impossible|bloque|probleme|souci|bug|refuse|coupe|perdu|n'arrive|peux pas|works?|working|error|slow|fails?|broken|down|can'?t|cannot|won'?t|issue|problem|refused|timeout|drops?|lost)\b"
SETTINGS_GIVEN = r"\b\d{1,3}(?:\.\d{1,3}){3}\b[^?]*\b(?:passerelle|gateway|masque|mask)\b|\b(?:passerelle|gateway|masque|mask)\b[^?]*\b\d{1,3}(?:\.\d{1,3}){3}\b"
ANYTHING_ASKED = r"\?|\b(?:comment|pourquoi|quel\w*|combien|est-ce|c'est quoi|how|why|what|which|can|should|is it|explique|explain|donne|montre|give|show|calcul\w*|dessine|draw|scan\w*|liste|list|veux|voudrais|want|need|dois|must|help|aide)\b"


def read(question, history=(), lang="fr"):
    """answer() on the user's own words (what they paste is set aside), with what the answer rests on. Never raises."""
    from vint import informal, provenance
    history = list(history or [])
    parts = provenance.split(question, history)
    if not parts.declared.strip():
        return None
    try:
        r = answer(parts.declared, history, lang)
        if r is None:
            again, changed = informal.normalize(parts.declared)  # "cmt ouvrir le port 443 stp"
            r = answer(again, history, lang) if changed else None
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, AssertionError):
        return None
    if r is not None:
        r.knowledge, r.ignored = "", []
        r.provenance = provenance.ledger(r, parts, ["the service named earlier in the conversation"] if r.data.get("inherited") else None)
    return r


def answer(question, history=(), lang="fr"):
    q = question.strip()
    if not q or len(q) > MAX or q.count("\n") > 3:
        return None  # a pasted output, a long case: other readers
    fr, f = lang == "fr", fold(q)
    if re.search(SETTINGS_GIVEN, f):
        return None  # an address with its gateway or its mask: a configuration to check (vint/diag)
    alone = subject.read(q, history, inherit=False)
    subj = subject.read(q, history) if len(f.split()) <= 14 else alone
    for reader in (_nobody, _look, _rules, _setting, _unknowable, _verdict, _protect, _told):
        r = reader(q, f, subj, history, fr)
        if r is not None:
            r.lang, r.reader, r.kind = lang, "host", "host"
            r.data = {"services": [s.id for s in subj.services], "place": subj.place, "inherited": subj.earlier, **r.data, "used": []}
            return r
    return None


def _code(lines, lang="bash"):
    return f"```{lang}\n" + "\n".join(lines) + "\n```"


def _solution(status, statements, **kw):
    s = Solution("host", [Statement(*x) if isinstance(x, tuple) else x for x in statements if x], **kw)
    s.status = status
    return s


# ------------------------------------------------------------------ firewall rules
def _rules(q, f, subj, history, fr):
    p = wall.policy(q, subj, "fr" if fr else "en")
    if p is None:
        return None
    text = wall.compile(p)
    wrong, tried = wall.proved(p, text)
    if wrong:
        return None  # the commands would not do what is asked: never shown
    lines = text.split("\n")
    shell = "powershell" if p.tool == "windows" else "bash"
    out = []
    if p.lockout:
        out.append((("**Attention avant de lancer quoi que ce soit : SSH (22) n'est pas dans ta liste.** Si tu administres cette machine à distance, ces règles te coupent l'accès. Ajoute SSH, ou garde un accès direct." if fr else
                     "**Before you run anything: SSH (22) is not in your list.** If you manage this machine remotely, these rules cut you off. Add SSH, or keep direct access."), "INFERRED"))
    does = _does(p, fr)
    out.append((does + (f" ({wall.SHOWN[p.tool]}{'' if p.said_tool else ', le plus courant sur Debian et Ubuntu' if fr and p.tool == 'ufw' else ', the most common on Debian and Ubuntu' if p.tool == 'ufw' else ''}) :" if fr else f" ({wall.SHOWN[p.tool]}{'' if p.said_tool else ', the most common on Debian and Ubuntu' if p.tool == 'ufw' else ''}):"), "USER_INPUT"))
    out.append((_code(lines, shell), "CALCULATED", "vint/host/wall.py"))
    notes = []
    if p.assumed_lan:
        notes.append(f"`{wall.EXAMPLE_LAN}` est un exemple : mets l'adresse de ton réseau." if fr else f"`{wall.EXAMPLE_LAN}` is an example: put your own network's address.")
    limited = any(r.allow and r.source for r in p.rules)
    if limited and any(r.port == 22 for r in p.rules):
        notes.append("Vérifie que tu te connectes bien depuis cette adresse avant de lancer : sinon tu te fermes la porte." if fr else "Check that you do connect from that address before you run this, or you lock yourself out.")
    if p.tool == "ufw" and not p.refuse_rest:
        notes.append("Si la dernière commande montre encore une ligne `ALLOW … Anywhere` pour ce port, elle l'emporte : retire-la avec `sudo ufw status numbered` puis `sudo ufw delete NUMÉRO`." if fr and (limited or any(not r.allow for r in p.rules)) else
                     "If the last command still shows an `ALLOW … Anywhere` line for this port, that line wins: remove it with `sudo ufw status numbered`, then `sudo ufw delete NUMBER`." if limited or any(not r.allow for r in p.rules) else "")
    if p.tool == "iptables":
        notes.append("`iptables` ne couvre que l'IPv4 (refais-le avec `ip6tables`) et oublie tout au redémarrage : garde les règles avec `iptables-persistent`." if fr else "`iptables` covers IPv4 only (do the same with `ip6tables`) and forgets everything on reboot: keep the rules with `iptables-persistent`.")
    if p.tool == "nftables":
        notes.append("Ces règles tiennent jusqu'au redémarrage : pour les garder, `sudo nft list ruleset` dans `/etc/nftables.conf`." if fr else "These rules last until the next reboot: to keep them, put `sudo nft list ruleset` in `/etc/nftables.conf`.")
    if p.tool == "windows" and limited:
        notes.append("Windows a peut-être déjà une règle plus large pour ce port : la dernière commande la montre, désactive-la." if fr else "Windows may already have a wider rule for this port: the last command shows it; disable it.")
    if re.search(r"\bdocker\b|\bconteneurs?\b|\bcontainers?\b", f) and p.tool in ("ufw", "iptables", "firewalld", "nftables"):
        notes.append("Un port publié par Docker ne passe pas par ces règles : publie-le sur la machine seulement, `-p 127.0.0.1:PORT:PORT`." if fr else "A port published by Docker does not go through these rules: publish it on the machine only, `-p 127.0.0.1:PORT:PORT`.")
    notes = [n for n in notes if n]
    if notes:
        out.append(("\n".join(f"- {n}" for n in notes), "INFERRED"))
    if tried > 1:
        out.append((f"Simulé avant de te le donner : {tried} connexions essayées sur ces règles, toutes comme demandé." if fr else f"Simulated before giving it to you: {tried} connections tried on these rules, all as asked.", "SIMULATION", "vint/host/wall.py"))
    r = _solution("", out, value=text, method="firewall compiler", checked="rules read back and simulated")
    r.data = {"tool": p.tool, "rules": len(p.rules), "refuse_rest": p.refuse_rest, "tried": tried}
    return r


def _short(name):
    """"Serveur web (HTTPS)" -> "HTTPS": the acronym the name gives, when it gives one."""
    m = re.search(r"\(([A-Z][A-Z0-9+/-]{1,8})\)", name)
    return m.group(1) if m else name


def _does(p, fr):
    def names(rs):
        seen = list(dict.fromkeys(f"{_short(r.name)} ({r.port}/{r.proto})" if r.name and not r.name.startswith("port ") else f"{r.port}/{r.proto}" for r in rs))
        return ", ".join(seen)
    allow, deny = [r for r in p.rules if r.allow], [r for r in p.rules if not r.allow]
    src = ", ".join(dict.fromkeys(r.source for r in allow if r.source))
    if p.refuse_rest:
        return (f"**Tout refuser sauf {names(allow)}**" if fr else f"**Refuse everything except {names(allow)}**") + ((f", depuis {src}" if fr else f", from {src}") if src else "")
    if src:
        return f"**Laisser entrer {names(allow)} depuis {src} seulement**" if fr else f"**Let {names(allow)} in from {src} only**"
    if allow and deny:
        return f"**Ouvrir {names(allow)}, fermer {names(deny)}**" if fr else f"**Open {names(allow)}, close {names(deny)}**"
    return (f"**Ouvrir {names(allow)}**" if fr else f"**Open {names(allow)}**") if allow else (f"**Fermer {names(deny)}**" if fr else f"**Close {names(deny)}**")


# ------------------------------------------------------------------ a setting
TITLES = {"port": ("Changer le port de {n}", "Change {n}'s port"), "bind": ("Garder {n} pour la machine seulement", "Keep {n} to the machine only"), "password": ("Mettre un mot de passe à {n}", "Set a password on {n}"),
          "keyonly": ("N'accepter que les clés sur {n}", "Accept keys only on {n}"), "noroot": ("Interdire la connexion root sur {n}", "Forbid root logins on {n}")}


def _setting(q, f, subj, history, fr):
    w = conf.wants(q, subj)
    if w is None:
        return None
    what, s, known = w
    steps, notes, known, target = conf.steps(what, s, known, q, subj, fr)
    n = s.name("fr" if fr else "en")
    title = TITLES[what][0 if fr else 1].format(n=n) + (f" ({target})" if what == "port" else "")
    out = [(f"**{title}**" + (" (Debian ou Ubuntu)" if fr and not subj.system else " (Debian or Ubuntu)" if not subj.system else "") + (" :" if fr else ":"), "USER_INPUT")]
    for i, (words, cmds) in enumerate(steps, 1):
        config = any(not c.startswith(("sudo ", "ssh ", "redis-cli", "mongosh")) for c in cmds)
        out.append((f"{i}. {words}\n" + _code(cmds, "text" if config else "bash"), "RETRIEVED_FACT", known["source"]))
    if notes:
        out.append(("\n".join(f"- {x}" for x in notes), "INFERRED"))
    if any("A_LONG_RANDOM_PASSWORD" in c for _, cs in steps for c in cs):
        out.append(("Un bon mot de passe s'obtient avec `openssl rand -base64 24`." if fr else "`openssl rand -base64 24` makes a good password.", "INFERRED"))
    out.append(((f"Source : " if fr else "Source: ") + known["source"], "RETRIEVED_FACT", known["source"]))
    r = _solution("guided", out, method="settings table")
    r.data = {"setting": what, "target": target}
    return r


# ------------------------------------------------------------------ a look, and what cannot be known
def _show(v, subj, fr):
    k = 0 if fr else 1
    out = [(f"**{v.lead[k]}** :" if fr and v.by else f"**{v.lead[k]}**:" if v.by else f"**{v.lead[k]}**.", "INFERRED")]
    system = {"debian": "linux", "ubuntu": "linux", "rhel": "linux"}.get(subj.system, subj.system)
    kept = {s: c for s, c in v.by.items() if s in ("any", "outside") or not system or s == system} or v.by
    kept = sorted(kept.items(), key=lambda x: {"linux": 0, "macos": 1, "windows": 2}.get(x[0], 3))
    if len(kept) == 1:  # the user's system is known: a block to copy
        out.append((_code(kept[0][1], "powershell" if kept[0][0] == "windows" else "bash"), "RETRIEVED_FACT", "vint/host/look.py"))
    elif kept:
        title = lambda s: SYSTEM_TITLE[s] if isinstance(SYSTEM_TITLE[s], str) else SYSTEM_TITLE[s][k]
        out.append(("\n".join(f"- {title(s)}{' :' if fr else ':'} " + (" puis " if fr else " then ").join(f"`{c}`" for c in cmds) for s, cmds in kept), "RETRIEVED_FACT", "vint/host/look.py"))
    if v.read[k]:
        out.append((v.read[k], "INFERRED"))
    return out


def _look(q, f, subj, history, fr):
    v = look.find(q, subj)
    if v is None:
        return None
    told = _already_told(f, v, subj, history, fr)
    if told is not None:
        return told
    k = knowable.kind(q)
    asked_how = re.search(r"\b(?:comment|how|commande|command)\b", f)
    lead = [(knowable.say(k or "state", fr), "UNKNOWN")] if k or not asked_how and v.key not in ("path", "resolve", "rules", "wifi_key") else []
    r = _solution("unseen" if lead else "guided", lead + _show(v, subj, fr), method="look")
    r.data = {"look": v.key, "unseen": k or ("state" if lead else "")}
    return r


def _already_told(f, v, subj, history, fr):
    """The value asked for, when the user gave it earlier: their own sentence, quoted."""
    if v.key not in ("version", "devices") or not history:
        return None
    from vint.provenance import user_turns
    if v.key == "version":
        names = [n for n in {fold(subj.one.name("fr")), fold(subj.one.name("en")), subj.one.id.split("-")[0]} if n]
        value = r"\d+\.\d+(?:\.\d+)*\w*"
    else:
        m = re.search(r"\b(imprimante|tele\w*|camera|nas|box|raspberry|telephone|pc|ordinateur|printer|tv|phone|computer|router)\b", f)
        if m is None:
            return None
        names, value = [m.group(1)], r"\d{1,3}(?:\.\d{1,3}){3}"
    for told in reversed(user_turns(history)[-10:]):
        for s in re.split(r"(?<=[.!?])\s+|\n", told):
            fs = fold(s)
            if len(s) < 200 and "?" not in s and any(re.search(rf"(?<!\w){re.escape(n)}(?!\w)", fs) for n in names) and (m := re.search(value, s)):
                r = _solution("", [((f"**{m.group(0)}** : tu me l'as dit plus haut, « {s.strip()} »." if fr else f"**{m.group(0)}**: you told me earlier, “{s.strip()}”."), "USER_INPUT")], method="told earlier", checked="read as such in the conversation")
                r.data = {"told": True}
                return r
    return None


def _nobody(q, f, subj, history, fr):
    """What no command would show either, before the way to look takes the question for its own."""
    return _unknowable(q, f, subj, history, fr, ("ahead", "person"))


def _unknowable(q, f, subj, history, fr, kinds=("other", "secret", "state")):
    k = knowable.kind(q)
    if k not in kinds:
        return None
    out = [(knowable.say(k, fr), "UNKNOWN")]
    if k in ("ahead", "person"):
        for v in ([look._open_ports("ports ouverts sur ma machine", None, "", q)] if k == "ahead" else []) + [look._attempts("qui m'a attaque", None, "", q)]:
            out += _show(v, subj, fr)
    elif k == "other":
        h = look.host_in(q) or "SITE"
        out.append((("Pour trancher :" if fr else "To find out:") + "\n" + _code([f"curl -sSI -m 10 https://{h} | head -1"]), "RETRIEVED_FACT", "vint/host/look.py"))
        out.append(("Une ligne `HTTP/… 200` ou `30x` : le site répond, le souci est de ton côté. Une erreur ou rien : essaie depuis ton téléphone, hors Wi-Fi ; si c'est pareil, la panne est chez eux." if fr else
                    "A line `HTTP/… 200` or `30x`: the site answers, the trouble is on your side. An error or nothing: try from your phone, off Wi-Fi; if it is the same, the fault is theirs.", "INFERRED"))
    elif k == "state":
        out.append(("Dis-moi ce que tu vois (la sortie d'une commande, un scan tcpcat, un message d'erreur) et je le lis avec toi." if fr else "Tell me what you see (a command's output, a tcpcat scan, an error message) and I will read it with you.", "INFERRED"))
    r = _solution("unseen", out, method="knowable")
    r.data = {"unseen": k}
    return r


# ------------------------------------------------------------------ a verdict, a protection, something told
def _elsewhere(f, subj, history):
    """"Et derrière un VPN ?" after "c'est risqué ?": the same question asked of another place. The earlier question."""
    if not (subj.place or subj.guards) or not re.match(r"\s*(?:et|meme|and|what (?:if|about)|even|ou|or|avec|with|si|if)\b", f) or len(f.split()) > 9 or not history:
        return ""
    from vint.provenance import user_turns
    before = [t for t in user_turns(history)[-3:] if t.strip()]
    return next((t for t in reversed(before) if verdict.turned(fold(t)) and re.search(verdict.ASKED, fold(t))), "")


def _verdict(q, f, subj, history, fr):
    if not verdict.asks(q, subj):
        earlier = _elsewhere(f, subject.read(q, inherit=False), history)
        if not earlier or not subj.services:
            return None
        said = subject.read(q, inherit=False)
        subj.place, subj.guards = said.place or subj.place, said.guards
        q = earlier
    got = verdict.lines(subj, q, "fr" if fr else "en")
    if got is None:
        s = subj.one
        if s is None or not s.said_port:
            return None
        got = [((f"**Je ne peux pas trancher sans savoir ce qui tourne derrière** : le port {s.port} n'appartient à aucun service que je connais." if fr else f"**I cannot decide without knowing what runs behind it**: port {s.port} belongs to no service I know."), "UNKNOWN", "")]
        v = look._listener(f"quel programme ecoute sur le port {s.port}", s, "", q)
        r = _solution("unseen", got + _show(v, subj, fr), method="verdict")
        r.data = {"look": "listener"}
        return r
    r = _solution("judged", got, method="verdict")
    r.data = {"verdict": True}
    return r


def _protect(q, f, subj, history, fr):
    s = subj.one
    if s is None or s.entry is None or not re.search(PROTECT, f) or not re.search(HOW, f) or len(f.split()) > 16:
        return None
    e, k, lang = s.entry, 0 if fr else 1, "FR" if fr else "EN"
    name = s.name("fr" if fr else "en")
    hint = (e.get("Hint") or {}).get(lang) or ""
    out = [((f"**Protéger {name}** : {hint}" if fr else f"**Protect {name}**: {hint}") if hint else (f"**Protéger {name}**" if fr else f"**Protect {name}**"), "RETRIEVED_FACT", e["ID"]),
           ((("Pourquoi : " if fr else "Why: ") + e["Why"][lang]), "RETRIEVED_FACT", e["ID"])]
    if e["Exposure"] != "public" and s.port:
        t, _ = wall.tool("", subj.system)
        p = wall.Policy([wall.Rule(True, s.port, s.proto, wall.EXAMPLE_LAN, name), wall.Rule(False, s.port, s.proto, "", name)], tool=t, assumed_lan=True)
        text = wall.compile(p)
        if not wall.proved(p, text)[0]:
            out.append(((f"Et ne laisser entrer que ton réseau ({wall.SHOWN[t]} ; `{wall.EXAMPLE_LAN}` est un exemple) :" if fr else f"And let only your network in ({wall.SHOWN[t]}; `{wall.EXAMPLE_LAN}` is an example):") + "\n" + _code(text.split("\n"), "powershell" if t == "windows" else "bash"), "CALCULATED", "vint/host/wall.py"))
        out.append(((f"Puis vérifier depuis l'extérieur :" if fr else "Then check from outside:") + "\n" + _code([f"tcpcat SERVER -p {s.port}"]), "RETRIEVED_FACT", "vint/host/look.py"))
    r = _solution("guided", out, method="protect")
    r.data = {"protect": e["ID"]}
    return r


def _told(q, f, subj, history, fr):
    """Something told and nothing asked: "j'ai un serveur avec grafana sur le port 3000"."""
    s = subj.one
    if s is None or subj.earlier or s.entry is None or not re.search(TELLS, f) or re.search(ANYTHING_ASKED, f) or re.search(TROUBLE, f) or len(f.split()) > 25 or len(subj.services) > 6:
        return None
    lang = "fr" if fr else "en"
    known = [x for x in subj.services if x.entry is not None]
    items = "\n".join(f"- **{x.name(lang)}** ({x.port}/{x.proto}) : {x.entry['What']['FR']}" if fr else f"- **{x.name(lang)}** ({x.port}/{x.proto}): {x.entry['What']['EN']}" for x in known)
    out = [("C'est noté pour cette conversation :" if fr else "Noted for this conversation:", "USER_INPUT"), (items, "RETRIEVED_FACT", known[0].id),
           ("Tu veux savoir si c'est risqué, comment le protéger, ou comment vérifier ce qui est visible d'Internet ?" if fr else "Do you want to know whether it is risky, how to protect it, or how to check what the internet sees?", "INFERRED")]
    r = _solution("guided", out, method="told")
    r.data = {"told": True}
    return r
