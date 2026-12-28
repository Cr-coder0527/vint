"""Troubleshooting that starts from a symptom alone: "je n'ai plus Internet", "mon serveur est inaccessible",
"mon VPN se déconnecte", "mes sites ne chargent plus", "mon réseau est lent".

detect() names the subject of a message that reports a problem of the user's own, or None (a question
about how something works is not a problem to troubleshoot). facts() reads what a message tells beyond
the settings: whether the other devices are affected, Wi-Fi or cable, the VPN, the error shown, the
results of a port test... ANSWERS reads a short reply ("oui", "non", "en Wi-Fi") as the answer to the
question it follows. HYPOTHESES gives, for each subject, the possible causes, what makes each more or
less likely and the question that tells them apart; QUESTIONS gives each question's words.

Nothing here is a canned answer: each cause comes with what supports it in the conversation, and a
cause without support stays "possible".
"""
import re

from vint.diag import systems

# ------------------------------------------------------------------ the subject
OWN = r"\b(?:je|j'|mon|ma|mes|chez moi|nous|notre|nos|on|i|i'm|my|our|we)\b"
SUBJECTS = {
    "vpn": r"\b(?:vpn|wireguard|openvpn|ipsec|strongswan|tunnel|forticlient|anyconnect|globalprotect)\b[^.?!\n]{0,50}(?:deconnect|se coupe|coupe|tombe|lache|decroche|drop|disconnect|keeps? (?:dropping|disconnecting)|cuts? out)"
           r"|(?:deconnect\w*|coupures?|drops?|disconnect\w*)[^.?!\n]{0,30}\b(?:vpn|wireguard|openvpn|ipsec|tunnel)\b",
    "server": r"\b(?:serveur|server|nas|site web|website|vps|machine distante|remote host)\b(?:[^.?!\n]|\.(?=\d)){0,40}(?:inaccessible|injoignable|ne repond (?:plus|pas)|hors ligne|down\b|unreachable|not reachable|not responding|offline)"
              r"|(?:n'arrive (?:plus|pas) a|impossible de|can(?:'t|not)|unable to) (?:joindre|acceder a|me connecter a|reach|access|connect to) (?:mon|ma|le|la|notre|my|our|the) (?:serveur|server|nas|site|website|vps)",
    "web": r"\b(?:sites?|pages?|navigateur|web ?sites?|browser|pages web)\b[^.?!\n]{0,30}(?:ne (?:se )?(?:charge|chargent|s'affiche|s'affichent|s'ouvre|s'ouvrent) (?:plus|pas)|won'?t load|don'?t load|doesn'?t load|not loading|won'?t open|don'?t open)"
           r"|\b(?:plus )?aucune? (?:site|page)s?(?: web)?\b[^.?!\n]{0,15}\bne (?:se )?(?:charge|s'affiche|s'ouvre|marche|fonctionne)|\bno (?:web ?site|website|web page|page) (?:loads|opens|works)\b",
    "slow": r"\b(?:reseau|connexion|internet|wi-?fi|debit|network|connection|download|telechargement)s?\b[^.?!\n]{0,25}(?:\blent\w*|\brame\w*|\bslow\w*|\bsluggish)|\blenteurs?\b|\bslowness\b|\b(?:ca|tout) rame\b"
            # a high ping is the same complaint: "mon ping est élevé", "latence énorme", "ça lag", "high ping"
            r"|\b(?:ping|latence|latency)\b[^.?!\n]{0,15}\b(?:eleve|haut|fort|enorme|monstrueu|horrible|high|huge)\w*"
            r"|\b(?:high|huge) (?:ping|latency)\b|\b(?:ca |je |il )?lag(?:ue|gue|s|ging)?\b",
    "internet": r"\b(?:plus|pas) (?:d'|de connexion a |acces a )?internet\b|\binternet(?: connection| access)? (?:ne (?:marche|fonctionne|passe) (?:plus|pas)|est (?:coupe|tombe|en panne)|(?:is )?(?:down|not working)|stopped working|doesn'?t work|does not work|isn'?t working)"
                r"|\b(?:connexion|connection) (?:internet )?(?:ne (?:marche|fonctionne|passe) (?:plus|pas)|est (?:coupee|tombee|en panne)|doesn'?t work|does not work|is down|stopped working)"
                r"|\bno (?:more )?internet\b|\bcan(?:'t|not) (?:get|connect) (?:on|to) the internet\b|\b(?:lost|without) (?:the )?internet\b|\bplus de connexion\b|\bpas de connexion\b",
}
# "Why does a VPN disconnect?" is general. "Why is the internet down?" reports a symptom.
KNOWLEDGE = r"^\s*(?:pourquoi (?:un|une)\b|comment (?:fonctionne|marche)|qu'est[- ]ce|c'est quoi|explique|why (?:does|do|is|are) (?:a|an)\b|how (?:does|do)|what (?:is|are))"


def detect(f):
    """The subject of a problem the user has, from the folded message; None for a question of knowledge."""
    if re.search(KNOWLEDGE, f) and not re.search(r"\b(?:mon|ma|mes|my|our|je|j'|i)\b", f):
        return None
    if re.search(r"\b(?:bad gateway|gateway time-?out|(?:error|erreur|http|code) 50[234])\b", f):
        return None  # a page came back to say so: the name resolves and the network works, the fault is behind the site
    from vint.diag.read import assertions, symptoms
    f = assertions(f)
    for name in ("vpn", "server", "web", "slow", "internet"):
        if re.search(SUBJECTS[name], f):  # a question of knowledge was set aside above
            return name
    observed = symptoms(f)
    for code, name in (("internet_ko", "internet"), ("names_ko", "web"), ("slow", "slow")):
        if code in observed and (code.endswith("_ko") or re.search(OWN, f)):
            return name
    return None


# ------------------------------------------------------------------ what a message tells
FACTS = [
    ("scope", "all", r"\b(?:tous|toutes) (?:les )?(?:appareils|machines|pc|ordinateurs|postes|telephones)\b(?![^.?!]{0,20}\b(?:marchent|fonctionnent|ont internet)\b)|\baucun (?:appareil|pc|ordinateur|poste)\b|\bpersonne n'a\b|\btoute la maison\b|\btout le monde\b"
                     r"|\bmeme (?:sur|avec) (?:mon|le) (?:telephone|portable|smartphone)\b|\b(?:mon )?(?:telephone|portable|smartphone) (?:non plus|aussi)\b|\ball (?:the )?devices\b|\bno device\b|\beveryone\b|\bevery device\b|\bmy phone (?:too|neither|as well)\b|\bthe whole (?:house|office)\b"),
    ("scope", "one", r"\bseulement (?:sur |avec )?(?:mon|ce|cet|cette|le|la)\b|\buniquement (?:sur |avec )?(?:mon|ce|cet|cette|le|la)\b|\bles autres\b[^.?!,;]{0,30}?\b(?:marchent|fonctionnent|ont (?:internet|acces|du reseau)|vont bien|sont ok|n'ont (?:aucun|pas de) (?:souci|probleme))"
                     r"|\b(?:mon |le )?(?:telephone|portable|smartphone) (?:marche|fonctionne|a internet)\b|\bonly (?:on )?(?:this|my)\b|\bother (?:devices|computers|machines|pcs) (?:work|are fine|have (?:internet|access))\b|\b(?:my )?phone (?:works|is fine|has internet)\b"),
    ("link", "wifi", r"\b(?:en|par|sur le|via|over|on) wi-?fi\b|\bsans fil\b|\bwireless\b"
                     # the Wi-Fi itself is what they complain about: they are on it
                     r"|\bwi-?fi\b[^.?!,;]{0,24}\b(?<!pas )(?<!not )(?:lente?|rame|saccade|coupe|deconnecte|instable|slow|drops?|laggy|unstable)\b"),
    ("link", "cable", r"\b(?:en|par|avec un|avec le|via) (?:cable|ethernet|filaire|rj45)\b|\bfilaire\b|\bwired\b|\b(?:over|via|by|on|with) (?:a |an )?(?:cable|ethernet)\b|\bplugged in\b"),
    ("vpn", "wireguard", r"\bwireguard\b|\bwg-quick\b"), ("vpn", "openvpn", r"\bopenvpn\b"), ("vpn", "ipsec", r"\bipsec\b|\bstrongswan\b|\bikev2\b|\bl2tp\b"),
    ("vpn", "other", r"\bforticlient\b|\banyconnect\b|\bglobalprotect\b"),
    ("pattern", "idle", r"\binactivit\w*|\bquand (?:je ne fais rien|il n'y a pas de trafic)|\bau repos\b|\bidle\b|\bwhen (?:i'?m|i am) not using\b|\bno traffic\b|\bsans trafic\b|\bapres un moment sans\b"),
    ("pattern", "transfer", r"\bgros (?:fichiers?|transferts?|telechargements?|envois?)\b|\b(?:large|big) (?:files?|transfers?|downloads?|uploads?)\b|\ben (?:telechargeant|copiant|envoyant)\b|\bwhile (?:downloading|copying|uploading)\b|\bpendant les transferts\b"),
    ("pattern", "regular", r"\btoutes les \d+ ?(?:s|sec|secondes|min|minutes|h|heures?)\b|\bevery \d+ ?(?:s|seconds|min|minutes|h|hours?)\b|\b(?:au bout|apres) (?:de )?\d+ ?(?:min|minutes|h|heures?)\b|\bafter \d+ ?(?:min|minutes|hours?)\b|\bregulierement\b|\ba heure fixe\b|\bregularly\b|\blike clockwork\b"),
    ("pattern", "random", r"\bau hasard\b|\baleatoire\w*|\bn'importe quand\b|\brandomly\b|\bat random\b|\bsans (?:raison|regle)\b"),
    ("underlay", "down", r"\binternet (?:coupe|tombe|saute|se coupe) aussi\b|\bje perds aussi internet\b|\b(?:also|too) lose (?:the )?internet\b|\binternet (?:drops|goes down|cuts out) too\b|\btout (?:coupe|tombe)\b"),
    ("underlay", "up", r"\binternet (?:continue|reste|marche toujours|fonctionne toujours|marche encore|fonctionne encore)\b|\binternet (?:still works|stays up|keeps working)\b|\bseul le vpn\b|\bonly the vpn\b"),
    ("where", "lan", r"\b(?:depuis|du|sur|dans) (?:le |mon |notre |ce )?(?:meme )?reseau local\b|\ben interne\b|\bfrom inside\b|\bsame network\b|\ben local\b|\bsur place\b|\bfrom the (?:same )?(?:lan|local network)\b|\blocally\b|\bfrom inside\b|\bdepuis le bureau\b"),
    ("where", "internet", r"\bdepuis (?:internet|l'exterieur|chez moi|la 4g|ma 4g|mon telephone en 4g)\b|\bde l'exterieur\b|\bfrom (?:outside|the internet|home|4g|my phone on 4g)\b|\bremotely\b"),
    ("error", "refused", r"\bconnection refused\b|\bconnexion refusee\b|\berr_connection_refused\b|\bactively refused\b|\brefuse activement\b|\bconnection was refused\b"),
    ("error", "timeout", r"\btimed out\b|\berr_connection_timed_out\b|\bdelai d'attente\b|\bconnexion a expire\b|\btime ?out\b"),
    ("error", "name", r"\bcould not resolve\b|\bname or service not known\b|\bnom introuvable\b|\bintrouvable\b|\bunknown host\b|\berr_name_not_resolved\b|\bdns_probe\w*|\bnxdomain\b|\bnon-existent domain\b|\bserver can'?t find\b"),
    ("error", "tls", r"\bcertificat\w*|\bcertificate\b|\berr_cert\w*|\bssl_error\w*|\bnet::err_cert"),
    ("error", "http5", r"\b50[0234]\b(?! ?(?:mb|ms|kb))|\bbad gateway\b|\bgateway time-?out\b|\bservice unavailable\b|\binternal server error\b"),
    ("sites", "some", r"\bcertains sites\b|\bquelques sites\b|\bsome (?:web)?sites\b|\bonly (?:some|one) (?:web)?sites?\b|\bun seul site\b|\bseulement (?:un|certains) sites?\b"),
    ("sites", "all", r"\b(?:tous les|aucun) sites?\b|\bno (?:web)?sites?\b|\ball (?:the )?(?:web)?sites\b|\bnone of the (?:web)?sites\b"),
    ("browser", "works", r"\b(?:un |l')?autre navigateur\b[^.?!\n]{0,12}\b(?:ca )?(?:marche|fonctionne|passe|charge)\b(?! pas)|\b(?:other|another) browser works\b|\b(?:marche|fonctionne) (?:avec|sous|dans) (?:firefox|chrome|edge|safari)\b|\bcurl (?:marche|fonctionne|works|repond)\b|\bhttp/[12](?:\.\d)? 200\b"),
    ("browser", "fails", r"\b(?:meme|aussi) (?:avec|sous) (?:firefox|chrome|edge|safari|un autre navigateur)\b|\b(?:other|another) browser (?:too|as well|also fails)\b|\bcurl:? \(\d+\)"),
    ("when", "evening", r"\ble soir\b|\ben soiree\b|\bheures? de pointe\b|\bin the evening\b|\bat night\b|\bpeak hours\b|\bentre \d+ ?h et \d+ ?h\b"),
    ("when", "always", r"\btout le temps\b|\btoute la journee\b|\ben permanence\b|\ball the time\b|\balways\b|\ball day\b"),
    ("listen", "no", r"\brien n'ecoute\b|\bn'ecoute (?:pas|plus|rien)\b|\bnothing (?:is )?listening\b|\bnot listening\b|\bservice (?:est )?(?:arrete|plante|stopped|dead|inactive)\b"),
    ("listen", "yes", r"\b(?:le service |il |ca )?ecoute bien\b|\b(?:is|it'?s) listening\b|\blistens on\b|\bservice (?:tourne|est actif|is running|is active)\b"),
    ("cable_test", "fast", r"\b(?:en|avec le|par|par le|en) cable\b[^.?!]{0,40}\b(?:rapide|normal|ok|marche bien|correct|bon)\b|\b(?:wired|ethernet|cable)\b[^.?!]{0,30}\b(?:fast|fine|normal|full speed)\b"),
    ("cable_test", "slow", r"\b(?:en|avec le|par|par le|en) cable\b[^.?!]{0,40}\b(?:aussi lent|lent aussi|pareil|meme chose|lent)\b|\b(?:wired|ethernet|cable)\b[^.?!]{0,30}\b(?:slow too|also slow|same|slow as well)\b"),
]


OTHER_DEVICE = r"\b(?:mon |le |un |du |sur (?:mon |le )?)?(?:telephone|portable|smartphone|tablette|phone|tablet)\b[^.?!,;]{0,12}\b(?:en|par|sur|on|over|via) (?:wi-?fi|cable|4g|5g|ethernet)\b"


def facts(f):
    """What the folded message tells beyond the settings: {fact: value}; the last mention wins."""
    own = re.sub(OTHER_DEVICE, lambda m: re.sub(r"wi-?fi|cable|ethernet", "-", m.group(0)), f)  # the phone's link is not this machine's
    for _, _, rx in [x for x in FACTS if x[0] == "cable_test"]:
        own = re.sub(rx, lambda m: "-" * len(m.group(0)), own)  # "en câble c'est rapide" is a test, not the machine's link
    out = {}
    for key, value, rx in FACTS:
        m = None
        for m in re.finditer(rx, own if key == "link" else f):
            pass
        if m is not None and (key not in out or m.start() > out[key][1]):
            out[key] = (value, m.start())
    return {k: v for k, (v, _) in out.items()}


YES = r"^\s*(?:oui|ouais|yes|yep|yeah|exact|affirmatif|bien sur|of course|si|tout a fait|correct)\b"
NO = r"^\s*(?:non|no|nope|pas du tout|absolument pas|not at all|negatif)\b"


def reply(f, question):
    """A short reply ("oui", "non") as the answer to the yes/no question it follows: {fact: value}."""
    spec = QUESTIONS.get(question)
    if not spec or spec.get("kind") != "yesno":
        return {}
    if re.search(YES, f):
        return dict(spec["yes"])
    if re.search(NO, f):
        return dict(spec["no"])
    return {}


# ------------------------------------------------------------------ the questions
def _addresses(system, fr):
    if system in systems.DESKTOPS:
        return {"windows": "`ipconfig /all`", "linux": "`ip addr` puis `ip route`" if fr else "`ip addr` then `ip route`",
                "macos": "`ifconfig` puis `netstat -rn`" if fr else "`ifconfig` then `netstat -rn`"}[system]
    if system:
        return f"`{systems.command(system, 'addresses', fr)}`"
    return ("`ipconfig /all` (Windows), `ip addr` et `ip route` (Linux), `ifconfig` et `netstat -rn` (macOS)" if fr else
            "`ipconfig /all` (Windows), `ip addr` and `ip route` (Linux), `ifconfig` and `netstat -rn` (macOS)")


def _ping(system, target):
    return systems.per_system(system, "ping", True, target=target)


def _port(system, host, port, fr):
    host, port = host or ("<serveur>" if fr else "<server>"), port or "<port>"
    win, nix = f"`Test-NetConnection {host} -Port {port}`", f"`nc -vz {host} {port}`"
    if system == "windows":
        return win
    if system in ("linux", "macos"):
        return nix
    return f"{win} (Windows), {nix} (Linux, macOS)"


def _logs(s, fr):
    if s.topic == "vpn":
        vpn = s.facts.get("vpn")
        cmd = {"wireguard": "`sudo wg show` (la ligne « latest handshake ») et `journalctl -u wg-quick@wg0`" if fr else "`sudo wg show` (the “latest handshake” line) and `journalctl -u wg-quick@wg0`",
               "openvpn": "le journal du client OpenVPN" if fr else "the OpenVPN client's log",
               "ipsec": "`journalctl -u strongswan` (ou le journal de l'équipement)" if fr else "`journalctl -u strongswan` (or the device's log)"}.get(vpn, "le journal du client VPN" if fr else "the VPN client's log")
        return (f"Colle les lignes du journal au moment d'une coupure : {cmd}. Elles disent qui a coupé, et pourquoi." if fr else
                f"Paste the log lines from the moment it drops: {cmd}. They tell who cut it, and why.")
    if s.topic == "server":
        return ("Sur le serveur, colle `ss -tlnp` (Linux) ou `netstat -ano` (Windows), et les dernières lignes du journal du service." if fr else
                "On the server, paste `ss -tlnp` (Linux) or `netstat -ano` (Windows), and the service's last log lines.")
    return ("Colle le résultat d'un test de débit en câble et en Wi-Fi, à la même heure." if fr else
            "Paste a speed test's result on a cable and on Wi-Fi, at the same hour.")


QUESTIONS = {  # key -> kind, the words (fr, en) from the session, and for yes/no the facts each answer gives
    "scope": {"kind": "yesno", "yes": {"scope": "one"}, "no": {"scope": "all"},
              "text": lambda s, fr: "Les autres appareils du même réseau (un téléphone en Wi-Fi, un autre PC) ont-ils Internet ?" if fr else
              "Do the other devices on the same network (a phone on Wi-Fi, another computer) have Internet?"},
    "slow_scope": {"kind": "yesno", "yes": {"scope": "all"}, "no": {"scope": "one"},
                   "text": lambda s, fr: "Les autres appareils sont-ils lents aussi ?" if fr else "Are the other devices slow too?"},
    "settings": {"kind": "command", "text": lambda s, fr: (f"Colle le résultat de {_addresses(s.system, fr)} : j'y lirai l'adresse, le masque, la passerelle et les DNS." if fr else
                                                          f"Paste the output of {_addresses(s.system, fr)}: I will read the address, mask, gateway and DNS servers in it.")},
    "link": {"kind": "choice", "text": lambda s, fr: "La machine est-elle en Wi-Fi ou en câble ?" if fr else "Is the machine on Wi-Fi or on a cable?"},
    "ping:public": {"kind": "command", "text": lambda s, fr: (f"Que donne {_ping(s.system, '1.1.1.1')} ? (une adresse publique : cela dit si le trafic sort, sans passer par le DNS)" if fr else
                                                             f"What does {_ping(s.system, '1.1.1.1')} give? (a public address: it tells whether traffic goes out, without DNS)")},
    "nslookup:default": {"kind": "command", "text": lambda s, fr: ("Et `nslookup example.com` ? (cela dit si la résolution des noms marche)" if fr else
                                                                  "And `nslookup example.com`? (it tells whether name resolution works)")},
    "where": {"kind": "choice", "text": lambda s, fr: ("Testes-tu depuis le même réseau local que le serveur, ou depuis Internet ?" if fr else
                                                      "Are you testing from the server's own local network, or from the Internet?")},
    "error": {"kind": "text", "text": lambda s, fr: (("Quelle est l'adresse (IP ou nom) du serveur, et quel message d'erreur exact s'affiche ?" if not s.facts.get("server") else
                                                      "Quel message d'erreur exact s'affiche ?" if s.facts.get("port") else "Quel message d'erreur exact s'affiche, et pour quel service (site web, SSH, autre port) ?") if fr else
                                                    ("What is the server's address (IP or name), and what exact error message do you get?" if not s.facts.get("server") else
                                                     "What exact error message do you get?" if s.facts.get("port") else "What exact error message do you get, and for which service (website, SSH, another port)?"))},
    "logs": {"kind": "text", "text": lambda s, fr: _logs(s, fr)},
    "port_test": {"kind": "command", "text": lambda s, fr: (f"Teste le port depuis le même endroit : {_port(s.system, s.facts.get('server'), s.facts.get('port'), fr)}." if fr else
                                                           f"Test the port from the same place: {_port(s.system, s.facts.get('server'), s.facts.get('port'), fr)}.")},
    "port_lan": {"kind": "command", "text": lambda s, fr: (f"Depuis une machine du réseau local du serveur, teste le même port avec son adresse locale : {_port(s.system, '<adresse locale>', s.facts.get('port'), fr)}. S'il répond de l'intérieur et pas de l'extérieur, c'est l'entrée du réseau qui bloque." if fr else
                                                          f"From a machine on the server's local network, test the same port with its local address: {_port(s.system, '<local address>', s.facts.get('port'), fr)}. If it answers from inside and not from outside, the network's edge blocks it.")},
    "ping:server": {"kind": "command", "text": lambda s, fr: (f"Que donne {_ping(s.system, s.facts.get('server') or '<serveur>')} ?" if fr else
                                                             f"What does {_ping(s.system, s.facts.get('server') or '<server>')} give?")},
    "vpn": {"kind": "choice", "text": lambda s, fr: "Quel VPN utilises-tu (WireGuard, OpenVPN, IPsec…) ?" if fr else "Which VPN do you use (WireGuard, OpenVPN, IPsec…)?"},
    "pattern": {"kind": "choice", "text": lambda s, fr: ("Se coupe-t-il à intervalle régulier, après un moment sans trafic, pendant les gros transferts, ou au hasard ?" if fr else
                                                        "Does it drop at a regular interval, after a while with no traffic, during large transfers, or at random?")},
    "underlay": {"kind": "yesno", "yes": {"underlay": "up"}, "no": {"underlay": "down"},
                 "text": lambda s, fr: ("Quand le VPN se coupe, Internet reste-t-il disponible sans le VPN ?" if fr else
                                        "When the VPN drops, does the Internet still work without it?")},
    "sites": {"kind": "choice", "text": lambda s, fr: "Tous les sites, ou seulement certains ?" if fr else "All websites, or only some?"},
    "browser": {"kind": "yesno", "yes": {"browser": "works"}, "no": {"browser": "fails"},
                "text": lambda s, fr: ("Un autre navigateur, ou la commande `curl -I https://example.com`, fonctionne-t-il ?" if fr else
                                       "Does another browser, or the command `curl -I https://example.com`, work?")},
    "when": {"kind": "choice", "text": lambda s, fr: "Est-ce lent tout le temps, ou à certaines heures (le soir) ?" if fr else "Is it slow all the time, or at some hours (in the evening)?"},
    "cable_test": {"kind": "text", "text": lambda s, fr: ("Branche la machine en câble directement sur la box : est-ce toujours lent ?" if fr else
                                                         "Plug the machine into the box with a cable: is it still slow?")},
}


# ------------------------------------------------------------------ the causes, for each subject
def _private(ip):
    try:
        import ipaddress
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _inside_open(s):
    """The port answers from inside the server's network, and not from outside: the edge blocks it."""
    res = [r for r in s.current_results() if r["test"] == "port"]
    return any(r["ok"] and _private(r["target"]) for r in res) and any(not r["ok"] and not _private(r["target"]) for r in res)


def _is(key, value):
    return lambda s: s.facts.get(key) == value


def _obs(test, target=None, ok=None, detail=None):
    def f(s):
        for r in s.current_results():
            if r["test"] == test and (target is None or r["target"] == target or (target == "public" and r.get("public")))\
                    and (ok is None or r["ok"] == ok) and (detail is None or r.get("detail") == detail):
                return True
        return False
    return f


# Each cause: its words, then (condition, effect, why) with effect "confirm" (certain), "support"
# (probable), "exclude"; then the questions that tell, in order; then the fix, once it is probable.
HYPOTHESES = {
    "internet": [
        ("isp", ("la box ou la connexion du fournisseur d'accès", "the box or the provider's connection"),
         [(_is("scope", "all"), "support", ("aucun appareil n'a Internet", "no device has Internet")),
          (_is("scope", "one"), "exclude", ("les autres appareils ont Internet : la box et la connexion marchent", "the other devices have Internet: the box and the connection work")),
          (_obs("router", ok=False), "confirm", ("la box indique elle-même que sa connexion est coupée", "the box itself shows its connection is down"))],
         ["scope", "router_status"],
         ("redémarrer la box ; si le voyant Internet reste rouge, appeler le fournisseur d'accès avec ce constat", "restart the box; if the Internet light stays red, call the provider with this finding")),
        ("machine", ("les réglages réseau de cette machine (adresse, passerelle, DNS)", "this machine's network settings (address, gateway, DNS)"),
         [(_is("scope", "one"), "support", ("seule cette machine est touchée", "only this machine is affected")),
          (_is("scope", "all"), "exclude", ("tous les appareils sont touchés : ce n'est pas propre à cette machine", "every device is affected: it is not this machine's own"))],
         ["scope", "settings"], None),
        ("link", ("le lien de cette machine (Wi-Fi ou câble)", "this machine's link (Wi-Fi or cable)"),
         [(_is("scope", "one"), "support", ("seule cette machine est touchée", "only this machine is affected")),
          (_is("scope", "all"), "exclude", ("tous les appareils sont touchés", "every device is affected"))],
         ["scope", "link", "settings"], None),
    ],
    "web": [
        ("dns", ("la résolution des noms (DNS)", "name resolution (DNS)"),
         [(_is("error", "name"), "support", ("le message dit que le nom est introuvable", "the message says the name cannot be found")),
          (lambda s: _obs("ping", "public", ok=True)(s) and _obs("dns", ok=False)(s), "confirm", ("une adresse publique répond mais `nslookup` échoue", "a public address answers but `nslookup` fails")),
          (_obs("dns", ok=True), "exclude", ("`nslookup` obtient une réponse", "`nslookup` gets an answer")),
          (lambda s: "names_ok" in s.symptoms, "exclude", ("tu dis l'avoir vérifié", "you say you checked it"))],
         ["ping:public", "nslookup:default"],
         ("mettre un autre serveur DNS (celui de la box, du fournisseur, ou un serveur public comme 1.1.1.1)", "set another DNS server (the box's, the provider's, or a public one like 1.1.1.1)")),
        ("no_internet", ("pas d'accès à Internet du tout", "no Internet access at all"),
         [(_obs("ping", "public", ok=False), "confirm", ("une adresse publique ne répond pas", "a public address does not answer")),
          (_obs("ping", "public", ok=True), "exclude", ("une adresse publique répond", "a public address answers"))],
         ["ping:public", "settings"], None),
        ("browser", ("le navigateur ou un proxy configuré dedans", "the browser, or a proxy set in it"),
         [(_is("browser", "works"), "confirm", ("un autre navigateur (ou curl) fonctionne", "another browser (or curl) works")),
          (_is("browser", "fails"), "exclude", ("un autre navigateur échoue aussi", "another browser fails too"))],
         ["browser"], ("vider le cache, désactiver les extensions et vérifier le proxy du navigateur", "clear the cache, disable the extensions and check the browser's proxy")),
        ("site_side", ("ces sites eux-mêmes, ou un filtrage sur le chemin", "those sites themselves, or filtering on the way"),
         [(_is("sites", "some"), "support", ("seuls certains sites échouent", "only some sites fail")),
          (_is("sites", "all"), "exclude", ("aucun site ne charge", "no site loads"))],
         ["sites"], None),
    ],
    "server": [
        ("name", ("le nom du serveur ne se résout pas (DNS)", "the server's name does not resolve (DNS)"),
         [(_is("error", "name"), "confirm", ("le message dit que le nom est introuvable", "the message says the name cannot be found")),
          (lambda s: bool(re.match(r"\d+\.\d+\.\d+\.\d+$", s.facts.get("server") or "")), "exclude",
           ("le serveur est donné par son adresse IP : aucun nom à résoudre", "the server is given by its IP address: no name to resolve"))],
         ["error"], ("vérifier l'enregistrement DNS du serveur, ou utiliser son adresse IP en attendant", "check the server's DNS record, or use its IP address meanwhile")),
        ("service", ("le service n'écoute pas sur ce port (arrêté, planté, ou il écoute ailleurs)", "the service is not listening on that port (stopped, crashed, or listening elsewhere)"),
         [(_is("listen", "no"), "confirm", ("sur le serveur, rien n'écoute sur ce port", "on the server, nothing listens on that port")),
          (_is("listen", "yes"), "exclude", ("le service écoute bien sur ce port", "the service does listen on that port")),
          (_is("error", "refused"), "support", ("la connexion est refusée : la machine répond, rien n'écoute sur ce port", "the connection is refused: the machine answers, nothing listens on that port")),
          (_obs("port", detail="refused"), "confirm", ("le test du port répond « connection refused »", "the port test says “connection refused”")),
          (_obs("port", ok=True), "exclude", ("le port répond", "the port answers"))],
         ["error", "port_test"], ("redémarrer le service et vérifier qu'il écoute sur ce port (`ss -tlnp` sous Linux, `netstat -ano` sous Windows)", "restart the service and check it listens on that port (`ss -tlnp` on Linux, `netstat -ano` on Windows)")),
        ("filtered", ("un pare-feu bloque ce port, ou le serveur est éteint", "a firewall blocks that port, or the server is off"),
         [(_inside_open, "exclude", ("le port répond depuis le réseau du serveur : le serveur et son pare-feu laissent passer", "the port answers from the server's network: the server and its firewall let it through")),
          (lambda s: s.facts.get("listen") == "yes" and _obs("port", ok=False)(s) and s.facts.get("where") != "internet", "confirm",
           ("le service écoute, et le port ne répond pas depuis le même réseau : un pare-feu le bloque", "the service listens, and the port does not answer from the same network: a firewall blocks it")),
          (lambda s: s.facts.get("error") == "timeout" and s.facts.get("where") != "internet", "support", ("la connexion expire sans réponse : rien ne répond, ou un pare-feu jette les paquets", "the connection times out: nothing answers, or a firewall drops the packets")),
          (lambda s: _obs("port", detail="timeout")(s) and s.facts.get("where") != "internet", "support", ("le test du port expire", "the port test times out")),
          (_obs("port", ok=True), "exclude", ("le port répond", "the port answers")),
          (_is("error", "refused"), "exclude", ("la connexion est refusée, donc la machine répond", "the connection is refused, so the machine answers"))],
         ["error", "port_test", "ping:server", "port_lan"], ("vérifier que le serveur est allumé, puis les règles du pare-feu pour ce port (sur le serveur et sur le chemin)", "check the server is on, then the firewall rules for that port (on the server and on the way)")),
        ("nat", ("la redirection de port ou le pare-feu à l'entrée du réseau du serveur", "the port forwarding or the firewall at the edge of the server's network"),
         [(lambda s: re.match(r"\d+\.\d+\.\d+\.\d+$", s.facts.get("server") or "") and _private(s.facts["server"]), "exclude",
           ("l'adresse du serveur est privée : on la joint de l'intérieur, sans redirection", "the server's address is private: it is reached from inside, with no forwarding")),
          (_inside_open, "confirm", ("le port répond depuis le réseau du serveur, pas depuis Internet : c'est l'entrée du réseau qui bloque", "the port answers from the server's network, not from the Internet: the network's edge blocks it")),
          (_is("where", "internet"), "support", ("cela échoue depuis Internet", "it fails from the Internet")),
          (_is("where", "lan"), "exclude", ("cela échoue aussi en local, donc pas seulement à l'entrée du réseau", "it also fails locally, so not only at the network's edge"))],
         ["where", "port_lan"], ("vérifier la redirection du port sur la box ou le routeur, et l'adresse IP publique actuelle", "check the port forwarding on the box or router, and the current public IP address")),
    ],
    "vpn": [
        ("underlay", ("la connexion Internet sous le VPN (Wi-Fi, 4G, box)", "the Internet connection under the VPN (Wi-Fi, 4G, box)"),
         [(_is("underlay", "down"), "support", ("Internet se coupe aussi", "the Internet drops too")),
          (_is("underlay", "up"), "exclude", ("Internet reste disponible quand le VPN se coupe", "the Internet stays up when the VPN drops"))],
         ["underlay"], ("stabiliser la connexion sous le VPN (câble plutôt que Wi-Fi, signal, box) : le VPN ne peut pas tenir mieux qu'elle", "make the connection under the VPN steady (cable rather than Wi-Fi, signal, box): the VPN cannot hold better than it")),
        ("keepalive", ("la traduction d'adresses (NAT) oublie le tunnel quand il ne passe rien", "the address translation (NAT) forgets the tunnel when nothing goes through"),
         [(_is("pattern", "idle"), "support", ("il se coupe après un moment sans trafic", "it drops after a while with no traffic")),
          (_is("pattern", "transfer"), "exclude", ("il se coupe pendant les transferts, pas au repos", "it drops during transfers, not when idle"))],
         ["underlay", "pattern", "vpn"], ("envoyer un paquet de maintien régulier : `PersistentKeepalive = 25` (WireGuard, section [Peer]), `keepalive 10 60` (OpenVPN), DPD (IPsec)",
                                         "send a regular keepalive: `PersistentKeepalive = 25` (WireGuard, [Peer] section), `keepalive 10 60` (OpenVPN), DPD (IPsec)")),
        ("mtu", ("des paquets trop grands pour le tunnel (MTU)", "packets too large for the tunnel (MTU)"),
         [(_is("pattern", "transfer"), "support", ("il se coupe ou se fige pendant les gros transferts", "it drops or hangs during large transfers")),
          (_is("pattern", "idle"), "exclude", ("il se coupe au repos, pas pendant les transferts", "it drops when idle, not during transfers"))],
         ["underlay", "pattern"], ("baisser la MTU du tunnel (par exemple `MTU = 1380` pour WireGuard, `tun-mtu 1400` ou `mssfix 1360` pour OpenVPN), puis réessayer un gros transfert",
                                   "lower the tunnel's MTU (for example `MTU = 1380` for WireGuard, `tun-mtu 1400` or `mssfix 1360` for OpenVPN), then try a large transfer again")),
        ("rekey", ("la renégociation des clés échoue à chaque échéance", "the key renegotiation fails at each lifetime"),
         [(lambda s: s.facts.get("pattern") == "regular" and s.facts.get("vpn") == "ipsec", "support", ("coupure à intervalle régulier sur un VPN IPsec", "drops at a regular interval on an IPsec VPN")),
          (_is("pattern", "regular"), "support", ("il se coupe à intervalle régulier", "it drops at a regular interval")),
          (lambda s: s.facts.get("pattern") in ("idle", "transfer", "random"), "exclude", ("les coupures ne suivent pas un intervalle fixe", "the drops do not follow a fixed interval"))],
         ["pattern", "vpn"], ("aligner les durées de vie des clés (lifetime) et les propositions de chiffrement des deux côtés, puis lire le journal au moment de la coupure",
                              "align the key lifetimes and the cipher proposals on both sides, then read the log at the time of the drop")),
    ],
    "slow": [
        ("wifi", ("le Wi-Fi (signal, interférences, canal encombré)", "the Wi-Fi (signal, interference, busy channel)"),
         [(lambda s: s.facts.get("link") == "wifi" and s.facts.get("cable_test") == "fast", "confirm", ("en câble c'est rapide, en Wi-Fi c'est lent", "on a cable it is fast, on Wi-Fi it is slow")),
          (_is("link", "wifi"), "support", ("la machine est en Wi-Fi", "the machine is on Wi-Fi")),
          (_is("cable_test", "slow"), "exclude", ("c'est lent aussi en câble", "it is slow on a cable too")),
          (_is("link", "cable"), "exclude", ("la machine est en câble", "the machine is on a cable"))],
         ["link", "cable_test"], ("rapprocher la machine de la box, changer de canal Wi-Fi ou passer en 5 GHz", "move closer to the box, change the Wi-Fi channel or use 5 GHz")),
        ("saturation", ("la ligne est saturée (fournisseur aux heures de pointe, ou un appareil qui télécharge)", "the line is saturated (the provider at peak hours, or a device downloading)"),
         [(_is("when", "evening"), "support", ("c'est lent surtout le soir", "it is slow mostly in the evening")),
          (_is("scope", "all"), "support", ("tous les appareils sont lents", "every device is slow")),
          (_is("scope", "one"), "exclude", ("seul cet appareil est lent", "only this device is slow"))],
         ["slow_scope", "when"], ("mesurer le débit en câble à différentes heures ; si c'est lent le soir sur tous les appareils, le signaler au fournisseur d'accès", "measure the speed on a cable at different hours; if every device is slow in the evening, report it to the provider")),
        ("device", ("cet appareil lui-même (carte réseau, pilote, logiciel qui consomme)", "this device itself (network card, driver, software using the link)"),
         [(_is("scope", "one"), "support", ("seul cet appareil est lent", "only this device is slow")),
          (_is("scope", "all"), "exclude", ("tous les appareils sont lents", "every device is slow"))],
         ["slow_scope", "link"], ("regarder ce qui utilise le réseau sur cet appareil, et mettre à jour le pilote de la carte réseau", "look at what uses the network on this device, and update the network card's driver")),
    ],
}
