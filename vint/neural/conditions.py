"""Whether the commands of an answer meet the conditions the user set.

A model reads "only on this machine" and writes the command everybody writes, open to the whole network. What the
command does can be read from it: who a published port is for, which side of "8080:3000" is the container's. broken()
says in words what does not hold, and the model writes again (vint/reasoning.py); when it still does not hold, the
answer is shown with the warning. An answer that also gives the right form is left alone: it is often explaining the
difference."""
import re

from vint.family import fold

REACH = r"(?:connect\w*|acced\w*|acces|voi(?:r|t|e|ent)|atteindre|joindre|reach\w*|access\w*|see(?:ing)?)\b"
NOBODY = r"(?<!une )(?<!chaque )(?<!toute )(?:personne|nobody|no one)(?: d'autre| else)?\b"
OTHERS = r"(?:les autres|quelqu'un|quiconque|tout le monde|others?|any(?:one|body)|every(?:one|body)|people)(?: d'autre| else)?\b"
WISH = r"(?:pour que|de sorte que|so that|so|(?:veux|voudrais|faut) que|want|make sure|assure-toi que)"
HERE = (r"\b(?:uniquement|seulement|juste|que|exclusivement|only|just|strictly) (?:(?:en|on|from|sur|depuis|a|to|for|pour) )?(?:local(?:ly)?\b|localhost|127\.0\.0\.1|(?:ce|cette|mon|ma|this|my|the same|la meme) (?:propre |own )?(?:pc|machine|poste|ordi\w*|mac|laptop|computer|host))"
        r"|\b(?:en local|local(?:ly)?|localhost|sur (?:ma machine|mon pc|ce pc)|on (?:my|this) (?:machine|laptop|pc|computer)) (?:seulement|uniquement|only)\b"
        # nobody else, as a wish: "personne ne peut se connecter" alone is a complaint, and asks for the opposite
        r"|\b" + NOBODY + r"[^.?!]{0,15}\b(?:puisse|doi(?:t|ve)|should|must|may|to)\b[^.?!]{0,20}\b" + REACH +
        r"|\b" + OTHERS + r"[^.?!]{0,15}\b(?:puissent pas|puisse pas|doi(?:t|vent) pas|shouldn't|mustn't|(?:should|must|may) not)\b[^.?!]{0,20}\b" + REACH +
        r"|\b" + WISH + r"\b[^.?!]{0,12}\b" + NOBODY + r"[^.?!]{0,40}\b" + REACH +
        r"|\b" + WISH + r"\b[^.?!]{0,12}\b" + OTHERS + r"[^.?!]{0,15}\b(?:pas|not|cannot|can't|won't)\b[^.?!]{0,20}\b" + REACH +
        r"|\b(?:sans que|pas que|eviter que|empecher(?: que?)?|without|don't want|do not want|not want|prevent\w*|stop\w*)\b[^.?!]{0,12}\b" + OTHERS + r"[^.?!]{0,40}\b" + REACH)
EASE = re.compile(r"\b(?:trouble|problem\w*|difficult\w*|issues?|mal|peine|besoin|need\w*)\b")  # "so no one has trouble connecting": the opposite wish
LOOPBACK = r"(?:127\.0\.0\.1|localhost|\[?::1\]?)"
PUBLISH = r"(?:(?:(?<![\w-])-p|--publish)[ =]?[\"']?|^[ \t]*-[ \t]+[\"']?(?=(?:[\d.]+:|\[[\da-f:]*\]:)?\d{2,5}:\d{2,5}(?:/\w+)?[\"']?[ \t]*(?:#.*)?$))"  # an option, or a line of a compose file
# one published port: (address or nothing, port of the machine, port of the container)
MAPPING = re.compile(PUBLISH + r"(?:([\d.]{7,15}|\[[\da-f:]*\]|localhost|\*):)?(\d{2,5}):(\d{2,5})\b(/udp\b)?", re.M)
OPEN_TO_ALL = [  # (what a command says, what makes it local, the option to write)
    (r"(http\.server\b(?:[ \t]+\d{2,5})?)(?![^\n`]*(?:--bind|-b)\b)", r"http\.server\b[^\n`]*(?:--bind|-b)[ =]" + LOOPBACK, "{0} --bind 127.0.0.1"),
    (r"((?:--(?:host|bind|address|listen|ip)|-b|-H)[ =]0\.0\.0\.0)", r"(?:--(?:host|bind|address|listen|ip)|-b|-H)[ =]" + LOOPBACK, "127.0.0.1"),
    (r"(--net(?:work)?[ =]host)\b", r"(?!)", "-p 127.0.0.1:…"),
]
INSIDE = r"\b(?:conteneur|container|service|pod|application|appli|app)\b[^.?!\n]{0,40}?\b(?:sur|on|port|ports?(?: is| est)?|ecoute(?: sur)?)(?: (?:le|the|port|is|est|du|:))* (\d{2,5})\b"
OUTSIDE = r"\b(?:le|port|on|the)? ?(\d{2,5}) (?:du|de (?:mon|la|ma)|sur (?:mon|le|la|ma)|on (?:my|the)|of (?:my|the)) (?:pc|machine|hote|host|laptop|poste|ordi\w*|mac|computer|serveur|server)\b"
FORWARD = re.compile(r"port-forward[^\n`]{0,80}?\s(\d{2,5}):(\d{2,5})\b")


def published(answer):
    """[(what is written, whether only this machine reaches it, port of the machine, port of the container, "/udp" or "")]"""
    return [((m.group(1) + ":" if m.group(1) else "") + f"{m.group(2)}:{m.group(3)}", bool(m.group(1) and re.fullmatch(LOOPBACK + r"|127\.[\d.]+", m.group(1))), m.group(2), m.group(3), m.group(4) or "") for m in MAPPING.finditer(answer)]


def _inside(answer, at):
    """Whether the command at this place runs in a container: on a line of docker or of a Dockerfile, or in a compose file."""
    start = answer.rfind("\n", 0, at) + 1
    while start > 0 and answer[:start - 1].endswith("\\"):  # a command written over several lines
        start = answer.rfind("\n", 0, start - 1) + 1
    line = answer[start:at]
    return bool(re.search(r"\b(?:docker|podman|kubectl|nerdctl)\b|^\s*(?:CMD|ENTRYPOINT|RUN)\b|^\s*(?:command|entrypoint|args)\s*:|^\s*-\s", line))


def _asked(question, history):
    """(the words of the user, whether only this machine is to get in, (port of the machine, port of the container) or None)"""
    said = fold(" . ".join([str(t["user"]) for t in history if isinstance(t, dict) and "user" in t][-4:] + [question])).replace("’", "'")
    inside, outside = re.findall(INSIDE, said), re.findall(OUTSIDE, said)
    right = (outside[0], inside[0]) if len(set(inside)) == 1 and len(set(outside)) == 1 and inside[0] != outside[0] else None
    return said, any(not EASE.search(m.group(0)) for m in re.finditer(HERE, said)), right


SERVES = r"\b(?:docker|podman|compose|conteneurs?|containers?|kubectl|kubernetes|http\.server|(?:petit )?serveur (?:web|http|de fichiers)|(?:web|http|file) server|publie\w*|publish\w*|heberg\w*|host(?:ing)?|serve[srz]?|servir|partag\w+|share)\b"


def told(question, history, lang="fr"):
    """What the model has to know before it writes, when the user set a condition its usual command does not meet:
    how these programs listen by default (docs.docker.com/engine/network/port-publishing, docs.python.org http.server)."""
    fr = lang == "fr"
    said, local, right = _asked(question, history)
    out = []
    if local and re.search(SERVES, said):
        out.append("Seule cette machine doit y accéder. Par défaut, un port publié par Docker (`-p A:B`, ou `ports:` dans un fichier compose) et la plupart des serveurs écoutent sur toutes les adresses : tout le réseau y entre. Il faut écrire l'adresse : `127.0.0.1:A:B` pour Docker, `--bind 127.0.0.1` ou l'option équivalente pour un serveur." if fr else
                   "Only this machine may reach it. By default a port published by Docker (`-p A:B`, or `ports:` in a compose file) and most servers listen on every address: the whole network gets in. The address has to be written: `127.0.0.1:A:B` for Docker, `--bind 127.0.0.1` or the like for a server.")
    if right:
        out.append(f"L'ordre est MACHINE:CONTENEUR, donc ici `{right[0]}:{right[1]}`." if fr else f"The order is MACHINE:CONTAINER, so here `{right[0]}:{right[1]}`.")
    return out


def broken(question, history, answer, lang="fr"):
    """What the commands of `answer` do against the conditions said in the conversation, in words; [] when nothing."""
    fr = lang == "fr"
    said, local_only, right = _asked(question, history)
    out, ports = [], published(answer)
    if local_only:
        here = {(host, kind) for _, local, host, _, kind in ports if local}  # written both ways: the answer explains the difference
        for text, local, host, to, kind in ports:
            if not local and (host, kind) not in here:
                host, to = right if right == (to, host) else (host, to)
                out.append(f"`{text}` ouvre à tout le réseau, alors que c'est demandé pour cette machine seulement : `127.0.0.1:{host}:{to}`" if fr else
                           f"`{text}` opens it to the whole network, while it is wanted on this machine only: `127.0.0.1:{host}:{to}`")
                break
        for wide, narrow, write in OPEN_TO_ALL:
            # a server started inside a container has to listen everywhere there: what counts is the port published, read above
            m = next((m for m in re.finditer(wide, answer) if not here or not _inside(answer, m.start())), None)
            if m and not out and not re.search(narrow, answer):
                narrower = write.format(m.group(1))
                out.append(f"`{m.group(0)}` ouvre à tout le réseau, alors que c'est demandé pour cette machine seulement : `{narrower}`" if fr else
                           f"`{m.group(0)}` opens it to the whole network, while it is wanted on this machine only: `{narrower}`")
                break
    if right:
        pairs = [(host, to) for _, _, host, to, _ in ports] + FORWARD.findall(answer)
        if right[::-1] in pairs and right not in pairs:
            out.append(f"ports inversés : c'est `{right[0]}:{right[1]}`, le port de la machine d'abord, puis celui du conteneur ou du service" if fr else
                       f"ports the wrong way round: it is `{right[0]}:{right[1]}`, the machine's port first, then the container's or the service's")
    return out
