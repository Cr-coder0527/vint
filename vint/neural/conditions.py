"""Whether the commands of an answer meet the conditions the user set.

A model reads "only on this machine" and writes the command everybody writes, open to the whole network. What the
command does can be read from it: who a published port is for, which side of "8080:3000" is the container's. broken()
says in words what does not hold, and the model writes again (vint/reasoning.py); when it still does not hold, the
answer is shown with the warning. An answer that also gives the right form is left alone: it is often explaining the
difference."""
import re

from vint.family import fold

HERE = (r"\b(?:uniquement|seulement|juste|que|exclusivement|only|just|strictly) (?:(?:en|on|from|sur|depuis|a|to|for|pour) )?(?:local\b|localhost|127\.0\.0\.1|(?:ce|cette|mon|ma|this|my|the same|la meme) (?:propre |own )?(?:pc|machine|poste|ordi\w*|mac|laptop|computer|host))"
        r"|\b(?:en local|local|localhost|sur (?:ma machine|mon pc|ce pc)|on (?:my|this) (?:machine|laptop|pc|computer)) (?:seulement|uniquement|only)\b"
        r"|\b(?:les autres|personne|nobody|no one|others?|anyone)\b[^.?!]{0,50}\b(?:pas|puisse\w*|peut|peuvent|can(?:not|'t)?|shouldn't|must not|else)\b[^.?!]{0,30}\b(?:connect\w*|acced\w*|acces|voir|atteindre|joindre|reach\w*|access|see)\b")
LOOPBACK = r"(?:127\.0\.0\.1|localhost|\[?::1\]?)"
PUBLISH = r"(?:(?<![\w-])-p|--publish)[ =][\"']?"
OPEN_TO_ALL = [  # (what a command says, what makes it local, the option to write)
    (PUBLISH + r"(\d{2,5}:\d{2,5})\b", PUBLISH + LOOPBACK + ":", "-p 127.0.0.1:{0}"),
    (r"(http\.server\b(?:[ \t]+\d{2,5})?)(?![^\n`]*(?:--bind|-b)\b)", r"http\.server\b[^\n`]*(?:--bind|-b)[ =]" + LOOPBACK, "{0} --bind 127.0.0.1"),
    (r"((?:--(?:host|bind|address|listen|ip)|-b|-H)[ =]0\.0\.0\.0)", r"(?:--(?:host|bind|address|listen|ip)|-b|-H)[ =]" + LOOPBACK, "127.0.0.1"),
    (r"(--net(?:work)?[ =]host)\b", PUBLISH + LOOPBACK + ":", "-p 127.0.0.1:…"),
]
INSIDE = r"\b(?:conteneur|container|service|pod|application|appli|app)\b[^.?!\n]{0,40}?\b(?:sur|on|port|ports?(?: is| est)?|ecoute(?: sur)?)(?: (?:le|the|port|is|est|du|:))* (\d{2,5})\b"
OUTSIDE = r"\b(?:le|port|on|the)? ?(\d{2,5}) (?:du|de (?:mon|la|ma)|sur (?:mon|le|la|ma)|on (?:my|the)|of (?:my|the)) (?:pc|machine|hote|host|laptop|poste|ordi\w*|mac|computer|serveur|server)\b"
PAIR = r"(?:" + PUBLISH + r"(?:[\d.]+:|localhost:)?|port-forward[^\n`]{0,80}?\s)(\d{2,5}):(\d{2,5})\b"


def broken(question, history, answer, lang="fr"):
    """What the commands of `answer` do against the conditions said in the conversation, in words; [] when nothing."""
    fr = lang == "fr"
    said = fold(" . ".join([str(t["user"]) for t in history if isinstance(t, dict) and "user" in t][-4:] + [question])).replace("’", "'")
    out = []
    if re.search(HERE, said):
        for wide, narrow, write in OPEN_TO_ALL:
            m = re.search(wide, answer)
            if m and not re.search(narrow, answer):
                right = write.format(m.group(1))
                out.append(f"`{m.group(0)}` ouvre à tout le réseau, alors que c'est demandé pour cette machine seulement : `{right}`" if fr else
                           f"`{m.group(0)}` opens it to the whole network, while it is wanted on this machine only: `{right}`")
                break
    inside, outside = re.findall(INSIDE, said), re.findall(OUTSIDE, said)
    if len(set(inside)) == 1 and len(set(outside)) == 1 and inside[0] != outside[0]:
        pairs = re.findall(PAIR, answer)
        if pairs and (inside[0], outside[0]) in pairs and (outside[0], inside[0]) not in pairs:
            out.append(f"ports inversés : c'est `{outside[0]}:{inside[0]}`, le port de la machine d'abord, puis celui du conteneur ou du service" if fr else
                       f"ports the wrong way round: it is `{outside[0]}:{inside[0]}`, the machine's port first, then the container's or the service's")
    return out
