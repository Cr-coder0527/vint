"""What a question would need to be answered, before anything is written.

Three kinds of question have no answer Vint could give, and its model used to write one anyway:

    here     the state of something Vint does not see (the user's machine, their network, another site) and that the
             message does not give: a version, an address, who is connected. The way to see it is given (vint/host/look.py).
    ahead    what has not happened yet: how many attacks tomorrow, which server first.
    person   who is behind an address, what someone wants.

It says nothing of a question that carries its data (a pasted output, a value told earlier) nor of one that asks what
something is, why, or how."""
import re

from vint.family import fold

MINE = r"\b(?:mon|ma|mes|notre|nos|my|our|chez moi)\b"
NOW = r"\b(?:en ce moment|la maintenant|maintenant|actuellement|a l'instant|aujourd'hui|ce soir|tout de suite|right now|currently|at the moment|today|tonight|at this moment)\b"
AHEAD = (r"\b(?:demain|la semaine prochaine|le mois prochain|l'annee prochaine|cette annee|dans (?:\d+|un|une|quelques) (?:jours?|semaines?|mois|ans?|annees?)|bientot|un jour|a l'avenir|tomorrow|next (?:week|month|year)|in (?:\d+|a few) (?:days|weeks|months|years)|this year|soon|someday|ever)\b")
WILL = r"\b(?:va(?:is|s)?|vont|sera|seront|aura|auront|risque\w* de|will|going to|gonna|is going|would)\b"
EVENT = r"\b(?:attaqu\w+|pirat\w+|hack\w+|tomb\w+|panne|planter|crash\w*|cass\w+|attack\w*|breach\w*|fail\w*|go down|break\w*|die|intrusion|vol\w*|infect\w*)\b"
QUANTITY = r"\b(?:combien|quand|lequel|laquelle|quels?|quelles?|qui|how many|how much|when|which|what|who)\b"
OTHER = r"\b(?:site|page|serveurs?|service|servers?|website|application|appli|app|banque|bank|facebook|google|youtube|netflix|instagram|whatsapp|discord|orange|free|sfr|bouygues|operateur|provider|fournisseur)\b"
DOWN = r"\b(?:en panne|hors (?:ligne|service)|down|offline|tombe|indisponible|unavailable|marche|fonctionne|working|up)\b"
WHO = r"\b(?:qui (?:m'a|m'ont|nous a|a (?:attaque|pirate|hacke|essaye|tente|scanne)|est derriere|se cache|me (?:scanne|attaque))|who (?:attacked|hacked|scanned|is (?:behind|attacking|scanning|hacking)|tried))\b"
PRIVATE = r"\b(?:quel(?:le)?s? (?:est|sont)|c'est quoi|donne[- ]moi|dis[- ]moi|tu connais|what(?:'s| is| are)|tell me|do you know|give me)\b[^.?!]{0,25}\b(?:mon|ma|mes|my|our|notre)\b"
SECRET = r"\b(?:mots? de passe|mdp|passwords?|code pin|identifiants?|cle (?:privee|wifi|wi-fi|de licence)|login|private key|pin)\b"
VALUE = r"\b(?:adresse|ip|mac|nom|version|modele|marque|debit|vitesse|temperature|charge|numero|serial|taille|address|name|model|brand|speed|load|temperature|number|size|uptime|consommation|usage)\b"
GIVEN = r"%|\bprobabilit\w+\b|\b\d{1,3}(?:\.\d{1,3}){3}\b|\btaux\b|\brate\b|\bprix\b|\bprice\b|€|\$"  # the message carries its data: something to compute
ASKS = r"\b(?:quel(?:le)?s? (?:est|sont)|combien|what(?:'s| is| are)|how (?:many|much|fast)|tu (?:connais|sais|vois)|do you (?:know|see))\b"
GENERAL = r"\b(?:pourquoi|why|comment (?:fonctionne|marche)|how does|difference|a quoi sert|what does|c'est quoi (?:un|une|le|la|l')\b|what is an?|en general|in general|meilleur|best|conseil\w*|recommand\w*|devrait|should)\b"


def kind(question):
    """"ahead", "person", "secret", "state", "other" (a third party's state) or "" for a question that can be answered."""
    f = fold(question)
    if len(f) > 260 or "\n" in question.strip() or re.search(GENERAL, f):
        return ""
    if re.search(WHO, f):
        return "person"
    if re.search(GIVEN, f):
        return ""
    if re.search(QUANTITY, f) and re.search(EVENT, f) and (re.search(AHEAD, f) or re.search(WILL, f)) or re.search(r"\best-ce que\b|\bwill\b|\bva(?:is|s)?-(?:t-)?(?:il|elle|je)\b", f) and re.search(EVENT, f) and (re.search(AHEAD, f) and re.search(WILL, f)):
        return "ahead"
    if re.search(PRIVATE, f) and re.search(SECRET, f):
        return "secret"
    if re.search(OTHER, f) and re.search(DOWN, f) and re.search(NOW + r"|\best[- ]?(?:il|elle|ce que)?\b[^.?!]{0,30}\ben panne\b|\bis\b[^.?!]{0,30}\bdown\b", f) and not re.search(r"\bmon (?:site|serveur|service)\b|\bmy (?:site|server|service|website)\b|\bje\b|\bi\b", f):
        return "other"
    if re.search(MINE, f) and (m := re.search(ASKS, f)) and (re.match(r"[^.?!,]{0,60}?" + VALUE, f[m.end():]) or re.search(NOW, f[m.start():])):
        return "state"
    if re.search(MINE, f) and re.search(NOW, f) and re.search(r"\best-ce que\b|\best-il\b|\bis\b|\bare\b|\bdoes\b|\by a-t-il\b|\bya\b", f):
        return "state"
    return ""


def say(k, fr):
    """[(text, origin)] of an honest answer, without the way to look, which comes after."""
    return {
        "ahead": ("Personne ne peut le savoir d'avance, et moi non plus : je préfère ne pas inventer un chiffre. Ce qui se mesure, c'est aujourd'hui : les portes ouvertes et les tentatives déjà reçues." if fr else
                  "Nobody can know that ahead of time, and neither can I: I would rather not make a number up. What can be measured is today: the open doors, and the attempts already received."),
        "person": ("Je ne peux pas le savoir : je ne vois pas ta machine, et ses journaux donnent des adresses, pas des personnes." if fr else
                   "I cannot know that: I do not see your machine, and its logs give addresses, not people."),
        "secret": ("Je ne le connais pas, et c'est voulu : je n'ai accès ni à tes mots de passe, ni à tes appareils." if fr else
                   "I do not know it, on purpose: I have access neither to your passwords nor to your devices."),
        "other": ("Je ne peux pas le voir d'ici : je tourne sur ta machine, sans aller regarder les sites." if fr else
                  "I cannot see that from here: I run on your machine and do not go and look at sites."),
        "state": ("Je ne peux pas le voir d'ici : je n'ai pas accès à ta machine ni à ton réseau." if fr else
                  "I cannot see that from here: I have no access to your machine or your network."),
    }[k]
