"""A message about a network with several things to do: cut into operations, run in order on one graph, checked.

    items()    the message as numbered items and sentences, lines wrapped by hand joined again
    plan()     what each sentence is: it describes, changes, breaks or repairs the network, or asks something
    Run        two states and nothing else: `start`, the network as described, and `now`, with the simulated failures;
               every operation reads one of them and says which
    answer()   the Solution: one answer for each question, in the order they were asked; a question that found none is
               named, never dropped

Nothing here computes a path or a weak point: vint/topology.py does, and the drawing shows the same Topology object the
sentences were written from. A result about the state drawn is compared with what the drawing shows (coherent()).
"""
import re
from dataclasses import dataclass, field

from vint.solve import graph
from vint.solve.base import Solution, Statement
from vint.solve.num import fmt, fold, words_to_digits
from vint.topology import LEAVES, Topology, TopologyError, natural

MARK = re.compile(r"^\s*(?:(?:question|q|etape|étape|step)\s*)?(\d{1,2})\s*[.):]\s+(?=\S)|^\s*([a-h])\)\s+(?=\S)|^\s*[-*•▪–]\s+(?=\S)", re.I)
INLINE = re.compile(r"(?:(?<=^)|(?<=[\s.;:?!]))(\d{1,2})\)\s+(?=\S)")
IF = r"(?:et si|and if|what if|apres que|une fois que|des que|once|after|suppose(?: that)?|imagine(?: that)?|let's say(?: that)?|say(?: that)?|admett\w+ que|disons que|si jamais|if ever|si|s'il|s'ils|if|en cas de|in case of|quand|when|lorsque|sans(?! (?:aucun )?(?:rapport|lien|relation)\b)|without|(?:en )?suppos\w+ que|assuming(?: that)?|imagin\w+ que|avec (?=[^,?]*(?:en panne|coupee?s?|hors service)\b)|with (?=[^,?]*\b(?:down|failed|cut)\b))"
BECOMES = r"\b(?:passe\w*|grimpe\w*|climbs?|regl\w*|fixee?\w*|tune\w*|voit|sees?|devien\w*|goes?|went|becomes?|became|chang\w*|mont\w*|baiss\w*|augment\w*|drops?|rises?|is|est|vaut|now|maintenant|costs?|coute\w*|set|a|to)\b"
TIMES = r"\b(?:doubl\w*|tripl\w*|halv\w*|divise\w*|moitie)\b"
NEW_LINK = r"\b(?:nouve(?:au|l|lle)|deuxieme|second|new|extra|supplementaire) (?:lien|liaison|cable|fibre|link|fiber)\b|\b(?:je|on|nous|i|we|you) (?:re)?(?:li\w*|connect\w*|raccord\w*|link|join|cabl\w*|tir\w*|pos\w*|build|lay)\b"
FAIL_OF = r"\b(?:pannes?|coupures?|pertes?|defaillances?|arrets?|chutes?|failures?|loss|outages?)\b"
CUMUL = graph.CUMUL + r"|\b(?:ensuite|puis|encore un|another|then|en outre|par-dessus|deja en panne|already down)\b"
START_STATE = r"\b(?:etat (?:initial|normal|d'origine|de depart)|au depart|avant (?:la |les |toute |cette |ces )?(?:pannes?|coupures?|simulations?)|sans (?:aucune )?panne|en temps normal|initial state|before (?:the |any )?(?:failure|outage)s?|normally|(?:schema|synoptique|reseau|topologie) (?:initiale?|d'origine|original\w*))\b"
UNDO = r"\b(?:annul\w*|undo|revert\w*|reviens|revenir|retour|roll ?back|go back)\b|\b(?:schema|synoptique|reseau|topologie|diagram|network|topology) (?:initiale?|d'origine|de depart|original\w*)\b|\b(?:original|initial) (?:diagram|network|topology)\b"
THIS_ONE = r"\b(?:ce|cet|cette|this|that) (?:dernier |derniere |meme |same )?(?:routeurs?|points?|equipements?|noeuds?|switch|commutateurs?|appareils?|routers?|devices?|nodes?|liens?|liaisons?|links?)\b|\b(?:sa|its) (?:panne|perte|defaillance|failure|loss)\b|\b(?:le|du|the|of the) (?:points? uniques? de|single points? of)"
KEEP = r"\b(?:ne (?:modifie\w*|change\w*|touche\w*)|sans (?:modifier|changer|toucher)|don't (?:change|modify)|do not (?:change|modify)|without (?:changing|modifying)|garde\w* (?:le|l') ?(?:synoptique|schema|original))\b"
ONE_WAY = r"\bunidirection|\bsens unique|\bone[- ]way|\basymetri|\basymmetric|\bnon symetri"

# what a question is about; a sentence may ask for several, answered in this order
TOPICS = [
    ("propose", r"\b(?:propos\w*|sugger\w*|recommand\w*|conseill\w*|suggest\w*|recommend\w*|quel(?:le)?s? (?:nouve\w+ )?(?:lien|liaison|cable)s? (?:\w+ )?(?:ajouter|creer|poser|faut|faudrait|supplementaire)|ou (?:ajouter|poser)|(?:which|what) links? (?:\w+ )?(?:add|build|should)|where (?:to|should i) add"
                r"|(?:comment|facon|maniere|moyen|pour|how (?:to|can|do|could)|(?:best |a |any )?way|to) (?:\w+[ ']){0,3}?(?:supprimer|eliminer|corriger|reduire|eviter|remove|eliminate|fix|avoid) (?:ce |ces |le |les |this |the |un |a |any )?(?:points?|single|spof|maillons?|weak)|quel\w* (?:lien|liaison)s? (?:\w+ ){0,4}?(?:eliminer|supprimer|secours))"),
    ("count_paths", r"\b(?:combien|nombre)\b[^?.;]{0,30}?(?:\bde |\bd')(?!(?:plus|moins)\b(?! (?:courts?|couteux|chers?)\b))(?:(?!sauts?\b|hops?\b|liens?\b|routeurs?\b|equipements?\b|noeuds?\b)\w+ ){0,3}?(?:chemins?|routes?|itineraires?|trajets?)\b|\b(?:how many|number of) (?:(?!hops?\b|links?\b|routers?\b|devices?\b|nodes?\b)[\w-]+ ){0,4}?(?:paths?|routes?|ways)\b"),
    ("delta", r"\bde combien\b|\bby how much\b|\bhow much (?:more|less|extra|longer|higher)\b|\bcombien (?:de |en )?(?:plus|moins)\b|\bsurcouts?\b|\b(?:extra|additional) cost|\b(?:difference|ecart|hausse|augmentation|increase|rise) (?:de |du |in |of )?(?:the )?(?:couts?|costs?)\b"),
    ("changed", r"\bchange(?:-t-(?:il|elle)|nt-ils|nt-elles)\b|\b(?:does|do|will|would) [^?.]*\bchange\b|\b(?:reste|demeure)(?:nt)?(?:-t-(?:il|elle)|-ils|-elles)? (?:le |la )?(?:meme|identique|inchange)|\bsame (?:path|route)\b|\best-ce que [^?.]*\bchange\b"),
    ("lost", r"\b(?:combien|nombre|how many|number of|quel(?:le)?s|which)\b[^?.;]{0,25}?\b(?:communications?|paires?|pairs?|conversations?|echanges?)\b"),
    ("hops", r"\b(?:combien|nombre|how many|number of)\b (?:de |d')?(?:sauts?|hops?)\b"),
    ("unique", r"\b(?:chemins?|routes?|itineraires?|trajets?) uniques?\b|\b(?:un )?seul (?:chemin|itineraire|trajet)\b|\bune seule route\b|\b(?:only one|a single|a unique|unique|just one) (?:path|route|way)\b"),
    ("list_paths", r"\b(?:affich\w*|list\w*|donn\w*|montr\w*|enumer\w*|cit\w*|indiqu\w*|quels sont|show|give|what are|name)\b[^?.;]{0,40}?\b(?:chemins|itineraires|routes|paths|trajets)\b|\btous (?:ces|les) chemins\b|\ball (?:the |these |those )?(?:\w+ )?paths\b"),
    ("ecmp", r"\becmp\b|\bequilibrage\b|\bload[- ]?balanc|\brepartition de (?:la )?charge|\brepartir (?:la charge|le trafic)|\bpartage de charge|\bload[- ]?sharing"),
    ("real", r"\bconnectivite (?:physique|reelle|logique)|\bphysical(?:ly)?\b[^?.]{0,60}\b(?:logical|real|actual)|\bphysique(?:ment)?\b[^?.]{0,60}\b(?:logique|reel)"),
    ("separate", r"\bredondan|\bredundan|\bchemins? (?:disjoints?|independants?|separes?)|\b(?:disjoint|independent|separate) paths?|\bliens? de secours\b|\bsecours\b|\bbackup (?:path|link)s?|\bresilien"),
    ("spof", graph.WEAK + r"|\bpoints? (?:d'articulation|critiques?|de coupure)|\barticulation (?:points?|nodes?)|\bcut vert|\bequipements? critiques?|\bcritical (?:devices?|nodes?|routers?)|\bsans secours\b|\bno backup\b"),
    ("critical_links", r"\b(?:liens?|liaisons?|links?|cables?) (?:\w+ ){0,2}?(?:critiques?|critical|vita(?:l|ux)|vital|indispensables?|uniques?)\b|\bcritical links?|\bponts?\b(?! wi)|\bbridges? (?:link|edge)"),
    ("isolated", r"\bisole|\bisolated|\bpartition|\bcoupe en deux|\bcoupes? du\b|\bcut off\b|\bperdent\b|\bdeconnecte|\bdisconnected|\binaccessibles\b|\binjoignables\b|\b(?:combien|nombre|how many|number of)\b[^?.;]{0,20}?\b(?:parties|parts|morceaux|pieces|ilots|islands|segments isoles)\b"),
    ("reach", r"\b(?:peut|peuvent|pourra|pourront|pourrait|can|could|will|sait|arrive)\b[^?.;]{0,60}?\b(?:communiqu\w*|joindre|atteindre|parler|reach|talk|communicate|get to|echanger|acceder|access|envoyer|send)\b"
              r"|\b(?:existe-t-il|y a-t-il|reste-t-il|is there|are there|existe)\b[^?.;]{0,30}?\b(?:chemins?|paths?|routes?|acces|way)\b|\b(?:joignable|accessible|reachable|atteignable)\b|\bcommuniquent\b|\b(?:is|are|est|sont)\b[^?.;]{0,40}?\b(?:able|capables?|en mesure)\b|\bjoi(?:nt|gnent)-(?:il|elle)s?\b|\batteint-(?:il|elle)\b|\bhow (?:does|do|would|will|did) [^?.;]{1,40}? (?:reach|get to|talk to)\b|\b(?:atteint|atteignent|joint|joignent) (?:toujours|encore)\b|\best-ce que [^?.;]{1,40}? (?:atteint|atteignent|joint|joignent)\b|\b(?:does|do|did|will) [^?.;]{1,30}? (?:still )?reach\b|\btoujours (?:relies?|connectes?)\b|\bstill connected\b"
              r"|\b(?:moi|nous|verifie\w*|indique\w*|precise\w*|regarde\w*|tell me|check|see) (?:si|s'il|whether|if) [^?.;]{1,40}? (?:atteint|atteignent|joint|joignent|communiqu\w*|reach(?:es)?)\b"),
    ("best", r"\b(?:quel|quels|which|what|meilleure?s?|plus court|shortest|best|cheapest|lowest|optimal|nouveau|nouvel|new)\b[^?.;]{0,40}?\b(?:chemins?|itineraires?|routes?|trajets?|paths?)\b|\bpar ou\b|\b(?:chemins?|trafic|traffic|paquets?|packets?)\b[^?.;]{0,40}?\b(?:emprunt\w*|passe\w*|suit|suivr\w*|suivre|prend\w*|prendr\w*|take|takes|go|goes|follow)\b|\brecalcul\w*"
             r"|\b(?:quel\w*|which|what) (?:routeurs?|equipements?|routers?|devices?|nodes?|hops?) [^?.;]{0,30}?\b(?:travers\w*|cross\w*|passe\w*|on the (?:path|way))|\bcalcul\w* (?:le |the )?(?:plus court |shortest |best |meilleur )?(?:chemin|path|route)|\bcout (?:total|minimal|du chemin)|\btotal cost|\bdistance\b|\b(?:quel(?:le)?s?|combien|what|how much)\b[^?.;]{0,25}?\b(?:cout|coute|cost|metrique|metric)\b|\b(?:cout|cost|metrique|metric) (?:entre|between|de|from) |\bcomment (?:vont|va|circul\w*|transit\w*|passe\w*)\b|\bhow (?:do|does|will|would) (?:the )?(?:packets?|traffic|data) (?:still |then )?(?:get|go|travel|flow|move)\b|\b(?:son|its) (?:cout|cost)\b|\b(?:cout|cost) (?:du|de|of) (?:(?:the|ce|this|meilleur|best|new|nouveau) ){0,2}(?:chemin|trajet|path|route)\b"),
    ("impact", r"\bconsequence\w*|\bimpact\w*|\bque se passe|\bwhat happens|\bqu'arrive|\bqu'adviendrait|\bwhat would|\bque devien|\bwhat changes|\bque change|\bqu'est-ce qui change|\beffets?\b|\beffects?\b"),
    ("failed", r"\b(?:rouge|in red|surlign\w*|highlight\w*|mets? en evidence)\b|\b(?:affich\w*|montr\w*|show)\b[^?.;]{0,30}?\b(?:defaillante?s?|coupee?s?|en panne|failed|broken|down)\b"),
    ("count", r"\b(?:combien|nombre|how many|number of)\b[^?.;]{0,40}?\b(?:equipements?|appareils?|noeuds?|routeurs?|switch\w*|commutateurs?|serveurs?|ordinateurs?|pcs?|liens?|liaisons?|connexions?|devices?|nodes?|routers?|servers?|links?|computers?)\b"),
    ("draw", graph.DRAW + r"|\b(?:affich\w*|montr\w*|show)\b[^?.;]{0,30}?\b(?:equipements?|connexions?|liens|liaisons|devices?|links)\b"),
]
ASKS_SOMETHING = r"\?|^\W*(?:quel(?:le)?s?|combien|comment|pourquoi|what|which|how|why|who|where|when)\b"
ASKED = graph.ASKED
EXPLAINS = r"\b(?:expliqu\w*|explain|pourquoi|why|comment|how|justifi\w*|decri\w*|describe|c'est quoi|qu'est-ce qu|definis|what is an?)\b"
NOT_COUNTED = r"\b(?:faut|faudrait|besoin|needs?|needed|should|coute|cout|cost|prix|price|acheter|buy|heberger|supporte\w*|max\w*|par|per)\b"  # "combien de serveurs faut-il ?" is no count of the drawing
NEW = {"changed", "delta", "hops", "lost", "unique", "count_paths", "list_paths", "ecmp", "propose", "real", "separate", "failed", "critical_links"}  # what only this module answers


@dataclass
class Op:
    what: str  # describe, edit, fail, repair, ask, keep, note
    text: str
    label: str = ""
    asks: list = field(default_factory=list)
    if_: str = ""  # the condition of a question: "si R4 tombe"
    said: list = field(default_factory=list)  # filled when it runs: its statements
    result: dict = field(default_factory=dict)
    goes_on: bool = False  # "et de R2 à R5 ?": the last question, its hypothesis included, of another pair
    already: bool = False  # answered by the lines of the question before it
    follows: bool = False  # "lesquels ?": about the answer just before, on the same state
    unread: str = ""  # a condition that names a device and that nothing here understands: said, never skipped in silence


# ------------------------------------------------------------------ cutting the message
def items(text):
    """[(label, sentence)]: lines wrapped by hand are joined again; a numbered item keeps its number."""
    text = graph.apart(text.replace("’", "'").replace("\u00a0", " ").replace("\u202f", " ").replace("\r", ""))
    if not re.search(r"(?m)^\s*\d{1,2}\s*[.)]\s", text) and [m.group(1) for m in INLINE.finditer(text)][:2] == ["1", "2"]:
        text = INLINE.sub(lambda m: f"\n{m.group(1)}) ", text)  # "1) ... 2) ..." on one line
    blocks, label, open_ = [], "", False
    for line in text.split("\n"):
        if not line.strip():
            open_, label = False, ""
            continue
        m = MARK.match(line)
        if m:
            label = m.group(1) or m.group(2) or ""
            blocks.append([label, line[m.end():].strip()])
        elif open_ and not (_facts_line(line) or _facts_line(blocks[-1][1].split("\n")[-1])) and not re.search(r"[.?!:;]\s*$", blocks[-1][1]):
            blocks[-1][1] += " " + line.strip()
        else:
            blocks.append([label if open_ else "", line.strip()])
        open_ = True
    out = []
    for label, b in blocks:
        for x in re.split(r"(?<=[.?!;])\s+(?=[^\s\d]|\d+\s*[A-Za-z])", b):
            # "simule la perte de R2 dans ce réseau : R1-R2, R2-R3": what to do, then the network
            m = re.search(r":\s+", x)
            if m and not re.search(r"\d\s*$", x[:m.start()]) and len(graph.pairs_in(_norm(x[m.end():]))) >= 2 and not graph.pairs_in(_norm(x[:m.start()])):
                out += [(label, x[m.end():].strip()), (label, x[:m.start()].strip())]
                continue
            m = re.search(r"\s*:\s+(?=[^:]*\?\s*$)", x)  # "supprime R2 : combien de liens reste-t-il ?": an order, then its question
            if m and re.match(rf"\W*\w*(?:{'|'.join(ORDERS)}|supprim|retir|enlev|remov|delet|ajout|add|coup|cut|fail|met|take|retabl|remet|restor)", fold(x)):
                out += [(label, x[:m.start()].strip() + "."), (label, x[m.end():].strip())]
            elif x.strip():
                out.append((label, x.strip()))
    return out


def _facts_line(line):
    """A line that is a link and its cost, alone: "R1 — R2 : 10"."""
    return bool(re.match(rf"^\W*{graph.NAME}{graph.SEP}{graph.NAME}(?:{graph.SEP}{graph.NAME})*\s*(?:[:=(,;]?\s*(?:cout|coût|cost|metrique|métrique|metric)?\s*[:=]?\s*\d+\s*\)?)?\W*$", line.strip()))


def _norm(text):
    return graph.devices_folded(graph.spelled_out(graph.lower_letters(graph.mask_protocols(words_to_digits(text)))))


_THING = rf"(?:(?:le |la |l'|les |the |du |des )?(?:(?:lien|liaison|link|{graph.DEVICE}) )?(?:entre |between )?){graph.NAME}"
FAILED_ONE = re.compile(rf"\b(?:[Pp]annes?|[Cc]oupures?|[Pp]ertes?|[Dd][ée]faillances?|[Aa]rr[êe]ts?|[Cc]hutes?|[Ff]ailures?|[Ll]oss|[Oo]utages?) (?:\w+ ){{0,2}}?(?:de |du |des |d'|of |sur )+{_THING}(?:(?:\s*(?:,|-|–|—)\s*|\s+(?:et|and|puis|then)\s+)(?:de |du |of |celle de )?{_THING})*(?![\w-])")


def recosts(text):
    """Whether a clause gives a link another cost: "le coût de A-B passe de 10 à 30", "link A-B now costs 7"."""
    t = _norm(text)
    return any(re.match(rf"[^.;?]{{0,40}}?(?:{TIMES}|{BECOMES}[^.;?]{{0,20}}?(?<![\w-])\d)", fold(t[p.end:]))
               or re.search(r"\b(?:chang|mod|pass|met|mis|fix|regl|tun|set|rais|lower|augment|baiss|increas|reduc|reduis)\w* [^.;?]{0,20}?\b(?:cout|cost|metrique|metric)\b", fold(t[:p.start])) and re.match(r"[^.;?]{0,20}?(?<![\w-])\d", fold(t[p.end:]))
               or re.search(r"\b(?:chang|mod|pass|met|mis|fix|regl|tun|set|rais|lower|augment|baiss|increas|reduc|reduis)\w* [^.;?]{0,20}?$", fold(t[:p.start])) and re.match(r"[^.;?]{0,25}?\b(?:cout|cost|metrique|metric|poids|weight)\b[^.;?\d]{0,12}\d", fold(t[p.end:]))
               for p in graph.pairs_in(t))


def _links(f, text):
    """Whether a clause adds a link: "on ajoute", "a new link between", "A et C sont maintenant reliés"."""
    return re.search(graph.ADD, f) or re.search(NEW_LINK + r"|\b(?:sont|est|are|is) (?:maintenant |desormais |now )?(?:directement |directly )?(?:relie|connect|link|raccord)\w*", f) and graph.pairs_in(_norm(text))


def _changes(f, text):
    """Whether a condition changes something in the network: a failure, a repair, an edit, a cost."""
    return re.search(graph.DOWN + "|" + FAIL_OF + "|" + graph.UP + "|" + graph.ADD + "|" + graph.REMOVE + r"|\bsans\b(?! (?:aucun )?(?:rapport|lien|relation)\b)|\bwithout\b", f) or recosts(text) or _links(f, text)


GOES = (r"\b(?:envo\w*|send\w*|joindre|joint|reach\w*|paquets?|packets?|trafic|traffic|veu\w*|want\w*|part\w*|leaves?|all\w*|va|vais|vont|communi\w*|parl\w*|talk\w*|utilis\w*|us(?:e|es|ing)|ping\w*|peu\w*|can|could|connai\w*|knows?|"
        r"cherch\w*|look\w*|need\w*|besoin|regard\w*|compar\w*|gard\w*|keep\w*|sources?|destinations?|depart|arrivee|origine?|origin|ospf|bgp|rip|vlan|routes?|chemins?|paths?)\b")
STATES = r"\b(?:est|is|are|sont|a|ai|has|have|etait|was)\b"  # "R1 est le routeur principal": told, no change


def unread(text, top):
    """The part of a sentence that seems to change something about a known device, in words not understood: "si R2 se
    fait la malle, ...". It must be said: the result that follows does not count it."""
    f = fold(text)
    if len(f) != len(text) or _changes(f, text):
        return ""
    m = re.search(rf"(?:^|(?<=\W)){IF}\s+([^,:;?]+)", f)
    part = text[m.start(1):m.end(1)] if m else text if not re.search(ASKS_SOMETHING, f) else ""
    said = fold(part)
    if not part or len(part.split()) > 12 or not named(part, top)[1] or topics(part) or re.search(GOES + ("" if m else "|" + STATES) + "|" + graph.WIRED + "|" + graph.CONNECT, said) or any(graph.COST.match(_norm(part), p.end) for p in graph.pairs_in(_norm(part))):
        return ""
    return part.strip(" .") if re.search(r"[a-z]{3}", re.sub("|".join(re.escape(fold(x)) for x in sorted(top.nodes, key=len, reverse=True)), " ", said)) else ""


PRICE = r"\s*(?:avec |with |a |at )?(?:un |a |le |the )?(?:cout|cost|metrique|metric)s? ?(?:de |of |:|=)? ?\d+\s*(?:,|:(?!\s*\d))"


THEM = (r"^\W*(?:et |and )?(?:(?:quel(?:le)?s|qui) sont-(?:ils|elles)|lesquel(?:le)?s|lequel|laquelle|which (?:ones?|are they)|what are they|(?:cit|list|donn|affich|montr|nomm|enumer|indiqu)(?:e|er|ez)[- ](?:les|le|la)|"
        r"(?:list|name|show|give) (?:them|it)(?: all)?)\W*(?:s'il (?:te|vous) plait|please|tou(?:s|tes))?\W*$")


# "dis-moi si R1 est un point unique", "check whether R2 is redundant": "si" asks, it supposes nothing
WHETHER = (r"\b(?:dis|dites|indique|indiquez|precise|precisez|verifie|verifiez|regarde|regardez|montre|montrez|explique|expliquez|demande|sais|savez|savoir|determine\w*|"
           r"tell|check|see|know|say|determine|find out|show)(?:[- ](?:moi|nous|me|us))?\s*$")


def split_if(text):
    """(condition, question) of "si R4 tombe, R1 joint-il R6 ?" or "que devient R1 en cas de panne de R4 ?"."""
    f = fold(text)
    if len(f) != len(text):
        return "", text
    m = re.match(rf"^\W*(?:et |and |alors |mais |but |maintenant,? |now,? )?({IF}\b.*?)(?:,|:(?!\s*\d))\s*(.+)$", f)
    if m and _changes(m.group(1), text[m.start(1):m.end(1)]):
        more = re.match(PRICE, f[m.start(2):])  # "si on ajoute un lien entre A et B, coût 10, quel est ...?"
        cut = m.start(2) + more.end() - 1 if more else m.end(1)
        return text[m.start(1):cut], text[cut + 1:].lstrip() if more else text[m.start(2):]
    cuts = [m for m in re.finditer(r",|\s?:(?!\s*\d)", f) if "?" not in f[:m.start()]]
    for m in cuts:  # "the link R2-R4 goes down: what path is left ...?", without any "if"
        a, b = text[:m.start()], text[m.end():].lstrip()
        if re.match(r"\W*(?:cout|cost|metrique|metric)s? ?(?:de |of |:|=)? ?\d", fold(b)):
            continue  # "a new link between A and B, cost 10"
        if not re.match(rf"\W*(?:(?:et|and|alors|then|donc|so) )?(?:(?:a|de|par|to|from|at|in|by) )?(?:{ASKED}|cout|cost|est-ce|le (?:chemin|trafic|cout)|the (?:path|traffic|cost)|does|do|is|are|can|will|(?:{'|'.join(ORDERS)})\w*\b)", fold(b)) and not ("?" in f and m is cuts[-1]):
            continue
        t = _norm(a)
        if _changes(fold(a), a) and not re.search(ASKED, fold(a)) and re.search(rf"(?<![\w-]){graph.NAME}", t) and (recosts(a) or re.search(graph.ADD + "|" + NEW_LINK, fold(a)) and len(graph.pairs_in(t)) == 1 or not any(graph.COST.match(t, p.end) for p in graph.pairs_in(t))):
            return a, b
        break
    for m in re.finditer(rf"\b(?:{IF})\b", f):  # the first "si" that supposes: "vérifie si R1 atteint R5 quand R3 est coupé"
        if re.search(WHETHER, f[:m.start()].rstrip(" ,")):
            continue
        if _changes(f[m.start():], text[m.start():]):
            return text[m.start():], text[:m.start()].rstrip()
        break
    m = re.search(rf"{FAIL_OF} (?:\w+ ){{0,2}}?(?:de|du|des|d'|of|sur)\b.*$", f)  # "quel est l'impact d'une panne de R4 ?"
    if m and re.search(r"\?|" + graph.IMPACT, f) and not re.search(graph.WEAK, f):
        one = FAILED_ONE.search(text[m.start():])
        if one:  # "l'impact de la panne de R3 sur le trafic de R1 vers R4": R3 fails, R1 and R4 are what is asked about
            a, b = m.start() + one.start(), m.start() + one.end()
            return text[a:b], (text[:a].rstrip() + " " + text[b:].lstrip()).strip()
        return text[m.start():], text
    return "", text


def topics(text):
    f = fold(text)
    out = [k for k, p in TOPICS if re.search(p, f)]
    if "propose" in out:
        out = [k for k in out if k not in ("separate", "spof", "critical_links", "draw", "impact")]
    if "count_paths" in out or "list_paths" in out:
        out = [k for k in out if k not in ("best", "reach", "draw", "separate" if not re.search(r"redond|redund|disjoint|separ|independ", f) else "")]
    if "reach" in out and "best" in out and re.search(r"\b(?:existe-t-il|y a-t-il|reste-t-il|is there)\b", f) and not re.search(r"\b(?:quel|which|par ou)\b", f):
        out.remove("best")
    if "count_paths" in out and "count" in out and len(re.findall(r"\b(?:combien|nombre|how many|number of)\b", f)) == 1:
        out.remove("count")
    if "best" in out and re.search(r"\bavant et apres\b|\bbefore and after\b", f):
        out = ["delta", *[k for k in out if k != "delta"]]
    if "changed" in out:
        out = [k for k in out if k not in ("best", "delta", "impact")]
    if "delta" in out:
        out = [k for k in out if k not in ("best", "count_paths", "impact", "count")]
    if "lost" in out:
        out = [k for k in out if k not in ("impact", "isolated", "reach", "count")]
    if "isolated" in out:  # "combien d'équipements sont isolés ?" counts those, not the network's
        out = [k for k in out if k != "count"]
    if "hops" in out:
        out = [k for k in out if k not in ("best", "count_paths", "count", "reach")]
    if "unique" in out:
        out = [k for k in out if k not in ("reach", "best", "count_paths", "list_paths")]
    if "failed" in out:
        out = [k for k in out if k not in ("draw", "isolated")]
    if "count" in out and "draw" in out and "?" in text:
        out.remove("draw")
    if "isolated" in out and "reach" in out and not re.search(r"\b(?:peut|can|existe|y a-t-il|is there)\b", f):
        out.remove("reach")
    if "spof" in out and "separate" in out and not re.search(r"redond|redund|disjoint", f):
        out.remove("separate")
    return out


def plan(text):
    """[Op]: what each sentence of the message is."""
    from vint.solve import SELF, split_knowledge
    out, todo = [], []
    for label, s in items(text):  # "explique OSPF, puis calcule...": what asks for knowledge is a question of its own
        know, rest = split_knowledge(s)
        if know and rest and re.match(r"\W*(?:and|et)\b.*\b(?:it|that|its|son|sa|il|elle)\b", fold(know)) and re.search(r"\b(?:cout\w*|costs?|metrique|metric|longueur|length|sauts?|hops?)\b", fold(know)):
            know, rest = "", rest.rstrip(" ?.") + ", " + know  # "which route ..., and what does it cost?": one question
        todo += [(label, know, True)] * bool(know) + [(label, rest, False)] * bool(rest)
    for label, s, known in todo:
        f, t = fold(s), _norm(s)
        known = known and not (set(topics(s)) & {"reach", "best", "count_paths", "hops"} and len({w for w in re.findall(rf"(?<![\w-]){graph.NAME}(?![\w-])", t) if graph.is_name(w)}) > 1)  # "how does R1 reach R4?" is computed
        if known or re.match(rf"\W*(?:{EXPLAINS})", f) and not topics(s) and not graph.pairs_in(t):
            out.append(Op("keep" if re.search(SELF, f) else "ask", s, label))
            continue
        does = re.sub(rf"\b(?:\w+ )?(?:\w+ )?(?:{graph.WEAK})", " ", f)  # "removes the single point of failure": nothing fails, nothing is removed
        pairs = graph.pairs_in(t)
        cond, q = split_if(s)
        asks = topics(q if cond else s)
        if cond and not asks and not re.search(r"\w{3}", re.sub(r"\b(?:et|and|mais|but|alors|then|puis|maintenant|now|que|what)\b", "", fold(q))):  # "et si R2 tombe ?": the question before, asked again
            before = next((o for o in reversed(out) if o.what == "ask"), None)
            again = before is not None and before.asks and set(before.asks) <= (AGAIN if before.if_ else {"best", "reach", "count_paths", "hops", "ecmp", "delta", "changed"})
            asks, q = (list(before.asks), before.text) if again else (["impact"], q)
        after = bool(cond) or any(o.what in ("fail", "edit", "repair") for o in out)
        if after and "separate" in asks and not re.search(r"redond|redund|disjoint|independ|separ|resili|\bliens? de secours|\bbackup links?", f):
            asks = list(dict.fromkeys("best" if k == "separate" else k for k in asks))  # "le chemin de secours si R2 tombe": the one that is left, not two at once
        question = bool(re.search(ASKS_SOMETHING, f))
        costs = any(graph.COST.match(t, p.end) for p in pairs)
        if re.search(KEEP, f) and not question:
            op = Op("keep", s, label)
        elif question or cond and asks:
            op = Op("ask", q if cond else s, label, asks, cond)
        elif "propose" in asks:
            op = Op("ask", s, label, asks)
        elif cond or re.search(graph.DOWN, does) and not re.search(graph.NOT_DOWN, f) and "failed" not in asks and not costs:
            op = Op("fail", s, label, [k for k in asks if k not in ("best", "isolated", "draw", "reach")])
        elif re.search(graph.UP, f) and not costs:
            op = Op("repair", s, label)
        elif re.search(graph.ADD + "|" + graph.REMOVE + "|" + graph.RENAME, does):
            op = Op("edit", s, label)
        elif asks and not costs and not (asks == ["draw"] and pairs) and re.search(r"^\W*(?:\w+ ){0,2}?\w*(?:" + "|".join(ORDERS) + r")\w*", f) or asks and set(asks) & {"propose", "list_paths", "ecmp", "failed", "real"} and not pairs:
            op = Op("ask", s, label, asks)
        else:
            op = Op("describe", s, label, ["draw"] if "draw" in asks else [])
        out.append(op)
    return out


def asked_in(text):
    """What a message asks for or simulates, without what describes its network: its items keep their numbers."""
    return "\n".join((f"{o.label}. " if o.label else "") + (o.if_ + ", " if o.if_ and not o.text.startswith(o.if_) else "") + o.text for o in plan(text) if o.what in ("ask", "fail", "repair"))


AGAIN = {"changed", "delta", "lost", "hops", "count", "isolated", "impact", "reach", "best", "count_paths", "list_paths", "ecmp", "spof", "critical_links", "separate", "unique"}  # what may be asked again of another failure
ORDERS = ("affich", "montr", "gener", "dessin", "calcul", "propos", "sugger", "recommand", "list", "donn", "indiqu", "identifi", "analys", "determin", "trouv", "compar", "verifi", "distingu", "cre", "constru", "fai[st]", "simul", "evalu", "cit",
          "expliqu", "explain", "justifi", "decri", "describ", "show", "draw", "generat", "comput", "find", "giv", "propose", "suggest", "recommend", "identify", "check", "compare", "build", "make", "name", "tell", "dis", "precis", "cherch")


# ------------------------------------------------------------------ the devices a sentence names
def named(text, top):
    """(the sentence with each device under its id, [ids in the order they come]): "le serveur WEB" is WEB, "le
    pare-feu" is FW1 when the network has one only."""
    t = _norm(text)
    f = fold(t)
    if len(f) != len(t):
        f = t.lower()
    spots = []
    for n in top.nodes.values():
        for w in {n.id, n.label or n.id}:
            k = fold(w)
            for m in re.finditer(rf"(?<!\w){re.escape(k)}(?!\w)", f):
                if len(k) == 1 and t[m.start()] != w:
                    continue  # "a" is a word, "A" a device
                spots.append((m.start(), m.end(), n.id))
    by = {}
    for n in top.nodes.values():
        by.setdefault(n.type, []).append(n.id)
    ids = "|".join(re.escape(fold(i)) for i in sorted(top.nodes, key=len, reverse=True)) or "$^"
    for typ, pat in graph.DEVICES:
        for m in re.finditer(rf"\b(?:(?:le|la|l'|the|du|au|ce|cet|cette|this) ?)((?:{pat}))\b(?=\s+(?P<name>{ids})\b)?", f):
            if m.group("name"):
                spots.append((m.start(1), m.end("name") if m.end("name") > 0 else m.end(1), next(i for i in top.nodes if fold(i) == m.group("name"))))
            elif len(by.get(typ, ())) == 1 and not (typ == "lan" or m.group(1).endswith("s")):
                spots.append((m.start(1), m.end(1), by[typ][0]))
    out, at, seen = "", 0, []
    for a, b, i in sorted(spots, key=lambda x: (x[0], -x[1])):
        if a >= at:
            out, at = out + t[at:a] + i, b
            seen.append(i)
    return out + t[at:], seen


def _ends(text):
    """The two ends a short question names, before any network is known: "de R2 à R5"."""
    t = _norm(text)
    return [m.groups() for p in graph.ENDS for m in p.finditer(t) if all(graph.is_name(x) for x in m.groups())]


def ends_of(text, top):
    """[(source, destination)] a question is about, [] when it names no pair of devices."""
    t, seen = named(text, top)
    seen = list(dict.fromkeys(seen))
    if len(seen) < 2:
        return []
    if len(seen) > 2:  # "PC1, PC2 et PC3 peuvent-ils joindre Internet ?"
        return [(x, seen[-1]) for x in seen[:-1]] if re.search(TOPIC["reach"], fold(text)) else [(seen[0], seen[-1])]
    e = graph.ends_in(t, top, loose=True)
    return [e if e and set(e) == set(seen) else (seen[0], seen[1])]


TOPIC = dict(TOPICS)


def targets(text, top):
    """([devices], [links], [words]) that a sentence breaks or repairs; words: names the network does not have."""
    t, seen = named(text, top)
    links, unknown, alone = [], [], t  # alone: the sentence without its links, where a device is named for itself
    for p in graph.pairs_in(t):
        a, b = graph.find(top, p.a), graph.find(top, p.b)
        f = fold(t)
        wire = re.search(graph.WIRED + "|" + graph.CONNECT + r"|\binterconnexion|\brien ne passe\b|\b(?:nothing|no traffic) ", f[max(0, p.start - 45):p.end])
        if not (a and b):
            continue
        if p.how in ("chain", "joined") or wire:
            if top.link(a, b) is not None:
                links.append((a, b))
            else:
                unknown.append(graph.pair(a, b))
            alone = alone[:p.start] + " " * (p.end - p.start) + alone[p.end:]
    if alone != t:
        seen = [x for x in seen if re.search(rf"(?<![\w-]){re.escape(x)}(?![\w-])", alone)]
    names = [w for w in dict.fromkeys(re.findall(rf"(?<![\w-]){graph.NAME}(?![\w-])", t)) if graph.is_name(w) and re.search(r"\d$", w) and graph.find(top, w) is None]
    return list(dict.fromkeys(seen)), links, unknown + names


# ------------------------------------------------------------------ running
class Run:
    """The operations on two states of one network."""

    def __init__(self, start, lang, now=None):
        self.start, self.now = start, now or start.copy()
        self.lang, self.fr = lang, lang == "fr"
        self.pair = (start.source, start.target) if start.source and start.target else None
        self.against = None  # the state a "what if" starts from
        self.was = None  # the network before an edit of its costs or links, when there was one
        self.cut = None  # the last single point of failure found, for "ce point"
        self.asked = []  # (state, pair, Best): compared with the drawing at the end

    def L(self, fr, en):
        return fr if self.fr else en

    # ---- states
    def failures(self, top=None):
        top = top or self.now
        return graph.down_words(top, self.lang)

    def names(self, top):
        """What is down in a state, by name."""
        return [graph.pair(x.source, x.target) for x in top.links if x.status == "down"] + sorted(top.node_down, key=natural)

    def under(self, top):
        """How a result names the state it was computed on; nothing for the network as described."""
        w = self.failures(top)
        many = " et " in w or " and " in w
        return self.L(f"avec {w} en panne", f"with {w} down") if w else self.L("sans aucune panne", "with nothing down") if self.failures() else ""

    def broken(self, base, text):
        """(a copy of `base` with what the sentence breaks, what was broken, [Statement] for what is not there)."""
        top = base.copy()
        nodes, links, unknown = targets(text, top)
        said, which = [], []
        if not nodes and not links and not unknown and re.search(THIS_ONE, fold(text)):
            which = self.cut or (base.between(*self.pair)["nodes"] if self.pair else []) or base.analyse()["weak_nodes"]
            nodes = which if len(which) == 1 else []
        for n in nodes:
            if n not in top.node_down:
                top.node_down.add(n)
                said.append(n)
        for a, b in links:
            x = top.link(a, b)
            if x.status == "up":
                x.status = "down"
                said.append(graph.pair(a, b))
        wires, names, out = [x for x in unknown if "-" in x], [x for x in unknown if "-" not in x], []
        if wires:
            out.append(Statement(self.L(f"Il n'y a pas de lien **{', '.join(wires)}** dans ce réseau : rien n'est coupé à ce titre.", f"There is no link **{', '.join(wires)}** in this network: nothing was cut for it."), "UNKNOWN"))
        if names:
            out.append(Statement(self.L(f"Je ne trouve pas **{', '.join(names)}** dans ce réseau : rien n'est mis en panne pour ce nom.", f"**{', '.join(names)}** is not in this network: nothing was broken for that name."), "UNKNOWN"))
        if len(which) > 1:
            out.append(Statement(self.L(f"Plusieurs équipements conviennent ({', '.join(which[:8])}) : dis-moi lequel mettre en panne.", f"Several devices fit ({', '.join(which[:8])}): tell me which one to break."), "UNKNOWN"))
        return top, said, out

    def of(self, text, one=False):
        """The pairs a question is about: its own, else the last one."""
        got = ends_of(text, self.start)
        if got:
            self.pair = got[-1]
            return got[:1] if one else got[:6]
        return [self.pair] if self.pair else []

    # ---- one method a topic: [Statement], and op.result for the record
    def draw(self, op, top):
        return [Statement(self.L(f"Synoptique dessiné ci-dessous : {graph.summary(self.start, 'fr')}{', protocole ' + top.protocol if top.protocol else ''}.",
                                 f"The diagram is drawn below: {graph.summary(self.start, 'en')}{', protocol ' + top.protocol if top.protocol else ''}."), "USER_INPUT")]

    def count(self, op, top):
        f, words = fold(op.text), []
        whole, works = self.start, top.service()[0]
        nodes = {n: x for n, x in whole.nodes.items() if n not in top.node_down}
        links = [x for x in top.links if works(x)]
        off = len(whole.nodes) - len(nodes), len(whole.links) - len(links)
        kinds = [(t, p) for t, p in graph.DEVICES if t not in ("internet", "cloud", "lan", "as", "pop") and t != "router" and re.search(rf"\b(?:{p})\b", f)]
        if re.search(r"\brouteurs?\b|\brouters?\b", f):
            kinds.append(("router", ""))
        for typ, _ in kinds:
            n = [x.id for x in nodes.values() if x.type == typ]
            words.append(f"**{len(n)}** {self.L(TYPE_FR.get(typ, typ), TYPE_EN.get(typ, typ)).replace('(s)', 's' if len(n) > 1 or not self.fr and not n else '').replace('(es)', 'es' if len(n) != 1 else '')}" + (f" ({', '.join(n[:12])})" if n else ""))
        if re.search(r"\bequipements?|\bappareils?|\bnoeuds?|\bdevices?|\bnodes?", f) or not kinds and not re.search(r"\bliens?|\bliaisons?|\bconnexions?|\blinks?|\bconnections?", f):
            n = len(nodes)
            words.append(self.L(f"**{n} équipement{'s' if n > 1 else ''}** ({', '.join(list(nodes)[:20])})", f"**{n} device{'s' if n != 1 else ''}** ({', '.join(list(nodes)[:20])})"))
        if re.search(r"\bliens?|\bliaisons?|\bconnexions?|\blinks?|\bconnections?", f):
            m = len(links)
            words.append(self.L(f"**{m} liaison{'s' if m > 1 else ''}**", f"**{m} link{'s' if m != 1 else ''}**"))
        op.result = {"devices": len(nodes), "links": len(links)}
        u = self.L(f", hors pannes ({self.failures(top)})", f", failures aside ({self.failures(top)})") if any(off) else ""
        return [Statement((self.L("Il reste en service ", "Still in service: ") if u else self.L("Le réseau compte ", "The network has ")) + self.L(" et ", " and ").join(words) + u + ".", "CALCULATED")]

    def members(self, op, top):
        """The names behind the last count: "combien de routeurs ? lesquels ?"."""
        f, out = fold(op.asked.text), []
        works = top.service()[0]
        if re.search(r"\bliens?|\bliaisons?|\bconnexions?|\blinks?|\bconnections?", f):
            out = [graph.pair(x.source, x.target) for x in top.links if works(x)]
        else:
            kinds = [t for t, p in graph.DEVICES if t != "router" and re.search(rf"\b(?:{p})\b", f)] + ["router"] * bool(re.search(r"\brouteurs?\b|\brouters?\b", f))
            out = sorted((n for n, x in top.nodes.items() if n not in top.node_down and (not kinds or x.type in kinds)), key=natural)
        op.result = {"members": out}
        return [Statement((", ".join(f"**{x}**" for x in out[:60]) or self.L("Aucun", "None")) + ".", "CALCULATED")]

    def _best(self, top, s, d):
        """The best paths, or a Statement that says why there is none to give."""
        t = top.copy()
        t.source, t.target = s, d
        if t.metric is None:
            return None, [Statement(self.L(f"Je ne calcule pas de plus court chemin avec {t.protocol} : ce protocole ne choisit pas ses routes ainsi.", f"I compute no shortest path with {t.protocol}: it does not choose its routes that way."), "UNKNOWN")]
        lack = graph.missing_of(t, self.lang) if s not in t.node_down and d not in t.node_down else None
        if lack:
            return None, [Statement(self.L(f"Il me manque une donnée pour calculer {s} → {d} : **{lack}**.", f"One thing is missing to compute {s} → {d}: **{lack}**."), "UNKNOWN")]
        b = t.best()
        self.asked.append((top, (s, d), b))
        return b, []

    def _lines(self, top, s, d, words=""):
        b, no = self._best(top, s, d)
        if b is None:
            return b, no
        return b, [Statement(t, o) for t, o in graph.path_lines(top, b, self.lang)]

    def count_paths(self, op, top):
        out = []
        for s, d in self.of(op.text) or [None]:
            b, no = self._best(top, s, d)
            if b is None or not b.reachable:
                out += no or [Statement(self.L(f"**Aucun** : {d} est injoignable depuis {s} {self.under(top)}.", f"**None**: {d} is unreachable from {s} {self.under(top)}."), "CALCULATED")]
                op.result = {"count": 0, "pair": [s, d]}
                continue
            u = self.L(f"de coût {b.cost}", f"of cost {b.cost}") if b.metric == "cost" else self.L(f"de {graph.unit_of('hops', b.cost, 'fr')}", f"of {graph.unit_of('hops', b.cost, 'en')}")
            n = b.count
            out.append(Statement(self.L(f"**{fmt(n, 'fr')} chemin{'s' if n > 1 else ''}** {u}{' chacun' if n > 1 else ''} de {s} à {d}.", f"**{fmt(n, 'en')} path{'s' if n != 1 else ''}** {u}{' each' if n > 1 else ''} from {s} to {d}."), "CALCULATED"))
            op.result = {"count": n, "cost": b.cost, "pair": [s, d]}
        return out

    def unique(self, op, top):
        """Whether there is one way only: every device and link of the best path is one that no other way avoids."""
        out = []
        for s, d in self.of(op.text, one=True):
            b, no = self._best(top, s, d)
            if b is None or not b.reachable:
                return no or [Statement(self.L(f"**Aucun chemin** de {s} à {d}.", f"**No path** from {s} to {d}."), "CALCULATED")]
            g, way = top.between(s, d), b.paths[0]
            only = len(g["links"]) == len(way) - 1
            op.result = {"unique": only, "pair": [s, d], "best": b.count}
            if only:
                out.append(Statement(self.L(f"**Oui, un seul chemin** de {s} à {d} : {graph.arrow(way)}. Aucun autre passage n'existe sur ce schéma.", f"**Yes, one path only** from {s} to {d}: {graph.arrow(way)}. This diagram has no other way."), "CALCULATED"))
            elif b.count > 1:
                out.append(Statement(self.L(f"**Non** : {b.count} chemins équivalents ({self._cost(b)}) de {s} à {d}, " , f"**No**: {b.count} equal paths ({self._cost(b)}) from {s} to {d}, ") + " ; ".join(graph.arrow(p) for p in b.paths[:6]) + ".", "CALCULATED"))
            else:
                out.append(Statement(self.L(f"**Non** : le meilleur chemin est unique ({graph.arrow(way)}, {self._cost(b)}), mais une autre route existe s'il tombe.", f"**No**: the best path is the only one at that cost ({graph.arrow(way)}, {self._cost(b)}), but another way exists if it fails."), "CALCULATED"))
        return out

    def list_paths(self, op, top):
        out = []
        for s, d in self.of(op.text):
            b, no = self._best(top, s, d)
            if b is None or not b.reachable:
                out += no or [Statement(self.L(f"Aucun chemin de {s} à {d}.", f"No path from {s} to {d}."), "CALCULATED")]
                continue
            rows = [f"- **{graph.arrow(p)}** : " + (f"{graph.cost_words(top, p, 'cost')} = **{b.cost}**" if b.metric == "cost" else graph.unit_of("hops", b.cost, self.lang)) for p in b.paths]
            if b.more:
                rows.append(self.L(f"- … et {b.count - len(b.paths)} autres", f"- … and {b.count - len(b.paths)} others"))
            out.append(Statement("\n".join(rows), "CALCULATED"))
            op.result = {"paths": b.paths, "cost": b.cost, "pair": [s, d]}
        return out

    def best(self, op, top):
        out = []
        for s, d in self.of(op.text):
            b, lines = self._lines(top, s, d)
            out += lines
            if b is not None:
                op.result = {"paths": b.paths, "cost": b.cost, "pair": [s, d]}
                was, _ = self._best(self.start, s, d) if self.failures(top) else (None, None)
                if was is not None and was.reachable and b.reachable and b.cost > was.cost:
                    out.append(Statement(self.L(f"Avant la panne : {graph.arrow(was.paths[0])}, {self._cost(was)}.", f"Before the failure: {graph.arrow(was.paths[0])}, {self._cost(was)}."), "CALCULATED"))
        return out

    def _cost(self, b, bold=False):
        n = f"**{b.cost}**" if bold else b.cost
        return self.L(f"coût {n}", f"cost {n}") if b.metric == "cost" else graph.unit_of("hops", b.cost, self.lang)

    def hops(self, op, top):
        """How many links the traffic crosses: on the best path, whose cost is another figure."""
        out = []
        for s, d in self.of(op.text):
            b, no = self._best(top, s, d)
            if b is None or not b.reachable:
                out += no or [Statement(self.L(f"**Aucun chemin** de {s} à {d} {self.under(top)}".rstrip() + ".", f"**No path** from {s} to {d} {self.under(top)}".rstrip() + "."), "CALCULATED")]
                op.result = {"hops": None, "pair": [s, d]}
                continue
            n = sorted({len(p) - 1 for p in b.paths})
            u = self.under(top)
            words = self.L(" ou ", " or ").join(f"**{graph.unit_of('hops', x, self.lang)}**" for x in n)
            out.append(Statement(self.L(f"De {s} à {d}{' ' + u if u else ''} : {words}, par {graph.arrow(b.paths[0])}", f"From {s} to {d}{' ' + u if u else ''}: {words}, through {graph.arrow(b.paths[0])}")
                                 + (self.L(f" ({self._cost(b)})", f" ({self._cost(b)})") if b.metric == "cost" else "") + (self.L(f" ; {b.count} chemins équivalents.", f"; {b.count} equal paths.") if b.count > 1 else "."), "CALCULATED"))
            op.result = {"hops": n[0], "pair": [s, d]}
        return out

    def changed(self, op, top):
        """Whether the best path is still the same after a change."""
        base, out, all_ = self.base(top), [], []
        for s, d in self.of(op.text) if base is not None else []:
            (a, no), (b, no2) = self._best(base, s, d), self._best(top, s, d)
            if a is None or b is None:
                return no or no2
            same = a.reachable == b.reachable and sorted(a.paths) == sorted(b.paths)
            all_.append([s, d, not same, b.cost])
            if not a.reachable and not b.reachable:
                out.append(Statement(self.L(f"**Non** : {s} et {d} ne se joignaient déjà pas.", f"**No**: {s} and {d} did not reach each other before either."), "CALCULATED"))
            elif not b.reachable:
                out.append(Statement(self.L(f"**Oui** : il ne reste aucun chemin de {s} à {d} (avant : {graph.arrow(a.paths[0])}).", f"**Yes**: no path is left from {s} to {d} (before: {graph.arrow(a.paths[0])})."), "CALCULATED"))
            else:
                now = self.L(" ou ", " or ").join(f"**{graph.arrow(p)}**" for p in b.paths[:3])
                was = self.L(" ou ", " or ").join(graph.arrow(p) for p in a.paths[:3]) if a.reachable else self.L("aucun chemin", "no path")
                out.append(Statement(self.L(f"**Non**, le chemin de {s} à {d} reste {now}, {self._cost(b, True)}" + (f" au lieu de {a.cost}." if a.cost != b.cost else "."), f"**No**, the path from {s} to {d} is still {now}, {self._cost(b, True)}" + (f" instead of {a.cost}." if a.cost != b.cost else ".")) if same else
                                     self.L(f"**Oui**, de {s} à {d} : {now}, {self._cost(b, True)}, au lieu de {was}" + (f" ({self._cost(a)})." if a.reachable else "."),
                                            f"**Yes**, from {s} to {d}: {now}, {self._cost(b, True)}, instead of {was}" + (f" ({self._cost(a)})." if a.reachable else ".")), "CALCULATED"))
        op.result = {"changed": all_}
        return out

    def base(self, top):
        """The network a change is compared with: the one before the condition, the edit or the simulated failures."""
        same = lambda a, b: {x.ends: (x.cost, x.status) for x in a.links} == {x.ends: (x.cost, x.status) for x in b.links} and set(a.nodes) == set(b.nodes) and a.node_down == b.node_down
        order = (self.was, self.start, self.now) if top is self.now else (self.against, self.start, self.was, self.now)  # an edit said as done, or a "what if"
        return next((t for t in order if t is not None and not same(t, top)), self.against)  # a change that changes nothing is still compared

    def delta(self, op, top):
        """What a change adds to the cost of the best path, or takes from it."""
        base, out = self.base(top), []
        if base is None:
            return []
        for s, d in self.of(op.text, one=True):
            (a, no), (b, no2) = self._best(base, s, d), self._best(top, s, d)
            if a is None or b is None:
                return no or no2
            op.result = {"pair": [s, d], "before": a.cost, "after": b.cost}
            if not a.reachable or not b.reachable:
                return [Statement(self.L(f"**{s} ne joint plus {d}** {self.under(top)} : il n'y a plus de coût à comparer (il était de **{a.cost}**)." if a.reachable else f"{s} et {d} ne se joignaient déjà pas.",
                                         f"**{s} no longer reaches {d}** {self.under(top)}: there is no cost left to compare (it was **{a.cost}**)." if a.reachable else f"{s} and {d} did not reach each other before."), "CALCULATED")]
            k = b.cost - a.cost
            unit = "" if a.metric == "cost" else self.L(" sauts", " hops")
            what = self.L("Le coût", "The cost") if a.metric == "cost" else self.L("La longueur", "The length")
            if not k:
                out.append(Statement(self.L(f"**Rien ne change** de {s} à {d} : {a.cost}{unit} avant et après, par {graph.arrow(b.paths[0])}.", f"**Nothing changes** from {s} to {d}: {a.cost}{unit} before and after, through {graph.arrow(b.paths[0])}."), "CALCULATED"))
            else:
                op.result["delta"] = k
                out.append(Statement(self.L(f"**{abs(k)}{unit} de {'plus' if k > 0 else 'moins'}** de {s} à {d}. {what} passe de {a.cost} à **{b.cost}** : " + (f"toujours {graph.arrow(b.paths[0])}." if b.paths[0] == a.paths[0] else f"{graph.arrow(b.paths[0])} au lieu de {graph.arrow(a.paths[0])}."),
                                            f"**{abs(k)}{unit} {'more' if k > 0 else 'less'}** from {s} to {d}. {what} goes from {a.cost} to **{b.cost}**: " + (f"still {graph.arrow(b.paths[0])}." if b.paths[0] == a.paths[0] else f"{graph.arrow(b.paths[0])} instead of {graph.arrow(a.paths[0])}.")), "CALCULATED"))
        return out

    def reach(self, op, top):
        out, all_ = [], []
        for s, d in self.of(op.text):
            joined = any(s in p and d in p for p in top.parts())
            b, _ = self._best(top, s, d)
            far = b is not None and not b.reachable and joined  # RIP: over fifteen hops
            ok = joined and not far
            all_.append([s, d, ok])
            u = self.under(top)
            u = f" {u}" if u else ""
            if ok:
                way = b.paths[0] if b is not None else None
                out.append(Statement(self.L(f"**Oui** : {s} joint {d}{u}" + (f", par {graph.arrow(way)} ({self._cost(b)})." if way else "."), f"**Yes**: {s} reaches {d}{u}" + (f", through {graph.arrow(way)} ({self._cost(b)})." if way else ".")), "CALCULATED"))
            else:
                dead = [x for x in (s, d) if x in top.node_down]
                why = self.L(f"{dead[0]} est lui-même en panne", f"{dead[0]} itself is down") if dead else self.L(f"au-delà de la limite de {top.protocol}", f"over the limit of {top.protocol}") if far else self.L("il ne reste aucun chemin", "no path is left")
                out.append(Statement(self.L(f"**Non** : {s} ne joint plus {d}{u}, {why}.", f"**No**: {s} no longer reaches {d}{u}, {why}."), "CALCULATED"))
                if not dead and not far:
                    part = next((p for p in top.parts() if s in p), [s])
                    rest = sorted((x for x in part if x != s), key=natural)
                    out.append(Statement(self.L(f"{s} joint encore : {', '.join(rest[:12])}." if rest else f"{s} ne joint plus aucun équipement.", f"{s} still reaches: {', '.join(rest[:12])}." if rest else f"{s} reaches no device any more."), "CALCULATED"))
        op.result = {"reach": all_}
        return out

    def ecmp(self, op, top):
        out = []
        for s, d in self.of(op.text, one=True):
            b, no = self._best(top, s, d)
            if b is None or not b.reachable:
                return no or [Statement(self.L(f"**Non** : il n'y a plus de chemin de {s} à {d}.", f"**No**: no path is left from {s} to {d}."), "CALCULATED")]
            op.result = {"ecmp": b.count > 1, "pair": [s, d]}
            if b.count < 2:
                out.append(Statement(self.L(f"**Non** : un seul chemin a le coût minimal ({graph.arrow(b.paths[0])}, {self._cost(b)}). L'ECMP demande des coûts strictement égaux.",
                                            f"**No**: only one path has the lowest cost ({graph.arrow(b.paths[0])}, {self._cost(b)}). ECMP needs strictly equal costs."), "CALCULATED"))
                continue
            hops = top.copy().next_hops(s, d)
            at = " ; ".join(self.L(f"**{a}** répartit entre {' et '.join(x)}", f"**{a}** shares between {' and '.join(x)}") for a, x in hops.items())
            layer2 = [n for p in b.paths for n in p[1:-1] if top.nodes[n].type == "switch"]
            routed = [a for a in hops if top.nodes[a].type in ("router", "firewall", "l3switch", "box", "vpn", "internet")]
            if layer2 and not routed:
                out.append(Statement(self.L(f"**Pas tel quel** : {b.count} chemins sont égaux, mais ils se séparent sur des switchs de niveau 2 ({', '.join(a for a in hops)}). Le spanning-tree n'en laisse qu'un actif ; il faudrait du routage ou une agrégation de liens (LACP).",
                                            f"**Not as it is**: {b.count} paths are equal, but they split at layer 2 switches ({', '.join(a for a in hops)}). Spanning tree keeps only one active; routing or link aggregation (LACP) would be needed."), "INFERRED"))
                op.result["ecmp"] = False
                continue
            out.append(Statement(self.L(f"**Oui** : les {b.count} chemins ont le même coût ({b.cost}). La répartition se décide à chaque routeur : {at}." if b.metric == "cost" else f"**Oui** : les {b.count} chemins ont la même longueur. La répartition se décide à chaque routeur : {at}.",
                                        f"**Yes**: the {b.count} paths have the same cost ({b.cost}). Each router decides how to share: {at}." if b.metric == "cost" else f"**Yes**: the {b.count} paths have the same length. Each router decides how to share: {at}."), "CALCULATED"))
            out.append(Statement(self.L("En pratique, l'ECMP doit être actif sur ces routeurs, et la répartition se fait le plus souvent par flux : une même connexion garde un seul chemin.",
                                        "In practice ECMP must be enabled on these routers, and sharing is usually per flow: one connection keeps a single path."), "INFERRED"))
        return out

    def _whole(self, s=None, d=None):
        """The state to look for weak points in: with the failures while the devices asked about still reach each other,
        else the network before them, where the question has an answer."""
        if s is not None:
            return self.now if self.now.between(s, d)["joined"] else self.start
        return self.now if len(self.now.parts()) <= len(self.start.parts()) else self.start

    def _where(self, top):
        return self.L(" (réseau de départ, avant la panne simulée)", " (starting network, before the simulated failure)") if top is self.start and self.failures() else (f" ({self.under(top)})" if self.failures(top) else "")

    def spof(self, op, top):
        pairs = ends_of(op.text, self.start) or ([self.pair] if self.pair and re.search(r"\bentre (?:eux|ces|les deux)|\bbetween (?:them|these|the two)|\bce chemin|\bthis path", fold(op.text)) else [])
        f = fold(op.text)
        if not pairs:
            state = top if top is not self.now else self._whole()
            a = state.analyse()
            self.cut = a["weak_nodes"] or None
            op.result = {"nodes": a["weak_nodes"], "links": a["weak_links"]}
            lines = [Statement(t, o) for t, o in graph.weak_lines(state, self.lang)]
            w = self._where(state)
            if w and lines:
                lines[0] = Statement(lines[0].text.rstrip(".") + w + ".", lines[0].origin)
            return lines or [Statement(self.L("**Aucun point unique de défaillance**" + w + ".", "**No single point of failure**" + w + "."), "CALCULATED")]
        out = []
        for s, d in pairs[:1]:
            self.pair = (s, d)
            state = top if top is not self.now else self._whole(s, d)
            g, w = state.between(s, d), self._where(state)
            op.result = {"nodes": g["nodes"], "links": g["links"], "pair": [s, d]}
            if not g["joined"]:
                return [Statement(self.L(f"{s} et {d} ne se joignent déjà pas dans ce réseau.", f"{s} and {d} do not reach each other in this network."), "CALCULATED")]
            self.cut = g["nodes"] or None
            if g["nodes"]:
                names = ", ".join(f"**{n}**" for n in g["nodes"])
                many = len(g["nodes"]) > 1
                out.append(Statement(self.L(f"{names}{w} : tous les chemins de {s} à {d} pass{'ent' if True else ''} par {'eux' if many else 'lui'}, sa perte coupe la communication." if not many else f"{names}{w} : tous les chemins de {s} à {d} passent par chacun d'eux ; la perte d'un seul coupe la communication.",
                                            f"{names}{w}: every path from {s} to {d} goes through {'each of them; losing one' if many else 'it; losing it'} cuts them apart."), "CALCULATED"))
                if re.search(r"\brouteurs?\b|\brouters?\b", f) and any(state.nodes[n].type != "router" for n in g["nodes"]):
                    r = [n for n in g["nodes"] if state.nodes[n].type == "router"]
                    out.append(Statement(self.L(f"Parmi eux, routeur : {', '.join(r)}." if r else "Aucun d'eux n'est un routeur.", f"Of these, routers: {', '.join(r)}." if r else "None of them is a router."), "CALCULATED"))
            else:
                out.append(Statement(self.L(f"**Aucun équipement**{w} : {s} et {d} ont {len(g['paths'])} chemins sans équipement commun." if len(g["paths"]) > 1 else f"**Aucun équipement** entre {s} et {d}{w} : ils sont reliés directement.",
                                            f"**No device**{w}: {s} and {d} have {len(g['paths'])} paths with no device in common." if len(g["paths"]) > 1 else f"**No device** between {s} and {d}{w}: they are linked directly."), "CALCULATED"))
            if g["links"]:
                out.append(Statement(self.L("Liaisons sans secours sur ce trajet : ", "Links with no backup on the way: ") + ", ".join(f"**{graph.pair(*x)}**" for x in g["links"]) + ".", "CALCULATED"))
        return out

    def critical_links(self, op, top):
        pairs = ends_of(op.text, self.start)
        state = self._whole(*pairs[0]) if pairs else self._whole()
        links = state.between(*pairs[0])["links"] if pairs else state.analyse()["weak_links"]
        op.result = {"links": links}
        w = self._where(state)
        if not links:
            return [Statement(self.L(f"**Aucune liaison critique**{w} : la perte d'un seul lien ne coupe rien.", f"**No critical link**{w}: losing one link cuts nothing."), "CALCULATED")]
        return [Statement(self.L(f"Liaisons critiques{w}, dont la perte coupe le réseau : ", f"Critical links{w}, whose loss splits the network: ") + ", ".join(f"**{graph.pair(*x)}**" for x in links[:20]) + ".", "CALCULATED")]

    def separate(self, op, top):
        pairs = ends_of(op.text, self.start) or ([self.pair] if self.pair else [])
        if not pairs or not ends_of(op.text, self.start) and re.search(r"\breseau\b|\bnetwork\b|\binfrastructure\b", fold(op.text)):
            return self.spof(op, top)
        s, d = pairs[0]
        self.pair = (s, d)
        state = top if top is not self.now else self._whole(s, d)
        g, w = state.between(s, d), self._where(state)
        op.result = {"paths": g["paths"], "nodes": g["nodes"], "links": g["links"], "pair": [s, d]}
        if not g["joined"]:
            return [Statement(self.L(f"{s} et {d} ne se joignent pas{w}.", f"{s} and {d} do not reach each other{w}."), "CALCULATED")]
        n = len(g["paths"])
        if n > 1:
            out = [Statement(self.L(f"**Oui, redondant**{w} : {n} chemins de {s} à {d} sans équipement commun, " if not g["links"] else f"**En partie**{w} : {n} chemins de {s} à {d}, ", f"**Yes, redundant**{w}: {n} paths from {s} to {d} with no device in common, " if not g["links"] else f"**Partly**{w}: {n} paths from {s} to {d}, ")
                             + " ; ".join(graph.arrow(p) for p in g["paths"]) + ".", "CALCULATED")]
        else:
            what = [f"**{x}**" for x in g["nodes"]] + [f"**{graph.pair(*x)}**" for x in g["links"]]
            out = [Statement(self.L(f"**Non, pas de redondance complète**{w} entre {s} et {d} : la perte de {' ou de '.join(what)} suffit à les couper.", f"**No, not fully redundant**{w} between {s} and {d}: losing {' or '.join(what)} is enough to cut them."), "CALCULATED")]
        self.cut = g["nodes"] or None
        return out

    def isolated(self, op, top):
        """Who reaches no one any more, and the parts of the network: the answer first, its number when it is asked for."""
        parts = [sorted(p, key=natural) for p in top.parts()]
        alone = [p[0] for p in parts if len(p) == 1 and len(self.start.nodes) > 1]
        op.result = {"parts": parts, "isolated": alone}
        u = self.under(top)
        u = f" {u}" if u else ""
        f, out = fold(op.text), []
        n, whole = len(parts), "**une seule partie**" if self.fr else "**one part**"
        said = Statement(self.L(f"Le réseau est coupé en **{n} parties**{u} : ", f"The network is split into **{n} parts**{u}: ") + " | ".join(", ".join(p[:12]) + ("…" if len(p) > 12 else "") for p in parts[:8]) + ".", "CALCULATED") if n > 1 else \
            Statement(self.L(f"Le réseau tient en {whole}{u} : tous ceux qui restent se joignent encore.", f"The network is in {whole}{u}: those left still reach each other."), "CALCULATED")
        if alone:
            k = len(alone)
            who = Statement((self.L(f"**{k} équipement{'s' if k > 1 else ''} isolé{'s' if k > 1 else ''}**{u} : ", f"**{k} device{'s' if k > 1 else ''} isolated**{u}: ")) + ", ".join(f"**{x}**" for x in alone[:20]) + ".", "CALCULATED")
        else:
            who = Statement(self.L(f"**Aucun équipement isolé**{u}.", f"**No device is isolated**{u}."), "CALCULATED")
        out += [said, who] if re.search(r"\bparties?\b|\bparts?\b|\bmorceaux\b|\bpieces\b|\bpartition", f) and "isol" not in f else [who, said]
        if not alone and n == 1:
            out = [Statement(out[0].text.rstrip(".") + self.L(" : ", ": ") + self.L("tous ceux qui restent se joignent encore.", "those left still reach each other."), "CALCULATED")] if out[0] is who else out[:1]
        net = [n for n, x in top.nodes.items() if x.type == "internet" and n not in top.node_down]
        off = [n for p in parts for n in p if net and not set(net) & set(p)]
        if off and set(off) != set(alone):
            out.append(Statement(self.L("Sans accès à Internet : ", "Without Internet access: ") + ", ".join(sorted(off, key=natural)[:20]) + ".", "CALCULATED"))
        return out

    def lost(self, op, top):
        """How many pairs of devices no longer reach each other, and which: those out of service are not counted."""
        base = self.start if top is self.now else getattr(self, "against", None) or self.start
        up = [n for n in base.nodes if n in top.nodes and n not in top.node_down and n not in base.node_down]
        was, now = ({n: i for i, p in enumerate(t.parts()) for n in p} for t in (base, top))
        cut = [(a, b) for i, a in enumerate(up) for b in up[i + 1:] if was[a] == was[b] and now[a] != now[b]]
        k, u = len(cut), self.under(top)
        u = f" {u}" if u else ""
        op.result = {"lost": k}
        if not cut:
            return [Statement(self.L(f"**Aucune communication perdue**{u} : tous les équipements qui restent se joignent encore.", f"**No communication lost**{u}: the devices left still reach each other."), "CALCULATED")]
        return [Statement(self.L(f"**{k} communication{'s' if k > 1 else ''} perdue{'s' if k > 1 else ''}**{u} : ", f"**{k} communication{'s' if k > 1 else ''} lost**{u}: ") + ", ".join(f"{a} ↔ {b}" for a, b in cut[:12]) + (" …" if k > 12 else "") + ".", "CALCULATED"),
                Statement(self.L("Comptées entre les équipements encore en service, une par paire.", "Counted between the devices still in service, one for each pair."), "ASSUMPTION")]

    def impact(self, op, top):
        self.of(op.text, one=True)  # "... sur le trafic de R1 vers R4": the pair it is about
        base = self.start if top is self.now else getattr(self, "against", None) or self.start
        try:
            lines = [Statement(t, o) for t, o in graph.effects(base, top, self.lang) if not t.startswith(("Paires qui", "Pairs that", "Hors service", "Out of service"))]  # the parts say it already
        except TopologyError:
            return []
        net = [n for n, x in top.nodes.items() if x.type == "internet" and n not in top.node_down]
        parts = top.parts()
        off = sorted((n for p in parts for n in p if net and not set(net) & set(p)), key=natural)
        was = {n for p in base.parts() if set(net) & set(p) for n in p}
        if [n for n in off if n in was]:
            lines.append(Statement(self.L("Sans accès à Internet : ", "Without Internet access: ") + ", ".join(off[:20]) + ".", "CALCULATED"))
        op.result = {"parts": [sorted(p, key=natural) for p in parts]}
        if self.pair and self.pair[0] in top.nodes and self.pair[1] in top.nodes and "reach" not in op.asks and "best" not in op.asks and top.metric is not None:
            s, d = self.pair
            b, _ = self._best(top, s, d)
            if b is not None:
                lines.append(Statement(self.L(f"{s} → {d} : {graph.arrow(b.paths[0])}, {self._cost(b, True)}." if b.reachable else f"{s} → {d} : plus aucun chemin.", f"{s} → {d}: {graph.arrow(b.paths[0])}, {self._cost(b, True)}." if b.reachable else f"{s} → {d}: no path left."), "CALCULATED"))
        return lines

    def failed(self, op, top):
        w = self.names(self.now)
        if not w:
            return [Statement(self.L("Rien n'est en panne sur ce schéma.", "Nothing is down on this diagram."), "USER_INPUT")]
        op.result = {"down": w}
        w = ", ".join(f"**{x}**" for x in w)
        return [Statement(self.L(f"En rouge et en pointillés sur le schéma ci-dessous : {w}.", f"In red, dashed, on the diagram below: {w}."), "USER_INPUT")]

    def propose(self, op, top):
        pairs = ends_of(op.text, self.start) or ([self.pair] if self.pair and (self.cut or re.search(r"\bce\b|\bcette\b|\bthis\b|\bentre\b|\bbetween\b", fold(op.text))) else [])
        if not pairs:
            return self._propose_all(op)
        s, d = pairs[0]
        state, lead = self._whole(s, d), []
        if op.if_ and top is not state:  # "... pour que R1 et R3 restent joignables si R2 tombe ?"
            b, _ = self._best(top, s, d)
            if b is not None and b.reachable:
                lead = [Statement(self.L(f"Aucune liaison n'est nécessaire pour ce cas : {s} joint encore {d} par {graph.arrow(b.paths[0])}.", f"No link is needed for that case: {s} still reaches {d} through {graph.arrow(b.paths[0])}."), "CALCULATED")]
        g, w = state.between(s, d), self._where(state)
        op.result = {"pair": [s, d], "links": []}
        if not g["joined"]:
            return [Statement(self.L(f"{s} et {d} ne se joignent pas dans ce réseau : il faut d'abord un premier chemin.", f"{s} and {d} do not reach each other in this network: a first path is needed."), "CALCULATED")]
        if not g["nodes"] and not g["links"]:
            return lead + [Statement(self.L(f"**Rien à ajouter** entre {s} et {d}{w} : la perte d'un seul équipement ou d'un seul lien ne les coupe pas.", f"**Nothing to add** between {s} and {d}{w}: losing one device or one link does not cut them."), "CALCULATED")]
        found = state.backup(s, d)
        more = state.attachments(s, d) if not found else []
        if more:
            op.result["links"] = more
            new = state.copy()
            for a, b in more:
                new.add_link(a, b, 1 if state.metric == "cost" else None)
            w2 = self.L(" et ", " and ").join(f"**{graph.pair(a, b)}**" for a, b in more)
            out = lead + [Statement(self.L(f"{'Un second raccordement' if len(more) == 1 else 'Deux raccordements de plus'}{w} : {w2}. {self._hangs(state, more, g['nodes'])} une liaison entre équipements du réseau n'y changerait rien, il faut un second port réseau.",
                                           f"{'A second attachment' if len(more) == 1 else 'Two more attachments'}{w}: {w2}. {self._hangs(state, more, g['nodes'])} a link between network devices would not change that, a second network port is needed."), "CALCULATED")]
            for n in g["nodes"][:3]:
                t = new.copy()
                t.node_down.add(n)
                t.source, t.target = s, d
                y = t.best() if t.metric is not None else None
                if y is not None and y.reachable:
                    out.append(Statement(self.L(f"Vérifié : si {n} tombe, {s} joint encore {d} par {graph.arrow(y.paths[0])}.", f"Checked: if {n} fails, {s} still reaches {d} through {graph.arrow(y.paths[0])}."), "CALCULATED"))
            return out
        if not found:
            return [Statement(self.L(f"Une seule liaison ne suffit pas à protéger {s} → {d}.", f"One more link is not enough to protect {s} → {d}."), "CALCULATED")]
        x = found[0]
        a, b = x["link"]
        op.result["links"] = [y["link"] for y in found]
        new = state.copy()
        new.add_link(a, b, x["spare_cost"] + 1 if x["spare_cost"] is not None else None)
        gone = [n for n in g["nodes"] if n not in x["left"]]
        out = lead + [Statement(self.L(f"**Une liaison {graph.pair(a, b)}**{w}" + (f" : {', '.join(gone)} n'est plus un passage obligé." if len(gone) == 1 else f" : {', '.join(gone)} ne sont plus des passages obligés." if gone else "."),
                                f"**A link {graph.pair(a, b)}**{w}" + (f": {', '.join(gone)} {'is' if len(gone) == 1 else 'are'} no longer on every path." if gone else ".")), "CALCULATED")]
        for n in gone[:2]:
            t = new.copy()
            t.node_down.add(n)
            t.source, t.target = s, d
            y = t.best() if t.metric is not None else None
            if y is not None and y.reachable:
                out.append(Statement(self.L(f"Vérifié : si {n} tombe, {s} joint encore {d} par {graph.arrow(y.paths[0])}.", f"Checked: if {n} fails, {s} still reaches {d} through {graph.arrow(y.paths[0])}."), "CALCULATED"))
        if x["spare_cost"] is not None:
            c = x["spare_cost"]
            out.append(Statement(self.L(f"Coût à lui donner : plus de {c} pour qu'elle reste en secours ; {c} pour qu'elle partage le trafic (ECMP) ; moins de {c}, elle devient le chemin principal." if c > 0 else "Quel que soit son coût positif, elle reste en secours.",
                                        f"Its cost: over {c} it stays a backup; {c} and it shares the traffic (ECMP); under {c} it becomes the main path." if c > 0 else "Whatever its positive cost, it stays a backup."), "CALCULATED"))
        if len(found) > 1:
            out.append(Statement(self.L("Autres liaisons qui conviennent aussi : ", "Other links that work too: ") + ", ".join(graph.pair(*y["link"]) for y in found[1:]) + ".", "CALCULATED"))
        if x["left"]:
            out.append(Statement(self.L(f"Il reste {', '.join(x['left'])} : c'est le seul raccordement d'un poste ou d'un serveur ; seule une seconde carte réseau reliée ailleurs le doublerait.", f"{', '.join(x['left'])} stays: the only attachment of a computer or a server; only a second network card linked elsewhere would double it."), "CALCULATED"))
        weak = new.analyse()["weak_nodes"]
        if weak and not x["left"]:
            out.append(Statement(self.L(f"Ailleurs dans le réseau, il reste des points uniques de défaillance : {', '.join(weak[:8])}.", f"Elsewhere in the network, single points of failure remain: {', '.join(weak[:8])}."), "CALCULATED"))
        return out

    def _hangs(self, top, links, cuts):
        """ "SW1 est le seul raccordement de CL1 ;" for each end device that a second attachment is proposed for."""
        out = []
        for a, _ in links:
            by = [x.target if x.source == a else x.source for x in top.links if a in x.ends]
            if len(by) == 1:
                out.append(self.L(f"{by[0]} est le seul raccordement de {a}", f"{by[0]} is the only attachment of {a}"))
        return (self.L(" et ", " and ").join(out) + self.L(" :", ":")) if out else ""

    def _propose_all(self, op, most=3):
        """Links that take single points of failure away from the whole network, one after the other, each tried."""
        state = self._whole()
        core = [n for n, x in state.nodes.items() if x.type not in LEAVES + ("internet", "cloud", "lan") and n not in state.node_down]
        weigh = lambda t: (lambda a: (len(a["weak_nodes"]), len(a["weak_links"])))(t.analyse())  # noqa: E731
        now, new, added = weigh(state), state.copy(), []
        op.result = {"links": added}
        if now == (0, 0):
            return [Statement(self.L("**Rien à ajouter** : aucun point unique de défaillance.", "**Nothing to add**: no single point of failure."), "CALCULATED")]
        cost = 1 if state.metric == "cost" else None
        while len(added) < most and len(core) <= 40:
            tried = []
            for i, a in enumerate(core):
                for b in core[i + 1:]:
                    if new.link(a, b) is None:
                        t = new.copy()
                        t.add_link(a, b, cost)
                        tried.append((weigh(t), natural(a), natural(b), a, b))
            if not tried or min(tried)[0] >= now:
                break
            now, _, _, a, b = min(tried)
            new.add_link(a, b, cost)
            added.append([a, b])
        w = self._where(state)
        if not added:
            return [Statement(self.L(f"Aucune liaison entre les équipements du réseau ne réduit ses points uniques de défaillance{w} : ce sont des raccordements uniques de postes ou de serveurs.", f"No link between the network's devices takes a single point of failure away{w}: they are the only attachments of computers or servers."), "CALCULATED")]
        a = new.analyse()
        out = [Statement(self.L(f"À ajouter{w}, dans cet ordre d'utilité : ", f"To add{w}, the most useful first: ") + ", ".join(f"**{graph.pair(*x)}**" for x in added) + ".", "CALCULATED"),
               Statement(self.L(f"Points uniques de défaillance : {len(state.analyse()['weak_nodes'])} aujourd'hui, {len(a['weak_nodes'])} ensuite{' (' + ', '.join(a['weak_nodes'][:8]) + ')' if a['weak_nodes'] else ''}.", f"Single points of failure: {len(state.analyse()['weak_nodes'])} today, {len(a['weak_nodes'])} then{' (' + ', '.join(a['weak_nodes'][:8]) + ')' if a['weak_nodes'] else ''}."), "CALCULATED")]
        return out

    def _moved(self, top, s, d):
        """Whether the way from s to d, by the cables alone, is no longer the one there was."""
        if s in top.node_down or d in top.node_down:
            return False
        a, b = (_cables(t).best(s, d) for t in (self.start, top))
        return a.reachable and a.paths != b.paths

    def real(self, op, top):
        """What the drawing proves, and what only the configuration says: made from the kinds of devices on the path."""
        pair = next(iter(ends_of(op.text, self.start)), None)
        if not pair:
            moved = [p for p in dict.fromkeys(x for _, x, _ in self.asked) if self._moved(top, *p)]
            pair = moved[0] if moved else self.pair
        if not pair:
            return [Statement(self.L("**Physique** : les câbles du schéma, que je calcule. **Réel** : ce que la configuration laisse passer (VLAN, routage, pare-feu), que ce schéma ne dit pas.", "**Physical**: the cables of the diagram, which I compute. **Real**: what the settings let through (VLANs, routing, firewall), which this diagram does not say."), "INFERRED")]
        s, d = pair
        now, was = _cables(top).best(s, d), _cables(self.start).best(s, d)
        if not now.reachable:
            return [Statement(self.L(f"**Physique** : plus aucun câble ne mène de {s} à {d}. Aucune configuration ne peut donc rétablir la communication.", f"**Physical**: no cable leads from {s} to {d} any more. No setting can bring it back."), "CALCULATED")]
        p, need = now.paths[0], []
        kind = lambda n: self.start.nodes[n].type  # noqa: E731
        sw = [(a, b) for a, b in zip(p, p[1:]) if {kind(a), kind(b)} & {"switch", "l3switch"} and not {kind(a), kind(b)} & set(LEAVES)]
        if sw:
            need.append(self.L(f"le VLAN de {s} doit être autorisé sur {', '.join(graph.pair(*x) for x in sw)}", f"the VLAN of {s} must be allowed on {', '.join(graph.pair(*x) for x in sw)}"))
        loop = [(a, b) for a, b in sw if kind(a) in ("switch", "l3switch") and kind(b) in ("switch", "l3switch") and was.reachable and (a, b) not in list(zip(was.paths[0], was.paths[0][1:]))]
        if loop:
            need.append(self.L(f"si le spanning-tree bloquait {graph.pair(*loop[0])} pour éviter une boucle, il doit d'abord le rouvrir", f"if spanning tree was blocking {graph.pair(*loop[0])} to avoid a loop, it must open it first"))
        routed = [n for n in p if kind(n) in ("router", "firewall", "l3switch", "box", "vpn")]
        before = {b: a for q in was.paths[:1] for a, b in zip(q, q[1:])} if was.reachable else {}
        moved = next((n for a, n in zip(p, p[1:]) if n in routed and before.get(n) and before[n] != a), None)
        if moved:
            a = p[p.index(moved) - 1]
            need.append(self.L(f"{moved} doit porter la passerelle de {s} aussi du côté de {a} : s'il a un réseau différent sur chaque port, {s} perd sa passerelle", f"{moved} must hold the gateway of {s} on the side of {a} too: with a different network on each port, {s} loses its gateway"))
        if len(routed) > 1:
            need.append(self.L(f"{', '.join(routed)} doivent avoir une route dans les deux sens" + (f" ({self.start.protocol} les recalcule après une panne)" if self.start.protocol in ("OSPF", "IS-IS", "RIP", "EIGRP", "BGP") else ""), f"{', '.join(routed)} must have a route both ways" + (f" ({self.start.protocol} computes them again after a failure)" if self.start.protocol in ("OSPF", "IS-IS", "RIP", "EIGRP", "BGP") else "")))
        fw = [n for n in p if kind(n) == "firewall"]
        if fw:
            need.append(self.L(f"une règle de {', '.join(fw)} doit autoriser ce trafic", f"a rule on {', '.join(fw)} must allow this traffic"))
        if "internet" in (kind(p[0]), kind(p[-1])) and routed:
            edge = p[-2] if kind(p[-1]) == "internet" else p[1]
            need.append(self.L(f"{edge} doit garder sa route par défaut et sa traduction d'adresses (NAT)", f"{edge} must keep its default route and address translation (NAT)"))
        out = [Statement(self.L(f"**Physique** : {s} et {d} restent reliés par {graph.arrow(p)}.", f"**Physical**: {s} and {d} stay linked through {graph.arrow(p)}."), "CALCULATED")]
        out.append(Statement(self.L("**Réel** : le schéma ne dit rien de la configuration. Pour que le trafic passe vraiment, ", "**Real**: the diagram says nothing of the settings. For traffic to pass, ") + " ; ".join(need or [self.L("les adresses des deux côtés doivent être cohérentes", "the addresses on both sides must match")]) + ".", "INFERRED"))
        op.result = {"path": p, "needs": len(need)}
        return out


def _cables(top):
    """The network as cables only: no protocol, no cost."""
    t = top.copy()
    t.protocol = None
    for x in t.links:
        x.cost = None
    return t


TYPE_FR = {"router": "routeur(s)", "switch": "switch(s)", "l3switch": "switch(s) de niveau 3", "server": "serveur(s)", "computer": "ordinateur(s)", "firewall": "pare-feu", "ap": "borne(s) Wi-Fi", "nas": "NAS", "vm": "machine(s) virtuelle(s)", "dns": "serveur(s) DNS", "dhcp": "serveur(s) DHCP", "phone": "téléphone(s)"}
TYPE_EN = {"router": "router(s)", "switch": "switch(es)", "l3switch": "layer 3 switch(es)", "server": "server(s)", "computer": "computer(s)", "firewall": "firewall(s)", "ap": "access point(s)", "nas": "NAS", "vm": "virtual machine(s)", "dns": "DNS server(s)", "dhcp": "DHCP server(s)", "phone": "phone(s)"}


# ------------------------------------------------------------------ the whole message
def needs(ops, top, live=False):
    """Whether the message has more to do than the one-question reader (graph.answer) covers. live: a simulated failure
    is on the drawing, and only this module tells it from the network it started from."""
    asks = [o for o in ops if o.what == "ask"]
    fails = [o for o in ops if o.what == "fail"] + [o for o in asks if o.if_ and (re.search(graph.DOWN + "|" + FAIL_OF + "|" + graph.ADD + "|" + graph.REMOVE, fold(o.if_)) or not recosts(o.if_))]
    if live and (not fails or any(re.search(CUMUL, fold(o.if_ or o.text)) for o in fails)):
        return True
    if (any(o.what == "fail" for o in fails) or any(o.what in ("edit", "repair") for o in ops)) and any(set(o.asks) & {"reach", "best"} and ends_of(o.text, top) for o in asks):
        return True
    if any(o.what == "repair" and re.search(UNDO, fold(o.text)) for o in ops) or any(targets(o.if_ or o.text, top)[2] and not re.search(graph.ADD, fold(o.if_ or o.text)) or re.search(THIS_ONE, fold(o.if_ or o.text)) for o in fails):
        return True
    if fails and any("isolated" in o.asks and re.search(r"\b(?:combien|nombre|how many|number of)\b", fold(o.text)) for o in asks):
        return True
    if any("count" in o.asks and len(o.text.split()) <= 14 and not re.search(NOT_COUNTED, fold(o.text)) for o in asks):
        return True
    if any(set(o.asks) & NEW for o in asks):
        return True
    if len({o.label for o in ops if o.label and o.what in ("ask", "fail", "repair", "edit")}) > 1:
        return True
    if any("spof" in o.asks and ends_of(o.text, top) for o in asks):
        return True
    kinds = [k for i, o in enumerate(asks) for k in o.asks if not any(o.text == x.text for x in asks[:i])]  # the same question again, under a condition, is one
    pairs = {frozenset(e) for o in asks for e in ends_of(o.text, top)}
    return len(fails) > 1 or len(pairs) > 1 or bool(fails) and len(asks) > 1 or len(asks) > 2 or len(kinds) != len(set(kinds))


def may(text):
    """Whether a message may be one of these: a cheap look, before anything is read."""
    f = fold(text)
    return len(text) <= 6000 and bool(re.search(graph.WIRED + "|" + graph.PATH + "|" + graph.DOWN + "|" + graph.WEAK + "|" + FAIL_OF + "|" + graph.THAT + rf"|{graph.SEP}|\brelie|" + graph.CONNECT + "|" + "|".join(TOPIC[k] for k in NEW), f))


def shown(history):
    """The state on the screen after the last answer: with its simulated failures, whatever the next question is."""
    for turn in reversed(history or []):
        segs = turn.get("assistant") if isinstance(turn, dict) else None
        for s in reversed(segs) if isinstance(segs, list) else ():
            if isinstance(s, dict) and isinstance(s.get("topology"), dict):
                try:
                    top = Topology.load(s["topology"])
                    return top, Topology.load(s["base"]) if isinstance(s.get("base"), dict) else top
                except TopologyError:
                    return None, None
    return None, None


def earlier(history, now, first=False):
    """The network of this conversation before its last change, or as it was first drawn. Another network told in between
    ends the search: half of the links at least must be the same."""
    out, links = None, lambda t: {x.ends for x in t.links}  # noqa: E731
    at = now
    for turn in reversed(history or []):
        segs = turn.get("assistant") if isinstance(turn, dict) else None
        for s in reversed(segs) if isinstance(segs, list) else ():
            if not (isinstance(s, dict) and isinstance(s.get("topology"), dict)):
                continue
            try:
                t = Topology.load(s["base"] if isinstance(s.get("base"), dict) else s["topology"])
            except TopologyError:
                return out
            if 2 * len(links(t) & links(at)) < len(links(t) | links(at)):
                return out
            if [(x.ends, x.cost) for x in t.links] != [(x.ends, x.cost) for x in at.links] or set(t.nodes) != set(at.nodes):
                out = t
                if not first:
                    return out
            at = t
    return out


def describe(ops, old, lang):
    """(network, Turn, is it new) from the sentences that describe: another network, or a change to the one drawn."""
    text = " ".join(o.text for o in ops if o.what == "describe")
    if not text.strip():
        return old, None, False
    for t in (text, text.rstrip(" .") + ". " + ("Dessine le réseau." if lang == "fr" else "Draw the network.")):
        try:
            top, turn = graph.read(t, old, lang)
        except TopologyError:  # words that wire nothing: "le serveur est arrêté"
            continue
        if top is not None and top.nodes and (turn.new or old is not None):
            return top, turn, turn.new
    return old, None, False


NET = r"(?:reseau|infrastructure|infra|topologie|site|network|topology|exercice|exercise|schema|architecture)"
HEAD = re.compile(rf"(?:^|(?<=[.;\n])|(?<=\n))[ \t]*(?:(?:le |la |l')?{NET} (?:n° ?)?(?P<n>[a-z]|\d{{1,2}})|(?P<nth>1er|premier|premiere|deuxieme|second|seconde|troisieme|first|third) {NET})\s*(?:\([^)\n]*\)\s*)?(?::|=|\n)")
NTH = {"1er": "1", "premier": "1", "premiere": "1", "first": "1", "deuxieme": "2", "second": "2", "seconde": "2", "troisieme": "3", "third": "3"}


def several(text):
    """[(name, description, [its questions])] of a message that tells two networks or more under their names ("Réseau A :
    ... Réseau B : ..."); a question goes to the networks it names, else to the one it follows, else to each that has
    the devices it speaks of."""
    f = fold(text)
    if len(f) != len(text):
        return []
    heads = list(HEAD.finditer(f))
    names = [m.group("n") or NTH[m.group("nth")] for m in heads]
    if len(heads) < 2 or len(set(names)) != len(names):
        return []
    nets = []
    lead = [o for o in plan(text[:heads[0].start()]) if o.what != "describe"] if text[:heads[0].start()].strip() else []
    for i, m in enumerate(heads):
        part = text[m.end():heads[i + 1].start() if i + 1 < len(heads) else len(text)]
        ops = plan(part)
        nets.append([names[i], " ".join(o.text.rstrip(" .") + "." for o in ops if o.what == "describe"), [], [o for o in ops if o.what not in ("describe", "keep")]])
    devices = [{fold(w) for w in re.findall(graph.NAME, _norm(n[1])) if graph.is_name(w)} for n in nets]
    if any(len(graph.pairs_in(_norm(n[1]))) < 1 for n in nets):
        return []
    for i, n in enumerate(nets):
        for o in (lead if i == 0 else []) + n[3]:
            whole = (f"{o.label}. " if o.label else "") + ((o.if_ + ", ") if o.if_ else "") + o.text
            g = fold(whole)
            to = [k for k, x in enumerate(names) if re.search(rf"\b{NET}s? (?:n° ?)?(?:[a-z\d]{{1,2}}(?:,| et| and| ou| or) )*{re.escape(x)}\b", g) or any(NTH[w] == x and re.search(rf"\b{w} {NET}", g) for w in NTH)]
            if not to and i + 1 < len(nets) and o not in lead:
                to = [i]
            if not to:
                said = {fold(w) for w in re.findall(rf"(?<![\w-]){graph.NAME}(?![\w-])", _norm(o.text + " " + o.if_)) if graph.is_name(w) and any(fold(w) in d for d in devices)}
                to = [k for k, d in enumerate(devices) if said <= d]
            for k in to:
                nets[k][2].append(re.sub(rf"\s*\b(?:dans|sur|du|de|pour|in|on|of|for)\s+(?:le |la |l'|the )?{NET}s? (?:n° ?)?{re.escape(names[k])}\b", "", whole, flags=re.I) if len(to) == 1 else whole)
    return [(n[0].upper(), n[1], n[2]) for n in nets]


def each(nets, lang):
    """One Solution for several networks told in one message: each computed alone, on its own graph, and drawn."""
    fr, done = lang == "fr", []
    for name, told, asked in nets:
        r = answer(told + "\n" + "\n".join(asked or (["Dessine le réseau."] if fr else ["Draw the network."])), [], lang, force=True)
        if r is None:
            return None
        done.append((name, bool(asked), r))
    st = [Statement((f"**{len(done)} réseaux distincts**, calculés chacun séparément : un équipement du même nom dans deux réseaux n'est pas le même." if fr else
                     f"**{len(done)} separate networks**, each computed on its own: a device with the same name in two networks is not the same one."), "USER_INPUT")]
    for name, asked, r in done:
        head = f"**Réseau {name}** ({graph.summary(r.topology, 'fr')})" if fr else f"**Network {name}** ({graph.summary(r.topology, 'en')})"
        st.append(Statement(head + ((" :" if fr else ":") if asked else "."), "USER_INPUT"))
        st += r.statements if asked else []
    main = next((r for _, asked, r in reversed(done) if asked), done[-1][2])
    out = Solution("graph", st, value=main.value, data=dict(main.data, networks=[{"name": n, "devices": list(r.topology.nodes), "operations": r.data.get("operations")} for n, _, r in done]), missing=[],
                   topology=main.topology, simulation=main.simulation, method=main.method, checked=main.checked, lang=lang)
    out.base, out.reader, out.left = main.base, "network", [x for _, _, r in done for x in r.left]
    out.others = [r for _, _, r in done if r is not main]
    return out


def answer(question, history, lang, top=None, force=False):
    """The Solution of a message with several operations, or None when it is not one, or when nothing is known of the
    network it speaks of. `top`: a network read elsewhere (vint/neural/network.py), the message's description done."""
    if top is None and (nets := several(question)):
        return each(nets, lang)
    ops = plan(question)
    if not ops:
        return None
    drawn, base = (None, None) if top is not None else shown(history)
    old = base
    for i, o in enumerate(ops):  # "lesquels ?", "quels sont-ils ?": what was just counted or found
        if not o.asks and o.what in ("ask", "describe") and re.search(THEM, fold(o.text)):
            x = next((x for x in reversed(ops[:i]) if x.what == "ask" and x.asks), None)
            x = x or next((x for t in [t for t in history or [] if t.get("user")][-1:] for x in reversed(plan(t["user"])) if x.what == "ask" and x.asks), None)
            if x is not None:
                o.what, o.follows, o.asked = "ask", True, x
                o.asks = list(dict.fromkeys({"count_paths": "list_paths", "ecmp": "list_paths", "count": "members"}.get(k, k) for k in x.asks))
    for i, o in enumerate(ops):  # "et de R2 à R5 ?": what was asked last, of another pair
        if o.what == "ask" and not o.asks and len(o.text.split()) <= 10 and graph.pairs_in(_norm(o.text)) + _ends(o.text):
            before = next((x.asks for x in reversed(ops[:i]) if x.what == "ask" and x.asks), None) or next((x.asks for t in reversed(history or []) if t.get("user") for x in reversed(plan(t["user"])) if x.what == "ask" and x.asks), [])
            o.goes_on = True
            o.asks = [k for k in before if k in ("best", "reach", "hops", "count_paths", "list_paths", "ecmp", "unique", "separate")] or ["best"]
    new, turn = top is not None, None
    if top is None:
        top, turn, new = describe(ops, old, lang)
    if top is None or not top.links or len(top.nodes) < 2:
        return None
    # a failure stays on the screen; a cost or a link only supposed is left by the next full question
    goes_on = any(o.goes_on or o.follows for o in ops) or bool(re.search(r"\b(?:dans ce cas|avec (?:cette hypothese|ce changement)|in (?:that|this) case|with (?:that|this) change)\b", fold(question)))
    if new and turn is not None and unfounded(question, top):
        return None
    live = drawn is not None and not new and drawn is not base and (_state(drawn) != _state(base) if goes_on else _down(drawn) != _down(base))
    for o in ops:
        if not o.if_ and o.what in ("ask", "describe") and (o.what == "ask" or not o.label and not graph.pairs_in(_norm(o.text)) or len(graph.pairs_in(_norm(o.text))) == 1 and (p := graph.pairs_in(_norm(o.text))[0]) and p.a in top.nodes and p.b in top.nodes and top.link(p.a, p.b) is not None and len(top.links) > 1):
            o.unread = unread(o.text, top)
            if o.unread and o.what == "ask":  # what it names is not what is asked about
                o.text = re.sub(rf"(?i)^\W*(?:et |and )?{IF}\s+$", "", o.text[:o.text.index(o.unread)]) + o.text[o.text.index(o.unread) + len(o.unread):].lstrip(" ,:") if o.unread in o.text else o.text
    resumed = _last_failed(history, base, lang) if base is not None and not new and not live and (turn is None or not turn.changes) and any(re.search(CUMUL, fold(o.if_ or o.text)) for o in ops if o.what == "fail" or o.if_) else None
    live = live or resumed is not None  # "et si R2 tombe aussi ?" after "si R3 tombe, ...": both
    puzzled = [o for o in ops if o.unread and any(x.what == "ask" for x in ops)]
    only_told = new and all(o.what == "describe" for o in ops) and len(graph.pairs_in(_norm(question))) >= 2  # "voici mon réseau : ..." and nothing asked: it is drawn
    if not force and not only_told and not puzzled and not any(o.follows for o in ops) and not needs(ops, top, live):
        return None
    if not new and turn is not None and not turn.changes and not _about(ops, top, question):
        return None  # sentences that say nothing of this network: another subject
    if turn is None and not new and not _about(ops, drawn if drawn is not None else top, question):
        return None
    fr = lang == "fr"
    start = top.copy()
    for x in start.links:  # what the description itself says is down stays down; a simulation comes after
        x.issue = x.issue or ""
    start.source, start.target = (start.source, start.target) if not new else (top.source, top.target)
    whole = fold(question)
    keeps = drawn is not None and not new and drawn is not base
    run, screen = Run(start, lang), None
    if resumed is not None:
        run.now = resumed
    if keeps and (re.search(CUMUL, " ".join(fold(o.if_ or o.text) for o in ops if o.what == "fail" or o.if_)) or not any(o.what == "fail" or o.if_ for o in ops)) and not re.search(START_STATE, whole):
        run.now = _with(start, drawn) if turn is not None and turn.changes or not goes_on else drawn.copy()  # what is on the screen goes on: its failures, and the costs and links supposed
        screen = run.now if live and not any(o.what in ("fail", "edit", "repair") or o.if_ for o in ops) else None
    run.was = _before(start, turn.changes) if turn is not None and new else old if turn is not None and turn.changes else None
    if run.was is not None and not new:
        run.was = _with(run.was, run.now)  # the failures on the screen were there before the edit too: they are not its doing
    out, missing, notes = [], [], []
    if new and old is not None:
        notes.append(Statement(f"Nouveau réseau : {graph.summary(start, 'fr')}. Il est indépendant du schéma précédent, qui n'est ni repris ni modifié." if fr else
                               f"New network: {graph.summary(start, 'en')}. It is independent of the previous diagram, which is neither reused nor changed.", "USER_INPUT"))
    elif turn is not None and turn.changes and not new:
        w = graph.change_words(turn.changes, lang)
        notes.append(Statement(("Modifié sur le schéma (pas sur le réseau réel) : " if fr else "Changed on the diagram (not on the real network): ") + " ; ".join(w[:6]) + ("…" if len(w) > 6 else "") + ".", "USER_INPUT"))
    if turn is not None and (turn.left or turn.unknown):
        what = ", ".join(list(turn.left) + list(turn.unknown))
        notes.append(Statement(f"Je n'ai pas su placer : **{what}**. Dis-moi à quoi les relier." if fr else f"I could not place: **{what}**. Tell me what they are linked to.", "UNKNOWN"))
    if turn is not None:
        notes += [Statement(a, "ASSUMPTION") for a in turn.assumptions]
    if re.search(ONE_WAY, whole) and not re.search(r"\b(?:pas|non|sans|not|no) (?:\w+ )?(?:unidirection|asymetri|asymmetric|one)", whole):
        notes.append(Statement("Je calcule des liaisons utilisables dans les deux sens, de même coût : un sens unique ou des coûts différents par sens ne sont pas pris en compte." if fr else
                               "I compute links that work both ways at the same cost: one-way links or a cost for each direction are not taken into account.", "ASSUMPTION"))
    if puzzled:
        what = " ; ".join(f"« {o.unread} »" if fr else f"\"{o.unread}\"" for o in puzzled)
        notes.append(Statement(f"Je n'ai pas compris ce changement : {what}. **Les résultats qui suivent n'en tiennent pas compte.**" if fr else f"I did not understand this change: {what}. **The results below do not take it into account.**", "UNKNOWN"))
    left, simulated = [], False
    temp, temp_of = None, None  # the state of a "what if", kept for the sentences of the same item
    for o in ops:
        if temp_of is not None and not o.follows and (o.label != temp_of or not o.label and o.what == "fail"):
            temp, temp_of = None, None
        if o.what in ("describe", "keep", "note"):
            if o.asks and o.what == "describe" and o.label:
                o.said = run.draw(o, run.now)
            continue
        if o.what == "edit":
            t2, turn2 = graph.read(o.text, run.start, lang)
            if t2 is None or not turn2.changes:
                left.append(o)
                continue
            run.was, run.start = _with(run.start, run.now), t2
            run.start.source, run.start.target = start.source, start.target
            run.now = _with(t2, run.now)
            o.said = [Statement(("Modifié sur le schéma : " if fr else "Changed on the diagram: ") + " ; ".join(graph.change_words(turn2.changes, lang)) + ".", "USER_INPUT")]
            continue
        if o.what == "repair":
            nodes, links, _ = targets(o.text, run.now)
            back_to = earlier(history, run.start, first=not re.search(r"\b(?:dernier\w*|last)\b", fold(o.text)) and bool(re.search(START_STATE, fold(o.text)))) if re.search(UNDO, fold(o.text)) and not nodes and not links and not run.failures() else None
            if back_to is not None:
                w = graph.summary(back_to, lang)
                run.start, run.now = back_to, back_to.copy()
                o.said = [Statement(f"Schéma précédent repris : {w}." if fr else f"Back to the earlier diagram: {w}.", "USER_INPUT")]
                continue
            t2 = run.now.copy()
            all_ = not nodes and not links
            back = []
            for x in t2.links:
                if x.status == "down" and (all_ or any({a, b} == x.ends for a, b in links)):
                    x.status = "up"
                    back.append(graph.pair(x.source, x.target))
            for n in sorted(t2.node_down, key=natural):
                if all_ or n in nodes:
                    t2.node_down.discard(n)
                    back.append(n)
            run.now = t2
            o.said = [Statement((f"Rétabli : {', '.join(back)}." if fr else f"Back in service: {', '.join(back)}.") if back else ("Rien de tel n'était en panne." if fr else "Nothing of the kind was down."), "USER_INPUT")]
            if back:
                o.said += _then(run, run.now)
            continue
        if o.what == "fail" or o.if_:
            words = o.if_ or o.text
            on_top = bool(re.search(CUMUL, fold(words)))
            from_ = (temp if temp is not None and on_top else run.now) if on_top else run.start
            edited = _edited(words, from_, lang)  # "si on ajoute un lien R3-R5, ...": nothing fails
            if edited is None and not re.search(graph.DOWN + "|" + FAIL_OF, fold(words)) and (recosts(words) or re.search(graph.ADD + "|" + NEW_LINK, fold(words))):  # a cost or a new link that was not read: never a failure
                w = words.strip(" .,")
                notes.append(Statement(f"Je n'ai pas compris ce changement : « {w} ». **Les résultats qui suivent n'en tiennent pas compte.**" if fr else f"I did not understand this change: \"{w}\". **The results below do not take it into account.**", "UNKNOWN"))
                state, said, no = from_, [], []
            else:
                state, said, no = (*edited, []) if edited is not None else run.broken(from_, words)
            if not said and not no:
                again = [x for x in targets(words, from_)[0] if x in from_.node_down]
                if again:  # already down: the state is the one asked about
                    state, said = from_, again
                elif o.what == "fail":
                    left.append(o)
                    continue
            if said or no:
                simulated = simulated or bool(said)
                head = _heading(run, from_, state, said, on_top) if said else []
                if o.what == "fail":
                    run.now, temp, temp_of = state, None, None
                    o.said = head + no + (_then(run, state) if said else [])
                    if o.asks:
                        o.said += _ask(run, o, state)
                    elif said and not any(x.what in ("ask", "fail", "repair") for x in ops[ops.index(o) + 1:]):
                        o.said += run.impact(o, state)  # "simule la panne de ce switch." and nothing more: what it does
                    continue
                run.against = from_
                temp, temp_of = state, o.label
                o.said = head + no
        state = temp if temp is not None else run.now
        if re.search(START_STATE, fold(o.text)):
            state = run.start
        got = _ask(run, o, state)
        if not got:
            left.append(o)
        if o.follows and o.asked.label == o.label and o.asked.said:  # the answer just above gave them already
            told = "\n".join(s.text for s in o.asked.said)
            got = [] if o.result.get("members") and all(re.search(rf"(?<!\w){re.escape(x)}(?!\w)", told) for x in o.result["members"]) else [s for s in got if s.text not in told]
            o.already = not got
        o.said += got
    if only_told and not any(o.said for o in ops):
        ops[0].said, ops[0].label = run.draw(ops[0], run.now), ""
    if temp is not None and not any(o.what == "fail" for o in ops):  # the message ends on its hypothesis: the drawing shows it
        run.now = temp
    shown_, both = run.now, run.failures(run.now) != run.failures(run.start) or {x.ends: x.cost for x in run.now.links} != {x.ends: x.cost for x in run.start.links}
    if run.pair and all(x in shown_.nodes for x in run.pair):
        for t in (shown_, run.start):
            t.source, t.target = run.pair
    st, after = list(notes), []
    if simulated:
        after.append(Statement("Les pannes sont **simulées** sur une copie : ni ton réseau réel ni le schéma de départ ne sont modifiés." if fr else
                            "Failures are **simulated** on a copy: neither your real network nor the starting diagram is changed.", "ASSUMPTION"))
    last = ""
    for o in ops:
        if not o.said:
            continue
        head = f"**{o.label}.** " if o.label and o.label != last else ""  # the number once, whatever the item holds
        last = o.label
        first = o.said[0]
        text = first.text
        st.append(Statement((head + ("\n" if head and text.startswith("- ") else "") + text), first.origin, getattr(first, "basis", "")))
        st += o.said[1:]
    if screen is not None and any(o.said for o in ops) and (supposed := _supposed(run, run.start, screen, "\n".join(s.text for s in st))):
        st.insert(len(notes), Statement(("Calculé sur l'état affiché : " if fr else "Computed on the state shown: ") + supposed + ".", "USER_INPUT"))
    left = [o for o in left if not o.already and not o.said or o.what == "ask" and not _ask_said(o)]
    know = [o for o in left if o.what == "ask"]
    unanswered = None
    if left:
        what = " ; ".join(f"« {(o.label + '. ' if o.label else '') + o.text.strip()} »" if fr else f"\"{(o.label + '. ' if o.label else '') + o.text.strip()}\"" for o in left)
        unanswered = Statement(f"Non traité par le calcul : {what}" if fr else f"Not answered by the calculation: {what}", "UNKNOWN")
        st.append(unanswered)
    st += after
    if run.start.metric == "hops" and run.asked and run.start.protocol != "RIP":
        st.append(Statement("Aucun coût n'est donné : les chemins sont comparés par le nombre de liens traversés." if fr else "No cost is given: paths are compared by the number of links crossed.", "ASSUMPTION"))
    elif run.start.metric == "cost" and run.asked and run.start.protocol is None:
        st.append(Statement("Je suppose un protocole qui additionne les coûts des liens, comme OSPF ou IS-IS." if fr else "I assume a protocol that adds up link costs, like OSPF or IS-IS.", "ASSUMPTION"))
    if not any(o.said for o in ops):
        return None
    sim = graph.safe_simulation(shown_)
    if not coherent(run, shown_, sim):
        raise TopologyError("check")
    data = {"links": [[x.source, x.target, x.cost] for x in shown_.links], "from": shown_.source, "to": shown_.target,
            "down": [[x.source, x.target] for x in shown_.links if x.status == "down"] + sorted(shown_.node_down), "protocol": shown_.protocol,
            "gaps": len(turn.assumptions) + len(turn.unknown) + len(turn.left) if turn is not None else 0, "context": context(new, old, ops, turn, simulated, run, keeps),
            "operations": [{"n": o.label, "what": o.what, "asks": o.asks, "answered": bool(o.said) or o.already, "result": o.result} for o in ops if o.what not in ("describe", "keep")]}
    if simulated or both:
        data["hypothesis"] = True
    best = (sim or {}).get("best") or {}
    r = Solution("graph", st, value=best.get("cost"), data=data, missing=missing, topology=shown_, simulation=sim, method="Dijkstra, Tarjan, max flow (vint/topology.py)",
                 checked="Bellman-Ford, each path added up again, separate paths counted against the points that cut them", lang=lang)
    r.base = run.start if both else None
    r.reader = "network"
    r.left = [o.text for o in know]
    r.unanswered = unanswered if left and len(know) == len(left) else None  # said by the model, it is no longer to be said missing
    r.labels = [o.label for o in know]
    r.told = only_told
    r.first = bool(know) and not any(o.said for o in ops[:ops.index(know[0])])  # the explanation was asked for first
    return r


def _ask_said(o):
    return any(s.origin != "USER_INPUT" for s in o.said)


def _ask(run, o, state):
    out = []
    for k in o.asks:
        try:
            out += getattr(run, k)(o, state)
        except TopologyError:
            continue
    seen, uniq = set(), []
    for s in out:
        if s.text not in seen:
            seen.add(s.text)
            uniq.append(s)
    return uniq


def _edited(words, base, lang):
    """The state of "si on ajoute un lien R3-R5 (coût 10)" or "si le coût de R1-R2 passe à 5", and what changed."""
    if not re.search(graph.REMOVE, fold(words)) and not _links(fold(words), words) and not recosts(words):
        return None  # a failure, or nothing that changes the network
    top, turn = graph.read(re.sub(rf"^\W*(?:et |and )?{IF}\s+(?:on |l'on |we |i |you )?", "", words, flags=re.I), base, lang)
    return (top, graph.change_words(turn.changes, lang)) if top is not None and turn.changes and not turn.new else None


def _before(top, changes):
    """The network as it was before the costs its own message changes, None when it changes none."""
    t, back = top.copy(), [v for k, v in changes if k == "cost" and v[2] is not None]
    for a, b, cost, _ in reversed(back):
        if (x := t.link(a, b)) is not None:
            x.cost = cost
    return t if back else None


def _with(start, failed):
    """`start` with the failures of another state of the same network."""
    t = start.copy()
    t.node_down = {n for n in failed.node_down if n in t.nodes}
    for x in failed.links:
        if x.status == "down" and (y := t.link(x.source, x.target)) is not None:
            y.status = "down"
    return t


def _heading(run, base, state, said, on_top):
    already = ", ".join(run.names(base))
    what = ", ".join(f"**{x}**" for x in said)
    change = any(" " in x for x in said)
    if change:
        return [Statement(run.L(f"Hypothèse : {', '.join(said)}" + (f", {already} restant en panne." if already else "."), f"Hypothesis: {', '.join(said)}" + (f", with {already} still down." if already else ".")), "USER_INPUT")]
    return [Statement(run.L(f"En panne : {what}" + (f", en plus de {already}." if already else "."), f"Down: {what}" + (f", on top of {already}." if already else ".")), "USER_INPUT")]


def _then(run, state):
    """The network computed again right after a change of state, for the pair the conversation is about."""
    if not run.pair or not all(x in state.nodes for x in run.pair):
        return []
    s, d = run.pair
    b, _ = run._best(state, s, d)
    if b is None:
        return []
    return [Statement(run.L(f"Recalcul {s} → {d} : **{graph.arrow(b.paths[0])}**, {run._cost(b, True)}" + (f" ({b.count} chemins égaux)." if b.count > 1 else ".") if b.reachable else f"Recalcul {s} → {d} : **aucun chemin**.",
                            f"Computed again {s} → {d}: **{graph.arrow(b.paths[0])}**, {run._cost(b, True)}" + (f" ({b.count} equal paths)." if b.count > 1 else ".") if b.reachable else f"Computed again {s} → {d}: **no path**."), "CALCULATED")]


def unfounded(question, top):
    """Whether a network read for the first time rests on nothing the message says of its links: a list of VLANs with their
    rates, "286 ordinateurs", the symptoms of an incident. Such a network is never drawn, let alone computed on."""
    t = _norm(graph.apart(question.replace("’", "'")))
    f = fold(t)
    links = {frozenset((p.a, p.b)) for p in graph.pairs_in(t) if p.a in top.nodes and p.b in top.nodes and top.link(p.a, p.b) is not None}
    asks = [o for o in plan(question) if o.what == "ask"]
    if len(links) >= 2 or not asks or re.search(graph.DRAW, f) or any(re.search(p, f) for _, p in graph.SHAPES):
        return False  # "je veux 3 routeurs et 2 switchs" asks for a drawing
    if not links and not re.search(graph.CONNECT + r"|\b(?:relie|raccord|branch|cabl|interconnect|link|attach)\w*|\bjoin(?:ed|s|ing)?\b", f):
        return True
    return any(not o.asks for o in asks) and not any(set(o.asks) & {"best", "reach", "spof", "count_paths", "hops", "separate", "propose"} for o in asks)  # its questions are about something else


def _last_failed(history, base, lang):
    """The state the last message ended up supposing, when the drawing does not show it: its last "si R3 tombe"."""
    said = [t["user"] for t in history or [] if isinstance(t, dict) and t.get("user")]
    for o in reversed(plan(said[-1])) if said else ():
        if o.what == "fail" or o.if_:
            words = o.if_ or o.text
            edited = _edited(words, base, lang)
            state, broke, _ = (*edited, []) if edited is not None else Run(base, lang).broken(base, words)
            return state if broke else None
    return None


def untold(question, history, lang):
    """A path, a failure or a weak point asked of named devices in a conversation where no network was told: say so, at once."""
    if shown(history)[0] is not None or len(question.split()) > 45:
        return None
    ops = plan(question)
    asks = {k for o in ops for k in o.asks}
    if not ops or any(o.what not in ("ask", "fail") for o in ops) or not asks or not asks <= {"best", "reach", "count_paths", "list_paths", "hops", "impact", "spof", "separate", "delta", "changed", "ecmp", "unique", "isolated"}:
        return None
    names = list(dict.fromkeys(w for w in re.findall(rf"(?<![\w-]){graph.NAME}(?![\w-])", _norm(question)) if graph.is_name(w) and re.fullmatch(r"(?:R|S|SW|RT|RTR|FW|PC|SRV|ROUTER|SWITCH|CORE|DIST|ACC)-?\d{1,3}", w, re.I)))
    before = [_norm(str(t["user"])) for t in history or [] if isinstance(t, dict) and t.get("user")]
    if len(names) < 2 or any(p.how != "to" and not re.search(ASKED, fold(t)) for t in before for p in graph.pairs_in(t)):
        return None
    what = ", ".join(names[:6])
    fr = lang == "fr"
    lack = "les liens du réseau, avec leur coût (par exemple « R1-R2 coût 10 »)" if fr else "the links of the network, with their cost (for example \"R1-R2 cost 10\")"
    st = [Statement(f"Aucun réseau n'est décrit dans cette conversation : je ne sais pas comment **{what}** sont reliés." if fr else f"No network is described in this conversation: I do not know how **{what}** are connected.", "UNKNOWN"),
          Statement(f"Donne-moi {lack}, et je fais le calcul." if fr else f"Give me {lack}, and I will compute it.", "UNKNOWN")]
    r = Solution("graph", st, missing=[lack], data={"question": True, "context": "new"}, lang=lang)
    r.reader = "network"
    return r


def _state(top):
    return {x.ends: (x.cost, x.status) for x in top.links}, set(top.node_down), set(top.nodes)


def _supposed(run, base, now, said):
    """What sets the state on the screen apart from the network told, unless the answer already says it."""
    was, w = {x.ends: x.cost for x in base.links}, []
    for x in now.links:
        if x.ends not in was:
            w += graph.change_words([("add_link", (x.source, x.target, x.cost))], run.lang)
        elif x.cost != was[x.ends]:
            w += graph.change_words([("cost", (x.source, x.target, was[x.ends], x.cost))], run.lang)
    w += graph.change_words([("remove_link", tuple(sorted(e, key=natural))) for e in was if now.link(*e) is None], run.lang)
    down = run.under(now)
    return " ; ".join(w + [down] * bool(run.failures(now) and down not in said))


def _down(top):
    return {x.ends for x in top.links if x.status == "down"} | top.node_down


def _about(ops, top, question):
    """Whether a message without a description speaks of the network drawn: it names its devices, or the drawing."""
    if any(set(o.asks) & {"spof", "critical_links", "ecmp", "count_paths", "list_paths", "separate", "failed", "propose"} for o in ops) or any(o.what == "repair" for o in ops) and _down(top):
        return True
    if any(o.follows for o in ops) or any("count" in o.asks for o in ops):
        return True
    seen = {n for o in ops for n in named(o.text + " " + o.if_, top)[1]}
    return bool(seen) or bool(re.search(graph.THAT + r"|\b(?:lien|liaison|chemin|panne|link|path|failure|equipement|device)s?\b", fold(question)))


def context(new, old, ops, turn, simulated, run, keeps):
    """What the message is to the conversation: a new network, a change to it, a simulation, one that adds to the last,
    or a question on what is drawn."""
    if new:
        return "new"
    if simulated:
        return "cumulative" if keeps and run.failures(run.now) and any(re.search(CUMUL, fold(o.if_ or o.text)) for o in ops if o.what == "fail" or o.if_) else "simulation"
    if turn is not None and turn.changes or any(o.what in ("edit", "repair") and o.said for o in ops):
        return "change"
    return "question"


def confront(r, question, history, lang):
    """The answer to give instead of `r`, the one-question reader's, when the message read operation by operation leads
    to another pair of devices or another state of the network; None when both agree or when this reading is partial."""
    ops = plan(question)
    if not any(set(o.asks) & {"best", "reach", "delta", "changed"} for o in ops):
        return None
    try:
        a = answer(question, history, lang, force=True)
    except TopologyError:
        return None
    if a is None or a.left or a.data["operations"] and not all(o["answered"] for o in a.data["operations"]) or not (a.topology.source and a.topology.target):
        return None

    if (r.data.get("down") or r.base is not None) and not a.data["down"] and a.base is None:
        return None  # this reading overlooks a change the other one took in

    def state(t):
        return ((t.source, t.target), {x.ends: x.cost for x in t.links if x.status == "up" and not x.ends & t.node_down}, set(t.node_down) & set(t.nodes))
    return a if r.topology is None or state(a.topology) != state(r.topology) else None


def coherent(run, top, sim):
    """The sentences and the drawing agree: every path given for the state that is drawn is the drawing's own."""
    b = (sim or {}).get("best")
    here = (run.failures(top), frozenset((x.ends, x.cost) for x in top.links))
    for state, pair, best in run.asked:
        if best is None or b is None or pair != (top.source, top.target) or (run.failures(state), frozenset((x.ends, x.cost) for x in state.links)) != here:
            continue
        if (best.cost, best.paths, best.count) != (b["cost"], b["paths"], b.get("count", best.count)):
            return False
    return True
