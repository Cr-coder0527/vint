"""Whether an answer has the form the question asks for, before whether what it says is true.

An answer can be made of true sentences and still not answer: a list of every value when the largest is asked, a
number of machines when a number of ports is asked, a share of a total when a change between two times is asked, the
definition of a protocol when the user asks why something does not work, one subject alone when two are to be
compared. vint/claims.py refuses such an answer and keeps the reason in its trace; it is then never called verified.

mismatch(question, answer, intents, lang) -> a reason (English, for the trace) or None. No model, no network.
"""
import re
import unicodedata


def fold(text):
    t = unicodedata.normalize("NFKD", text or "").encode("ascii", "ignore").decode().lower()
    return re.sub(r"[’`]", "'", t)


def first_sentence(text):
    body = [ln.strip() for ln in (text or "").split("\n") if ln.strip() and not ln.strip().startswith(("```", "|"))]
    if not body:
        return ""
    m = re.match(r"(.+?[.!?])(?:\s|$)", body[0])
    return m.group(1) if m else body[0]


# ------------------------------------------------------------------ the largest or the smallest, one of them
ONE_MAX = re.compile(r"\b(?:quel(?:le)?|lequel|laquelle|qui|which|what)\b[^?]{0,60}?\b(?:le plus|la plus|l'? ?plus|the most|the highest|the largest|the biggest|the lowest|the smallest|the least|le moins|la moins|"
                     r"maximum|maximale?|minimum|minimale?|pic|peak|plus (?:grand|gros|petit|eleve|haut|bas|long|court|lent|rapide|charge|utilise|frequent)e?s?)\b")
MANY = re.compile(r"\b(?:quels|quelles|lesquels|lesquelles|les \d+|top \d+|\d+ (?:plus|most)|classement|ranking|tous les|all the)\b")
SUPERLATIVE = re.compile(r"\b(?:le plus|la plus|les plus|plus (?:grand|gros|petit|eleve|haut|bas|long|court|lent|rapide|charge|utilise|frequent)e?s?|maximum|maximale?|minimum|minimale?|max|min|pic|"
                         r"the most|the highest|the largest|the biggest|the lowest|the smallest|the least|peak|highest|lowest|largest|smallest|top|en tete|ahead|first|premier)\b")


def _list_items(text):
    lines = [ln for ln in (text or "").split("\n") if re.match(r"\s*(?:[-*•]|\d+[.)])\s+\S", ln)]
    if len(lines) >= 3:
        return len(lines)
    rows = [ln for ln in (text or "").split("\n") if ln.strip().startswith("|") and not re.fullmatch(r"\s*\|[\s|:-]+\|?\s*", ln)]
    return max(0, len(rows) - 1) if len(rows) >= 4 else 0


def list_for_max(question, answer):
    q = fold(question)
    if not ONE_MAX.search(q) or MANY.search(q):
        return None
    n = _list_items(answer)
    if n < 3:
        return None
    if SUPERLATIVE.search(fold(first_sentence(answer))) or re.search(r"\*\*[^*]{1,60}\*\*", first_sentence(answer)):
        return None  # the one asked comes first, the list after it is the detail
    return f"one value (the largest or the smallest) is asked; the answer is a list of {n} items with none put forward"


# ------------------------------------------------------------------ ports, not machines
PORT_COUNT = re.compile(r"\b(?:combien (?:de |d')?(?:ports?|services?)|nombre (?:de |d')(?:ports?|services?)|how many (?:open |closed |filtered )?(?:ports?|services?)|number of (?:open )?(?:ports?|services?))\b")
HOST_COUNT = re.compile(r"\b(?:combien (?:de |d')(?:machines?|hotes?|hosts?|serveurs?|adresses?|equipements?|ip)|nombre (?:de |d')(?:machines?|hotes?|serveurs?|adresses?)|how many (?:machines?|hosts?|servers?|addresses|devices|ips?)|number of (?:machines?|hosts?|servers?|addresses))\b")
SAYS_HOSTS = re.compile(r"\b(\d[\d  ]*)\s*(?:\*\*)?\s*(?:machines?|hotes?|hosts?|serveurs?|servers?|adresses?|addresses|equipements?|devices?|ips?)\b")
SAYS_PORTS = re.compile(r"\b(\d[\d  ]*)\s*(?:\*\*)?\s*(?:ports?|services?|entrees?|entries)\b")


def hosts_for_ports(question, answer):
    q, a = fold(question), fold(first_sentence(answer) or answer)
    if PORT_COUNT.search(q) and not HOST_COUNT.search(q):
        if SAYS_HOSTS.search(a) and not SAYS_PORTS.search(a):
            return "a number of ports is asked; the answer counts machines"
    if HOST_COUNT.search(q) and not PORT_COUNT.search(q):
        if SAYS_PORTS.search(a) and not SAYS_HOSTS.search(a):
            return "a number of machines is asked; the answer counts ports"
    return None


# ------------------------------------------------------------------ a change between two times, not a share
CHANGE_Q = re.compile(r"\b(?:augmente|augmentation|hausse|baisse|diminu\w*|variation|evolu\w*|progress\w*|recul\w*|croissance|grown?|growth|increase[ds]?|decrease[ds]?|"
                      r"rise|fall|drop|change[ds]?|passe de|went from|goes from|grew)\b")
PERCENT_Q = re.compile(r"%|\bpour ?cent|\bpourcentage|\bpercent|\bpercentage|\ben pourcent")
SHARE_Q = re.compile(r"\b(?:part|proportion|share|fraction|represente|represent|du total|of the total|sur le total|ratio)\b")
SAYS_SHARE = re.compile(r"\b(?:represente|represents?|part|proportion|share|du total|of the total|sur le total|sur un total|out of)\b")
SAYS_CHANGE = re.compile(r"\b(?:augment\w*|hausse|baisse|diminu\w*|variation|recul\w*|progress\w*|croissance|grow\w*|grew|increase\w*|decrease\w*|rise|rose|fell|drop\w*|"
                         r"de plus|de moins|more than|less than|fewer than)\b|[+−-]\s?\d")


def share_for_change(question, answer):
    q, a = fold(question), fold(first_sentence(answer) or answer)
    if not (CHANGE_Q.search(q) and PERCENT_Q.search(q)) or SHARE_Q.search(q):
        return None
    if "%" in a and SAYS_SHARE.search(a) and not SAYS_CHANGE.search(a):
        return "a change between two values is asked; the answer gives a share of a total"
    return None


# ------------------------------------------------------------------ a diagnosis, not a definition
DIAG_Q = re.compile(r"\b(?:ne (?:marche|fonctionne|repond|passe|joint|charge|se connecte)\w* (?:pas|plus)|n'arrive (?:pas|plus)|ne peu[tx] (?:pas|plus)|"
                    r"pourquoi\b[^?]{0,80}\b(?:pas|plus|echou\w*|lent\w*|coupe\w*|bloque\w*|erreur)|d'ou (?:vient|viennent)|quel(?:le)? est (?:le|la) (?:cause|probleme|souci|panne)|"
                    r"(?:doesn't|does not|don't|do not|can't|cannot|won't|isn't|is not) (?:work|connect|load|respond|reach|start)|why (?:can't|cannot|doesn't|does not|don't|do not|won't|isn't|is not)\b|why (?:is|are|does|do)\b[^?]{0,60}\b(?:fail\w*|slow|down|block\w*|not|drop\w*)\b|"
                    r"what(?:'s| is) (?:wrong|the problem|the cause)|troubleshoot|depann\w*|diagnosti\w*)")
DEFINES = re.compile(r"^\W*(?:(?:le|la|les|l'|un|une|the|an?)\s+)?[\w./ -]{1,40}?\s+(?:est|sont|is|are|designe|refers to|stands for|signifie|means)\s+"
                     r"(?:un|une|des|le|la|l'|a|an|the)\s")
# the words of a diagnosis (a cause, a check, a fix), not the network nouns a definition has too
DIAG_WORDS = re.compile(r"\b(?:cause|parce|because|vient|viennent|comes? from|due to|a cause|verifi\w*|check\w*|essaie|essayez|try|teste[rz]?|commande|command|"
                        r"probleme|problem|souci|panne|fault|solution|corrig\w*|fix\w*|mal configure\w*|misconfigur\w*|wrong|missing|manque\w*|"
                        r"hypoth\w*|probabl\w*|likely|peut-etre|maybe|perhaps|it seems|il semble|regarde[rz]?|look at)\b")


def definition_for_diagnosis(question, answer, intents=()):
    q = fold(question)
    if not (DIAG_Q.search(q) or "troubleshoot" in (intents or ())):
        return None
    if re.search(r"\b(?:c'est quoi|qu'est-ce que|what is|what are|definition|definis|define)\b", q) and not DIAG_Q.search(q):
        return None
    first = fold(first_sentence(answer))
    if not DEFINES.search(first):
        return None
    if DIAG_WORDS.search(fold(answer)):
        return None
    return "a diagnosis is asked; the answer only defines the subject"


# ------------------------------------------------------------------ a comparison, both sides
def generic_for_compare(question, answer, subjects):
    subjects = [s for s in (subjects or []) if s]
    if len(subjects) < 2:
        return None
    a = fold(answer)
    named = [s for s in subjects if re.search(r"(?<![\w-])" + re.escape(fold(s)) + r"(?![\w-])", a)]
    if len(named) < 2:
        return f"a comparison of {' and '.join(subjects[:3])} is asked; the answer deals with {named[0] if named else 'neither'} only"
    return None  # one sentence for each side is a comparison too: "TCP checks...; UDP sends without..."


def mismatch(question, answer, intents=(), subjects=(), lang="fr"):
    """The first form problem of the answer for this question, or None."""
    if not question or not (answer or "").strip():
        return None
    for f in (lambda: list_for_max(question, answer), lambda: hosts_for_ports(question, answer),
              lambda: share_for_change(question, answer), lambda: definition_for_diagnosis(question, answer, intents),
              lambda: generic_for_compare(question, answer, subjects) if "compare" in (intents or ()) else None):
        why = f()
        if why:
            return why
    return None
