"""One scale of certainty for what Vint says (Vint 2.0, phase 2).

Six levels, from the strongest to the weakest, and the one that closes a hypothesis:

  confirmed     Confirmé                     shown: computed from the data given and computed again another way,
                                             or read as such in an output the user pasted
  very_likely   Très probable                every fact known fits and points to it, but the link to what the user
                                             sees is inferred, not shown
  likely        Probable                     the best explanation of what is known; a case is left open
  possible      Possible                     compatible with what is known, nothing more
  insufficient  Informations insuffisantes   not enough to decide: what is missing is named
  ruled_out     Écarté par les observations  something the user said, pasted or computed contradicts it

A level is never given as a percentage: none of them is measured as a probability, and a number would claim a
precision Vint does not have. The one percentage Vint shows next to an answer is the score of tcpcat's banner
model (a classifier, calibrated on its own data), said as that.

The level is decided by the code that knows how the answer was made (the exercise engine, the scan engine, the
diagnosis, the checker of a written answer), never by the model.
"""
import re

LEVELS = ("confirmed", "very_likely", "likely", "possible", "insufficient", "ruled_out")
LABELS = {
    "confirmed": ("Confirmé", "Confirmed"),
    "very_likely": ("Très probable", "Very likely"),
    "likely": ("Probable", "Likely"),
    "possible": ("Possible", "Possible"),
    "insufficient": ("Informations insuffisantes", "Not enough information"),
    "ruled_out": ("Écarté par les observations", "Ruled out by the observations"),
}

# The status of an answer (vint/reasoning.py) and what it allows to claim. The checker of a written answer lets
# wrong explanations through (training/bench_checker.py: 4 of 25 stopped at the phase 0 baseline), so a written
# answer "confirmed by the sources" is at most likely: its sentences are backed, not its whole meaning.
STATUS = {
    "calculated": ("confirmed", "calculé à partir des données de la question, puis recalculé autrement",
                   "computed from the question's data, then computed again another way"),
    "clarify": ("insufficient", "il manque une donnée pour calculer ; elle est nommée dans la réponse",
                "a value is missing to compute; the answer names it"),
    "verified": ("likely", "affirmations appuyées par les sources trouvées ; le vérificateur ne repère pas toutes les erreurs de sens",
                 "statements backed by the sources found; the checker does not catch every error of meaning"),
    "sourced": ("possible", "extraits cités tels quels ; qu'ils répondent bien à la question n'est pas démontré",
                "passages quoted as they are; that they answer the question is not shown"),
    "ok": ("possible", "réponse rédigée par le modèle, non vérifiée par les sources",
           "answer written by the model, not checked against the sources"),
    "unconfirmed": ("possible", "une partie des affirmations n'est pas confirmée par les sources",
                    "part of the statements is not confirmed by the sources"),
    "unsure": ("possible", "les essais du modèle ne disent pas la même chose",
               "the model's tries do not say the same thing"),
    "cannot_confirm": ("insufficient", "rien de vérifiable trouvé pour répondre", "nothing checkable found to answer"),
    "abstained": ("insufficient", "l'opération demandée n'est pas disponible : Vint le dit au lieu d'en donner une autre",
                  "the operation asked is not available: Vint says so instead of giving another one"),
    "no_answer": ("insufficient", "pas de réponse", "no answer"),
    # vint/host: the user's own machine and services
    "judged": ("very_likely", "verdict déduit de la fiche du service et de l'endroit d'où il est joignable, pas écrit par le modèle",
               "verdict worked out from the service's card and from where it can be reached, not written by the model"),
    "guided": ("very_likely", "commandes tirées de la documentation, avec les valeurs de ta question ; rien n'a été lancé",
               "commands taken from the documentation, with the values of your question; nothing was run"),
    "unseen": ("insufficient", "Vint ne voit pas ta machine : la réponse dit comment le voir",
               "Vint does not see your machine: the answer says how to see it"),
}

# The diagnosis (vint/diag): a setting computed as wrong is confirmed (by calculation on the settings given); that it
# causes what the user sees is inferred, so a cause is at most very likely. Its "certain" was right 96 % of the time
# on the phase 0 baseline (training/bench_diag.py), which is not a proof.
DIAG = {"certain": ("very_likely", "confirmed"), "probable": ("likely", "likely"), "possible": ("possible", "possible"),
        "excluded": ("ruled_out", "ruled_out")}


def label(level, lang="fr"):
    return LABELS[level][0 if lang == "fr" else 1]


# An exercise computed by a deterministic tool but not computed again another way: the calculation is not the
# model's, yet nothing independent confirms it (the form of the answer is checked, not its value).
UNCHECKED = ("very_likely", "calculé par un outil déterministe à partir des données de la question ; pas de second calcul indépendant",
             "computed by a deterministic tool from the question's data; no second, independent calculation")


# Checks of an exercise that look at its form, not its value: they do not make it confirmed.
FORM_ONLY = {"units checked"}
# The checks the exercise readers name (vint/solve, in English), as the French answer says them.
CHECK_FR = {"read twice, same result": "lu deux fois, même résultat", "recomputed on the bits": "recalculé sur les bits",
            "every order tried": "chaque ordre essayé", "solutions put back into the equation": "solutions remises dans l'équation",
            "solutions put back into the equations": "solutions remises dans les équations", "solution put back into the equation": "solution remise dans l'équation",
            "put back into both sentences": "remis dans les deux phrases", "units checked": "unités vérifiées",
            "sum and difference computed again": "somme et différence recalculées", "put back into the statement": "remis dans l'énoncé",
            "recomputed: inside the network, no overlap, enough hosts each": "recalculé : dans le réseau, sans chevauchement, assez d'hôtes pour chacun",
            "product of the factors": "produit des facteurs", "multiplied back": "remultiplié", "expanded again": "redéveloppé",
            "each network computed again from its address and mask": "chaque réseau recalculé depuis son adresse et son masque",
            "rules read back and simulated": "règles relues et simulées", "read as such in the conversation": "lu tel quel dans la conversation",
            "converted back": "reconverti", "boundary put back into both sides": "borne remise des deux côtés", "added up again": "réadditionné",
            "Bellman-Ford, and each path added up again": "Bellman-Ford, et chaque chemin réadditionné",
            "each MSS computed again from its MTU": "chaque MSS recalculée à partir de sa MTU"}


def check_words(checked, lang="fr"):
    """How an exercise was checked, in the answer's language (None when the French words are not known)."""
    if lang != "fr":
        return checked
    return CHECK_FR.get(checked, checked if not re.search(r"\b(?:the|and|each|every|again|back|checked|computed)\b", checked) else None)


def backed(proven, claims, lang="fr"):
    """What the sources say of a written answer that is not verified: how many of its sentences they back. When they back
    every one, what is left open is whether the answer is complete, and that is what it says."""
    many = "s" if proven > 1 else ""
    if lang == "fr":
        if not proven:
            return "aucune phrase appuyée par une source, aucune contredite : c'est le modèle qui parle"
        rest = "le reste vient du modèle" if proven < claims else "que la réponse soit complète n'est pas démontré"
        return f"{proven} phrase{many} sur {claims} appuyée{many} par une source, aucune contredite ; {rest}"
    if not proven:
        return "no sentence backed by a source, none contradicted: this is the model speaking"
    rest = "the rest is the model's" if proven < claims else "that the answer is complete is not shown"
    return f"{proven} sentence{many} out of {claims} backed by a source, none contradicted; {rest}"


def of_status(status, lang="fr", partial=False, checked=True, explained=False, proof=None):
    """{"level", "label", "why"} for the status of an answer; None for a status this scale does not know. partial: a
    computed answer of which a part was not computed (an operation not available), which the reason says. checked:
    False for an exercise that was not computed again another way (Solution.checked empty): never "confirmed".
    explained: a model wrote an explanation beside what was computed, which this level does not cover. proof: (sentences
    backed by a source, sentences) of a written answer that is not verified, none being contradicted: the reason counts them."""
    got = STATUS.get(status)
    if got is None:
        return None
    form = isinstance(checked, str) and checked in FORM_ONLY
    level, fr, en = UNCHECKED if status == "calculated" and (not checked or form) else got
    why = fr if lang == "fr" else en
    if proof and proof[1] and status == "ok":
        why = backed(*proof, lang)
    said = check_words(checked, lang) if status == "calculated" and isinstance(checked, str) and checked else None
    if said:
        why += (" (contrôle : " if lang == "fr" else " (check: ") + said + ("" if not form else (", la forme seulement" if lang == "fr" else ", the form only")) + ")"
    if partial and status == "calculated":
        why += " ; une partie de la question n'a pas été calculée (opération non disponible, dit dans la réponse)" if lang == "fr" else \
            "; a part of the question was not computed (an operation not available, said in the answer)"
    if explained and status == "calculated":
        why += " ; ce niveau porte sur le calcul, pas sur l'explication rédigée par le modèle" if lang == "fr" else \
            "; this level is about the calculation, not about the explanation the model wrote"
    return {"level": level, "label": label(level, lang), "why": why}


def of_diag(level, symptom=True):
    """The scale's level for a diagnosis level: of a cause of what the user sees (symptom), or of a setting found wrong."""
    cause, error = DIAG[level]
    return cause if symptom else error


def stronger(a, b):
    """The stronger of two levels (ruled_out is not a strength: it closes a hypothesis)."""
    order = {k: i for i, k in enumerate(LEVELS)}
    return a if order[a] <= order[b] else b
