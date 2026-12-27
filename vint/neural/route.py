"""Whether the result of an exact engine is the whole answer, for the profiles that write with an open model.

A calculation is: its figures are never handed to a model to redo. The troubleshooting (vint/diag) is when it computed
a cause, or saw the fault fixed; when all it has is leads found from the words of the message, the model reads the
message itself, with what was computed on the way. The readers of the user's own machine (vint/host) answer to the words
they know: with words left that none of them read, what they found is a lead too."""
import re


def stands(problem):
    if problem is None:
        return True
    data = problem.data if isinstance(getattr(problem, "data", None), dict) else {}
    if not getattr(problem, "diagnosis", None):
        return not data.get("unread")
    state = data.get("state")
    return state in ("fix", "confirmed", "resolved", "verifying") or state == "probable" and bool(data.get("problems"))


THIS = r"\b(?:reseau|network|topolog\w*|schema|diagram\w*|synoptique|dessin\w*|drawing|archi\w*|infra\w*|redond\w*|redundan\w*|resilien\w*|point\w* de (?:rupture|panne|defaillance)|single point\w*|ce(?:tte)? (?:lien|liaison|site)|this (?:link|site))\b"
DRAWN = {"fr": ("Réseau dessiné dans cette conversation, {p}.", "Équipements : {n}.", "Liens : {l}.", "Équipements dont la panne coupe le réseau : {wn}.", "Liens dont la coupure coupe le réseau : {wl}.",
                "aucun", "hors service", "coût", "protocole {p}", "sans protocole de routage indiqué"),
         "en": ("Network drawn in this conversation, {p}.", "Devices: {n}.", "Links: {l}.", "Devices whose failure splits the network: {wn}.", "Links whose failure splits the network: {wl}.",
                "none", "down", "cost", "protocol {p}", "no routing protocol given")}


def drawn(question, history, lang, room=3000):
    """The network Vint Atlas has drawn in this conversation, when the question speaks of it: its links and its weak
    points as vint/topology.py computes them, for the model to explain, never to find again by itself."""
    from vint.family import fold
    from vint.solve import last_topology
    top = last_topology(history, question)
    if top is None or not top.links:
        return ""
    names = {w for n in top.nodes.values() for w in (n.id, n.label) if w}
    if not re.search(THIS, fold(question)) and not any(re.search(rf"(?<![\w-]){re.escape(w)}(?![\w-])", question) for w in names):
        return ""
    return drawn_of(top, lang, room)


def drawn_of(top, lang, room=3000):
    """A network in words, for the model: its links and its weak points."""
    if top is None:
        return ""
    t, a = DRAWN["fr" if lang == "fr" else "en"], top.analyse()
    show = lambda i: i if top.nodes[i].label in ("", i) else f"{i} ({top.nodes[i].label})"
    links = [f"{x.source}–{x.target}" + (f" ({', '.join(w)})" if (w := ([f"{t[7]} {x.cost}"] if x.cost is not None else []) + ([t[6]] if x.status != "up" else []) + (["tunnel"] if x.kind == "tunnel" else [])) else "") for x in top.links]
    return "\n".join(t[:5]).format(p=t[8].format(p=top.protocol) if top.protocol else t[9], n=", ".join(show(i) for i in top.nodes), l=", ".join(links), wn=", ".join(a["weak_nodes"]) or t[5],
                                   wl=", ".join("–".join(x) for x in a["weak_links"]) or t[5])[:room]


def facts(problem):
    """What the engine computed, without its leads: exact, for the model to use."""
    if problem is None:
        return ""
    if getattr(problem, "reader", "") == "host":  # a verdict on the service named, for the model to weigh with the rest
        return problem.text if (problem.data or {}).get("verdict") and not problem.data.get("inherited") else ""
    return "\n".join(s.text for s in problem.statements if s.origin in ("CALCULATED", "SIMULATION") and s.text and not s.text.rstrip().rstrip("*").rstrip().endswith((":", ",")))
