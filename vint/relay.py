"""The hand-over of the automatic choice: Vint's own model answers first, and when none of what it wrote is proven, the
open model of Astral writes instead, if it is installed on this machine.

Vint's own model (69M) answers in a second and most of what it writes on an open question is not backed by any source;
the open model takes ten to twenty seconds. So the automatic choice keeps the first when its answer is verified, and
passes on what is not. A profile chosen by name is never replaced by another one: only "auto" hands over. Nothing goes
out of the machine. VINT_RELAY=off turns it off."""
import os

from vint import family
from vint.neural import registry
from vint.neural.client import EngineError, client

TARGET = "astral"
UNPROVEN = {"ok": ("rien ne le confirme", "nothing backs it"), "unconfirmed": ("une partie n'est pas confirmée", "part of it is not backed"),
            "unsure": ("ses essais ne disent pas la même chose", "its tries disagree"), "sourced": ("il n'a trouvé que des extraits à citer", "it only found passages to quote"),
            "cannot_confirm": ("il n'a rien pu vérifier", "it could check nothing"), "no_answer": ("il n'a pas su répondre", "it had no answer"),
            "clarify": ("il n'a pas compris la question", "it did not understand the question")}
LEAST = 12  # seconds left under which the open model has no time to answer
LEVELS = {"minimal": "low", "low": "low", "medium": "medium", "high": "medium", "ultra": "high"}


def on():
    return (os.environ.get("VINT_RELAY") or "on").lower() not in ("off", "0", "no")


def target():
    """The profile that takes over, or None when its model cannot run here (not installed, no memory left)."""
    profile = family.get(TARGET)
    engine = registry.of(profile)
    if engine.own:
        return None
    c = client(engine)
    try:
        if not c.running:
            c.check()
    except EngineError:
        return None
    return profile


def off_topic(res, history):
    """Declined, and no word of the question is about networks: the short refusal is the right answer."""
    u = res.understanding
    return res.status == "cannot_confirm" and not history and (u is None or not (u.main or u.secondary or u.aspects))


def due(res, history, left=None):
    """Whether an answer of Vint's own model is to be handed over."""
    return (on() and res.problem is None and res.status in UNPROVEN and (left is None or left >= LEAST) and not off_topic(res, history))


def level(choice):
    return LEVELS.get(choice.level, "medium")


def why(res, first, then, lang):
    fr = lang == "fr"
    said = UNPROVEN[res.status][0 if fr else 1]
    return (f"relais : {first.title} a répondu d'abord, mais {said} ; {then.title} reprend la question" if fr else
            f"hand-over: {first.title} answered first, but {said}; {then.title} takes the question")


def contradicted(res):
    """Whether a tool or a document says the opposite of something in the answer shown."""
    t = res.tries[res.kept] if getattr(res, "tries", None) and res.kept is not None and res.kept < len(res.tries) else None
    if t is None:
        return False
    return bool(t.report is not None and t.report.hard or t.check is not None and t.check.counts["contradicted"])


def better(first, then):
    """The answer to show. The open model's, unless it has none, or a source says the opposite of it, while the first
    one is made of passages from the documents."""
    return first if then.status == "no_answer" or first.status == "sourced" and (then.status == "cannot_confirm" or contradicted(then)) else then
