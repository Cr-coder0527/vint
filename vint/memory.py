"""Vint's memory (Vint 2.0, phase 4): what the user asks it to remember, by space ("bureau", "maison", "lab"...).

Optional, local and in the user's hands:
- nothing is remembered on its own: only a sentence the user marks ("retiens que...", "mémorise :", "remember
  that...") or an item added on the memory page;
- every item can be read, changed and deleted, a space at once, or all of it (the page, or "oublie...");
- a password, a private key, a token or another secret is never kept: its value is masked before writing
  (vint/redact.py), and the answer says so;
- one file, ~/.local/share/vint/memory.json (VINT_MEMORY: another file, or "off"), readable by this user only,
  never sent anywhere;
- used only when the conversation asks for it (the page's switch): its items are then read as what the user
  said before the question, and the answer names them.

The time of each item is kept, so what was true then is not taken for what is true now.
"""
import json
import os
import re
import tempfile
import time
import uuid

from vint import redact
from vint.family import fold

DEFAULT_SPACE = "général"
MAX_ITEMS = 500
MAX_TEXT = 2000


def path():
    p = os.environ.get("VINT_MEMORY", "")
    return p if p and p != "off" else os.path.join(os.path.expanduser("~"), ".local", "share", "vint", "memory.json")


def enabled():
    return os.environ.get("VINT_MEMORY", "") != "off"


def load():
    try:
        with open(path(), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) and isinstance(d.get("items"), list) else {"version": 1, "items": []}
    except (OSError, ValueError):
        return {"version": 1, "items": []}


def _write(d):
    p = path()
    os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(p), prefix=".memory-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False, indent=1)
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _space(name):
    name = re.sub(r"\s+", " ", str(name or "")).strip()[:60]
    return name or DEFAULT_SPACE


def items(space=None):
    out = load()["items"]
    return [x for x in out if space is None or fold(x["space"]) == fold(_space(space))]


def spaces():
    seen = {}
    for x in load()["items"]:
        seen.setdefault(x["space"], 0)
        seen[x["space"]] += 1
    return seen


def add(text, space=None, lang="fr"):
    """(the item kept, the kinds of secrets masked in it). Raises ValueError when there is nothing to keep."""
    if not enabled():
        raise ValueError("memory off")
    text = re.sub(r"\s+", " ", str(text or "")).strip()[:MAX_TEXT]
    text, found = redact.redact(text, lang)
    if not text or not re.search(r"\w", text.replace(redact.mask(lang), "")):
        raise ValueError("nothing to keep")
    d = load()
    if len(d["items"]) >= MAX_ITEMS:
        raise ValueError("memory full")
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    item = {"id": uuid.uuid4().hex[:12], "space": _space(space), "text": text, "created": now, "updated": now}
    d["items"].append(item)
    _write(d)
    return item, found


def edit(item_id, text=None, space=None, lang="fr"):
    d = load()
    for x in d["items"]:
        if x["id"] == item_id:
            found = []
            if text is not None:
                t, found = redact.redact(re.sub(r"\s+", " ", str(text)).strip()[:MAX_TEXT], lang)
                if not t:
                    raise ValueError("nothing to keep")
                x["text"] = t
            if space is not None:
                x["space"] = _space(space)
            x["updated"] = time.strftime("%Y-%m-%dT%H:%M:%S")
            _write(d)
            return x, found
    raise KeyError(item_id)


def delete(item_id=None, space=None, everything=False):
    """How many items were deleted: one by its id, a whole space, or everything."""
    d = load()
    before = len(d["items"])
    if everything:
        d["items"] = []
    elif item_id is not None:
        d["items"] = [x for x in d["items"] if x["id"] != item_id]
    elif space is not None:
        d["items"] = [x for x in d["items"] if fold(x["space"]) != fold(_space(space))]
    n = before - len(d["items"])
    if n:
        _write(d)
    return n


# ------------------------------------------------------------------ what the user says to it
REMEMBER = re.compile(r"^\s*(?:vint,?\s+)?(?:retiens|memorise|memoriser|souviens[- ]toi|garde en (?:tete|memoire)|remember|keep in mind)"
                      r"(?:\s+(?:bien|ceci|cela|ca|this|that))?\s*(?:que|qu'|:|that|,)?\s*", re.I)
SPACE_IN = re.compile(r"\s*\((?:espace|space)\s*:?\s*([^)]{1,60})\)\s*$|\s+(?:dans|pour) l'espace\s+[\"«]?\s*([^\"»]{1,60}?)\s*[\"»]?\s*$|\s+in (?:the )?space\s+[\"']?([^\"']{1,60}?)[\"']?\s*$", re.I)
SHOW = re.compile(r"^\s*(?:qu'(?:as|est)[- ]tu (?:en memoire|retenu|memorise)|que (?:sais|retiens)[- ]tu|montre(?:[- ]moi)? (?:ta |la )?memoire|affiche (?:ta |la )?memoire|"
                  r"what do you remember|show (?:me )?(?:your |the )?memory|liste (?:ta |la )?memoire)\b", re.I)
FORGET = re.compile(r"^\s*(?:oublie|efface|supprime|forget|delete|erase)\s+(?:tout|toute ta memoire|ta memoire|la memoire|everything|all of it|your memory|the memory)\s*(?:de l'espace\s+(.+?)|of (?:the )?space\s+(.+?))?\s*[.!]?\s*$", re.I)


def command(text, lang="fr"):
    """The answer (a list of lines) to a sentence that speaks to the memory, or None when it does not."""
    f = fold(text)
    t = (lambda fr, en: fr if lang == "fr" else en)
    if REMEMBER.match(f) and len(f) > 12:
        start = REMEMBER.match(f).end()
        body = text[start:].strip()
        space = None
        m = SPACE_IN.search(body)
        if m:
            space = next(g for g in m.groups() if g)
            body = body[:m.start()].strip()
        if not enabled():
            return [t("La mémoire est désactivée (VINT_MEMORY=off) : je n'ai rien gardé.", "Memory is off (VINT_MEMORY=off): I kept nothing.")]
        try:
            item, found = add(body, space, lang)
        except ValueError:
            return [t("Je n'ai rien trouvé à retenir dans ce message.", "I found nothing to keep in that message.")]
        out = [t(f"**Retenu** dans l'espace « {item['space']} » : {item['text']}", f"**Kept** in the space \"{item['space']}\": {item['text']}")]
        if found:
            out.append(t("Un secret (mot de passe, clé ou jeton) était dans le message : je l'ai masqué, il n'est pas gardé.",
                         "A secret (password, key or token) was in the message: I masked it, it is not kept."))
        out.append(t("Tu peux lire, modifier ou effacer ce que je retiens sur la page « Mémoire ». Je ne m'en sers que si tu l'actives pour une conversation.",
                     "You can read, change or delete what I keep on the \"Memory\" page. I only use it when you turn it on for a conversation."))
        return out
    if SHOW.match(f):
        xs = items()
        if not xs:
            return [t("Je ne retiens rien pour l'instant.", "I keep nothing for now.")]
        out = [t(f"**Ce que je retiens** ({len(xs)} élément{'s' if len(xs) > 1 else ''}) :", f"**What I keep** ({len(xs)} item{'s' if len(xs) > 1 else ''}):")]
        for sp in sorted({x['space'] for x in xs}):
            out.append(f"- {sp} : " + " ; ".join(f"{x['text']} ({x['updated'][:10]})" for x in xs if x["space"] == sp))
        return out
    m = FORGET.match(f)
    if m:
        space = m.group(1) or m.group(2)
        n = delete(space=space) if space else delete(everything=True)
        return [t(f"**Effacé** : {n} élément{'s' if n > 1 else ''}" + (f" de l'espace « {space} »" if space else "") + ".",
                  f"**Deleted**: {n} item{'s' if n != 1 else ''}" + (f" of the space \"{space}\"" if space else "") + ".")]
    return None


def as_turn(space=None, lang="fr"):
    """The items of a space as a user turn put before the conversation (what the user told Vint to keep), or None."""
    xs = items(space)
    if not xs:
        return None
    head = "Données mémorisées (ce que je t'ai demandé de retenir) :" if lang == "fr" else "Remembered data (what I asked you to keep):"
    return {"user": head + "\n" + "\n".join(f"- {x['text']}" for x in xs), "memory": [x["id"] for x in xs]}
