"""The neural model behind an answer and what it measured: for the page's Details panel and the JSON output."""
from vint.neural import registry


def card(profile, engine=None):
    """The model a profile writes with (or the one that wrote an answer), and whether its files are here."""
    e = engine or registry.of(profile)
    out = e.card()
    if not e.own:
        import os
        out["installed"] = bool(e.path) and os.path.isdir(e.path)
    return out


def own_memory():
    """What Vint's own model holds in graphics memory now (MLX); 0 on the processor, where it is not measured."""
    import sys
    mx = sys.modules.get("mlx.core")  # never loaded for a figure
    try:
        return int(mx.get_active_memory()) if mx else 0
    except Exception:
        return 0


def tools_used(res):
    """The tools of the tries, each call once, with whether it is in the kept try."""
    out = {}
    for i, t in enumerate(res.tries):
        for s in t.segs:
            if "call" in s:
                out[s["call"]] = out.get(s["call"], False) or i == res.kept
    return [{"call": c[:120], "kept": k} for c, k in out.items()]


def figures(profile, res):
    """What the tries of an answer cost: measured, never estimated. Empty when no model wrote."""
    out = {"model": card(profile, getattr(res, "engine", None)), "tools": tools_used(res), "error": res.engine_error}
    read = list(getattr(res, "read", ()) or ())  # a described network was sorted or read by the model before any engine
    if not res.tries and not read:
        return out
    runs = read + [n for t in res.tries for n in getattr(t, "numbers", ())]
    out["seconds"] = round(sum(getattr(t, "seconds", 0.0) for t in res.tries) + (getattr(res, "reading", 0.0) if read else 0.0), 1)
    if read:
        out["read"] = len(read)
    if runs:  # an open model: its process measures each generation
        tokens = sum(n.get("tokens") or 0 for n in runs)
        writing = sum((n.get("tokens") or 0) / n["tps"] for n in runs if n.get("tps"))
        out.update(tokens=tokens, think_tokens=sum(n.get("think_tokens") or 0 for n in runs),
                   tps=round(tokens / writing, 1) if writing else 0.0,
                   memory=max(n.get("memory") or 0 for n in runs), peak_memory=max(n.get("peak_memory") or 0 for n in runs))
    else:
        tokens = sum(getattr(t, "tokens", 0) for t in res.tries)
        out.update(tokens=tokens, tps=round(tokens / out["seconds"], 1) if out["seconds"] else 0.0, memory=own_memory())
    return out
