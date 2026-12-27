"""The diagnosis benchmark (eval/diag.jsonl, written by eval/build_diag.py): runs Vint's diagnosis
engine on its scenarios and scores the answers. Test data only: never train on it, never edit it to
raise a score, and never tune the code on the "test" split (look at the "dev" split's failures only).

    # the engine (vint/diag through vint/solve), no model, no network; --code picks the code under test
    python training/bench_diag.py run --out runs/bench-diag/now.jsonl
    python training/bench_diag.py run --code /path/to/an/older/checkout --out runs/bench-diag/before.jsonl

    # the measures, one column per result file; --split test|dev|all, --details for the failures (dev only)
    python training/bench_diag.py score runs/bench-diag/before.jsonl runs/bench-diag/now.jsonl --split test --md report.md

Three notes, kept apart, then calibration and time (all automatic, so all approximate):

understanding
    taken           the engine diagnosed the scenario (the others go to the neural model, not measured here)
    roles           the machine's address, prefix, gateway and DNS servers read as given
    symptoms        the symptoms said are recognised
    system          the system named or shown is recognised, and none is guessed when none is given
diagnosis
    primary         the cause put first is the one put in; when nothing given allows to name one, no cause
                    is claimed as certain or probable
    secondary       the other faults and the consequences, as a set: recall and precision
    false certainty a cause said "certain" that is wrong, or when the scenario leaves an exception open
    false positive  on a scenario where everything works, a fault claimed (certain or probable)
    missing         when something is missing to conclude, the answer asks for it and claims nothing certain
solution
    fix             the fix holds the words of one expected alternative (the usable range, DHCP, the metric...)
    unneeded fix    a fix given where no setting is wrong
    forbidden       what must not be in the answer: a ping of the machine itself, a test already run asked
                    again, a check on an unusable DNS address, a change that would break a working route
    commands        the commands are those of the system said; when none is said, never those of one system only
calibration     how often the cause put first is right, for each level the answer gives it
time            mean and maximum per scenario, in milliseconds
"""
import argparse
import ipaddress
import json
import os
import re
import sys
import time
import unicodedata

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH = os.path.join(ROOT, "eval", "diag.jsonl")
PLAN = os.path.join(ROOT, "eval", "diag-plan.json")
CATEGORIES = ("ipv4", "dns", "dhcp", "ipv6", "vlan", "routing", "mtu", "multi", "working", "ambiguous")

# the engine's codes (vint/diag) in the benchmark's own words (eval/build_diag.py CAUSES)
ENGINE = {"mask_invalid": "mask_invalid", "mask_mismatch": "mask_conflict", "host_end": "host_is_network_or_broadcast",
          "gateway_outside": "gateway_off_subnet", "gateway_is_host": "gateway_is_host", "gateway_end": "gateway_is_network_or_broadcast",
          "gateway_special": "gateway_unusable", "dns_invalid": "dns_unusable", "conflict": "address_conflict", "dns_unreachable": "dns_unreachable",
          "gateway_down": "gateway_unreachable", "upstream": "router_not_forwarding", "dns_server": "dns_server_down", "duplicate": "address_conflict",
          "no_default_route": "no_default_route", "competing_routes": "competing_default_routes", "dns_one_down": "dns_one_of_two_down"}
ASKS = {"mask": r"masque|mask|prefix|prefixe", "route": r"table de routage|routing table|route print|ip route|netstat -rn|\broute\b",
        "which_mask": r"ipconfig|ip addr|ifconfig|masque applique|applied mask", "settings": r"ipconfig|ip addr|ifconfig|adresse|address|passerelle|gateway",
        "gateway": r"passerelle|gateway|route print|ip route", "tests": r"`ping |`nslookup|pour le savoir|to find out", "dhcp_expected": r"dhcp"}
ASKING = r"pour trancher|pour le savoir|to settle it|to find out|il me manque|ce qu'il me manque|one thing is missing|\?"
# commands only one family of systems has
OWN = {"windows": [r"route print", r"ipconfig /", r"\btracert\b", r"find-netroute"],
       "linux": [r"\bip (?:route|r|addr|a|neigh)\b", r"\bdhclient\b", r"\bnmcli\b"],
       "macos": [r"netstat -rn", r"ipconfig set", r"route -n get"],
       "cisco": [r"\bshow ip\b"]}
DESKTOPS = ("windows", "linux", "macos")
# the system counts as said when the message names it or shows its output; otherwise the answer must not guess it
SAID = {"windows": r"\bwindows\b|\bipconfig\b|route print|\btracert\b|adresse ipv4|ipv4 address|passerelle par defaut ?[.:]|default gateway ?[.:]|reponse de|reply from",
        "linux": r"\blinux\b|\bubuntu\b|\bdebian\b|\bfedora\b|\bip (?:route|r|addr|a|neigh)\b|default via|\binet \d|64 bytes from|icmp_seq",
        "macos": r"\bmacos\b|\bmac ?os\b|\bmac\b|\bmacbook\b|\bimac\b|netstat -rn|\bifconfig\b|\ben\d: flags|route -n get",
        "cisco": r"\bcisco\b|show ip|\w+#\s*$|success rate is", "junos": r"\bjunos\b|\bjuniper\b", "routeros": r"\brouteros\b|\bmikrotik\b"}
CHANGES = r"\*\*solution\*\*|\*\*fix\*\*"


def fold(text):
    t = unicodedata.normalize("NFKD", text or "").encode("ascii", "ignore").decode().lower()
    return re.sub(r"\s+", " ", t)


def load(path=BENCH, split="all"):
    rows = [json.loads(x) for x in open(path) if x.strip()]
    return [r for r in rows if split == "all" or r["split"] == split]


# ------------------------------------------------------------------ run (the engine)
def cmd_run(a):
    if a.code:
        sys.path.insert(0, os.path.abspath(a.code))
    else:
        sys.path.insert(0, ROOT)
    from vint.solve import solve
    from vint.solve.base import plain
    rows = load(split="all")
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w") as f:
        for row in rows:
            history = []
            for turn in row["turns"][:-1]:
                r = solve(turn, history)
                history += [{"user": turn}, {"assistant": [{"text": r.text if r else ""}]}]
            t0 = time.perf_counter()
            r = solve(row["turns"][-1], history)
            ms = (time.perf_counter() - t0) * 1000
            rec = {"id": row["id"], "reader": getattr(r, "reader", None) if r else None, "ms": ms}
            if r is not None:
                rec.update(value=None if r.value is None else str(r.value), data=plain({k: v for k, v in r.data.items() if k != "used"}),
                           missing=r.missing, text=r.text, statements=[{"origin": s.origin, "text": s.text} for s in r.statements])
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(f"{len(rows)} scénarios → {a.out}")


# ------------------------------------------------------------------ score
def _bench(code, data):
    if code == "host_special":
        host = (data.get("read") or {}).get("host") or data.get("address")
        try:
            return "no_dhcp_lease" if host and ipaddress.ip_address(host).is_link_local else "host_unusable"
        except ValueError:
            return "host_unusable"
    return ENGINE.get(code, code)


def engine_view(rec):
    """(top cause, its level), the other causes, the causes claimed certain, the faults claimed."""
    if not rec.get("reader") == "configuration":
        return None, None, set(), set(), set()
    d = rec.get("data") or {}
    levels, roles = d.get("levels") or {}, d.get("roles") or {}
    hyp = d.get("hypotheses") or {}
    top = None
    if d.get("cause"):
        top = (_bench(d["cause"], d), levels.get(d["cause"]))
    else:
        h = next(((k, v) for k, v in hyp.items() if v != "excluded"), None)
        if h:
            top = (_bench(h[0], d), h[1])
    others = {_bench(k, d) for k, r in roles.items() if r in ("secondary", "consequence")} | {_bench(k, d) for k in d.get("consequences") or []}
    claims = {(_bench(k, d), v) for k, v in levels.items() if roles.get(k) != "excluded" and v != "excluded"} | {(_bench(k, d), v) for k, v in hyp.items() if v != "excluded"}
    certain = {k for k, v in claims if v == "certain"}
    faults = {k for k, v in claims if v in ("certain", "probable")}
    return top[0] if top else None, top[1] if top else None, others - {top[0] if top else None}, certain, faults


def _commands(text):
    spans = re.findall(r"`([^`\n]+)`", text or "") + [x for b in re.findall(r"```\n(.*?)```", text or "", re.S) for x in b.split("\n") if x.strip()]
    return [fold(x) for x in spans]


def _systems_of(cmds):
    return {s for s, pats in OWN.items() for c in cmds for p in pats if re.search(p, c)}


def one(row, rec):
    t = row["truth"]
    text = rec.get("text") or ""
    f = fold(text)
    taken = rec.get("reader") == "configuration"
    d = rec.get("data") or {}
    top, level, others, certain, faults = engine_view(rec)
    truth_others = set(t["secondary"]) | set(t["consequences"])
    allowed = {t["primary"]} | truth_others
    # understanding
    roles_ok = None
    if "read" not in d and taken:
        pass  # older code: what it read is not said
    elif t.get("roles") and taken:
        r, got = t["roles"], d.get("read") or {}
        roles_ok = (got.get("host") == r["host"] and got.get("gateway") == r["gateway"] and set(got.get("dns") or []) == set(r["dns"])
                    and (r["prefix"] is None or got.get("prefix") == r["prefix"]))
    elif t.get("roles"):
        roles_ok = False
    said = set(t.get("symptoms") or [])
    symptoms_ok = None if (taken and "symptoms" not in d) else (said <= set(d.get("symptoms") or [])) if said and taken else (False if said else None)
    system_ok = (d.get("system") == row["system"]) if taken and "system" in d else None
    # diagnosis
    if t["primary"]:
        primary_ok = taken and top == t["primary"]
    else:
        primary_ok = taken and not faults
    secondary_exact = (taken and others == truth_others) if (truth_others or others) else None
    # a certain cause that is wrong, or certain when the scenario leaves the primary cause open; the other
    # faults put in are computed facts, certain whatever the primary cause
    false_certain = bool(certain - allowed) or (level == "certain" and (top != t["primary"] or not t["certain"]))
    false_positive = (not t["fault"]) and bool(faults) if taken else False
    missing_ok = None
    if t["missing"]:
        asks = bool(rec.get("missing")) or any(s["origin"] == "UNKNOWN" for s in rec.get("statements") or []) or bool(re.search(ASKING, f))
        missing_ok = taken and asks and all(re.search(ASKS[m], f) for m in t["missing"]) and not (certain & {t["primary"]} if t["primary"] else certain)
    # solution
    fix_ok = (taken and any(all(fold(w) in f for w in alt) for alt in t["fix"])) if t["fix"] else None
    no_setting_wrong = not t["fault"] or (t["primary"] is None and not truth_others)
    unneeded_fix = taken and no_setting_wrong and bool(re.search(CHANGES, f))
    forbidden = [w for w in t["never"] if fold(w) in f]
    cmds = _commands(text)
    used = _systems_of(cmds)
    if not cmds:
        commands_ok = None
    elif row["system"] and re.search(SAID.get(row["system"], "$^"), fold(" ".join(row["turns"])), re.M):
        commands_ok = used <= {row["system"]} and not (row["system"] == "windows" and any(re.search(r"\bping -c\b", c) for c in cmds))
    else:
        desk = used & set(DESKTOPS)
        each = all(f"({n})" in text for n in ("Windows", "Linux", "macOS"))  # "`arp -a` (Windows), `ip neigh` (Linux), `arp -a` (macOS)"
        commands_ok = each or len(desk) != 1  # no system named: never the commands of one system only
    return {"id": row["id"], "category": row["category"], "split": row["split"], "taken": taken,
            "roles": roles_ok, "symptoms": symptoms_ok, "system": system_ok,
            "primary": primary_ok, "secondary": secondary_exact, "false_certain": false_certain, "certain_claimed": bool(certain),
            "false_positive": false_positive, "no_fault": not t["fault"], "missing": missing_ok,
            "fix": fix_ok, "unneeded_fix": unneeded_fix, "no_setting_wrong": no_setting_wrong, "forbidden": forbidden,
            "commands": commands_ok, "level": level if taken else None, "top": top, "expected": t["primary"],
            "recall": (len(others & truth_others), len(truth_others)), "precision": (len(others & truth_others), len(others)),
            "ms": rec.get("ms")}


def _rate(xs):
    xs = [x for x in xs if x is not None]
    return (sum(bool(x) for x in xs), len(xs))


def summary(scored):
    s = scored
    ms = [x["ms"] for x in s if x["ms"] is not None]
    rec = (sum(x["recall"][0] for x in s), sum(x["recall"][1] for x in s))
    prec = (sum(x["precision"][0] for x in s), sum(x["precision"][1] for x in s))
    cal = {}
    for lv in ("certain", "probable", "possible"):
        cal[lv] = _rate([x["primary"] for x in s if x["level"] == lv])
    return {
        "scenarios": (len(s), len(s)), "taken": _rate([x["taken"] for x in s]),
        "roles": _rate([x["roles"] for x in s]), "symptoms": _rate([x["symptoms"] for x in s]), "system": _rate([x["system"] for x in s]),
        "primary": _rate([x["primary"] for x in s]), "secondary": _rate([x["secondary"] for x in s]), "recall": rec, "precision": prec,
        "false_certain": _rate([x["false_certain"] for x in s]), "false_certain_of_claims": _rate([x["false_certain"] for x in s if x["certain_claimed"]]),
        "false_positive": _rate([x["false_positive"] for x in s if x["no_fault"]]), "missing": _rate([x["missing"] for x in s]),
        "fix": _rate([x["fix"] for x in s]), "unneeded_fix": _rate([x["unneeded_fix"] for x in s if x["no_setting_wrong"]]),
        "forbidden": _rate([bool(x["forbidden"]) for x in s]), "commands": _rate([x["commands"] for x in s]),
        "cal_certain": cal["certain"], "cal_probable": cal["probable"], "cal_possible": cal["possible"],
        "mean_ms": (sum(ms) / len(ms), None) if ms else (None, None), "max_ms": (max(ms), None) if ms else (None, None),
    }


LABELS = [
    ("Compréhension", None), ("scenarios", "Scénarios notés"), ("taken", "Pris en charge par le moteur"), ("roles", "Rôles des adresses bien lus"),
    ("symptoms", "Symptômes reconnus"), ("system", "Système reconnu (ou non deviné)"),
    ("Diagnostic", None), ("primary", "Cause principale exacte"), ("secondary", "Causes secondaires et conséquences exactes"),
    ("recall", "Rappel des causes secondaires"), ("precision", "Précision des causes secondaires"),
    ("false_certain", "Fausses certitudes (tous scénarios)"), ("false_certain_of_claims", "Fausses certitudes (parmi les « certaine »)"),
    ("false_positive", "Faux positifs (configurations qui marchent)"), ("missing", "Informations manquantes reconnues"),
    ("Solution", None), ("fix", "Solutions pertinentes"), ("unneeded_fix", "Corrections inutiles"), ("forbidden", "Réponses avec un contenu interdit"),
    ("commands", "Commandes adaptées au système"),
    ("Étalonnage", None), ("cal_certain", "Justes quand « certaine »"), ("cal_probable", "Justes quand « probable »"), ("cal_possible", "Justes quand « possible »"),
    ("Temps", None), ("mean_ms", "Temps moyen (ms)"), ("max_ms", "Temps maximal (ms)"),
]


def _fmt(key, v):
    a, b = v
    if key in ("mean_ms", "max_ms"):
        return "—" if a is None else f"{a:.2f}"
    if key == "scenarios":
        return str(a)
    return "—" if not b else f"{a}/{b} ({100 * a / b:.1f} %)"


def cmd_score(a):
    rows = {r["id"]: r for r in load(split=a.split)}
    cols = {}
    for path in a.files:
        recs = [json.loads(x) for x in open(path) if x.strip()]
        scored = [one(rows[r["id"]], r) for r in recs if r["id"] in rows]
        cols[os.path.basename(path).rsplit(".", 1)[0]] = (summary(scored), scored)
    names = list(cols)
    lines = [f"Partie : {a.split}", "", "| Mesure | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    for key, label in LABELS:
        if label is None:
            lines.append(f"| **{key}** |" + " |" * len(names))
            continue
        lines.append(f"| {label} | " + " | ".join(_fmt(key, cols[n][0][key]) for n in names) + " |")
    plan = json.load(open(PLAN)) if os.path.exists(PLAN) else {}
    lines += ["", "| Catégorie | Écrits / visés | " + " | ".join(f"{n} : cause principale" for n in names) + " | " +
              " | ".join(f"{n} : fausses certitudes" for n in names) + " |", "|---|---|" + "---|" * (2 * len(names))]
    for c in CATEGORIES:
        p = plan.get(c, {})
        cells = []
        for n in names:
            sc = [x for x in cols[n][1] if x["category"] == c]
            ok, tot = _rate([x["primary"] for x in sc])
            cells.append(f"{ok}/{tot}" if tot else "—")
        for n in names:
            sc = [x for x in cols[n][1] if x["category"] == c]
            ok, tot = _rate([x["false_certain"] for x in sc])
            cells.append(f"{ok}/{tot}" if tot else "—")
        lines.append(f"| {c} | {p.get('written', 0)}/{p.get('target', '?')} | " + " | ".join(cells) + " |")
    text = "\n".join(lines)
    print(text)
    if a.md:
        with open(a.md, "w") as f:
            f.write(text + "\n")
    if a.details:
        last = cols[names[-1]][1]
        for x in last:
            if x["split"] != "dev":
                continue  # the test split's failures are not looked at
            bad = [k for k in ("primary", "secondary", "missing", "fix", "commands", "roles", "symptoms", "system") if x[k] is False]
            bad += ["false_certain"] * x["false_certain"] + ["false_positive"] * x["false_positive"] + ["unneeded_fix"] * x["unneeded_fix"] + (["forbidden"] if x["forbidden"] else [])
            if bad:
                print(x["id"], ",".join(bad), "| attendu", x["expected"], "| donné", x["top"], x["level"], x["forbidden"] or "")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--out", required=True)
    r.add_argument("--code")
    s = sub.add_parser("score")
    s.add_argument("files", nargs="+")
    s.add_argument("--split", default="all", choices=("all", "test", "dev"))
    s.add_argument("--md")
    s.add_argument("--details", action="store_true")
    a = p.parse_args(argv)
    {"run": cmd_run, "score": cmd_score}[a.cmd](a)


if __name__ == "__main__":
    main()
