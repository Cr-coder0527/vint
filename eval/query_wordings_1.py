"""Wordings for the analytic query engine (vint/solve/scan_query.py), first set: 25 forms x 6 generated scans.

Written after the engine, run once before any fix: 85/150 (eval/README.md). The engine was then corrected
with them, so a later score says nothing about new wordings. Run from the repository: python eval/query_wordings_1.py
Evaluation data: never train on it."""
import json, random, re, sys
from collections import Counter
sys.path.insert(0, "tests")
import test_scan_query as T
from vint.solve import scan

def O(es, h=None, s=None):
    return T.opened(es, h, s)

def H(es, hosts, s):
    return [h for h in hosts if O(es, h, s)]

CASES = [
 ("Lesquelles de ces machines exposent à la fois {A} et {B} ?", "items", lambda hosts, es, a, b, x, y: sorted(set(H(es, hosts, a)) & set(H(es, hosts, b)))),
 ("Y a-t-il des serveurs qui ont {A} sans {B} ?", "bool", lambda hosts, es, a, b, x, y: bool(set(H(es, hosts, a)) - set(H(es, hosts, b)))),
 ("Combien d'hôtes exposent {A} ou {B} ?", "value", lambda hosts, es, a, b, x, y: len(set(H(es, hosts, a)) | set(H(es, hosts, b)))),
 ("Quel hôte expose le plus de ports ?", "best", lambda hosts, es, a, b, x, y: max(len(O(es, h)) for h in hosts)),
 ("Qui a le moins de services ouverts ?", "best", lambda hosts, es, a, b, x, y: min(len({e["service"] for e in O(es, h)}) for h in hosts)),
 ("En moyenne, combien de ports ouverts compte chaque machine ?", "value", lambda hosts, es, a, b, x, y: sum(len(O(es, h)) for h in hosts) / len(hosts)),
 ("Quelle part des hôtes expose {A} ?", "value", lambda hosts, es, a, b, x, y: 100 * len(H(es, hosts, a)) / len(hosts)),
 ("Donne le top 2 des machines avec le plus de ports ouverts.", "rank", lambda hosts, es, a, b, x, y: sorted((len(O(es, h)) for h in hosts), reverse=True)[:2]),
 ("Quels ports retrouve-t-on sur toutes les machines ?", "items", lambda hosts, es, a, b, x, y: sorted(set.intersection(*[{e["port"] for e in O(es, h)} for h in hosts]))),
 ("Qu'est-ce qui est ouvert sur {X} et pas sur {Y} ?", "items", lambda hosts, es, a, b, x, y: sorted({e["port"] for e in O(es, x)} - {e["port"] for e in O(es, y)})),
 ("{X} et {Y} ont-elles le même nombre de ports ouverts ?", "bool", lambda hosts, es, a, b, x, y: len(O(es, x)) == len(O(es, y))),
 ("Combien de machines n'ont aucun port ouvert ?", "value", lambda hosts, es, a, b, x, y: sum(1 for h in hosts if not O(es, h))),
 ("Combien de machines ont plus de deux ports ouverts ?", "value", lambda hosts, es, a, b, x, y: sum(1 for h in hosts if len(O(es, h)) > 2)),
 ("Sur combien de machines {A} est-il ouvert ?", "value", lambda hosts, es, a, b, x, y: len(H(es, hosts, a))),
 ("Si on bloque {A} sur toutes les machines, combien de machines auront encore un port ouvert ?", "value",
  lambda hosts, es, a, b, x, y: sum(1 for h in hosts if [e for e in O(es, h) if e["service"] != a])),
 ("Supposons que {X} disparaisse : quelle machine a alors le plus de ports ouverts ?", "best",
  lambda hosts, es, a, b, x, y: max(len(O(es, h)) for h in hosts if h != x)),
 ("Combien de ports sont ouverts sur exactement une machine ?", "value", lambda hosts, es, a, b, x, y: sum(1 for p, k in Counter(e["port"] for e in O(es)).items() if k == 1)),
 ("What percentage of open ports are {A}?", "value", lambda hosts, es, a, b, x, y: 100 * len(O(es, s=a)) / len(O(es)) if O(es) else None),
 ("Which service appears on the most hosts?", "best", lambda hosts, es, a, b, x, y: max(Counter(e["service"] for e in O(es)).values())),
 ("List hosts with exactly two open ports.", "items", lambda hosts, es, a, b, x, y: sorted(h for h in hosts if len(O(es, h)) == 2)),
 ("How many hosts run neither {A} nor {B}?", "value", lambda hosts, es, a, b, x, y: sum(1 for h in hosts if not O(es, h, a) and not O(es, h, b))),
 ("Is there a host with both {A} and {B}?", "bool", lambda hosts, es, a, b, x, y: bool(set(H(es, hosts, a)) & set(H(es, hosts, b)))),
 ("Combien de ports ouverts au total sur {X} et {Y} réunies ?", "value", lambda hosts, es, a, b, x, y: len(O(es, x)) + len(O(es, y))),
 ("Quelle machine a deux ports ouverts de plus que {Y} ?", "items", lambda hosts, es, a, b, x, y: sorted(h for h in hosts if h != y and len(O(es, h)) == len(O(es, y)) + 2)),
 ("Classe les services selon le nombre de machines où ils sont ouverts.", "rank", lambda hosts, es, a, b, x, y: sorted(Counter(e["service"] for e in O(es)).values(), reverse=True)),
]

def got(r, kind):
    qs = r.data.get("queries") or []
    if not qs:
        return ("none", r.value)
    if "result" not in qs[-1] or "Je ne sais pas" in r.text or "I cannot compute" in r.text:
        return ("limit", None)
    res = qs[-1]["result"]
    if kind == "items":
        return ("items", sorted(x if not isinstance(x, list) else x[0] for x in res["items"]))
    if kind == "rank":
        return ("rank", [v for _, v in res["items"]])
    if kind == "bool":
        return ("bool", res["value"])
    return ("value", res["value"])

ok = tot = 0
bad = Counter()
for i, (form, kind, oracle) in enumerate(CASES):
    for seed in range(100, 106):
        hosts, es = T.gen(seed, (3, 5))
        rng = random.Random(seed)
        a, b = rng.sample(list(T.POOL), 2)
        x, y = rng.sample(hosts, 2)
        q = form.format(A=T.SAY[a], B=T.SAY[b], X=T.name(x), Y=T.name(y))
        r = scan.answer(T.nmap(hosts, es) + "\n\n" + q, [], "en" if re.match(r"(What|Which|List|How|Is)\b", q) else "fr")
        tot += 1
        if r is None:
            bad[form] += 1
            continue
        k, v = got(r, kind)
        if kind == "limit-or-items":
            good = k == "limit"
        else:
            want = oracle(hosts, es, a, b, x, y)
            if kind == "items" and form.startswith("Lesquelles") or kind == "items" and "List hosts" in form:
                v = sorted(v) if v else []
            good = (k in ("items", "rank", "bool", "value", "none") and (v == want if not isinstance(want, float) else (v is not None and abs(v - want) < 1e-9)))
            if kind == "best":
                good = k == "value" and v == want
        ok += good
        if not good:
            bad[form] += 1
print(f"first set: {ok}/{tot} ({100 * ok / tot:.1f} %)")
for f, n in bad.most_common():
    print(f"  {n}/6 wrong: {f}")
