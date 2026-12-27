"""Wordings for the analytic query engine (vint/solve/scan_query.py), second set: 30 forms x 6 generated scans.

Written after the fixes made with the first set, run once before any new fix (eval/README.md). Fresh seeds
(300-305), half nmap, half CSV. Run from the repository: python eval/query_wordings_2.py [-v]
Evaluation data: never train on it.
Each answer is sorted into: right, limit said (honest), wrong (wrong number or a list for something else), not taken."""
import random, re, sys
from collections import Counter
sys.path.insert(0, "tests")
import test_scan_query as T
from vint.solve import scan

def O(es, h=None, s=None):
    return T.opened(es, h, s)

def H(es, hosts, s):
    return [h for h in hosts if O(es, h, s)]

def ports(es, h):
    return {e["port"] for e in O(es, h)}

def per_service(es):
    return Counter(s for s in {(e["host"], e["service"]) for e in O(es)} for s in [s[1]])

CASES = [
 ("Parmi ces hôtes, lesquels ont {A} mais pas {B} ?", "items", lambda h, es, a, b, x, y: sorted(set(H(es, h, a)) - set(H(es, h, b)))),
 ("Combien de machines exposent soit {A} soit {B}, mais pas les deux ?", "value", lambda h, es, a, b, x, y: len(set(H(es, h, a)) ^ set(H(es, h, b)))),
 ("Nombre de services distincts ouverts sur l'ensemble du réseau ?", "value", lambda h, es, a, b, x, y: len({e["service"] for e in O(es)})),
 ("Quel est le port ouvert le plus bas ?", "value", lambda h, es, a, b, x, y: min(e["port"] for e in O(es))),
 ("Quelle machine compte le moins de ports ouverts ?", "best", lambda h, es, a, b, x, y: min(len(O(es, m)) for m in h)),
 ("Combien de ports ouverts en tout ?", "value", lambda h, es, a, b, x, y: len(O(es))),
 ("Au moins trois machines ont-elles {A} ouvert ?", "bool", lambda h, es, a, b, x, y: len(H(es, h, a)) >= 3),
 ("Est-ce que exactement deux machines exposent {A} ?", "bool", lambda h, es, a, b, x, y: len(H(es, h, a)) == 2),
 ("Combien de machines ont au plus un port ouvert ?", "value", lambda h, es, a, b, x, y: sum(1 for m in h if len(O(es, m)) <= 1)),
 ("Quel pourcentage des machines a au moins un port ouvert ?", "value", lambda h, es, a, b, x, y: 100 * sum(1 for m in h if O(es, m)) / len(h)),
 ("Classe les machines par nombre de ports ouverts, du plus petit au plus grand.", "rank", lambda h, es, a, b, x, y: sorted(len(O(es, m)) for m in h)),
 ("Pour chaque machine, combien de services sont ouverts ?", "group", lambda h, es, a, b, x, y: sorted(len({e["service"] for e in O(es, m)}) for m in h if O(es, m))),
 ("Quels services sont ouverts sur au moins deux machines ?", "services", lambda h, es, a, b, x, y: sorted(s for s, n in per_service(es).items() if n >= 2)),
 ("Quels ports sont ouverts sur {X} ou sur {Y} ?", "items", lambda h, es, a, b, x, y: sorted(ports(es, x) | ports(es, y))),
 ("Quels ports {X} et {Y} ont-elles en commun ?", "items", lambda h, es, a, b, x, y: sorted(ports(es, x) & ports(es, y))),
 ("Quelle est la somme des numéros de ports ouverts sur {X} ?", "value", lambda h, es, a, b, x, y: sum(e["port"] for e in O(es, x))),
 ("{X} a-t-elle plus de ports ouverts que {Y} ?", "bool", lambda h, es, a, b, x, y: len(O(es, x)) > len(O(es, y))),
 ("Et si {A} était fermé partout, combien de ports ouverts resterait-il ?", "value", lambda h, es, a, b, x, y: len([e for e in O(es) if e["service"] != a])),
 ("Imaginons qu'on ferme {A} sur {X} : combien de machines exposeraient encore {A} ?", "value", lambda h, es, a, b, x, y: len([m for m in H(es, h, a) if m != x])),
 ("How many distinct ports are open across all hosts?", "value", lambda h, es, a, b, x, y: len({e["port"] for e in O(es)})),
 ("Which host has the fewest open ports?", "best", lambda h, es, a, b, x, y: min(len(O(es, m)) for m in h)),
 ("How many hosts expose at least three open ports?", "value", lambda h, es, a, b, x, y: sum(1 for m in h if len(O(es, m)) >= 3)),
 ("Rank services by number of hosts, ascending.", "rank", lambda h, es, a, b, x, y: sorted(per_service(es).values())),
 ("What share of hosts run {A} but not {B}?", "value", lambda h, es, a, b, x, y: 100 * len(set(H(es, h, a)) - set(H(es, h, b))) / len(h)),
 ("If {X} were taken offline, how many hosts would still expose {A}?", "value", lambda h, es, a, b, x, y: len([m for m in H(es, h, a) if m != x])),
 ("Quelle est la médiane du nombre de ports ouverts par machine ?", "limit", None),
 ("Quel est l'écart entre le nombre de ports ouverts de {X} et celui de {Y} ?", "value-or-limit", lambda h, es, a, b, x, y: abs(len(O(es, x)) - len(O(es, y)))),
 ("J'ai fermé {A} sur {X}. Combien de machines exposent encore {A} ?", "value", lambda h, es, a, b, x, y: len([m for m in H(es, h, a) if m != x])),
 ("Quelles machines ont autant de ports ouverts que {X} ?", "items", lambda h, es, a, b, x, y: sorted(m for m in h if m != x and len(O(es, m)) == len(O(es, x)))),
 ("Y a-t-il plus de machines avec {A} qu'avec {B} ?", "bool", lambda h, es, a, b, x, y: len(H(es, h, a)) > len(H(es, h, b))),
]

CANON = {v.lower(): k for k, v in T.SAY.items()}

def canon(x):
    x = x[0] if isinstance(x, list) else x
    if isinstance(x, str):
        x = x.lower()
        return CANON.get(x, x)
    return x

def read(r):
    qs = r.data.get("queries") or []
    if "Je ne sais pas calculer" in r.text or "I cannot compute" in r.text or "pas pu vérifier" in r.text or "could not check" in r.text:
        return "limit", None, None
    if not qs:
        return "none", r.value, None
    res = qs[-1].get("result") or {}
    return "query", res.get("value"), res.get("items")

def right(kind, want, how, value, items):
    if kind in ("items", "services"):
        if items is None:
            return False
        return sorted(canon(i) for i in items) == sorted(want)
    if kind == "rank":
        return items is not None and [v for _, v in items] == want
    if kind == "group":
        return items is not None and sorted(v for _, v in items) == want
    if kind == "best":
        return how == "query" and value == want
    if isinstance(want, float) or isinstance(value, float):
        return value is not None and not isinstance(value, (list, bool)) and abs(value - want) < 1e-6
    return value == want

tally = Counter()
per = {}
for form, kind, oracle in CASES:
    for seed in range(300, 306):
        hosts, es = T.gen(seed, (3, 6))
        rng = random.Random(seed * 7)
        a, b = rng.sample(list(T.POOL), 2)
        x, y = rng.sample(hosts, 2)
        q = form.format(A=T.SAY[a], B=T.SAY[b], X=T.name(x), Y=T.name(y))
        data = T.nmap(hosts, es) if seed % 2 == 0 else T.csv(hosts, es)
        if seed % 2:
            q = q.replace(T.name(x), T.ip(x)).replace(T.name(y), T.ip(y))
            hosts_by_ip = True
        lang = "en" if re.match(r"(What|Which|List|How|Is|Rank|If)\b", q) else "fr"
        r = scan.answer(data + "\n\n" + q, [], lang)
        if r is None:
            out = "not taken"
        else:
            how, value, items = read(r)
            if how == "limit":
                out = "right" if kind == "limit" else "limit said"
            elif kind == "limit":
                out = "wrong"
            else:
                want = oracle(hosts, es, a, b, x, y)
                if seed % 2 and isinstance(want, list):  # CSV data names the machines by address only
                    want = sorted(T.ip(w) if isinstance(w, str) and " (" in w else w for w in want)
                out = "right" if right(kind if kind != "value-or-limit" else "value", want, how, value, items) else "wrong"
        tally[out] += 1
        per.setdefault(form, Counter())[out] += 1
        if out != "right" and "-v" in sys.argv:
            print("---", seed, q, "->", out)
            print(r.text[:700] if r else None)
n = sum(tally.values())
print(f"second set: {tally['right']}/{n} right ({100 * tally['right'] / n:.1f} %), "
      f"{tally['limit said']} limits said, {tally['wrong']} wrong, {tally['not taken']} not taken")
for f, c in per.items():
    if c["right"] != 6:
        print(f"  {dict(c)} : {f}")
