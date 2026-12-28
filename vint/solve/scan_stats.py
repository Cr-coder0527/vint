"""Statistics and changes asked of scan results, for the analytic engine (vint/solve/scan_query.py).

Reading: which statistic a sentence asks (median, variance, standard deviation, quartiles, percentiles,
mode, weighted mean, range...), of which values (each machine's number of ports or of services, each
service's number of machines, the port numbers), population or sample, by which method; and whether
it asks a change between before and after (absolute, relative, in percentage points, up or down).

Computing goes through vint/solve/describe.py, exact; checking computes the values again machine by
machine and the statistic with Python's own statistics module. Saying gives the values the statistic
was taken on, the method, and each result under its own name: a sample variance is never given for a
population one, a relative change never for a difference in points, an increase never for a decrease.
"""
import re
import statistics
from fractions import Fraction as F

from vint.family import fold
from vint.solve import describe

# ------------------------------------------------------------------ reading a statistic
STAT_WORDS = [
    ("median", r"\bmedian\w*"),
    ("variance", r"\bvariances?\b"),
    ("sd", r"\becarts?[- ]types?\b|\bdeviation standard\b|\bstandard deviations?\b|\bstd ?dev\b"),
    ("iqr", r"\b(?:ecart|intervalle|etendue) interquartile\b|\binterquartile range\b|\biqr\b"),
    ("quartile", r"\bquartiles?\b|\bq[123]\b"),
    ("percentile", r"\bpercentiles?\b|\bcentiles?\b|\bdeciles?\b|\bquantiles?\b|\bp\d{1,2}\b"),
    ("mode", r"\b(?:le|the|un|a|quel est le|what is the)\s+modes?\b(?!\s+(?:passif|actif|maintenance|debug|bridge|promiscuous|active|passive))|"
             r"\bmodes? (?:statistique|du|de la|des|of)\b|\bmodal\w*|\bvaleurs? (?:la |les )?plus frequentes?\b|"
             r"\bmost (?:common|frequent) (?:value|number|count)s?\b|\bnombre (?:de \w+ )?(?:\w+ )?le plus (?:frequent|courant|repandu)\b"),
    ("wmean", r"\bmoyenne ponderee\b|\bponder\w*|\bweighted\b"),
    ("range", r"\betendue\b|\bamplitude\b|\bthe range\b(?! of ports?\b)(?!\s+\d)|\brange of (?:the )?(?:values|counts|numbers)\b|"
              r"\becart entre (?:le|la) (?:plus grand|maximum|max|plus haut)\w* et (?:le|la) (?:plus petit|minimum|min|plus bas)\w*"),
    ("mean", r"\bmoyen\w*|\baverage\b|(?<!it )(?<!this )(?<!that )(?<!they )\bmean\b"),  # "what does it mean?" averages nothing
]
SAMPLE = re.compile(r"\bechantillon\w*|\bsample\b|\bcorrigee?s?\b|\bnon biaise\w*|\bunbiased\b|\bn ?- ?1\b|\bbessel\b")
POPULATION = re.compile(r"\bpopulation\b")
NEAREST = re.compile(r"\bsans interpolation\b|\brang le plus proche\b|\bnearest[- ]rank\b|\bwithout interpolation\b|\b(?:methode|definition) (?:du lycee|francaise|scolaire)\b")
EXCLUSIVE = re.compile(r"\bexclusi(?:f|ve)\b|\bpercentile\.exc\b")
CORRELATION = re.compile(r"\bcorrelation\w*|\bcorrel\w*|\bregression\w*|\bcovariance\b")


def stat_kinds(f):
    """The statistics a sentence asks, in the order of the list above, the weighted mean taking the mean's place."""
    kinds = [k for k, rx in STAT_WORDS if re.search(rx, f)]
    if "wmean" in kinds and "mean" in kinds:
        kinds.remove("mean")
    if "iqr" in kinds and "quartile" in kinds and not re.search(r"\bquartiles\b(?! ?interquartile)", f.replace("interquartile", "")):
        kinds.remove("quartile")
    return kinds


def asks_stat(f):
    """Whether a sentence asks a statistic beyond a plain average (which the engine reads on its own)."""
    return bool([k for k in stat_kinds(f) if k != "mean"])


def quartiles_asked(f):
    out = set()
    for k, rx in ((1, r"\bq1\b|\b(?:premier|1er|1e|first|lower)\s+quartile\b|\bquartile\s+(?:inferieur|lower|1)\b"),
                  (2, r"\bq2\b|\b(?:deuxieme|second|2e|2eme)\s+quartile\b|\bquartile\s+(?:median|2)\b"),
                  (3, r"\bq3\b|\b(?:troisieme|third|3e|3eme|upper)\s+quartile\b|\bquartile\s+(?:superieur|upper|3)\b")):
        if re.search(rx, f):
            out.add(k)
    return sorted(out) or [1, 2, 3]


def percentile_asked(f):
    """The share p (a fraction) a percentile, a decile or a quantile asks, or None."""
    m = re.search(r"\b(\d{1,3})\s*(?:e|eme|er|th|st|nd|rd)?\s+(?:percentile|centile)\b", f) or re.search(r"\b(?:percentile|centile)\s+(\d{1,3})\b", f) \
        or re.search(r"\bp(\d{1,2})\b", f)
    if m and 0 <= int(m.group(1)) <= 100:
        return F(int(m.group(1)), 100)
    m = re.search(r"\b(\d)\s*(?:e|eme|er|th|st|nd|rd)?\s+decile\b", f)
    if m:
        return F(int(m.group(1)), 10)
    if re.search(r"\bpremier decile\b|\bfirst decile\b", f):
        return F(1, 10)
    if re.search(r"\bdernier decile\b|\blast decile\b|\bneuvieme decile\b|\bninth decile\b", f):
        return F(9, 10)
    m = re.search(r"\bquantile\s+(?:d'ordre\s+|of order\s+|at\s+)?(0[.,]\d+|1)\b", f)
    if m:
        return F(m.group(1).replace(",", "."))
    return None


def method_asked(f):
    return "nearest" if NEAREST.search(f) else "exclusive" if EXCLUSIVE.search(f) else "inclusive"


def sample_asked(f):
    """True for a sample, False for the population, None when the sentence does not say."""
    s, p = bool(SAMPLE.search(f)), bool(POPULATION.search(f))
    return True if s and not p else False if p and not s else None


def distribution(f, unit, named, host_noun):
    """(by, measure): the values a statistic is taken on. by host: each machine's number of ports (entries) or
    of services; by service or number: each one's number of machines; None: the port numbers themselves;
    ("?", None) when the sentence does not say."""
    if re.search(r"\bpar (?:numero de )?ports?\b|\bper port\b|\bpour chaque port\b|\bfor each port\b|\bchaque port\b", f) and not re.search(r"\bports? par\b", f):
        return "number", ("entries" if re.search(r"\bnombre de ports\b|\bnumber of ports\b", f) else "hosts")
    if re.search(r"\bpar services?\b|\bper service\b|\bpour chaque service\b|\bfor each service\b|\bchaque service\b", f):
        return "service", ("entries" if re.search(r"\bnombre de ports\b|\bnumber of ports\b", f) else "hosts")
    if re.search(r"\bnumeros? de ports?\b|\bport numbers?\b|\bnumeros?\b", f):
        return None, None
    if re.search(r"\bnombre de (?:ports|services)\b|\bnumber of (?:open |closed |filtered )?(?:ports|services)\b", f):
        return "host", ("services" if re.search(r"\bnombre de services\b|\bnumber of (?:\w+ )?services\b", f) else "entries")
    if re.search(host_noun, f) or unit == "host" or len(named) >= 2:
        return "host", ("services" if re.search(r"\bservices?\b", f) and not re.search(r"\bports?\b", f) else "entries")
    return "?", None


def weights_asked(text, f, scan, named_spans):
    """The weights of a weighted mean: {"hosts": {machine: weight}} said machine by machine, {"measure": m}
    ("pondérée par le nombre de services"), or {"missing": why}."""
    m = re.search(r"\bponder\w* par (?:le |la |les )?(?:nombre de |number of )?(\w+)|\bweighted by (?:the )?(?:number of )?(\w+)", f)
    if m:
        w = fold(m.group(1) or m.group(2))
        if re.fullmatch(r"services?", w):
            return {"measure": "services"}
        if re.fullmatch(r"ports?", w):
            return {"measure": "entries"}
        if re.fullmatch(r"machines?|hotes?|hosts?|serveurs?|servers?", w):
            return {"measure": "hosts"}
    out = {}
    num = r"(\d+(?:[.,]\d+)?)"
    for a, b, h in named_spans:
        after = f[b:b + 40]
        before = f[max(0, a - 30):a]
        x = re.match(rf"\s*(?:\)\s*)?(?::|=|,)?\s*(?:a |avec |with )?(?:un |une |a )?(?:poids|coef\w*|ponderation|weight)\s*(?:de |of |=|:)?\s*{num}|\s*(?:\)\s*)?(?:x|×|\*)\s*{num}\b|\s*\(\s*(?:poids|coef\w*|weight)?\s*:?\s*{num}\s*\)", after)
        y = re.search(rf"(?:poids|coef\w*|weight)?\s*{num}\s+(?:pour|for)\s+(?:la machine |le serveur |l'hote |the host |the machine )?$", before)
        g = x or y
        if g:
            v = next(v for v in g.groups() if v)
            out[h] = F(v.replace(",", "."))
    if out:
        return {"hosts": out}
    lst = re.search(rf"\b(?:poids|coefficients?|weights?)\s*(?:de |of |respectifs |:)?\s*{num}((?:\s*(?:,|et|and|;)\s*{num})+)", f)
    if lst and named_spans:
        vals = [F(x.replace(",", ".")) for x in re.findall(r"\d+(?:[.,]\d+)?", lst.group(0))]
        hosts = [h for _, _, h in named_spans]
        if len(vals) == len(hosts):
            return {"hosts": dict(zip(hosts, vals))}
        return {"missing": ("le nombre de poids ne correspond pas au nombre de machines nommées", "the number of weights does not match the number of machines named")}
    return {"missing": ("je ne vois pas les poids (donnez-les machine par machine, ou dites « pondérée par le nombre de … »)",
                        "I cannot see the weights (give them machine by machine, or say \"weighted by the number of ...\")")}


def read_stat(text, f, scan, named, named_spans, unit, host_noun):
    """The stat part of a Query: {"kinds", "sample", "method", "q", "p", "weights"}, or a reason it cannot be read."""
    kinds = stat_kinds(f)
    spec = {"kinds": kinds, "sample": sample_asked(f), "method": method_asked(f)}
    if "quartile" in kinds:
        spec["q"] = quartiles_asked(f)
    if "percentile" in kinds:
        p = percentile_asked(f)
        if p is None:
            return None, ("je reconnais un percentile mais pas lequel (le 90e ? le 25e ?)", "I see a percentile but not which one (the 90th? the 25th?)")
        if not 0 <= p <= 1:
            return None, ("un percentile va de 0 à 100", "a percentile goes from 0 to 100")
        spec["p"] = p
    if "wmean" in kinds:
        w = weights_asked(text, f, scan, named_spans)
        if "missing" in w:
            return None, w["missing"]
        spec["weights"] = w
    if re.search(r"\bdistincts?\b|\bdistinct\b|\buniques?\b", f):
        spec["distinct"] = True
    return spec, None


# ------------------------------------------------------------------ reading a change asked between before and after
VARY = re.compile(
    r"\bvariations?\b|\bvari(?:e|ent|era|erait|eraient)\b|\bevolu\w*|\bde combien\b|\bhow much\b|\bby how (?:much|many)\b|"
    r"\bpourcentages? (?:d'|de |du )(?:augmentation|diminution|evolution|baisse|hausse|accroissement)\b|\btaux (?:d'|de )(?:evolution|variation|augmentation|diminution|croissance)\b|"
    r"\bpoints? de pourcentage\b|\ben points\b|\bpercentage[- ]points?\b|\bpercent(?:age)? (?:increase|decrease|change|drop|rise)\b|"
    r"\b(?:relative|absolute) (?:change|variation|difference|increase|decrease)\b|\bvariation (?:absolue|relative)\b|"
    r"\b(?:augmente|augmenterait|augmentera|diminue|diminuerait|diminuera|baisse|baisserait|baissera|monte|monterait|chute|chuterait|recule|reculerait)(?:-t-(?:il|elle))?\b|"
    r"\b(?:increase|decrease|drop|fall|rise|grow|shrink)s?\b")
BEFORE = re.compile(r"\bpar rapport (?:a|aux?) (?:avant|tout a l'heure|la situation (?:de depart|initiale|d'avant|actuelle)|l'etat (?:initial|d'avant|actuel)|"
                    r"(?:aux |les )?donnees (?:initiales|de depart|d'origine|fournies|originales))\b|\b(?:qu'|que )(?:avant|au depart|initialement)\b|"
                    r"\bavant et apres\b|\bavant/apres\b|\bcompared (?:to|with) (?:before|the original(?: data)?|the start)\b|\bthan before\b|\bbefore and after\b|\bvs\.? before\b")
POINTS = re.compile(r"\bpoints?\b|\bpp\b")
RELATIVE = re.compile(r"\brelati\w*|%|\bpour ?cent\b|\bpourcentage\b|\bpercent\w*|\btaux\b|\brate\b")
ABSOLUTE = re.compile(r"\babsolu\w*|\babsolute\b|\ben nombre\b|\bin number\b")
UP = re.compile(r"\baugment\w*|\bhausse\b|\bincrease\w*|\brises?\b|\bmonte\w*|\bgrow\w*|\bgagne\w*|\baccroissement\b|\bcroissance\b")
DOWN = re.compile(r"\bdiminu\w*|\bbaisse\w*|\bdecrease\w*|\bdrops?\b|\bfalls?\b|\brecul\w*|\bchut\w*|\breduc\w*|\bdescend\w*|\bperd\w*|\bshrink\w*")


def vary_asked(f, hypothesis=False):
    """The change asked between before and after: {"kinds": {"abs", "rel", "points"}, "dir": "up" | "down" | None},
    or None. Without a hypothesis, a change needs a "before" said ("par rapport à avant"): "de combien" alone
    compares two things and is read elsewhere."""
    if not (VARY.search(f) or BEFORE.search(f)):
        return None
    if not hypothesis and not BEFORE.search(f) and not re.search(r"\bvariations?\b|\bevolu\w*|\bpourcentages? (?:d'|de |du )(?:augmentation|diminution|evolution|baisse|hausse)\b|\btaux (?:d'|de )|\bpoints? de pourcentage\b", f):
        return None
    kinds = set()
    if POINTS.search(f) and re.search(r"\bpoints? de pourcentage\b|\ben points\b|\bpercentage[- ]points?\b|\bpoints?\b", f):
        kinds.add("points")
    if RELATIVE.search(re.sub(r"\bpoints? de pourcentage\b|\bpercentage[- ]points?\b", " ", f)):
        kinds.add("rel")
    if ABSOLUTE.search(f):
        kinds.add("abs")
    if not kinds:
        kinds = {"abs", "rel"}
    up, down = bool(UP.search(f)), bool(DOWN.search(f))
    return {"kinds": kinds, "dir": "up" if up and not down else "down" if down and not up else None}


STRIP = [
    r"\bde combien (?:de (?:%|pour ?cents?|pourcents?|points?(?: de pourcentage)?)|en (?:%|pourcentage|points?))?",
    r"\bby how (?:much|many)(?: percent(?:age points?)?| points?)?\b", r"\bhow much\b",
    r"\b(?:quel(?:le)?s? (?:est|sont|serait|seraient|sera) )?(?:le |la |les )?(?:pourcentages? (?:d'|de |du )(?:augmentation|diminution|evolution|baisse|hausse|accroissement)|"
    r"taux (?:d'|de )(?:evolution|variation|augmentation|diminution|croissance)|variations? (?:absolue|relative)s?|variations?|evolutions?|ecart en points(?: de pourcentage)?)\s*(?:de la |du |des |de l'|de |d')?",
    r"\b(?:what (?:is|would be|will be) )?(?:the )?(?:percent(?:age)? (?:increase|decrease|change|drop|rise)|(?:relative|absolute) (?:change|variation|difference|increase|decrease)|change|variation)\s*(?:in |of )?",
    r"\ben (?:%|pourcentage|points?(?: de pourcentage)?|valeur absolue|valeur relative)\b", r"\bin (?:percent(?:age)?(?: points)?|points|relative terms|absolute terms)\b",
    r"\b(?:a|aurait|aura|ont|auraient|auront)?\s*(?:augmente|augmenterait|augmentera|diminue|diminuerait|diminuera|baisse|baisserait|baissera|monte|monterait|chute|chuterait|"
    r"recule|reculerait|varie|varierait|evolue|evoluerait)(?:-t-(?:il|elle|ils|elles))?\b",
    r"\b(?:would|will|does|did)?\s*(?:increase|decrease|drop|fall|rise|grow|shrink|change)s?\b",
    r"^\s*(?:does|did|would|will|do)\b",
    BEFORE.pattern,
]


def strip_vary(text, lang="fr"):
    """The sentence (folded) without the words that ask for a change, so what is to be compared can be read:
    "de combien diminue le nombre de ports ouverts" -> "le nombre de ports ouverts"."""
    out = fold(text)
    for rx in STRIP:
        out = re.sub(rx, " ", out)
    if not re.search(r"\b(?:combien|quel\w*|how many|what|which|nombre|number|moyen\w*|average|mean|median\w*|part|proportion|pourcentage|%|share|"
                     r"ecart|gap|variance|quartile\w*|percentile\w*|centile\w*|mode|etendue|range|total|somme|sum)\b", out):
        out = ("combien " if lang == "fr" else "how many ") + out
    return re.sub(r"\s+", " ", out).strip()


# ------------------------------------------------------------------ computing
def values(q, entries, hosts, holds, measure, key):
    """[(group, value)]: the values a statistic is taken on, every machine of the data counted (even at zero)."""
    sel = [e for e in entries if holds(q.where, e)]
    if q.by == "host":
        return [(h, measure([e for e in es if holds(q.where, e)], q.measure)) for h, es in hosts.items()]
    if q.by in ("service", "number"):
        groups = {}
        for e in sel:
            k = key(e, q.by)
            if k is not None:
                groups.setdefault(k, []).append(e)
        return [(k, measure(es, q.measure)) for k, es in groups.items()]
    if (q.stat or {}).get("distinct"):
        return [(p, p) for p in sorted({e.port for e in sel})]
    return [(e.host, e.port) for e in sel]


def weights_for(q, pairs, entries, hosts, holds, measure):
    w = (q.stat or {}).get("weights") or {}
    if "hosts" in w:
        return [w["hosts"].get(k) for k, _ in pairs]
    if "measure" in w:
        if q.by == "host":
            return [F(measure([e for e in hosts.get(k, []) if holds(q.where, e)], w["measure"])) for k, _ in pairs]
        return None
    return None


def compute(q, pairs, ws=None):
    """{kind: value or None}, {kind: why (fr, en)} for the statistics asked, on the values given."""
    xs = [F(v) for _, v in pairs]
    spec = q.stat
    sample = spec.get("sample")
    method = spec.get("method", "inclusive")
    out, why = {}, {}

    def put(k, v, reason=None):
        out[k] = v
        if v is None:
            why[k] = reason or describe.why(k, xs) or ("non défini pour ces valeurs", "not defined for these values")
    for k in spec["kinds"]:
        if k == "mean":
            put("mean", describe.mean(xs))
        elif k == "median":
            put("median", describe.median(xs))
        elif k == "range":
            put("range", describe.value_range(xs))
        elif k == "mode":
            put("mode", describe.mode(xs))
        elif k in ("variance", "sd"):
            fn = describe.variance if k == "variance" else describe.sd
            if sample is None:
                put(k, fn(xs), describe.why(k, xs))
                put(k + "_sample", fn(xs, True), describe.why(k, xs, True))
            else:
                put(k + ("_sample" if sample else ""), fn(xs, sample), describe.why(k, xs, sample))
        elif k == "quartile":
            for i in spec.get("q", [1, 2, 3]):
                put(f"q{i}", describe.quantile(xs, F(i, 4), method), describe.quantile_why(len(xs), F(i, 4), method))
        elif k == "iqr":
            put("iqr", describe.iqr(xs, method), describe.quantile_why(len(xs), F(1, 4), method) or describe.quantile_why(len(xs), F(3, 4), method))
        elif k == "percentile":
            p = spec["p"]
            put("percentile", describe.quantile(xs, p, method), describe.quantile_why(len(xs), p, method))
        elif k == "wmean":
            if ws is None or any(w is None for w in ws):
                miss = [str(g) for (g, _), w in zip(pairs, ws or [None] * len(pairs)) if w is None]
                put("wmean", None, (f"il manque le poids de : {', '.join(miss)}", f"the weight of {', '.join(miss)} is missing"))
            else:
                put("wmean", describe.weighted_mean(xs, ws), describe.why("wmean", xs, weights=ws))
    return out, why


def main_key(out):
    """The value an answer is about first (and that a change between before and after compares)."""
    return next(iter(out), None)


def main_value(out):
    k = main_key(out)
    v = out.get(k) if k else None
    if k == "mode" and v is not None:
        return v[0][0] if len(v[0]) == 1 else None
    return v


def recheck(q, pairs, ws=None):
    """The main statistic again, with Python's statistics module (another implementation)."""
    xs = [F(v) for _, v in pairs]
    out, _ = compute(q, pairs, ws)
    k = main_key(out)
    if k is None or out[k] is None:
        return None
    method = q.stat.get("method", "inclusive")
    try:
        if k == "mean":
            return statistics.mean(xs)
        if k == "median":
            return statistics.median(xs)
        if k == "range":
            return max(xs) - min(xs)
        if k == "variance":
            return statistics.pvariance(xs)
        if k == "variance_sample":
            return statistics.variance(xs)
        if k == "sd":
            return statistics.pstdev([float(x) for x in xs])
        if k == "sd_sample":
            return statistics.stdev([float(x) for x in xs])
        if k == "mode":
            ms = sorted(statistics.multimode(xs))
            return ms[0] if len(ms) == 1 else None
        if k.startswith("q") or k in ("percentile", "iqr"):
            if method == "nearest" or len(xs) < 2:
                return None  # no other implementation of this one at hand: the kind of answer is checked
            cuts = statistics.quantiles(xs, n=100 if k == "percentile" else 4, method=method)
            if k == "percentile":
                p = q.stat["p"]
                if p * 100 != int(p * 100) or p in (0, 1):
                    return None
                return cuts[int(p * 100) - 1]
            if k == "iqr":
                return cuts[2] - cuts[0]
            return cuts[int(k[1]) - 1]
        if k == "wmean":
            return sum(x * w for x, w in zip(xs, ws)) / sum(ws)
    except statistics.StatisticsError:
        return None
    return None


# ------------------------------------------------------------------ saying
def _t(lang, fr, en):
    return fr if lang == "fr" else en


def num(v, lang):
    """A number as a reader writes it: exact when it is, else rounded to two decimals with ≈."""
    if v is None:
        return "—"
    neg = v < 0
    v = -v if neg else v
    if isinstance(v, float):
        r = round(v, 2)
        s, exact = f"{r:.2f}".rstrip("0").rstrip("."), r == v
    else:
        v = F(v)
        if v.denominator == 1:
            s, exact = str(v.numerator), True
        else:
            r = round(v, 2)
            s, exact = f"{float(r):.2f}".rstrip("0").rstrip("."), F(r) == v
    s = ("−" if neg else "") + (s.replace(".", ",") if lang == "fr" else s)
    return s if exact else "≈ " + s


def signed(v, lang):
    if v is None:
        return "—"
    return ("+" if v > 0 else "") + num(v, lang)


def pct_of(v, lang):
    return num(v, lang) + " %"


def ordinal(p, lang):
    k = p * 100
    k = int(k) if k == int(k) else float(k)
    if lang == "fr":
        return f"{k}e percentile" if k != 1 else "1er percentile"
    suf = "th" if 10 <= k % 100 <= 20 or k != int(k) else {1: "st", 2: "nd", 3: "rd"}.get(int(k) % 10, "th")
    return f"{k}{suf} percentile"


METHOD_SAY = {
    "inclusive": ("interpolation linéaire, méthode inclusive : position (n − 1) × p + 1 dans les valeurs triées",
                  "linear interpolation, inclusive method: position (n − 1) × p + 1 in the sorted values"),
    "exclusive": ("interpolation linéaire, méthode exclusive : position (n + 1) × p dans les valeurs triées",
                  "linear interpolation, exclusive method: position (n + 1) × p in the sorted values"),
    "nearest": ("sans interpolation : la plus petite valeur dont au moins p des valeurs sont inférieures ou égales",
                "no interpolation: the smallest value with at least p of the values at or below it"),
}


def say(q, r, lang, group_name):
    """The lines of a statistic's answer."""
    pairs = r.items
    xs = [F(v) for _, v in pairs]
    out, why = r.extra["stats"], r.extra["why"]
    lines = []
    what = r.extra.get("what", "")
    shown = (" ; " if lang == "fr" else "; ").join(f"{group_name(k)} : {v}" if lang == "fr" else f"{group_name(k)}: {v}" for k, v in pairs[:24]) + (" ; …" if len(pairs) > 24 else "")
    if not pairs:
        lines.append(_t(lang, f"**Aucune valeur** ({what}) : aucune statistique ne peut être calculée.", f"**No value** ({what}): no statistic can be computed."))
        return lines
    zero = [k for k, v in pairs if v == 0]
    head = _t(lang, f"Valeurs ({what}, n = {len(pairs)}" + (f", dont {len(zero)} à 0" if zero and q.by == "host" else "") + f") : {shown}.",
              f"Values ({what}, n = {len(pairs)}" + (f", {len(zero)} of them at 0" if zero and q.by == "host" else "") + f"): {shown}.")
    lines.append(head)
    if any(k in out for k in ("median", "q1", "q2", "q3", "percentile", "iqr", "range")) or len(pairs) > 1:
        lines.append(_t(lang, "Triées : ", "Sorted: ") + ", ".join(num(x, lang) for x in sorted(xs)[:40]) + (" …" if len(xs) > 40 else "") + ".")
    method = q.stat.get("method", "inclusive")
    m_fr, m_en = METHOD_SAY[method]
    n = len(xs)

    def bad(k, name_fr, name_en):
        fr, en = why.get(k, ("non défini", "not defined"))
        fem = name_fr.split()[0] in ("Moyenne", "Médiane", "Variance", "Étendue")
        return _t(lang, f"{name_fr} : **non défini{'e' if fem else ''}** ({fr}).", f"{name_en}: **not defined** ({en}).")
    for k, v in out.items():
        if k == "mean":
            lines.append(bad(k, "Moyenne", "Mean") if v is None else _t(lang, f"**Moyenne : {num(v, lang)}** (somme {num(sum(xs), lang)} / {n}).", f"**Mean: {num(v, lang)}** (sum {num(sum(xs), lang)} / {n})."))
        elif k == "median":
            how = _t(lang, "valeur du milieu" if n % 2 else "moyenne des deux valeurs du milieu", "middle value" if n % 2 else "mean of the two middle values")
            lines.append(bad(k, "Médiane", "Median") if v is None else _t(lang, f"**Médiane : {num(v, lang)}** ({how}, n = {n}).", f"**Median: {num(v, lang)}** ({how}, n = {n})."))
        elif k == "range":
            lines.append(bad(k, "Étendue", "Range") if v is None else _t(lang, f"**Étendue : {num(v, lang)}** (maximum {num(max(xs), lang)} − minimum {num(min(xs), lang)}).",
                                                                        f"**Range: {num(v, lang)}** (maximum {num(max(xs), lang)} − minimum {num(min(xs), lang)})."))
        elif k == "mode":
            if v is None:
                lines.append(bad(k, "Mode", "Mode"))
            elif describe.no_single_mode(xs):
                lines.append(_t(lang, f"**Pas de mode unique** : chaque valeur apparaît {v[1]} fois ({', '.join(num(x, lang) for x in v[0])}).",
                                f"**No single mode**: each value comes {v[1]} time(s) ({', '.join(num(x, lang) for x in v[0])})."))
            elif len(v[0]) > 1:
                lines.append(_t(lang, f"**Modes : {', '.join(num(x, lang) for x in v[0])}** (ex aequo, {v[1]} fois chacun).",
                                f"**Modes: {', '.join(num(x, lang) for x in v[0])}** (tied, {v[1]} times each)."))
            else:
                lines.append(_t(lang, f"**Mode : {num(v[0][0], lang)}** ({v[1]} fois sur {n}).", f"**Mode: {num(v[0][0], lang)}** ({v[1]} times out of {n})."))
        elif k in ("variance", "variance_sample", "sd", "sd_sample"):
            sample = k.endswith("_sample")
            base_fr = "Variance" if k.startswith("variance") else "Écart-type"
            base_en = "Variance" if k.startswith("variance") else "Standard deviation"
            name_fr = f"{base_fr} {'d’échantillon' if sample else 'de population'}".replace("’", "'")
            name_en = f"{'Sample' if sample else 'Population'} {base_en.lower()}"
            div = _t(lang, f"division par n − 1 = {n - 1}" if sample else f"division par n = {n}", f"divided by n − 1 = {n - 1}" if sample else f"divided by n = {n}")
            if v is None:
                lines.append(bad(k, name_fr, name_en))
            elif k.startswith("variance"):
                mu = describe.mean(xs)
                lines.append(_t(lang, f"**{name_fr} : {num(v, lang)}** (somme des carrés des écarts à la moyenne {num(mu, lang)}, {div}).",
                                f"**{name_en}: {num(v, lang)}** (sum of the squared deviations from the mean {num(mu, lang)}, {div})."))
            else:
                var = describe.variance(xs, sample)
                lines.append(_t(lang, f"**{name_fr} : {num(v, lang)}** (racine carrée de la variance {num(var, lang)}, {div}).",
                                f"**{name_en}: {num(v, lang)}** (square root of the variance {num(var, lang)}, {div})."))
        elif k in ("q1", "q2", "q3"):
            i = int(k[1])
            p = F(i, 4)
            if v is None:
                lines.append(bad(k, f"Q{i}", f"Q{i}"))
            else:
                lines.append(_t(lang, f"**Q{i} : {num(v, lang)}** (position {num(describe.position(n, p, method), lang)}).", f"**Q{i}: {num(v, lang)}** (position {num(describe.position(n, p, method), lang)})."))
        elif k == "iqr":
            lines.append(bad(k, "Écart interquartile", "Interquartile range") if v is None else
                         _t(lang, f"**Écart interquartile : {num(v, lang)}** (Q3 − Q1).", f"**Interquartile range: {num(v, lang)}** (Q3 − Q1)."))
        elif k == "percentile":
            p = q.stat["p"]
            name = ordinal(p, lang)
            if v is None:
                lines.append(bad(k, name.capitalize(), name.capitalize()))
            else:
                lines.append(_t(lang, f"**{name.capitalize()} : {num(v, lang)}** (position {num(describe.position(n, p, method), lang)}).",
                                f"**{name.capitalize()}: {num(v, lang)}** (position {num(describe.position(n, p, method), lang)})."))
        elif k == "wmean":
            if v is None:
                lines.append(bad(k, "Moyenne pondérée", "Weighted mean"))
            else:
                ws = r.extra["weights"]
                calc = " + ".join(f"{num(x, lang)} × {num(w, lang)}" for x, w in zip(xs, ws))
                lines.append(_t(lang, f"**Moyenne pondérée : {num(v, lang)}** = ({calc}) / ({' + '.join(num(w, lang) for w in ws)}).",
                                f"**Weighted mean: {num(v, lang)}** = ({calc}) / ({' + '.join(num(w, lang) for w in ws)})."))
    if any(k in out for k in ("q1", "q2", "q3", "iqr", "percentile")):
        lines.append(_t(lang, f"Méthode : {m_fr}. D'autres méthodes existent et peuvent donner un autre résultat (dites « méthode exclusive » ou « sans interpolation »).",
                        f"Method: {m_en}. Other methods exist and may give another result (say \"exclusive method\" or \"without interpolation\")."))
    if q.stat.get("sample") is None and any(k in out for k in ("variance_sample", "sd_sample")):
        lines.append(_t(lang, "La question ne dit pas « population » ou « échantillon » : les deux sont donnés. Les données couvrent toutes les machines lues, c'est la population ; la version d'échantillon (n − 1) sert à estimer un ensemble plus grand.",
                        "The question does not say \"population\" or \"sample\": both are given. The data covers every machine read, which is the population; the sample version (n − 1) estimates a larger set."))
    return lines


def say_vary(q, before, after, lang, is_pct, before_label, after_label, unit_word):
    """The lines of a change between two values: each measure under its own name."""
    v = q.vary
    kinds, d = v["kinds"], v.get("dir")
    lines = [_t(lang, f"**Avant** ({before_label}) : {pct_of(before, lang) if is_pct else num(before, lang)} ; **après** ({after_label}) : {pct_of(after, lang) if is_pct else num(after, lang)}.",
                f"**Before** ({before_label}): {pct_of(before, lang) if is_pct else num(before, lang)}; **after** ({after_label}): {pct_of(after, lang) if is_pct else num(after, lang)}.")]
    if before is None or after is None:
        lines.append(_t(lang, "Une des deux valeurs n'existe pas : pas de variation à calculer.", "One of the two values does not exist: no change to compute."))
        return lines
    absd, rel = describe.change(before, after)
    if absd == 0:
        lines.append(_t(lang, "**Aucune variation** : même valeur avant et après.", "**No change**: the same value before and after."))
        return lines
    went = "up" if absd > 0 else "down"
    if d and d != went:
        lines.append(_t(lang, f"**Pas {'d’augmentation' if d == 'up' else 'de diminution'}** : la valeur {'baisse' if went == 'down' else 'augmente'} de {num(before, lang)} à {num(after, lang)}.".replace("’", "'"),
                        f"**No {'increase' if d == 'up' else 'decrease'}**: the value goes {'down' if went == 'down' else 'up'} from {num(before, lang)} to {num(after, lang)}."))
    if "points" in kinds:
        if is_pct:
            lines.append(_t(lang, f"**Écart : {signed(absd, lang)} points de pourcentage** ({pct_of(after, lang)} − {pct_of(before, lang)}).",
                            f"**Difference: {signed(absd, lang)} percentage points** ({pct_of(after, lang)} − {pct_of(before, lang)})."))
        else:
            lines.append(_t(lang, f"Un écart en points de pourcentage ne s'applique qu'à des pourcentages ; ici la valeur est {unit_word}, je ne donne donc pas d'écart en points.",
                            f"A difference in percentage points only applies to percentages; here the value is {unit_word}, so I give no difference in points."))
    if "abs" in kinds or ("points" in kinds and not is_pct):
        u = _t(lang, " points de pourcentage", " percentage points") if is_pct else ""
        lines.append(_t(lang, f"**Variation absolue : {signed(absd, lang)}{u}** (après − avant).", f"**Absolute change: {signed(absd, lang)}{u}** (after − before)."))
    if "rel" in kinds or (d and "points" not in kinds):
        if rel is None:
            lines.append(_t(lang, "**Variation relative : non définie** : la valeur de départ est 0 (division par zéro).",
                            "**Relative change: not defined**: the starting value is 0 (a division by zero)."))
        else:
            word = ""
            if d == went or d is None:
                word = _t(lang, " (hausse)" if went == "up" else " (baisse)", " (increase)" if went == "up" else " (decrease)")
            lines.append(_t(lang, f"**Variation relative : {signed(rel, lang)} %**{word} = (après − avant) / avant × 100, avec pour référence la valeur avant ({num(before, lang)}).",
                            f"**Relative change: {signed(rel, lang)} %**{word} = (after − before) / before × 100, the value before ({num(before, lang)}) being the reference."))
            if is_pct and "points" not in kinds:
                lines.append(_t(lang, f"À ne pas confondre avec l'écart en points de pourcentage : {signed(absd, lang)} points.",
                                f"Not to be confused with the difference in percentage points: {signed(absd, lang)} points."))
    return lines
