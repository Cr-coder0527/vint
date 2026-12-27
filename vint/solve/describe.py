"""Descriptive statistics on a list of numbers, exact (fractions, never rounded on the way), shared by the
analytic engine on scan results (vint/solve/scan_query.py) and the calculator (vint/solve/maths.py).

Each function returns None when the statistic does not exist for the values given (no value at all, a
sample variance from one value, weights that sum to zero), and why() says why in words: the caller says
it, it never makes up a number.

    mean, weighted_mean, median, mode, value_range
    variance, sd                 population (divided by n) or sample (divided by n - 1)
    quantile, quartiles, iqr     three methods, said with the result:
        inclusive  linear interpolation at position (n - 1) p in the sorted values (numpy's default,
                   Excel's PERCENTILE.INC, Python's statistics.quantiles(method="inclusive"))
        exclusive  linear interpolation at position (n + 1) p (Python's default, Excel's PERCENTILE.EXC);
                   not defined when that position falls outside the data (p < 1/(n + 1) or p > n/(n + 1))
        nearest    the smallest value with at least p of the values at or below it, no interpolation
                   (the definition taught in French schools)
Nothing here reads text: the readers say which statistic is asked and of which values.
"""
import math
from collections import Counter
from fractions import Fraction as F

METHODS = ("inclusive", "exclusive", "nearest")


def _fr(x):
    return x if isinstance(x, F) else F(x)


def why(stat, xs, sample=False, weights=None):
    """Why a statistic does not exist for these values (None: it does)."""
    n = len(xs)
    if n == 0:
        return ("aucune valeur", "no value")
    if stat in ("variance", "sd") and sample and n < 2:
        return ("une variance d'échantillon demande au moins 2 valeurs (division par n − 1)",
                "a sample variance needs at least 2 values (division by n − 1)")
    if stat == "wmean":
        if weights is None or len(weights) != n:
            return ("il manque des poids", "some weights are missing")
        if any(w < 0 for w in weights):
            return ("un poids est négatif", "a weight is negative")
        if sum(weights) == 0:
            return ("la somme des poids est nulle (division par zéro)", "the weights sum to zero (division by zero)")
    return None


def mean(xs):
    return sum(map(_fr, xs), F(0)) / len(xs) if xs else None


def weighted_mean(xs, ws):
    if why("wmean", xs, weights=ws):
        return None
    return sum((_fr(x) * _fr(w) for x, w in zip(xs, ws)), F(0)) / sum(map(_fr, ws), F(0))


def median(xs):
    if not xs:
        return None
    s = sorted(map(_fr, xs))
    n = len(s)
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2


def mode(xs):
    """(the most frequent values, sorted, and how often each comes), or None. When every value comes as often
    as the others (and there are several), all of them are returned: the caller says there is no single mode."""
    if not xs:
        return None
    c = Counter(map(_fr, xs))
    top = max(c.values())
    return sorted(v for v, k in c.items() if k == top), top


def no_single_mode(xs):
    """Every value comes as often as every other one, and there are at least two values: no value stands out."""
    c = Counter(map(_fr, xs))
    return len(c) > 1 and len(set(c.values())) == 1


def value_range(xs):
    return max(map(_fr, xs)) - min(map(_fr, xs)) if xs else None


def variance(xs, sample=False):
    if why("variance", xs, sample):
        return None
    m = mean(xs)
    ss = sum(((_fr(x) - m) ** 2 for x in xs), F(0))
    return ss / (len(xs) - 1 if sample else len(xs))


def exact_root(v):
    """The square root of a fraction when it is a fraction itself (4/9 -> 2/3), else None."""
    if v is None or v < 0:
        return None
    a, b = math.isqrt(v.numerator), math.isqrt(v.denominator)
    return F(a, b) if a * a == v.numerator and b * b == v.denominator else None


def sd(xs, sample=False):
    """The standard deviation: a fraction when the root is exact, a float otherwise; None when it does not exist."""
    v = variance(xs, sample)
    if v is None:
        return None
    r = exact_root(v)
    return r if r is not None else math.sqrt(v)


def quantile(xs, p, method="inclusive"):
    """The value below which a share p (0 to 1) of the values lie, by the method given."""
    if not xs or method not in METHODS:
        return None
    p = _fr(p)
    if not 0 <= p <= 1:
        return None
    s = sorted(map(_fr, xs))
    n = len(s)
    if method == "nearest":
        k = max(1, math.ceil(p * n))
        return s[k - 1]
    if method == "inclusive":
        h = (n - 1) * p
    else:
        h = (n + 1) * p - 1  # position counted from 0
        if h < 0 or h > n - 1:
            return None  # outside the data: not defined by this method (quantile_why says so)
    lo = math.floor(h)
    if lo >= n - 1:
        return s[-1]
    return s[lo] + (h - lo) * (s[lo + 1] - s[lo])


def quantile_why(n, p, method="inclusive"):
    """Why a quantile does not exist (None: it does)."""
    if n == 0:
        return ("aucune valeur", "no value")
    p = _fr(p)
    if method == "exclusive" and not 1 <= (n + 1) * p <= n:
        return (f"avec la méthode exclusive, la position (n + 1) × p = {(n + 1) * p} tombe hors des {n} valeurs",
                f"with the exclusive method, the position (n + 1) × p = {(n + 1) * p} falls outside the {n} values")
    return None


def position(n, p, method="inclusive"):
    """Where the quantile is taken in the sorted values, counted from 1, as the answer says it."""
    p = _fr(p)
    if method == "nearest":
        return F(max(1, math.ceil(p * n)))
    if method == "inclusive":
        return (n - 1) * p + 1
    return (n + 1) * p


def quartiles(xs, method="inclusive"):
    if not xs:
        return None
    return tuple(quantile(xs, F(k, 4), method) for k in (1, 2, 3))


def iqr(xs, method="inclusive"):
    q = quartiles(xs, method)
    return q[2] - q[0] if q and q[0] is not None and q[2] is not None else None


def change(before, after):
    """(absolute, relative in %) from before to after; relative is None from zero (a division by zero)."""
    if before is None or after is None:
        return None, None
    a, b = _fr(after) if not isinstance(after, float) else after, _fr(before) if not isinstance(before, float) else before
    return a - b, (None if b == 0 else (a - b) * 100 / b)
