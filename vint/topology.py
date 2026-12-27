"""A network as data: the format Vint Atlas draws and edits, and what can be computed on it.

Topology.load(dict) checks a description (versioned, see SCHEMA) and refuses
what it cannot trust, with a sentence that says why; to_dict() gives it back.
Nothing in it is ever executed.

    {"schema": 1, "title": "...", "protocol": "IS-IS",
     "nodes": [{"id": "A", "type": "router", "label": "Routeur A"}],
     "links": [{"source": "A", "target": "B", "cost": 10, "status": "up"}],
     "path": {"source": "A", "target": "C"}}

The computations are exact and repeatable, with no model and no library:

  best()       Dijkstra, with every equal-cost path (ECMP), checked by a
               second method (Bellman-Ford, and the costs of each path added
               up again); a disagreement is an error, never an answer
  runners_up() the best paths that are not kept
  analyse()    isolated devices, separate parts, single points of failure
  between()    for two devices: what cuts one from the other when it is lost,
               and how many separate paths there are (Menger's theorem, the
               two counted apart and compared)
  next_hops()  where equal-cost paths split
  backup()     the links to add so that no single loss cuts them, each tried

How a protocol chooses is in PROTOCOLS: a sum of costs for OSPF and IS-IS, a
number of hops for RIP. BGP does not choose a shortest path (policies, then
the AS path...): best() refuses to pretend it does.
"""
import heapq
import re
from dataclasses import dataclass, field

SCHEMA = 1
MAX_NODES, MAX_LINKS = 1000, 5000  # measured with training/bench_atlas.py
MAX_COST = 2 ** 32 - 1
MAX_PATHS = 8  # equal-cost paths listed

TYPES = ("router", "switch", "l3switch", "firewall", "server", "vm", "computer", "ap", "box", "modem", "cloud",
         "internet", "datacenter", "loadbalancer", "proxy", "vpn", "dns", "dhcp", "nas", "phone", "lan", "as", "pop")
STATUS = ("up", "down")
KINDS = ("physical", "tunnel")

# how each protocol chooses a path: "cost" adds the link costs, "hops" counts the links, None: not a shortest path.
# exact: the choice follows the protocol's own rule on this data; what is left out is said by the interface.
PROTOCOLS = {
    "OSPF": {"metric": "cost", "ecmp": True, "max": 65535 * 1000},
    "IS-IS": {"metric": "cost", "ecmp": True, "max": 0xFE000000},
    "EIGRP": {"metric": None},
    "RIP": {"metric": "hops", "ecmp": True, "max": 15},
    "STATIC": {"metric": None},
    "BGP": {"metric": None},
}


class TopologyError(ValueError):
    """A description that cannot be used; `code` and its values make the sentence (say())."""

    def __init__(self, code, **values):
        self.code, self.values = code, values
        super().__init__(say(code, "en", **values))


SAY = {
    "not_dict": ("the topology is not a JSON object", "la topologie n'est pas un objet JSON"),
    "schema": ("format version {v} is not supported (this Vint reads version 1)",
               "la version de format {v} n'est pas prise en charge (ce Vint lit la version 1)"),
    "nodes": ("no device in this topology", "aucun équipement dans cette topologie"),
    "too_big": ("topology too large: {n} {what}, {max} at most", "topologie trop grande : {n} {what}, {max} au maximum"),
    "id": ("a device has no usable name", "un équipement n'a pas de nom utilisable"),
    "twice": ("two devices are called {id}", "deux équipements s'appellent {id}"),
    "end": ("a link goes to {id}, which is not in the topology", "un lien mène à {id}, qui n'est pas dans la topologie"),
    "loop": ("the link {id}-{id} goes from a device to itself", "le lien {id}-{id} relie un équipement à lui-même"),
    "cost": ("the cost of {a}-{b} must be a whole number from 0 to {max}",
             "le coût de {a}-{b} doit être un nombre entier de 0 à {max}"),
    "value": ("{what}: unexpected value {v}", "{what} : valeur inattendue {v}"),
    "check": ("the two calculation methods disagree: no result is given",
              "les deux méthodes de calcul ne sont pas d'accord : aucun résultat n'est donné"),
}


WHAT = {"nodes": ("devices", "équipements"), "links": ("links", "liens"), "link": ("link", "lien"), "status": ("status", "état"), "kind": ("kind", "genre"), "latency_ms": ("latency", "latence")}


def say(code, lang, **values):
    if values.get("what") in WHAT:
        values["what"] = WHAT[values["what"]][lang == "fr"]
    return SAY[code][lang == "fr"].format(**values)


def _name(v, limit=60):
    s = re.sub(r"[\x00-\x1f\x7f<>]", "", str(v if v is not None else "")).strip()
    return s[:limit]


@dataclass
class Node:
    id: str
    type: str = "router"
    label: str = ""
    x: float = None
    y: float = None
    props: dict = field(default_factory=dict)  # short texts shown in the properties: address, asn, vlan...

    def to_dict(self):
        d = {"id": self.id, "type": self.type, "label": self.label or self.id}
        if self.x is not None and self.y is not None:
            d["x"], d["y"] = round(self.x, 1), round(self.y, 1)
        if self.props:
            d["props"] = self.props
        return d


@dataclass
class Link:
    source: str
    target: str
    cost: int = None  # None: not given
    status: str = "up"
    kind: str = "physical"
    latency_ms: float = None
    issue: str = ""  # why it cannot carry traffic when that is a setting, not a failure ("réseaux IPv4 différents")

    @property
    def ends(self):
        return frozenset((self.source, self.target))

    def to_dict(self):
        d = {"source": self.source, "target": self.target, "status": self.status}
        if self.cost is not None:
            d["cost"] = self.cost
        if self.kind != "physical":
            d["kind"] = self.kind
        if self.latency_ms is not None:
            d["latency_ms"] = self.latency_ms
        if self.issue:
            d["issue"] = self.issue
        return d


@dataclass
class Best:
    source: str
    target: str
    metric: str  # cost or hops
    cost: int = None  # None: no path
    paths: list = field(default_factory=list)  # every equal-cost path, MAX_PATHS at most
    more: bool = False  # there are others
    count: int = 0  # how many equal-cost paths there are, even when they are too many to list

    @property
    def reachable(self):
        return self.cost is not None

    def as_dict(self):
        return {"source": self.source, "target": self.target, "metric": self.metric, "cost": self.cost,
                "paths": self.paths, "more": self.more, "count": self.count}


class Topology:
    def __init__(self, title="", protocol=None):
        self.title, self.protocol = title, protocol
        self.nodes, self.links = {}, []
        self.source = self.target = None
        self.node_down = set()

    # ------------------------------------------------------------ reading and writing
    @classmethod
    def load(cls, d):
        if not isinstance(d, dict):
            raise TopologyError("not_dict")
        if d.get("schema", SCHEMA) != SCHEMA:
            raise TopologyError("schema", v=_name(d.get("schema"), 12))
        nodes, links = d.get("nodes"), d.get("links") or []
        if not isinstance(nodes, list) or not isinstance(links, list) or not nodes:
            raise TopologyError("nodes")
        for what, x, top in (("nodes", nodes, MAX_NODES), ("links", links, MAX_LINKS)):
            if len(x) > top:
                raise TopologyError("too_big", n=len(x), what=what, max=top)
        t = cls(_name(d.get("title"), 120), protocol_name(d.get("protocol")))
        for n in nodes:
            if not isinstance(n, dict):
                raise TopologyError("id")
            nid = _name(n.get("id"))
            if not nid:
                raise TopologyError("id")
            if nid in t.nodes:
                raise TopologyError("twice", id=nid)
            typ = n.get("type", "router")
            if typ not in TYPES:
                raise TopologyError("value", what="type", v=_name(typ, 30))
            props = n.get("props") if isinstance(n.get("props"), dict) else {}
            t.nodes[nid] = Node(nid, typ, _name(n.get("label")) or nid, _coord(n.get("x")), _coord(n.get("y")),
                                {_name(k, 30): _name(v, 120) for k, v in list(props.items())[:20]})
            if n.get("status", "up") not in STATUS:
                raise TopologyError("value", what="status", v=_name(n.get("status"), 30))
            if n.get("status") == "down":
                t.node_down.add(nid)
        for x in links:
            if not isinstance(x, dict):
                raise TopologyError("value", what="link", v=_name(x, 30))
            a, b = _name(x.get("source")), _name(x.get("target"))
            t.add_link(a, b, x.get("cost"), x.get("status", "up"), x.get("kind", "physical"), x.get("latency_ms"),
                       _name(x.get("issue"), 120))
        p = d.get("path") or {}
        if isinstance(p, dict):
            for key in ("source", "target"):
                v = _name(p.get(key))
                if v and v not in t.nodes:
                    raise TopologyError("end", id=v)
                setattr(t, key, v or None)
        return t

    def to_dict(self):
        d = {"schema": SCHEMA, "title": self.title, "protocol": self.protocol,
             "nodes": [{**n.to_dict(), **({"status": "down"} if n.id in self.node_down else {})}
                       for n in self.nodes.values()],
             "links": [x.to_dict() for x in self.links]}
        if self.source or self.target:
            d["path"] = {"source": self.source, "target": self.target}
        return d

    def copy(self):
        return Topology.load(self.to_dict())

    # ------------------------------------------------------------ editing
    def add_node(self, nid, type="router", label=""):
        nid = _name(nid)
        if not nid:
            raise TopologyError("id")
        if nid not in self.nodes:
            if len(self.nodes) >= MAX_NODES:
                raise TopologyError("too_big", n=len(self.nodes) + 1, what="nodes", max=MAX_NODES)
            self.nodes[nid] = Node(nid, type if type in TYPES else "router", label or nid)
        return self.nodes[nid]

    def remove_node(self, nid):
        self.nodes.pop(nid, None)
        self.node_down.discard(nid)
        self.links = [x for x in self.links if nid not in x.ends]
        if self.source == nid:
            self.source = None
        if self.target == nid:
            self.target = None

    def link(self, a, b):
        return next((x for x in self.links if x.ends == frozenset((a, b))), None)

    def add_link(self, a, b, cost=None, status="up", kind="physical", latency_ms=None, issue=""):
        for x in (a, b):
            if x not in self.nodes:
                raise TopologyError("end", id=x or "?")
        if a == b:
            raise TopologyError("loop", id=a)
        if cost is not None:
            if isinstance(cost, bool) or not isinstance(cost, (int, float)) or cost != cost or cost != int(cost) \
                    or not 0 <= cost <= MAX_COST:
                raise TopologyError("cost", a=a, b=b, max=MAX_COST)
            cost = int(cost)
        if status not in STATUS:
            raise TopologyError("value", what="status", v=_name(status, 30))
        if kind not in KINDS:
            raise TopologyError("value", what="kind", v=_name(kind, 30))
        if latency_ms is not None and (isinstance(latency_ms, bool) or not isinstance(latency_ms, (int, float))
                                       or not 0 <= latency_ms < 1e9):
            raise TopologyError("value", what="latency_ms", v=_name(latency_ms, 30))
        if len(self.links) >= MAX_LINKS:
            raise TopologyError("too_big", n=len(self.links) + 1, what="links", max=MAX_LINKS)
        self.links.append(Link(a, b, cost, status, kind, latency_ms, _name(issue, 120) if status == "down" else ""))
        return self.links[-1]

    # ------------------------------------------------------------ computing
    @property
    def metric(self):
        """cost, hops, or None when the protocol does not choose a shortest path."""
        rule = PROTOCOLS.get(self.protocol or "")
        if rule is not None:
            m = rule["metric"]
            return "hops" if m == "cost" and not any(x.cost is not None for x in self.links) else m
        return "cost" if any(x.cost is not None for x in self.links) else "hops"

    def missing_costs(self):
        """Links in service without a cost, when the others have one, that could change the path asked
        for: a link to a server behind the destination is on no way from one end to the other."""
        if self.metric != "cost":
            return []
        works, _ = self.service()
        lack = [x for x in self.links if x.cost is None and works(x)]
        if not lack or self.source not in self.nodes or self.target not in self.nodes or self.source == self.target:
            return lack
        useful = _between([x for x in self.links if works(x)], self.source, self.target)
        return [x for x in lack if x.ends in useful]

    def service(self):
        """(works(link), carried(link)) for the state as it is now. A link works when it is up between devices that
        work; a tunnel also needs a path under it, when the drawing has one (carried): it is no spare link."""
        whole, now = None, None
        if any(x.kind == "tunnel" for x in self.links):
            under = [x for x in self.links if x.kind != "tunnel"]
            whole = self._islands(under)
            now = self._islands([x for x in under if x.status == "up" and not (x.ends & self.node_down)])

        def carried(x):
            return x.kind == "tunnel" and whole[x.source] == whole[x.target]

        def works(x):
            return x.status == "up" and not (x.ends & self.node_down) and (not carried(x) or now[x.source] == now[x.target])
        return works, carried

    def _islands(self, links):
        """{device: the part it belongs to} with these links only."""
        up = {n: n for n in self.nodes}

        def top(n):
            while up[n] != n:
                up[n] = up[up[n]]
                n = up[n]
            return n
        for x in links:
            up[top(x.source)] = top(x.target)
        return {n: top(n) for n in self.nodes}

    def in_service(self, x):
        return self.service()[0](x)

    def edges(self, metric=None, spare=False):
        """{node: {neighbour: weight}} for what is in service (the cheapest of parallel links).
        spare: without the tunnels that other links carry, to look for single points of failure."""
        works, carried = self.service()
        metric = metric or self.metric or "hops"
        adj = {n: {} for n in self.nodes if n not in self.node_down}
        for x in self.links:
            if not works(x) or (metric == "cost" and x.cost is None) or spare and carried(x):
                continue
            w = 1 if metric == "hops" else x.cost
            for a, b in ((x.source, x.target), (x.target, x.source)):
                if w < adj[a].get(b, float("inf")):
                    adj[a][b] = w
        return adj

    def best(self, source=None, target=None):
        """The least-cost path(s), or None when the protocol does not work that way."""
        s, t = source or self.source, target or self.target
        for x in (s, t):
            if x not in self.nodes:
                raise TopologyError("end", id=x or "?")
        metric = self.metric
        if metric is None:
            return None
        adj = self.edges(metric)
        out = Best(s, t, metric)
        if s not in adj or t not in adj:
            return out
        dist, before = _dijkstra(adj, s)
        if t in dist:
            top = (PROTOCOLS.get(self.protocol or "") or {}).get("max")
            if metric == "hops" and self.protocol == "RIP" and dist[t] > top:
                return out  # 16 hops is "unreachable" for RIP
            out.cost = dist[t]
            out.paths, out.more = _paths(before, s, t)
            out.count = _count(before, s, t)
        self._check(adj, out)
        return out

    def too_far(self, source=None, target=None):
        """The number of hops when a path exists but is longer than the protocol allows (RIP: 15), else None."""
        s, t = source or self.source, target or self.target
        top = (PROTOCOLS.get(self.protocol or "") or {}).get("max")
        adj = self.edges("hops")
        if self.metric != "hops" or not top or s not in adj or t not in adj:
            return None
        n = _dijkstra(adj, s)[0].get(t)
        return n if n is not None and n > top else None

    def _check(self, adj, best):
        """The same result found another way: Bellman-Ford's distances, and each path added up."""
        dist = {best.source: 0}
        for _ in range(len(adj)):
            moved = False
            for a, near in adj.items():
                if a in dist:
                    for b, w in near.items():
                        if dist[a] + w < dist.get(b, float("inf")):
                            dist[b], moved = dist[a] + w, True
            if not moved:
                break
        if dist.get(best.target) != best.cost:
            raise TopologyError("check")
        for p in best.paths:
            if p[0] != best.source or p[-1] != best.target or sum(adj[a][b] for a, b in zip(p, p[1:])) != best.cost:
                raise TopologyError("check")
        if not best.more and best.count != len(best.paths) and all(w > 0 for near in adj.values() for w in near.values()):
            raise TopologyError("check")  # counted on the graph, and listed one by one

    def path_cost(self, path, metric=None):
        adj = self.edges(metric)
        return sum(adj[a][b] for a, b in zip(path, path[1:]))

    def runners_up(self, best, k=3, limit=4000):
        """The next best paths without a loop, [(cost, path)], after the ones kept."""
        if not best.reachable:
            return []
        adj = self.edges(best.metric)
        kept, out, seen = {tuple(p) for p in best.paths}, [], 0
        heap = [(0, 0, [best.source])]
        while heap and len(out) < k and seen < limit:
            cost, _, path = heapq.heappop(heap)
            seen += 1
            if path[-1] == best.target:
                if tuple(path) not in kept and cost > best.cost:
                    out.append((cost, path))
                continue
            for b, w in adj[path[-1]].items():
                if b not in path:
                    heapq.heappush(heap, (cost + w, len(path), path + [b]))
        return out

    def parts(self):
        """The separate parts of the network in service, largest first."""
        adj, seen, out = self.edges("hops"), set(), []
        for n in adj:
            if n in seen:
                continue
            todo, part = [n], []
            seen.add(n)
            while todo:
                a = todo.pop()
                part.append(a)
                for b in adj[a]:
                    if b not in seen:
                        seen.add(b)
                        todo.append(b)
            out.append(part)
        return sorted(out, key=len, reverse=True)

    def analyse(self):
        """What a failure would do: isolated devices, parts, and single points of failure."""
        adj, parts = self.edges("hops"), self.parts()
        works, _ = self.service()
        nodes, links = _cut_points(self.edges("hops", spare=True))
        # two parallel links between the same devices: losing one cuts nothing
        double = {}
        for x in self.links:
            if works(x):
                double[x.ends] = double.get(x.ends, 0) + 1
        links = [(a, b) for a, b in links if double.get(frozenset((a, b)), 1) < 2]
        return {"parts": [sorted(p, key=natural) for p in parts], "isolated": [n for n in adj if not adj[n] and len(self.nodes) > 1],
                "weak_nodes": sorted(nodes, key=natural),
                "weak_links": [list(x) for x in links],
                "redundant": len(parts) == 1 and not nodes and not links and len(adj) > 2}


    # ------------------------------------------------------------ two devices: what keeps them together
    def between(self, s, t):
        """{"joined", "nodes", "links", "paths"}: the devices and the links whose loss alone cuts s from t, and separate
        paths from one to the other (no device in common but the ends). None of these devices, exactly when there
        are two separate paths (Menger): counted apart, and compared."""
        for x in (s, t):
            if x not in self.nodes:
                raise TopologyError("end", id=x or "?")
        adj = self.edges("hops", spare=True)
        out = {"joined": False, "nodes": [], "links": [], "paths": []}
        if s not in adj or t not in adj or s == t:
            return out
        way = _way(adj, s, t)
        if way is None:
            return out
        out["joined"] = True
        double = {}
        works, _ = self.service()
        for x in self.links:
            if works(x):
                double[x.ends] = double.get(x.ends, 0) + 1
        out["nodes"] = [n for n in way[1:-1] if _way(adj, s, t, gone={n}) is None]  # what cuts them is on every way
        out["links"] = [[a, b] for a, b in zip(way, way[1:]) if double.get(frozenset((a, b)), 1) < 2 and _way(adj, s, t, cut={frozenset((a, b))}) is None]
        out["paths"] = _separate(adj, s, t)
        if (len(out["paths"]) >= 2) == bool(out["nodes"]) and t not in adj[s] or t in adj[s] and out["nodes"]:
            raise TopologyError("check")
        return out

    def next_hops(self, s, t):
        """{device: [its next devices]} where the equal-cost paths from s to t split: ECMP is decided there."""
        metric = self.metric
        adj = self.edges(metric) if metric else {}
        if s not in adj or t not in adj:
            return {}
        far, _ = _dijkstra(adj, t)
        out, todo, seen = {}, [s], {s}
        while todo:
            a = todo.pop(0)
            if a == t or a not in far:
                continue
            near = sorted((b for b, w in adj[a].items() if b in far and w + far[b] == far[a]), key=natural)
            if len(near) > 1:
                out[a] = near
            for b in near:
                if b not in seen:
                    seen.add(b)
                    todo.append(b)
        return out

    def backup(self, s, t, k=6):
        """Links to add so that losing one device or one link no longer cuts s from t: [{"link", "spare_cost", "left"}],
        the best first. An end that hangs from one device only (a computer on its switch) can only be helped by a
        second attachment: when its owner is an end device, that attachment is left out and said in "left".
        Every link given was tried: the network is computed again with it."""
        now = self.between(s, t)
        cuts = now["nodes"]
        if not now["joined"] or not cuts and not now["links"]:
            return []
        adj = self.edges("hops", spare=True)

        def side(x, gone=(), cut=()):
            return set(_island(adj, x, set(gone), {frozenset(c) for c in cut}))
        first, last = 0, len(cuts) - 1
        left = []
        while first <= last and self.nodes[s].type in LEAVES and side(s, [cuts[first]]) == {s}:
            left.append(cuts[first])
            first += 1
            break
        while last >= first and self.nodes[t].type in LEAVES and side(t, [cuts[last]]) == {t}:
            left.append(cuts[last])
            last -= 1
            break
        if first <= last:
            near, far = side(s, [cuts[first]]), side(t, [cuts[last]])
        elif cuts:  # only the attachments of end devices are left to double
            near, far, left = side(s, [cuts[0]]), side(t, [cuts[-1]]), []
        else:
            near, far = side(s, cut=now["links"][:1]), side(t, cut=now["links"][-1:])
        aim, out = set(left), []
        ends = lambda xs: [n for n in xs if self.nodes[n].type not in LEAVES + ("internet", "cloud", "lan")] or list(xs)  # noqa: E731
        for a in ends(near):
            for b in ends(far):
                if a == b or self.link(a, b) is not None and cuts or cuts and self.nodes[a].type in LEAVES and self.nodes[b].type in LEAVES:
                    continue  # a cable from a computer to a server is no backup of a network
                new = self.copy()
                new.add_link(a, b, None if self.metric != "cost" else 1)
                got = new.between(s, t)
                if not set(got["nodes"]) <= aim:
                    continue
                whole = new.analyse()
                out.append((len(got["nodes"]), len(whole["weak_nodes"]), {a, b} == {s, t}, len(adj[a]) + len(adj[b]), natural(a), natural(b),
                            {"link": [a, b], "left": got["nodes"], "spare_cost": self._spare(s, t, a, b)}))
                if len(out) >= 400:
                    break
        return [x[-1] for x in sorted(out, key=lambda x: x[:-1])[:k]]

    def attachments(self, s, t, most=2):
        """The second attachments that end devices need so that no device cuts s from t, when one link is not enough:
        each hangs from a single device. [[end, device]], [] when that does not do it either."""
        new, out = self.copy(), []
        while len(out) < most and new.between(s, t)["nodes"]:
            tried = []
            for a in (s, t):
                if self.nodes[a].type not in LEAVES or any(a == x for x, _ in out):
                    continue
                for b, n in self.nodes.items():
                    if n.type in LEAVES + ("internet", "cloud", "lan") or b in self.node_down or new.link(a, b) is not None:
                        continue
                    x = new.copy()
                    x.add_link(a, b, 1 if self.metric == "cost" else None)
                    tried.append((len(x.between(s, t)["nodes"]), len(x.analyse()["weak_nodes"]), sum(b in y.ends for y in new.links), natural(b), a, b))
            if not tried or min(tried)[0] >= len(new.between(s, t)["nodes"]):
                return []
            a, b = min(tried)[-2:]
            new.add_link(a, b, 1 if self.metric == "cost" else None)
            out.append([a, b])
        return out if not new.between(s, t)["nodes"] else []

    def _spare(self, s, t, a, b):
        """The cost over which a link a-b stays a backup: the paths kept today from s to t do not change."""
        if self.metric != "cost":
            return None
        adj = self.edges("cost")
        if s not in adj or t not in adj:
            return None
        ds, dt = _dijkstra(adj, s)[0], _dijkstra(adj, t)[0]
        if t not in ds:
            return None
        ways = [ds[x] + dt[y] for x, y in ((a, b), (b, a)) if x in ds and y in dt]
        return max(0, ds[t] - min(ways)) if ways else None


LEAVES = ("computer", "phone", "server", "vm", "nas", "dns", "dhcp", "proxy")  # what hangs from the network and carries nothing for others


def natural(name):
    """R2 before R10."""
    return [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in re.split(r"(\d+)", str(name)) if x]


def _coord(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v or abs(v) > 1e6:
        return None
    return float(v)


def protocol_name(v):
    """OSPF, IS-IS... as PROTOCOLS writes them; another protocol is kept as typed."""
    s = _name(v, 30)
    if not s:
        return None
    key = re.sub(r"[^a-z]", "", s.lower())
    for p in PROTOCOLS:
        if key in (re.sub(r"[^a-z]", "", p.lower()),) or key.startswith(("ospfv", "ibgp", "ebgp")) and p[:4].lower() in key:
            return p
    return "BGP" if key in ("ibgp", "ebgp") else s


def _dijkstra(adj, s):
    dist, before, heap = {s: 0}, {s: []}, [(0, 0, s)]
    n, done = 0, set()
    while heap:
        d, _, a = heapq.heappop(heap)
        if a in done:
            continue
        done.add(a)
        for b, w in adj[a].items():
            c = d + w
            if c < dist.get(b, float("inf")):
                dist[b], before[b] = c, [a]
                n += 1
                heapq.heappush(heap, (c, n, b))
            elif c == dist[b] and a not in before[b] and b != s and b not in done:
                before[b].append(a)
    return dist, before


def _paths(before, s, t):
    out, todo = [], [[t]]
    while todo:
        p = todo.pop()
        if p[-1] == s:
            out.append(p[::-1])
            if len(out) > MAX_PATHS:
                return sorted(out[:MAX_PATHS], key=lambda x: (len(x), x)), True
            continue
        for a in before[p[-1]]:
            if a not in p:
                todo.append(p + [a])
    return sorted(out, key=lambda x: (len(x), x)), False


def _count(before, s, t):
    """How many paths the tree of _dijkstra holds from s to t, without listing them. A device comes in `before` after
    all those it is reached through, even over links that cost nothing: there is no loop to guard against."""
    many, open_ = {s: 1}, [t]
    while open_:
        n = open_[-1]
        if n in many:
            open_.pop()
            continue
        todo = [a for a in before[n] if a not in many]
        if todo:
            open_ += todo
            continue
        many[n] = sum(many.get(a, 0) for a in before[n])
        open_.pop()
    return many[t]


def _island(adj, s, gone=(), cut=()):
    seen, todo = {s}, [s]
    while todo:
        a = todo.pop()
        for b in adj[a]:
            if b not in seen and b not in gone and frozenset((a, b)) not in cut:
                seen.add(b)
                todo.append(b)
    return seen


def _way(adj, s, t, gone=(), cut=()):
    """One path from s to t with the fewest links, without these devices nor these links; None when there is none."""
    came, todo = {s: None}, [s]
    for a in todo:
        if a == t:
            out = [t]
            while came[out[-1]] is not None:
                out.append(came[out[-1]])
            return out[::-1]
        for b in sorted(adj[a], key=natural):
            if b not in came and b not in gone and frozenset((a, b)) not in cut:
                came[b] = a
                todo.append(b)
    return None


def _separate(adj, s, t, most=MAX_PATHS):
    """As many paths from s to t as there are with no device in common but the ends (max flow, one unit a device)."""
    # each device is split in two, in and out, joined by one unit
    flow, limit = {}, {}

    def edge(u, v, c):
        limit[(u, v)] = limit.get((u, v), 0) + c
        flow.setdefault(u, set()).add(v)
        flow.setdefault(v, set()).add(u)
        limit.setdefault((v, u), 0)
    for a in adj:
        edge((a, 0), (a, 1), len(adj) if a in (s, t) else 1)
        for b in adj[a]:
            edge((a, 1), (b, 0), 1)
    start, end, rest, n = (s, 0), (t, 1), dict(limit), 0
    while n < most:
        came, todo = {start: None}, [start]
        for u in todo:
            if u == end:
                break
            for v in sorted(flow[u], key=lambda x: (natural(x[0]), x[1])):
                if v not in came and rest[(u, v)] > 0:
                    came[v] = u
                    todo.append(v)
        if end not in came:
            break
        v = end
        while came[v] is not None:
            u = came[v]
            rest[(u, v)] -= 1
            rest[(v, u)] += 1
            v = u
        n += 1
    out = []
    used = {(a, b) for a in adj for b in adj[a] if limit[((a, 1), (b, 0))] - rest[((a, 1), (b, 0))] > 0}
    for _ in range(n):
        path = [s]
        while path[-1] != t:
            b = next((b for a, b in sorted(used, key=lambda x: natural(x[1])) if a == path[-1]), None)
            if b is None or len(path) > len(adj):
                raise TopologyError("check")
            used.discard((path[-1], b))
            path.append(b)
        out.append(path)
    return sorted(out, key=lambda x: (len(x), [natural(n) for n in x]))


def _between(links, s, t):
    """The links (as pairs of ends) that lie on at least one path without a loop from s to t: those of the
    same biconnected part as a link s-t added for the purpose (Tarjan, without recursion)."""
    adj = {s: [t], t: [s]}
    for x in links:
        adj.setdefault(x.source, []).append(x.target)
        adj.setdefault(x.target, []).append(x.source)
    want, order, low, edges, n = frozenset((s, t)), {s: 0}, {s: 0}, [], 1
    stack = [(s, None, iter(adj[s]))]
    while stack:
        a, parent, near = stack[-1]
        b = next(near, None)
        if b is None:
            stack.pop()
            if not stack:
                break
            up = stack[-1][0]
            low[up] = min(low[up], low[a])
            if low[a] >= order[up]:  # a whole part is done: the links since up-a
                part, last = set(), None
                while last != (up, a):
                    last = edges.pop()
                    part.add(frozenset(last))
                if want in part:
                    return part
        elif b not in order:
            order[b] = low[b] = n
            n += 1
            edges.append((a, b))
            stack.append((b, a, iter(adj[b])))
        elif b != parent and order[b] < order[a]:
            edges.append((a, b))
            low[a] = min(low[a], order[b])
    return {want}


def _cut_points(adj):
    """Devices and links whose loss splits the network (Tarjan, without recursion)."""
    order, low, nodes, links, n = {}, {}, set(), [], 0
    for root in adj:
        if root in order:
            continue
        order[root] = low[root] = n
        n += 1
        kids, stack = 0, [(root, None, iter(adj[root]))]
        while stack:
            a, parent, near = stack[-1]
            b = next(near, None)
            if b is None:
                stack.pop()
                if stack:
                    up = stack[-1][0]
                    low[up] = min(low[up], low[a])
                    if low[a] > order[up]:
                        links.append((up, a))
                    if up != root and low[a] >= order[up]:
                        nodes.add(up)
                continue
            if b == parent:
                continue
            if b in order:
                low[a] = min(low[a], order[b])
            else:
                order[b] = low[b] = n
                n += 1
                kids += a == root
                stack.append((b, a, iter(adj[b])))
        if kids > 1:
            nodes.add(root)
    return nodes, links
