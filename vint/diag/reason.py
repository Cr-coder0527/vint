"""How sure each finding is, which one is the cause, and what follows from it.

A finding's fact is computed, so it is always true. Whether it is the cause of what the user sees is a
second question, with three answers:

    certain   computed, no case left where the setting still works, and it accounts for the symptom
    probable  computed, but a case where it still works is not ruled out (a route to an outside gateway)
    possible  only compatible with what is described: a cause found by its symptoms, not by calculation
    excluded  the facts show the setting works anyway (the gateway answers), or rule the cause out

When several settings are wrong, the one upstream on the packet's way (address, mask, gateway, then DNS) is
the primary cause, whatever its level, which is said apart; the others are secondary causes,
or consequences when they follow from it (an automatic address puts any gateway outside its network). When
the settings agree, the causes come from the symptoms and from the tests the user ran.
"""
import ipaddress

from vint.diag import systems
from vint.diag.read import WORKING
from vint.diag.rules import GATEWAY, ORDER, Finding

RANK = {"certain": 0, "probable": 1, "possible": 2, "excluded": 3}
UPSTREAM = ("conflict",) + ORDER  # the machine's own address first, its DNS servers last


def _tests(c):
    s, gw = c.settings, c.gateway
    obs = s.observations
    to_gw = [o for o in obs if o.test == "ping" and o.target in ("gateway", gw)]
    out = [o for o in obs if o.test == "ping" and o.target not in ("gateway", gw, c.host) and _outside(o.target, c)]
    return to_gw, out, [o for o in obs if o.test == "dns"]


def _outside(ip, c=None):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global and (c is None or c.network is None or a not in c.network)


def _caveats(q, c, f):
    s, gw = c.settings, c.gateway
    to_gw, out, _ = _tests(c)
    for k in f.caveats:
        if k.code == "route":
            route = next((r for r in s.routes if r.onlink and (r.dest == gw or (r.dest == "default" and r.via == gw))), None)
            if route is not None:
                k.state, k.because = "holds", q.t(f"la table de routage montre une route vers {gw} sur l'interface", f"the routing table shows a route to {gw} on the interface")
            elif any(o.ok for o in to_gw):
                k.state, k.because = "holds", q.t("la passerelle répond au ping", "the gateway answers ping")
            elif any(o.ok for o in out):
                k.state, k.because = "holds", q.t(f"{next(o.target for o in out if o.ok)} répond : le trafic sort, donc une route mène à la passerelle", f"{next(o.target for o in out if o.ok)} answers: traffic goes out, so a route leads to the gateway")
            elif any(o.unreachable for o in to_gw):
                k.state, k.because = "excluded", q.t(f"le ping répond « Network is unreachable » : le système n'a aucune route vers {gw}", f"ping says “Network is unreachable”: the system has no route to {gw}")
            elif any(o.unreachable for o in out):
                t = next(o.target for o in out if o.unreachable)
                k.state, k.because = "excluded", q.t(f"le ping de {t} répond « Network is unreachable » : la machine ne trouve pas de route vers cette destination", f"the ping of {t} says “Network is unreachable”: the machine finds no route to this destination")
            elif s.no_gateway_route:
                k.state, k.because = "excluded", q.t("tu indiques qu'aucune route ne mène à la passerelle", "you report no route to the gateway")
            elif s.routes_known and s.system != "windows":
                k.state, k.because = "excluded", q.t(f"la table de routage que tu montres n'a aucune route vers {gw}", f"the routing table you show has no route to {gw}")
        elif k.code == "direct_link" and "internet_ko" in s.symptoms:
            k.state, k.because = "excluded", q.t("tu veux joindre Internet, et une adresse automatique ne le permet pas", "you want to reach the Internet, and an automatic address cannot")


def weigh(q, c):
    """Set each finding's level and role, and the causes the symptoms point to when no setting is wrong."""
    s = c.settings
    symptoms = set(s.symptoms) - set(WORKING)
    valid_dns = [d for d in c.dns if d not in c.invalid_dns]
    for f in c.findings:
        _caveats(q, c, f)
        if any(k.state == "holds" for k in f.caveats):
            f.level, f.role = "excluded", "excluded"
            continue
        f.level = "probable" if any(k.state == "open" for k in f.caveats) else "certain"
        if f.code == "dns_invalid" and len(valid_dns) > 0:
            f.level = "possible" if symptoms else f.level  # the system tries the next server: slower, not blocked
            f.effect += q.t(f" Le système essaie alors le serveur suivant ({valid_dns[0]}) : cela ralentit la résolution des noms plus que cela ne la bloque.",
                            f" The system then tries the next server ({valid_dns[0]}): that slows name resolution more than it blocks it.")
    active = [f for f in c.findings if f.role != "excluded"]
    codes = {f.code: f for f in active}
    for f in active:
        if f.code in GATEWAY and "host_special" in codes and ipaddress.ip_address(c.host).is_link_local:
            f.role, f.follows = "consequence", q.t("c'est une suite de l'adresse automatique ; à revoir une fois une vraie adresse obtenue", "it follows from the automatic address; to be seen again once a real address is obtained")
        elif f.code == "gateway_outside" and f.when == "mask":
            f.role, f.follows = "consequence", q.t("seulement si la machine applique vraiment ce masque : tout dépend du masque appliqué", "only if the machine really applies that mask: it all depends on the mask applied")
        elif f.code == "gateway_outside" and "mask_mismatch" in codes and c.other_prefix is not None:
            other = ipaddress.ip_network(f"{c.host}/{c.other_prefix}", strict=False)
            if ipaddress.ip_address(c.gateway) in other:
                f.role, f.follows = "consequence", q.t(f"elle n'est dehors qu'avec /{c.prefix} ; avec /{c.other_prefix}, elle est dans {other}. Tout dépend donc du masque vraiment appliqué",
                                                       f"it is outside only with /{c.prefix}; with /{c.other_prefix} it is in {other}. So it all depends on the mask really applied")
    causes = sorted([f for f in active if f.role != "consequence"], key=lambda f: UPSTREAM.index(f.code) if f.code in UPSTREAM else len(UPSTREAM))
    for i, f in enumerate(causes):
        f.role = "primary" if i == 0 else "secondary"
    for f in active:
        if f.role == "consequence":
            f.level = causes[0].level if causes else f.level
    gateway_wrong = any(f.code in GATEWAY and not f.when for f in active)
    far = [d for d in valid_dns if c.network is not None and ipaddress.ip_address(d) not in c.network]
    if gateway_wrong and far:
        names = q.t(" et ", " and ").join(far)
        c.consequences.append((q.t(f"**Conséquence** — {'les serveurs DNS ' + names + ' sont' if len(far) > 1 else 'le serveur DNS ' + names + ' est'} hors du réseau local : tant que la passerelle est fausse, {'ils restent injoignables' if len(far) > 1 else 'il reste injoignable'}, donc les noms ne se résolvent pas non plus.",
                                   f"**Consequence** — {'the DNS servers ' + names + ' are' if len(far) > 1 else 'the DNS server ' + names + ' is'} off the local network: while the gateway is wrong {'they stay' if len(far) > 1 else 'it stays'} unreachable, so names do not resolve either."), "INFERRED"))
    explained = {x for f in active for x in f.explains}
    if active:
        c.unexplained = sorted(symptoms - explained)
    if (not causes or causes[0].level == "possible") and (s.symptom or s.observations or symptoms or s.missing_default):
        c.hypotheses = hypotheses(q, c)


def default_route(q, s, gw, target=None):
    """A failed lookup concerns one destination. Only a full table establishes absence."""
    missing = s.missing_default
    public_ok = any(o.ok and o.test in ("ping", "trace", "port") and o.target not in ("gateway", gw)
                    and _outside(o.target) for o in s.observations)
    consistent = (target or s.symptoms.get("internet_ko")) and "internet_ok" not in s.symptoms and not public_ok
    detail = []
    if target:
        detail.append(q.t(f"Le ping de {target} répond « Network is unreachable ». Le système ne trouve aucune route vers cette adresse",
                          f"Ping to {target} reports “Network is unreachable”. The system finds no route to this address"))
    if missing:
        detail.append(q.t("La table IPv4 ne contient aucune route par défaut", "The IPv4 table contains no default route"))
        if not consistent:
            detail.append(q.t("Des routes spécifiques peuvent encore fonctionner. Le lien avec les symptômes reste à vérifier",
                              "Specific routes can still work. The link to the symptoms needs checking"))
    elif any(r.dest == "default" for r in s.routes):
        detail.append(q.t("Une route par défaut est affichée. Vérifie quelle route le système utilise pour cette destination",
                          "A default route is listed. Check which route the system uses for this destination"))
    else:
        detail.append(q.t("Ce seul échec ne prouve pas l'absence de route par défaut. Vérifie la table IPv4 complète",
                          "This failure alone cannot establish that the default route is missing. Check the full IPv4 table"))
    add = systems.per_system(s.system, "default_add", q.fr, gw=gw or q.t("<adresse du routeur>", "<router address>"))
    renew = systems.per_system(s.system, "dhcp", q.fr)
    fix = q.t("**Solution** : rétablir la route par défaut" + (f" : {add}" if add else "") + (f", ou redemander la configuration au DHCP : {renew}" if renew else "")
              + ". Si elle disparaît encore, la passerelle manque dans la configuration permanente de l'interface.",
              "**Fix**: put the default route back" + (f": {add}" if add else "") + (f", or ask DHCP for the settings again: {renew}" if renew else "")
              + ". If it goes away again, the gateway is missing from the interface's lasting configuration.")
    if not missing:
        fix = q.t("Vérifie d'abord que la route manque. ", "First verify that the route is missing. ") + fix
    return Finding("no_default_route", q.t("la machine n'a pas de route par défaut", "the machine has no default route"),
                   detail=". ".join(detail), fix=[fix], ask="" if s.routes_known else "routes",
                   level="certain" if missing and consistent else "probable")


def hypotheses(q, c):
    """The causes the symptoms point to when the settings agree, each with the test that tells, best first."""
    s, gw, fr = c.settings, c.gateway, q.fr
    to_gw, out, dns = _tests(c)
    sym = set(s.symptoms)
    out_ok, out_ko = any(o.ok for o in out), bool(out) and not any(o.ok for o in out)
    gw_ok, gw_ko = any(o.ok for o in to_gw), bool(to_gw) and not any(o.ok for o in to_gw)
    works = "internet_ok" in sym  # "la passerelle ne répond pas au ping, mais Internet marche"
    no_arp = any(o.no_arp and o.by in (None, c.host) for o in to_gw)  # the machine itself finds no one at the gateway's address
    no_route = next((o.target for o in out if o.unreachable), None)  # "Network is unreachable" for an address out there
    neigh = [o for o in s.observations if o.test == "arp" and o.target == gw]  # the gateway in the ARP table
    known_mac, no_mac = any(o.ok for o in neigh), bool(neigh) and not any(o.ok for o in neigh)
    wan = [o for o in s.observations if o.test == "router"]  # the box's lights, as the user reads them
    wan_ko, wan_ok = any(not o.ok for o in wan), any(o.ok for o in wan)
    stops = next((o for o in s.observations if o.test == "trace" and not o.ok and o.hops and o.hops[0] in (gw, None) and o.hops[0] and not any(o.hops[1:])), None)
    found = []
    if no_route or s.missing_default:
        found.append(default_route(q, s, gw, no_route))
    if gw:
        f = Finding("gateway_down", q.t(f"le routeur ne répond pas à l'adresse {gw}", f"the router does not answer at {gw}"),
                    detail=q.t("éteint, ou il a une autre adresse" + ("" if "lan_ok" in sym else ", ou le lien (câble, Wi-Fi) est coupé"),
                               "it is off, or it has another address" + ("" if "lan_ok" in sym else ", or the link (cable, Wi-Fi) is down")),
                    check=systems.per_system(s.system, "ping", fr, target=gw))
        reached = bool(stops)  # a traceroute got an answer from the gateway
        f.level = "excluded" if gw_ok or out_ok or works or known_mac or reached else "certain" if no_arp or no_mac else "probable" if gw_ko else "possible"
        f.follows = (q.t("la passerelle répond au ping", "the gateway answers ping") if gw_ok else q.t("une adresse publique répond", "a public address answers") if out_ok else
                     q.t("Internet marche, donc le routeur transmet bien le trafic : il ignore seulement le ping, comme beaucoup de routeurs", "the Internet works, so the router does forward traffic: it only ignores ping, as many routers do") if works else
                     q.t(f"ta table ARP contient l'adresse physique de {gw} : le routeur est bien là, il ignore seulement le ping", f"your ARP table holds the physical address of {gw}: the router is there, it only ignores ping") if known_mac else
                     q.t(f"ton traceroute obtient une réponse de {gw}", f"your traceroute gets an answer from {gw}") if reached else "")
        f.ask = "ping:gateway" if not to_gw else "neigh:gateway" if gw_ko and not neigh else ""
        if no_mac and not no_arp and f.level == "certain":
            no_arp = True  # the same finding: the ARP table has no physical address for it
        if no_arp and f.level == "certain":
            f.detail = q.t(f"ta machine dit elle-même « Destination Host Unreachable » : personne ne répond à {gw} sur le réseau local (pas de réponse ARP) ; ce n'est pas un pare-feu qui filtre le ping",
                           f"your machine itself says “Destination Host Unreachable”: no one answers at {gw} on the local network (no ARP reply); it is not a firewall filtering ping")
            f.check = ""
            f.fix = [q.t(f"**Solution** : vérifier que le routeur est allumé et branché, et qu'il a bien l'adresse {gw} (sinon, mettre sa vraie adresse comme passerelle) ; puis le câble, le Wi-Fi ou le VLAN de la machine.",
                         f"**Fix**: check that the router is on and connected, and that it really has the address {gw} (if not, set its real address as gateway); then the machine's cable, Wi-Fi or VLAN.")]
        elif gw_ko and f.level != "excluded":
            f.detail += q.t(" ; ton ping de la passerelle ne répond pas, mais certains routeurs ignorent le ping, d'où « probable »",
                            "; your ping of the gateway gets no answer, but some routers ignore ping, hence “probable”")
            f.check = q.t(f"{systems.per_system(s.system, 'neighbours', fr)} : si {gw} y figure avec une adresse physique (MAC), le routeur est bien là et ignore seulement le ping",
                          f"{systems.per_system(s.system, 'neighbours', fr)}: if {gw} is listed with a physical (MAC) address, the router is there and only ignores ping")
        found.append(f)
    if (sym & {"internet_ko", "names_ko", "slow"} or out or dns) and not no_route and not no_arp:  # else nothing further can be tested yet
        public = next((d for d in c.dns if d not in c.invalid_dns and _outside(d, c)), None)
        f = Finding("upstream", q.t("le routeur ne fait pas passer le trafic vers Internet : sa connexion, son routage ou sa traduction d'adresses (NAT)",
                                    "the router does not pass traffic to the Internet: its connection, its routing or its address translation (NAT)"),
                    check=systems.per_system(s.system, "ping", fr, target=public) if public else
                    q.t("une adresse publique, par exemple ", "a public address, for example ") + systems.per_system(s.system, "ping", fr, target="1.1.1.1"))
        f.level = ("excluded" if out_ok or works else "certain" if (wan_ko or stops) and not no_arp else
                   "probable" if out_ko and (gw_ok or known_mac or "lan_ok" in sym) else "possible")
        f.follows = q.t("une adresse publique répond", "a public address answers") if out_ok else q.t("Internet marche", "the Internet works") if works else ""
        f.ask = "ping:public" if not out else "router_status" if not wan else "trace:public" if not stops and not wan_ko else ""
        if out_ko:
            target = next(o.target for o in out)
            trace = systems.per_system(s.system, "trace", fr, target=target) if s.system in (None,) + systems.DESKTOPS else None
            f.detail = q.t(f"ton ping de {target} ne répond pas" + (" alors que la passerelle répond" if gw_ok else ""), f"your ping of {target} gets no answer" + (" while the gateway answers" if gw_ok else ""))
            f.check = q.t("l'état de la connexion sur le routeur ou la box (voyants, page d'administration)" + (f" ; {trace} montre où le trafic s'arrête" if trace else ""),
                          "the connection status on the router (lights, admin page)" + (f"; {trace} shows where the traffic stops" if trace else ""))
            if f.level == "probable":
                f.fix = [q.t("**Si c'est confirmé** : redémarrer le routeur ou la box et vérifier sa connexion (câble, fibre, identifiants) ; sur un routeur que tu gères, vérifier sa route par défaut et sa traduction d'adresses (NAT).",
                             "**If confirmed**: restart the router and check its connection (cable, fibre, credentials); on a router you manage, check its default route and its address translation (NAT).")]
        if f.level == "certain":
            f.detail = (q.t("la box indique elle-même que sa connexion Internet est coupée", "the box itself shows its Internet connection is down") if wan_ko else
                        q.t(f"ton traceroute atteint {stops.hops[0]} puis plus rien : le trafic s'arrête au routeur", f"your traceroute reaches {stops.hops[0]}, then nothing: the traffic stops at the router"))
            f.check, f.ask = "", ""
            f.fix = [q.t("**Solution** : redémarrer la box ou le routeur ; si sa connexion reste coupée, le problème est sur la ligne ou chez le fournisseur d'accès : l'appeler avec ce constat. Sur un routeur que tu gères, vérifier sa route par défaut et sa traduction d'adresses (NAT).",
                         "**Fix**: restart the box or router; if its connection stays down, the problem is on the line or at the provider: call them with this finding. On a router you manage, check its default route and its address translation (NAT).")]
        elif wan_ok and f.level != "excluded":
            f.detail = (f.detail + q.t(" ; les voyants de la box sont normaux", "; the box's lights are normal")).lstrip(" ;")
        found.append(f)
        servers = [d for d in c.dns if d not in c.invalid_dns]
        dead = next((o.target for o in dns if not o.ok and o.target in servers), None)
        alive = next((o.target for o in dns if o.ok and o.target in servers), None)
        if dead and alive:  # two servers, one answers
            first = servers.index(dead) < servers.index(alive)
            found.append(Finding("dns_one_down", q.t(f"le serveur DNS {dead} ne répond pas ; {alive}, si", f"the DNS server {dead} does not answer; {alive} does"),
                                 detail=q.t(f"le système interroge d'abord {dead}, attend la fin du délai, puis passe à {alive} : d'où la lenteur" if first else
                                            f"le système interroge {alive} en premier : l'effet reste limité aux moments où {alive} tarde",
                                            f"the system asks {dead} first, waits for the timeout, then goes to {alive}: hence the slowness" if first else
                                            f"the system asks {alive} first: the effect is limited to the times {alive} is late"),
                                 fix=[q.t(f"**Solution** : retirer {dead} des serveurs DNS, ou le remplacer par un serveur qui répond (par exemple {alive}).",
                                          f"**Fix**: remove {dead} from the DNS servers, or replace it with a server that answers (for example {alive}).")],
                                 explains=("slow", "names_ko", "intermittent"), level="certain" if first else "probable"))  # second: it slows only now and then
        else:
            server = next((d for d in c.dns if d not in c.invalid_dns), None)
            f = Finding("dns_server", q.t(f"la résolution des noms : le serveur DNS {server} ne répond pas" if server else "la résolution des noms (DNS)",
                                          f"name resolution: the DNS server {server} does not answer" if server else "name resolution (DNS)"),
                        check=systems.per_system(s.system, "dns", fr, server=server) if s.system in (None,) + systems.DESKTOPS else "",
                        ask="" if dns else f"nslookup:{server or 'default'}")
            ko, ok = any(not o.ok for o in dns), any(o.ok for o in dns)
            f.level = "excluded" if ok else "certain" if ko and out_ok else "probable" if ko or (out_ok and "names_ko" in sym) else "possible"
            f.follows = q.t("la résolution des noms marche", "name resolution works") if ok else ""
            if ko:
                f.detail = q.t("ton nslookup n'obtient pas de réponse" + (", alors qu'une adresse publique répond" if out_ok else ""),
                               "your nslookup gets no answer" + (", while a public address answers" if out_ok else ""))
                f.check = ""
                f.fix = [q.t("**Solution** : remettre en route ce serveur, ou en mettre un autre (celui de la box ou du fournisseur d'accès, ou un serveur public).",
                             "**Fix**: bring that server back, or set another one (the router's, the provider's, or a public one).")]
            if f.level == "probable" and not f.fix:
                f.fix = [q.t("**Si c'est confirmé** : remettre en route ce serveur, ou en mettre un autre (celui de la box ou du fournisseur d'accès, ou un serveur public).",
                             "**If confirmed**: bring that server back, or set another one (the router's, the provider's, or a public one).")]
            found.append(f)
    if "intermittent" in sym:
        found.append(Finding("duplicate", q.t(f"une autre machine du réseau a la même adresse {c.host}", f"another machine on the network has the same address {c.host}"), ask="duplicate_test",
                             check=q.t(f"débrancher cette machine, puis faire `ping {c.host}` depuis une autre : si quelque chose répond, l'adresse est déjà prise",
                                       f"unplug this machine, then run `ping {c.host}` from another one: if something answers, the address is taken"), level="possible"))
    return sorted(found, key=lambda f: RANK[f.level])
