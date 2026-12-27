"""A network described in sentences: the model reads, the code checks and computes (vint/neural/network.py)."""
from vint import family, run_family
from vint.neural import figures, network, registry, writer
from vint.neural.client import EngineError
from vint.reasoning import exercise
from vint.tools import Tools
from vint.topology import Topology

FR = Tools("fr")
Q = ("Dessine mon réseau : le routeur R1 est branché sur SW1 et SW2. SW1 et SW2 ne sont pas reliés entre eux. "
     "Le serveur web est sur SW2, pas sur SW1.")
GOOD = """DEVICE R1 | router | le routeur R1
DEVICE SW1 | switch | SW1 et SW2
DEVICE SW2 | switch | SW1 et SW2
DEVICE web | server | Le serveur web
LINK R1 - SW1 | R1 est branché sur SW1
LINK R1 - SW2 | R1 est branché sur SW2
LINK web - SW2 | Le serveur web est sur SW2"""


class Run:
    def __init__(self, *said):
        self.said, self.asked = list(said), []

    def generate(self, messages, **o):
        self.asked.append(messages)
        x = self.said.pop(0) if len(self.said) > 1 else self.said[0]
        if isinstance(x, Exception):
            raise x
        return x, {"tokens": 10, "finish": "stop", "tps": 20.0}


def brain(*said):
    return writer.OpenBrain(registry.get("qwen3.5-9b"), run=Run(*said))


def links(r):
    return {frozenset(x.ends) for x in r.topology.links}


def test_links_said_absent_are_not_drawn():
    r = network.read(brain(GOOD), Q, "fr")
    assert links(r) == {frozenset(("R1", "SW1")), frozenset(("R1", "SW2")), frozenset(("SRV1", "SW2"))}
    assert r.topology.nodes["SRV1"].label == "serveur web" and r.simulation is not None
    assert "Pas de lien entre SW1 et SW2" in r.text and "Qwen3.5-9B" in r.text


def test_what_the_message_does_not_say_is_refused():
    bad = GOOD + "\nDEVICE FW1 | firewall | un pare-feu FW1\nLINK FW1 - R1 | le pare-feu protège R1"
    b = brain(bad)
    r = network.read(b, Q, "fr")
    assert "FW1" not in r.topology.nodes and "pare-feu" in r.text and "Je n'ai pas dessiné" in r.text
    assert len(b.run.asked) == 2 and "pare-feu" in b.run.asked[1][-1]["content"]  # told once, before anything is refused for good


def test_what_was_forgotten_is_asked_once_more():
    b = brain(GOOD.replace("LINK web - SW2 | Le serveur web est sur SW2", ""), "LINK web - SW2 | Le serveur web est sur SW2")
    r = network.read(b, Q, "fr")
    assert "web: no LINK line" in b.run.asked[1][-1]["content"] and links(r) >= {frozenset(("SRV1", "SW2"))} and "placer" not in r.text
    q = "Dessine : une box, un switch dessus et une imprimante sur le switch."
    d = "DEVICE box | box | une box\nDEVICE sw | switch | un switch dessus\nLINK box - sw | un switch dessus"
    b = brain(d, "NONE")
    r = network.read(b, q, "fr")
    assert "no DEVICE line for: imprimante" in b.run.asked[1][-1]["content"] and "Je n'ai pas su placer : **imprimante**" in r.text
    b = brain(d, "DEVICE imp | computer | une imprimante sur le switch\nLINK imp - sw | une imprimante sur le switch")
    assert len(network.read(b, q, "fr").topology.nodes) == 3 and len(b.run.asked) == 2


def test_as_many_devices_as_the_message_says():
    q = "Schéma : 2 coeurs reliés entre eux, 12 switchs d'accès raccordés aux deux coeurs, et chaque coeur monte vers un FAI différent."
    d = """DEVICE c1 | l3switch | 2 coeurs
DEVICE c2 | l3switch | 2 coeurs
DEVICE acc*12 | switch | 12 switchs d'accès
DEVICE isp1 | internet | chaque coeur monte vers un FAI différent
DEVICE isp2 | internet | chaque coeur monte vers un FAI différent
LINK c1 - c2 | reliés entre eux
LINK acc - c1 | raccordés aux deux coeurs
LINK acc - c2 | raccordés aux deux coeurs
LINK c1 - isp1 | chaque coeur monte vers un FAI différent
LINK c2 - isp2 | chaque coeur monte vers un FAI différent"""
    r = network.read(brain(d), q, "fr")
    assert len(r.topology.nodes) == 16 and len(r.topology.links) == 1 + 24 + 2
    r = network.read(brain(d.replace("acc*12", "acc*9")), q, "fr")  # a number the message does not give
    assert "9 × " in r.text and sum(n.label.startswith("switch") for n in r.topology.nodes.values()) == 1


def test_one_for_each_of_them():
    q = "Map it: York and Hull each have a router with a single access point plugged into it, YK and HU, and both routers link to the firewall FW1."
    d = """DEVICE FW1 | firewall | the firewall FW1
DEVICE YK | router | each have a router
DEVICE HU | router | each have a router
DEVICE ap | ap | a single access point
LINK ap - YK | a single access point plugged into it
LINK ap - HU | a single access point plugged into it
LINK YK - FW1 | both routers link to the firewall
LINK HU - FW1 | both routers link to the firewall"""
    top = network.read(brain(d), q, "en").topology
    assert len(top.nodes) == 5 and len(top.links) == 4  # an access point each, one firewall for both
    q = "Dessine : chaque switch d'accès est relié au coeur, il y en a 3."
    d = "\n".join(["DEVICE core | l3switch | relié au coeur"] + [f"DEVICE s{i} | switch | chaque switch d'accès" for i in (1, 2, 3)] + [f"LINK s{i} - core | chaque switch d'accès est relié au coeur" for i in (1, 2, 3)])
    assert len(network.read(brain(d), q, "fr").topology.nodes) == 4


def test_what_was_right_is_not_taken_away_by_the_second_look():
    b = brain(GOOD.replace("DEVICE web | server | Le serveur web\n", "").replace("LINK web - SW2 | Le serveur web est sur SW2", ""), "REMOVE R1 - SW1\nREMOVE SW1\nLINK serveur - SW2 | Le serveur web est sur SW2")
    assert links(network.read(b, Q, "fr")) == {frozenset(("R1", "SW1")), frozenset(("R1", "SW2")), frozenset(("SRV1", "SW2"))}


def test_what_the_message_denies_is_never_drawn():
    for bad in ("LINK SW1 - SW2 | SW1 et SW2 ne sont pas reliés entre eux", "LINK SW1 - SW2 | reliés entre eux", "LINK web - SW1 | serveur web est sur SW1", "LINK web - SW1 | sur SW1"):
        assert links(network.read(brain(GOOD + "\n" + bad), Q, "fr")) == links(network.read(brain(GOOD), Q, "fr")), bad
    q = "Sketch it: R1 to R2 then R2 to R3. There is no direct link between R1 and R3."
    d = "DEVICE R1 | router\nDEVICE R2 | router\nDEVICE R3 | router\nLINK R1 - R2\nLINK R2 - R3\nLINK R1 - R3 | direct link between R1 and R3"
    r = network.read(brain(d), q, "en")
    assert links(r) == {frozenset(("R1", "R2")), frozenset(("R2", "R3"))} and "No link between R1 and R3" in r.text and "did not draw" not in r.text


def test_the_type_is_the_word_of_the_message():
    q = "Dessine : un hyperviseur avec 3 machines virtuelles dedans, câblé une fois sur sw1. 2 bornes Wi-Fi sont sur sw1."
    d = """DEVICE hv | hypervisor | un hyperviseur
DEVICE v1 | computer | 3 machines virtuelles
DEVICE v2 | computer | 3 machines virtuelles
DEVICE v3 | computer | 3 machines virtuelles
DEVICE SW1 | switch | un hyperviseur câblé une fois sur sw1
DEVICE a1 | computer | 2 bornes Wi-Fi
DEVICE a2 | computer | 2 bornes Wi-Fi
LINK hv - SW1 | câblé une fois sur sw1
LINK v1 - hv | runs in it
LINK v2 - hv | runs in it
LINK v3 - hv | runs in it
LINK a1 - SW1 | 2 bornes Wi-Fi sont sur sw1
LINK a2 - SW1 | 2 bornes Wi-Fi sont sur sw1"""
    r = network.read(brain(d), q, "fr")
    assert sorted(n.type for n in r.topology.nodes.values()) == ["ap", "ap", "server", "switch", "vm", "vm", "vm"] and len(r.topology.links) == 6
    assert "machine virtuelle 1" in {n.label for n in r.topology.nodes.values()}


def test_costs():
    q = "Fais le schéma : R1 est relié à R2 avec un coût de 10, R2 est relié à R3 avec un coût de 5."
    d = "DEVICE R1 | router | R1\nDEVICE R2 | router | R2\nDEVICE R3 | router | R3\nLINK R1 - R2 | R1 est relié à R2 | 10\nCOST R2 - R3 | 5\nLINK R1 - R3 | relié à R3 | 7"
    top = network.build(network.parse(d, q), q)[0]
    assert top.link("R1", "R2").cost == 10 and top.link("R2", "R3").cost == 5 and top.link("R1", "R3").cost != 7


def test_a_reading_that_makes_no_network_is_dropped():
    for said in ("je ne sais pas", "DEVICE x | router | zzz\nDEVICE y | router | yyy\nLINK x - y | zzz", "LINK a - b | R1"):
        assert network.read(brain(said), Q, "fr") is None


def test_when_the_model_is_asked():
    exact = "R1-R2 coûte 10, R2-R3 coûte 5, R1-R3 coûte 20. Dessine et donne le chemin de R1 à R3."
    assert not network.wants(exact, exercise(exact, [], FR))
    assert network.wants(Q, exercise(Q, [], FR))
    told = "Le pare-feu Bastille va au switch de la DMZ et au switch interne, où sont branchés deux serveurs et un NAS."  # nothing asks for a drawing
    assert network.wants(told, exercise(told, [], FR))
    for q in ("Comment fonctionne OSPF ?", "192.168.1.0/26, combien d'hôtes ?", "Un routeur, un switch, un serveur et un PC reliés en 192.168.1.0/28 : combien d'hôtes utilisables ?"):
        assert not network.wants(q, exercise(q, [], FR))


def test_the_model_says_whether_the_message_tells_a_network(monkeypatch):
    zenith = family.get("zenith").id
    q = "Le pare-feu Bastille va au switch de la DMZ et au switch interne, où sont branchés deux serveurs, mais plus rien ne passe."
    b = brain("C", "Regarde d'abord la règle entre les deux switchs.")
    monkeypatch.setattr(writer, "_BRAINS", {"qwen3.5-9b": b})
    _, _, r = run_family.answer_question(None, FR, [], q, zenith, "medium")
    assert not any("topology" in s for s in r.segs) and "sort messages" in b.run.asked[0][0]["content"]
    assert network.told(brain("A"), q) and not network.told(brain("B"), q) and network.told(brain("B"), Q)  # "Dessine": asked in so many words


def test_the_whole_way_and_the_exact_reader_when_the_model_cannot_run(monkeypatch):
    zenith = family.get("zenith").id
    monkeypatch.setattr(writer, "_BRAINS", {"qwen3.5-9b": brain(GOOD)})
    _, _, r = run_family.answer_question(None, FR, [], Q, zenith, "medium")
    assert r.status == "calculated" and frozenset(("SW1", "SW2")) not in links(r.problem) and any("topology" in s for s in r.segs)
    shown = figures.figures(family.get("zenith"), r)  # the model read: the Details panel says so, with what it cost
    assert shown["read"] >= 1 and shown["model"]["title"] == "Qwen3.5-9B" and shown["tokens"] == 10 * shown["read"] and shown["tps"] == 20.0
    b = brain(EngineError(registry.get("qwen3.5-9b"), "died"))
    monkeypatch.setattr(writer, "_BRAINS", {"qwen3.5-9b": b})
    choice, _, r = run_family.answer_question(None, FR, [], Q, zenith, "medium")
    assert "read" not in figures.figures(family.get("zenith"), r)
    assert r.status == "calculated" and any("topology" in s for s in r.segs) and any("not available" in w for w in choice.why)


def test_a_question_on_the_drawn_network_goes_with_what_vint_computed_of_it():
    from vint.neural import route
    r = network.read(brain(GOOD), Q, "fr")
    h = [{"user": Q}, {"assistant": [{"text": r.text}, {"topology": r.topology.to_dict()}]}]
    t = route.drawn("Que penses-tu de la redondance de ce réseau ?", h, "fr")
    assert "R1–SW1" in t and "SRV1 (serveur web)" in t and "Équipements dont la panne coupe le réseau : R1, SW2." in t and "SW1–SW2" not in t
    assert route.drawn("C'est quoi le DHCP ?", h, "fr") == "" == route.drawn("Que penses-tu de ce réseau ?", [], "fr")
    assert "Devices whose failure splits the network" in route.drawn("Why does SW2 matter here?", h, "en")


def test_what_the_exact_reader_left_goes_to_the_model():
    from vint import reasoning
    from vint.tools import Tools
    say = lambda q: network.wants(q, reasoning.exercise(q, [], Tools("fr"), None))
    assert say("Les deux switchs SW1 et SW2 sont reliés, le routeur arrive sur SW1 et le NAS est branché sur SW2.")
    assert say("Please draw our two servers, Lime and Plum. The load balancer sends requests to both. Leave the network out of it.")
    assert not say("R1-R2 coûte 5, R2-R3 coûte 5, R1-R3 coûte 20. Quel est le chemin de R1 vers R3 ?")
    assert not say("Dessine un anneau de 4 routeurs")


def test_not_the_routers_denies_the_tunnel_only():
    kinds = {"Armor": "vpn", "Nacre": "vpn", "r1": "router", "SW1": "switch", "SW2": "switch"}
    noun = {"vpn": "concentrateurs?", "router": "routeurs?", "switch": "switchs?"}
    devices = {k: {"name": "" if k == "r1" else k, "noun": noun[t], "type": t} for k, t in kinds.items()}
    assert not network.denied("Le tunnel relie Armor à Nacre, pas les routeurs.", devices)
    assert network.denied("SW1 est relié au routeur, pas à SW2.", devices) == {frozenset(("SW1", "SW2"))}


def test_the_question_that_comes_with_a_description_is_computed():
    t = Topology()
    for i, typ, label in (("R1", "router", "routeur de Lyon"), ("SW1", "switch", "switch des quais"), ("SW2", "switch", "switch du bureau"), ("PC1", "computer", "PC 1"), ("NAS1", "nas", "NAS")):
        t.add_node(i, typ, label)
    for a, b in (("R1", "SW1"), ("R1", "SW2"), ("SW1", "PC1"), ("SW2", "NAS1")):
        t.add_link(a, b)
    assert network.by_id("Si le switch des quais tombe, le PC 1 joint-il le NAS ?", t) == "Si le SW1 tombe, le PC1 joint-il le NAS1 ?"
    r = network.asked(t, "Voici mon réseau. Que se passe-t-il si le routeur de Lyon tombe ?", "fr")
    assert "**R1**" in r.text and len(r.topology.links) == 4 and not t.node_down  # computed on a copy
    assert network.asked(t, "Tu peux me faire le schéma ?", "fr") is None and network.asked(t, "Le switch est au premier étage.", "fr") is None


def test_exceptions_and_wishes_are_read_as_such():
    devices = {k: {"name": k, "noun": "routeurs?", "type": "router"} for k in ("Aster", "Buis", "Cedre", "Dahlia")}
    assert network.denied("Toutes les paires de routeurs ont une liaison directe sauf Buis et Dahlia.", devices) == {frozenset(("Buis", "Dahlia"))}
    text = "Les trois PC sont reliés au switch, lui-même relié à la box. J'aimerais ajouter un pare-feu l'an prochain."
    assert "pare-feu" not in network.described_part(text) and "switch" in network.described_part(text)
    plan = "On envisage un réseau avec un routeur relié à deux switchs."
    assert network.described_part(plan) == plan  # nothing else is described: the plan is the network


def test_a_service_is_no_machine():
    text = "Le DNS et le DHCP tournent sur une seule machine, le serveur Mimosa. Il est branché au commutateur."
    d = network.parse("DEVICE Mimosa | server | serveur Mimosa\nDEVICE dns | dns | DNS\nDEVICE dhcp | dhcp | DHCP\nDEVICE s1 | switch | commutateur\n"
                      "LINK Mimosa - s1 | branché au commutateur\nLINK dns - Mimosa | DNS et le DHCP tournent sur une seule machine\nLINK dhcp - Mimosa | DNS et le DHCP tournent sur une seule machine", text)
    top, *_ = network.build(d, text)
    assert len(top.nodes) == 2 and len(top.links) == 1


def test_a_device_said_absent_is_not_drawn_and_a_quote_serves_its_own_link():
    text = "Draw the network: R1 is linked to R2. There is no firewall FW1."
    d = network.parse("LINK R1 - R2 | R1 is linked to R2\nLINK R1 - FW1 | R1 is linked to R2", text)
    top, _, refused, _ = network.build(d, text)
    assert set(top.nodes) == {"R1", "R2"} and len(top.links) == 1
    text = "R1 is linked to R2. FW1 is in the storage room."
    d = network.parse("DEVICE FW1 | firewall | FW1\nLINK R1 - R2 | R1 is linked to R2\nLINK R1 - FW1 | R1 is linked to R2", text)
    assert len(network.build(d, text)[0].links) == 1
    assert not network.absent({"name": "", "noun": "nas"}, "Le NAS n'est pas sur SW1, il est sur SW2")


def test_words_that_name_two_ends_of_a_third_device_still_count():
    text = "Start with the load balancer Gate. It sends requests to either of two servers, Lime and Plum."
    d = network.parse("DEVICE Gate | loadbalancer | load balancer Gate\nDEVICE Lime | server | two servers, Lime and Plum\nDEVICE Plum | server | two servers, Lime and Plum\n"
                      "LINK Gate - Lime | sends requests to either of two servers, Lime and Plum\nLINK Gate - Plum | sends requests to either of two servers, Lime and Plum", text)
    assert len(network.build(d, text)[0].links) == 2


def test_a_device_that_works_is_no_missing_link():
    devices = {k: {"name": k, "noun": "routeurs?", "type": "router"} for k in ("R1", "R3")}
    assert not network.denied("R1 et R3 ne sont pas en panne.", devices)
    for text in ("R1 et R3 ne sont pas reliés.", "R1 n'est pas sur R3", "No link between R1 and R3"):
        assert network.denied(text, devices), text


def test_what_was_read_right_is_not_undone_by_the_checks():
    text = "les 2 switchs SW1 et SW2 sont relies, le pc est sur SW1 et le nas aussi... ah non attends le nas est pas sur SW1 il est sur SW2"
    d = network.parse("DEVICE SW1 | switch | SW1\nDEVICE SW2 | switch | SW2\nDEVICE pc | computer | le pc\nDEVICE nas | nas | le nas\nLINK SW1 - SW2 | les 2 switchs SW1 et SW2 sont relies\n"
                      "LINK pc - SW1 | le pc est sur SW1\nLINK nas - SW2 | le nas est pas sur SW1 il est sur SW2", text)
    top, _, refused, _ = network.build(d, text)
    assert len(top.links) == 3 and not refused
    assert network.refuses("le nas est pas sur SW1", text)
    text = "One cable modem feeds the router, then the switch, then the two ticketing laptops. What I'd love next season is a second modem on the backup port."
    d = network.parse("DEVICE m | modem | one cable modem\nDEVICE r | router | the router\nDEVICE s | switch | the switch\nDEVICE a | computer | one of the two ticketing laptops\n"
                      "DEVICE b | computer | the other of the two ticketing laptops\nLINK m - r | One cable modem feeds the router\nLINK r - s | then the switch\n"
                      "LINK s - a | then the two ticketing laptops\nLINK s - b | then the two ticketing laptops", text)
    assert len(network.build(d, text)[0].nodes) == 5


def test_a_total_is_not_counted_twice():
    text = "Of the five render servers, four are cabled to the switch. The odd one out is Rook, cabled to the router."
    d = network.parse("DEVICE all | server | five render servers\nDEVICE a*4 | server | four are cabled to the switch\nDEVICE Rook | server | Rook\nDEVICE s | switch | the switch\nDEVICE r | router | the router\n"
                      "LINK a - s | four are cabled to the switch\nLINK Rook - r | Rook, cabled to the router", text)
    top = network.build(d, text)[0]
    assert sum(n.type == "server" for n in top.nodes.values()) == 5


def test_a_named_device_is_not_read_as_an_absent_one():
    q = "On dispose de trois routeurs nommés Aster, Buis et Cedre. Aster est relié à Buis et Buis est relié à Cedre."
    b = brain("DEVICE Aster | router\nDEVICE Buis | router\nDEVICE Cedre | router\nLINK Aster - Buis | Aster est relié à Buis\nLINK Buis - Cedre | Buis est relié à Cedre")
    assert links(network.read(b, q, "fr")) == {frozenset(("Aster", "Buis")), frozenset(("Buis", "Cedre"))}  # "nommés" is no "no"


def test_so_many_per_room():
    q = "Par étage, un switch avec deux postes et une borne wifi. Il y a deux étages. Chaque switch rejoint le routeur."
    said = ["DEVICE sw1 | switch | un switch", "DEVICE sw2 | switch | un switch", "DEVICE pc1 | computer | deux postes", "DEVICE pc2 | computer | deux postes", "DEVICE pc3 | computer | deux postes",
            "DEVICE ap1 | ap | une borne wifi", "DEVICE r | router | le routeur"]
    said += [f"LINK {a} - {b} | un switch avec deux postes et une borne wifi" for a, b in (("sw1", "pc1"), ("sw1", "pc2"), ("sw2", "pc3"), ("sw2", "pc4"), ("sw1", "ap1"), ("sw2", "ap1"))]
    said += [f"LINK {a} - r | Chaque switch rejoint le routeur" for a in ("sw1", "sw2")]
    t = network.read(brain("\n".join(said), "NONE"), q, "fr").topology
    kinds = [n.type for n in t.nodes.values()]
    assert (kinds.count("computer"), kinds.count("ap"), kinds.count("switch"), len(t.links)) == (4, 2, 2, 8)


def test_a_device_named_in_a_wish_and_used_after_it_stays():
    q = "Next year I want a second modem on the spare port of our router. Today the modem goes into the router, and the router feeds the switch."
    b = brain("DEVICE m | modem | the modem\nDEVICE r | router | our router\nDEVICE s | switch | the switch\nLINK m - r | the modem goes into the router\nLINK r - s | the router feeds the switch", "NONE")
    assert len(network.read(b, q, "en").topology.links) == 2 and not any("only wishes" in str(m) for m in b.run.asked)


def test_the_firewall_too():
    q = "Le portable est relié à la box, la box est reliée à Internet et le pare-feu aussi."
    b = brain("DEVICE pc | computer | Le portable\nDEVICE box | box | la box\nDEVICE internet | internet | Internet\nDEVICE fw | firewall | le pare-feu\n"
              "LINK pc - box | Le portable est relié à la box\nLINK box - internet | la box est reliée à Internet\nLINK box - fw | le pare-feu aussi", "NONE")
    network.read(b, q, "fr")
    assert "say the same thing as the words just before them" in str(b.run.asked[1])


def test_words_that_name_no_device_hold_through_their_sentence():
    q = "I followed the blue lead from my desktop to the phone. A yellow lead goes from the phone back to the switch. Could you sketch those cable runs?"
    b = brain("DEVICE d | computer | my desktop\nDEVICE p | phone | the phone\nDEVICE s | switch | the switch\nLINK d - p | blue lead\nLINK p - s | yellow lead", "REMOVE d - p\nREMOVE p - s")
    assert len(network.read(b, q, "en").topology.links) == 2 and len(b.run.asked) == 1  # right at once, nothing to ask again


def test_leaves_and_spines():
    q = "Draw a leaf-spine fabric with 2 spines and 2 leaves, every leaf connected to every spine."
    said = [f"DEVICE spine{i} | switch | 2 spines" for i in (1, 2)] + [f"DEVICE leaf{i} | switch | 2 leaves" for i in (1, 2)]
    said += [f"LINK spine{i} - leaf{j} | every leaf connected to every spine" for i in (1, 2) for j in (1, 2)]
    t = network.read(brain("\n".join(said), "NONE"), q, "en").topology
    assert (len(t.nodes), len(t.links)) == (4, 4)


def test_two_clients_one_of_them_named():
    q = "Le serveur Kiwi est sur le switch vCours, tout comme les deux VM clientes. Une des deux clientes, Essai, est aussi reliée au switch vTest."
    b = brain("DEVICE Kiwi | server | Le serveur Kiwi\nDEVICE Essai | vm | Une des deux clientes, Essai\nDEVICE vm2 | vm | les deux VM clientes\nDEVICE vCours | switch | switch vCours\nDEVICE vTest | switch | switch vTest\n"
              "LINK Kiwi - vCours | Le serveur Kiwi est sur le switch vCours\nLINK Essai - vCours | tout comme les deux VM clientes\nLINK vm2 - vCours | tout comme les deux VM clientes\nLINK Essai - vTest | est aussi reliée au switch vTest", "NONE")
    t = network.read(b, q, "fr").topology
    assert [n.type for n in t.nodes.values()].count("vm") == 2 and len(t.links) == 4


def test_the_pc_of_the_words_before_is_not_one_of_the_two():
    q = "B18 est relié à un PC et L41 à un switch qui dessert deux PC. B18 est relié à L41."
    b = brain("DEVICE B18 | router | B18\nDEVICE L41 | router | L41\nDEVICE pc1 | computer | B18 est relié à un PC\nDEVICE sw1 | switch | un switch qui dessert deux PC\nDEVICE pc2 | computer | L41 à un switch qui dessert deux PC\n"
              "LINK B18 - pc1 | B18 est relié à un PC\nLINK L41 - sw1 | L41 à un switch qui dessert deux PC\nLINK sw1 - pc1 | L41 à un switch qui dessert deux PC\nLINK sw1 - pc2 | L41 à un switch qui dessert deux PC\nLINK B18 - L41 | B18 est relié à L41", "NONE")
    t = network.read(b, q, "fr").topology
    assert [n.type for n in t.nodes.values()].count("computer") == 3 and len(t.links) == 5


def test_names_with_a_capital_inside():
    q = "J'ai deux commutateurs virtuels, vBleu et vVert. La VM Sonde est sur vBleu et sur vVert."
    b = brain("DEVICE vBleu | switch | vBleu\nDEVICE vVert | switch | vVert\nDEVICE Sonde | vm | La VM Sonde\nLINK Sonde - vBleu | La VM Sonde est sur vBleu\nLINK Sonde - vVert | sur vVert\nLINK vBleu - vVert | vBleu et vVert sont liés par Sonde", "NONE")
    assert links(network.read(b, q, "fr")) == {frozenset(("Sonde", "vBleu")), frozenset(("Sonde", "vVert"))}


def test_the_odd_one_out_is_one_of_the_five():
    q = "Of the five render servers, four are cabled to the switch East. The odd one out is Rook, cabled to the switch West."
    said = [f"DEVICE srv{i} | server | render server" for i in range(1, 6)] + ["DEVICE Rook | server | Rook", "DEVICE e | switch | the switch East", "DEVICE w | switch | the switch West"]
    said += [f"LINK srv{i} - e | cabled to the switch East" for i in range(1, 6)] + ["LINK Rook - w | cabled to the switch West"]
    t = network.read(brain("\n".join(said), "NONE"), q, "en").topology
    assert [n.type for n in t.nodes.values()].count("server") == 5 and len(t.links) == 5


def test_identical_rooms_are_asked_for():
    q = "Compter par salle un petit switch auquel sont branchés trois postes fixes. On a deux salles équipées à l'identique. Chaque petit switch est relié au routeur."
    b = brain("DEVICE s1 | switch | petit switch\nDEVICE s2 | switch | petit switch\nDEVICE p1 | computer | poste fixe\nDEVICE p2 | computer | poste fixe\nDEVICE p3 | computer | poste fixe\nDEVICE r | router | routeur\n"
              "LINK p1 - s1 | branchés trois postes fixes\nLINK p2 - s1 | branchés trois postes fixes\nLINK p3 - s1 | branchés trois postes fixes\nLINK s1 - r | Chaque petit switch est relié au routeur\nLINK s2 - r | Chaque petit switch est relié au routeur",
              "DEVICE p4 | computer | poste fixe\nDEVICE p5 | computer | poste fixe\nDEVICE p6 | computer | poste fixe\nLINK p4 - s2 | branchés trois postes fixes\nLINK p5 - s2 | branchés trois postes fixes\nLINK p6 - s2 | branchés trois postes fixes", "NONE")
    t = network.read(b, q, "fr").topology
    assert "fewer links than s1" in str(b.run.asked[1]) and [n.type for n in t.nodes.values()].count("computer") == 6


def test_a_firewall_known_by_its_maker():
    q = "Dessine : la fibre arrive sur un boîtier Fortinet, qui dessert un switch. Un serveur est sur ce switch."
    d = """DEVICE box | box | un boîtier Fortinet
DEVICE sw | switch | un switch
DEVICE srv | server | Un serveur
LINK box - sw | un boîtier Fortinet, qui dessert un switch
LINK srv - sw | Un serveur est sur ce switch"""
    r = network.read(brain(d), q, "fr")
    assert sorted(n.type for n in r.topology.nodes.values()) == ["firewall", "server", "switch"]


def test_a_switch_per_floor_does_not_double_what_serves_them():
    q = "Tout arrive sur un boîtier Fortinet au sous-sol, qui dessert un commutateur par étage. Au premier il y a deux postes, et au second le serveur de fichiers avec une imprimante. Tu peux me faire le plan ?"
    d = """DEVICE fw | firewall | un boîtier Fortinet au sous-sol
DEVICE sw1 | switch | un commutateur par étage
DEVICE sw2 | switch | un commutateur par étage
DEVICE pc1 | computer | deux postes
DEVICE pc2 | computer | deux postes
DEVICE srv | server | le serveur de fichiers
DEVICE imp | computer | une imprimante
LINK fw - sw1 | qui dessert un commutateur par étage
LINK fw - sw2 | qui dessert un commutateur par étage
LINK pc1 - sw1 | Au premier il y a deux postes
LINK pc2 - sw1 | Au premier il y a deux postes
LINK srv - sw2 | au second le serveur de fichiers
LINK imp - sw2 | avec une imprimante"""
    t = network.read(brain(d), q, "fr").topology
    assert len(t.nodes) == 7 and len(t.links) == 6 and [n.type for n in t.nodes.values()].count("firewall") == 1


def test_per_place_goes_with_what_hangs_from_the_switch():
    def per(q, noun):
        return network.per_place({"noun": noun}, {"noun": "switch"}, q)
    assert per("Compter par salle un petit switch auquel sont branchés trois postes et une borne wifi.", "borne")
    assert per("Par étage, un switch avec deux postes et une borne.", "borne") and per("One access point and one switch per floor.", "access point")
    assert per("Per floor, a switch with a single access point.", "access point") and not per("Per floor, a switch linked to a router.", "router")
    assert not per("Par étage, un switch relié à un routeur.", "routeur") and not per("Un routeur alimente un switch par étage.", "routeur")


def test_a_kin_device_is_not_said_to_be_left_out():
    """ "un serveur de fichiers NAS1": the nas on the drawing is that server, nothing was left out."""
    q = ("Dans notre agence, un pare-feu nommé FW1 protège un commutateur central appelé CORE1. Trois commutateurs d'accès, ACC1, ACC2 et ACC3, "
         "sont raccordés à CORE1, et un serveur de fichiers NAS1 est branché sur ACC3. Dessine le schéma.")
    for typ, left in (("nas", []), ("server", []), ("switch", ["serveur de fichiers"])):
        t = Topology()
        t.add_node("FW1", "firewall", "FW1")
        t.add_node("CORE1", "l3switch", "CORE1")
        for n in ("ACC1", "ACC2", "ACC3"):
            t.add_node(n, "switch", n)
        t.add_node("NAS1", typ, "NAS1")
        for a, b in (("FW1", "CORE1"), ("ACC1", "CORE1"), ("ACC2", "CORE1"), ("ACC3", "CORE1"), ("NAS1", "ACC3")):
            t.add_link(a, b)
        assert network.forgotten(t, {"links": [], "devices": {}}, q)[0] == left, typ


def test_a_question_without_a_question_mark_is_answered_on_the_network_read():
    """ "Dessine-le, puis dis-moi si un équipement est un point unique de défaillance." asks, with a full stop."""
    t = Topology()
    for n, typ in (("FW1", "router"), ("EDGE2", "router"), ("SWA", "switch"), ("SWB", "switch")):
        t.add_node(n, typ, n)
    for a, b in (("FW1", "EDGE2"), ("FW1", "SWA"), ("EDGE2", "SWB")):
        t.add_link(a, b)
    told = "Deux routeurs, FW1 et EDGE2, sont reliés entre eux, et chacun dessert son propre commutateur, SWA pour FW1 et SWB pour EDGE2."
    r = network.asked(t, told + " Dessine-le, puis dis-moi si un équipement est un point unique de défaillance.", "fr")
    assert r is not None and "**EDGE2**" in r.text and "**FW1**" in r.text and "SWA**" not in r.text.split("Liens")[0], r and r.text
    assert network.asked(t, told + " Dessine-le.", "fr") is None
