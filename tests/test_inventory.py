"""A network told as lists (vint/solve/inventory.py): drawn as listed, IPv4 checked per segment."""
from vint.solve import solve
from vint.topology import Topology


def run(q, lang="fr"):
    r = solve(q, [], lang)
    assert r is not None and r.reader == "network" and r.topology is not None
    return r, {(x.source, x.target): x for x in r.topology.links}


def test_gateway_outside_the_network_is_the_red_link():
    r, links = run("""Génère un synoptique avec Vint Atlas.

Équipements :
- PC1 : 192.168.10.130/26
- Routeur R1 : 192.168.10.65
- Internet

Connexions :
- PC1 vers R1
- R1 vers Internet

Trafic :
- Départ : PC1
- Destination : Internet

Analyse la configuration IPv4.""")
    assert set(r.topology.nodes) == {"PC1", "R1", "Internet"}  # no device made of a heading
    assert links[("PC1", "R1")].status == "down" and links[("PC1", "R1")].issue
    assert links[("R1", "Internet")].status == "up"
    assert r.topology.nodes["PC1"].props["ip"] == "192.168.10.130/26"
    assert "192.168.10.65 ET 255.255.255.192 = 192.168.10.64" in r.text
    assert "PC1 ne joint pas Internet" in r.text and "entre 192.168.10.66 et 192.168.10.126" in r.text
    assert (r.simulation["best"] or {}).get("cost") is None
    again = Topology.load(r.topology.to_dict())  # the page sends it back as it is
    assert again.link("PC1", "R1").issue == links[("PC1", "R1")].issue


def test_a_switch_is_crossed_and_only_the_wrong_machine_is_red():
    r, links = run("""Équipements :
- PC1 : 192.168.1.10/24
- PC2 : 192.168.2.11/24
- Switch SW1
- Routeur R1 : 192.168.1.1/24, 203.0.113.2/30
- Internet
Connexions :
- PC1 vers SW1
- PC2 vers SW1
- SW1 vers R1
- R1 vers Internet
Trafic :
- Départ : PC1
- Destination : Internet""")
    assert links[("PC2", "SW1")].status == "down" and links[("PC1", "SW1")].status == "up"
    assert "PC1 → SW1 → R1 → Internet" in r.text


def test_routers_declared_gateway_conflict_and_broadcast():
    r, links = run("""Equipment:
- Router R1: 10.0.0.1/30
- Router R2: 10.0.0.6/30
- Server SRV1: 10.0.1.10/24 gateway 10.0.1.1
Links:
- R1 -> R2
- R2 -> SRV1""", "en")
    assert links[("R1", "R2")].status == "down" and links[("R2", "SRV1")].status == "down"
    assert "is the address of no router" in r.text
    r, links = run("""Équipements :
- PC1 : 10.1.1.20/24
- PC2 : 10.1.1.20/24
- Routeur R1 : 10.1.1.254/24
Connexions :
- PC1 vers R1
- PC2 vers R1""")
    assert "conflit d'adresses" in r.text and links[("PC2", "R1")].status == "down"


def test_free_text_networks_still_go_to_the_other_reader():
    r = solve("Internet est relié à une box, la box à un pare-feu, le pare-feu à un switch.", [], "fr")
    assert r is None or "Analyse IPv4" not in r.text
