"""An address plan for a list of devices: the whole list counted, the growth added, the smallest subnet."""
from vint.solve import solve


def text(q, lang="fr"):
    r = solve(q, [], lang)
    return r.text if r else ""


def test_list_with_growth_answers_each_request_in_order():
    q = ("Inventaire :\n- 6 téléphones IP\n- 6 serveurs\n- 32 NAS\n- 7 imprimantes\n\n"
         "Il faut prévoir 50 % d'équipements en plus.\n\n"
         "Le nombre actuel d'équipements. Le nombre futur, arrondi à l'entier supérieur. Le préfixe CIDR du plus petit sous-réseau qui suffit. "
         "Le masque en notation décimale. Le nombre d'adresses utilisables. Le nombre d'adresses libres après la croissance.")
    lines = text(q).split("\n")
    assert "**51**" in lines[0] and "**77**" in lines[1] and "**/25**" in lines[2]
    assert "**255.255.255.128**" in lines[3] and "**126**" in lines[4] and "**49**" in lines[5]


def test_prose_inventory_without_growth():
    out = text("On a 40 postes, 5 imprimantes et 3 serveurs. Quel sous-réseau me faut-il ?")
    assert "**/26**" in out and "48" in out and "croissance" not in out


def test_one_count_with_growth_uses_the_growth():
    out = text("J'ai 50 postes et il faut prévoir 20 % de croissance. Quel préfixe et quel masque ?")
    assert "**/26**" in out and "60" in out and "255.255.255.192" in out


def test_english_numbered_requests():
    q = ("Inventory:\n- 12 laptops\n- 3 printers\n- 2 switches\n\nWe expect 30% more devices within a few years.\n\n"
         "1. The CIDR prefix of the smallest subnet that fits.\n2. The number of addresses left after the growth.")
    lines = text(q, "en").split("\n")
    assert "**/27**" in lines[0] and "**7**" in lines[1]  # 17 × 1.3 = 22.1 → 23; 30 − 23


def test_growth_asked_but_not_given_is_said_missing():
    out = text("Nous avons 20 caméras et 10 badgeuses. Le préfixe, et le nombre futur ?")
    assert "croissance" in out and "/" not in out.split("croissance")[0][-3:]


def test_places_and_sizes_are_no_devices():
    out = text("J'ai 3 étages et 40 postes. Quel masque ?")
    assert "/26" in out  # 40 hosts, the floors are not counted


def test_reserved_addresses_are_added():
    out = text("Inventaire :\n- 20 PC\n- 8 imprimantes\n\nRéserver 4 adresses pour les équipements réseau. Quel préfixe ?")
    assert "**/26**" in out and "32" in out  # 28 + 4 = 32: a /27 holds only 30
