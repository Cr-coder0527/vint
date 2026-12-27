"""The settings diagnosis (vint/diag): how sure each cause is, several faults at once, the system's commands.

A fact computed on the bits is always true; whether it is the cause depends on the cases where the setting
still works. These tests check that rule, not any one wording: no weights, no network, no real probe.
"""
import pytest

from vint.solve import solve


def diag(question):
    r = solve(question)
    assert r is not None and r.reader == "configuration", (r and r.text)
    return r


def origin(r, words):
    return next(s.origin for s in r.statements if words in s.text)


# ------------------------------------------------------------------ certainty: a fact is not yet a cause
def test_a_gateway_outside_the_network_is_probable_until_the_routes_are_known():
    r = diag("IP 10.4.7.20/24, passerelle 10.4.8.1. Pas d'Internet, pourquoi ?")
    assert r.data["levels"] == {"gateway_outside": "probable"}
    assert origin(r, "Démontré par le calcul") == "CALCULATED"
    assert origin(r, "Pourquoi seulement probable") == "ASSUMPTION" and origin(r, "Pour trancher") == "UNKNOWN"


@pytest.mark.parametrize("shown", [
    "\n$ ip route\n10.4.7.0/24 dev eth0 proto kernel scope link src 10.4.7.20\n",
    "\n$ ping -c 2 10.4.8.1\nping: connect: Network is unreachable\n",
    " Il n'y a aucune route vers la passerelle.",
])
def test_the_gateway_is_certain_once_no_route_reaches_it(shown):
    r = diag("IP 10.4.7.20/24, passerelle 10.4.8.1. Pas d'Internet, pourquoi ?" + shown)
    assert r.data["levels"] == {"gateway_outside": "certain"} and "Pourquoi seulement probable" not in r.text


@pytest.mark.parametrize("shown", [
    "\n$ ip route\ndefault via 10.4.8.1 dev eth0 onlink\n10.4.7.0/24 dev eth0 proto kernel scope link src 10.4.7.20\n",
    " La passerelle répond au ping.",
    "\nIPv4 Route Table\nActive Routes:\n          0.0.0.0          0.0.0.0         10.4.8.1      10.4.7.20     25\n         10.4.8.1  255.255.255.255         On-link       10.4.7.20     25\n",
])
def test_a_gateway_reached_by_a_route_is_not_the_cause(shown):
    r = diag("IP 10.4.7.20/24, passerelle 10.4.8.1. Pas d'Internet, pourquoi ?" + shown)
    assert r.data["levels"] == {"gateway_outside": "excluded"} and r.data["cause"] is None
    assert r.value == "consistent" and "Écarté" in r.text and r.data["hypotheses"]


def test_an_automatic_address_is_certain_only_when_the_internet_is_wanted():
    assert diag("Mon PC a l'adresse 169.254.12.7 et je n'ai pas Internet, pourquoi ?").data["levels"] == {"host_special": "certain"}
    r = diag("IP 169.254.12.7, masque 255.255.0.0, passerelle 169.254.0.1. Est-ce correct ?")
    assert r.data["levels"]["host_special"] == "probable" and "DHCP" in r.text


def test_a_shared_address_is_a_probable_conflict_only_when_sharing_is_named():
    assert diag("PC1 : 192.168.30.20/24, PC2 : 192.168.30.20/24. Ils se déconnectent sans arrêt, pourquoi ?").data["levels"] == {"conflict": "certain"}
    r = diag("Serveur1 : 10.0.0.10/24, serveur2 : 10.0.0.10/24, avec keepalived. Il y a des coupures, pourquoi ?")
    assert r.data["levels"] == {"conflict": "probable"} and "VRRP" in r.text


def test_a_wrong_dns_with_a_good_second_one_is_only_possible():
    r = diag("IP 10.0.0.8/24, passerelle 10.0.0.1, DNS 0.0.0.0 et 10.0.0.9. Pas d'Internet, pourquoi ?")
    assert r.data["levels"] == {"dns_invalid": "possible"}
    assert set(r.data["hypotheses"]) >= {"gateway_down", "upstream"}  # the other causes stay open


# ------------------------------------------------------------------ several faults: primary, secondary, consequences
def test_an_automatic_address_makes_the_gateway_a_consequence():
    r = diag("IP 169.254.3.4, masque 255.255.0.0, passerelle 192.168.1.1. Pas d'Internet.")
    assert r.data["cause"] == "host_special" and "Conséquence — La passerelle 192.168.1.1" in r.text


def test_two_independent_faults_are_both_said_upstream_first():
    r = diag("IP 10.0.0.5/24, passerelle 10.0.0.5, DNS 10.0.0.255. Rien ne marche.")
    assert r.data["cause"] == "gateway_is_host" and r.value == "gateway_is_host"
    assert "Cause très probable — La passerelle 10.0.0.5" in r.text and "Autre cause très probable — Le serveur DNS 10.0.0.255" in r.text


def test_a_dns_server_beyond_a_wrong_gateway_is_a_consequence():
    r = diag("IP 192.168.1.50/24, passerelle 192.168.2.1, DNS 8.8.8.8, 1.1.1.1. Pas d'Internet, pourquoi ?")
    assert r.text.count("**Conséquence**") == 1 and "8.8.8.8 et 1.1.1.1" in r.text


def test_a_gateway_outside_only_with_one_of_two_masks_depends_on_the_mask():
    r = diag("IP 10.0.1.5/24 avec le masque 255.255.0.0, passerelle 10.0.0.1. Pas d'Internet, pourquoi ?")
    assert r.data["cause"] == "mask_mismatch" and "Conséquence — La passerelle 10.0.0.1" in r.text and "/16" in r.text


# ------------------------------------------------------------------ the tests the user ran: never asked again
def test_a_test_already_run_is_not_asked_again():
    r = diag("Windows 11, IP 192.168.1.20/24, passerelle 192.168.1.1. Je n'arrive pas à pinguer la passerelle, pas d'Internet. Que faire ?")
    assert r.data["hypotheses"]["gateway_down"] == "probable"
    assert "ping 192.168.1.1" not in r.text and "arp -a" in r.text


def test_a_public_address_that_answers_rules_out_the_router():
    r = diag("IP 192.168.1.20/24, passerelle 192.168.1.1, DNS 192.168.1.1. ping 1.1.1.1 répond.\n"
             "nslookup example.com 192.168.1.1\n;; connection timed out; no servers could be reached\nPourquoi les sites ne s'affichent pas ?")
    h = r.data["hypotheses"]
    assert h["dns_server"] == "certain" and h["gateway_down"] == h["upstream"] == "excluded"
    assert "nslookup example.com 192.168.1.1`" not in r.text  # run already: its result is said instead


def test_the_router_answers_but_not_the_internet():
    r = diag("IP 192.168.1.20/24, passerelle 192.168.1.1. Le ping de la passerelle répond, mais ping 8.8.8.8 ne répond pas. Pas d'Internet, pourquoi ?")
    assert r.data["hypotheses"]["upstream"] == "probable" and r.data["hypotheses"]["gateway_down"] == "excluded"


def test_a_pasted_ping_output_is_not_read_as_the_settings():
    r = diag("IP 10.0.0.5/24, passerelle 10.0.0.1\nPinging 10.0.0.1 with 32 bytes of data:\nReply from 10.0.0.5: Destination host unreachable.\n"
             "Reply from 10.0.0.5: Destination host unreachable.\nPing statistics for 10.0.0.1:\nno internet, why?")
    # the machine itself says the gateway is unreachable: no ARP reply, not a filtered ping
    assert r.value == "consistent" and r.data["hypotheses"]["gateway_down"] == "certain" and r.data["system"] == "windows"


# ------------------------------------------------------------------ systems: said or shown, never guessed
def test_no_system_is_guessed_from_the_words_ip_address():
    r = diag("PC config:\n- IP address: 10.4.7.20\n- Subnet mask: 255.255.255.0\n- Default gateway: 10.4.8.1\nI can reach my LAN but not the Internet. What is wrong?")
    assert r.data["system"] is None
    assert "`route print` (Windows), `ip route` (Linux), `netstat -rn` (macOS)" in r.text


@pytest.mark.parametrize("said,shown,not_shown", [
    ("Sous Windows, ", "`route print`", "`ip route`"),
    ("Sur mon Mac, ", "`netstat -rn`", "`route print`"),
    ("Sous Ubuntu, ", "`ip route`", "`route print`"),
])
def test_the_commands_are_those_of_the_system_said(said, shown, not_shown):
    r = diag(said + "IP 10.4.7.20/24, passerelle 10.4.8.1. Pas d'Internet, pourquoi ?")
    assert shown in r.text and not_shown not in r.text


def test_a_linux_check_stops_after_four_pings():
    r = diag("Sous Debian : IP 192.168.20.50/24, passerelle 192.168.20.1, DNS 1.1.1.1. Pas d'Internet, pourquoi ?")
    assert "`ping -c 4 192.168.20.1`" in r.text


def test_a_router_s_interface_is_its_own_address():
    r = diag("Routeur Cisco : interface 10.0.0.2/30, passerelle 10.0.1.1. Ça ne marche pas, pourquoi ?")
    assert r.data["system"] == "cisco" and r.value == "gateway_outside" and "`show ip route`" in r.text


# ------------------------------------------------------------------ the six situations to tell apart (2026-12-24)
def test_a_gateway_that_answers_but_forwards_nothing():
    r = diag("IP 10.9.1.30/24, passerelle 10.9.1.1. Pas d'Internet.\n$ ping -c 2 10.9.1.1\n64 bytes from 10.9.1.1: icmp_seq=1 ttl=64 time=1.0 ms\n"
             "$ ping -c 2 1.1.1.1\n2 packets transmitted, 0 received, 100% packet loss\nPourquoi ?")
    h = r.data["hypotheses"]
    assert h["upstream"] == "probable" and h["gateway_down"] == "excluded" and "NAT" in r.text
    assert "1.1.1.1 :" not in r.text and "`ping -c 4 10.9.1.1`" not in r.text  # the tests already run are not asked again


def test_a_gateway_that_ignores_ping_while_the_internet_works_is_no_fault():
    r = diag("IP 10.9.1.30/24, passerelle 10.9.1.1. La passerelle ne répond pas au ping, mais Internet marche. Est-ce normal ?")
    assert r.data["hypotheses"] == {"gateway_down": "excluded"} and "Rien ici n'indique de panne" in r.text
    assert "**Solution**" not in r.text


def test_no_arp_reply_from_the_next_hop_is_certain_and_says_why():
    r = diag("IP 10.9.1.30/24, passerelle 10.9.1.1. No internet.\n$ ping -c 2 10.9.1.1\nFrom 10.9.1.30 icmp_seq=1 Destination Host Unreachable\nWhy?")
    assert r.data["hypotheses"]["gateway_down"] == "certain" and "ARP" in r.text
    assert "upstream" not in r.data["hypotheses"]  # nothing beyond the gateway can be tested yet


def test_a_router_far_away_saying_unreachable_is_not_an_arp_failure():
    r = diag("IP 10.9.1.30/24, passerelle 10.9.1.1. No internet.\n$ ping -c 2 10.9.1.1\nFrom 10.9.1.250 icmp_seq=1 Destination Host Unreachable\nWhy?")
    assert r.data["hypotheses"]["gateway_down"] == "probable"


@pytest.mark.parametrize("table,level", [
    ("", "probable"),
    ("$ ip route\n10.9.1.0/24 dev eth0 proto kernel scope link src 10.9.1.30\n", "certain"),
])
def test_network_unreachable_for_another_destination_needs_the_table_for_certainty(table, level):
    r = diag("Sous Debian : IP 10.9.1.30/24, passerelle 10.9.1.1. Pas d'Internet.\n"
             f"$ ping -c 2 9.9.9.9\nping: connect: Network is unreachable\n{table}Pourquoi ?")
    assert r.data["hypotheses"]["no_default_route"] == level and "upstream" not in r.data["hypotheses"]
    assert "`sudo ip route add default via 10.9.1.1`" in r.text


def test_network_unreachable_rules_out_the_route_that_would_save_an_outside_gateway():
    r = diag("IP 10.9.1.30/24, passerelle 10.9.2.1. Pas d'Internet.\n$ ping -c 2 9.9.9.9\nping: connect: Network is unreachable\nPourquoi ?")
    assert r.data["levels"] == {"gateway_outside": "certain"} and "Exception écartée" in r.text


@pytest.mark.parametrize("order,level", [("10.9.1.53, 9.9.9.9", "probable"), ("9.9.9.9, 10.9.1.53", "certain")])
def test_two_dns_servers_and_one_is_down(order, level):
    r = diag(f"IP 10.9.1.30/24, passerelle 10.9.1.1, DNS {order}. Les pages sont lentes.\n$ nslookup example.com 9.9.9.9\n;; connection timed out; no servers could be reached\n"
             "$ nslookup example.com 10.9.1.53\nServer:\t10.9.1.53\nAddress:\t10.9.1.53#53\n\nName:\texample.com\nAddress: 192.0.2.10\nPourquoi ?")
    assert r.data["hypotheses"]["dns_one_down"] == level and "retirer 9.9.9.9" in r.text
    assert r.data["read"]["host"] == "10.9.1.30"  # the answer's address is not the machine's


def test_competing_default_routes_the_lowest_metric_wins():
    r = diag("Linux, Ethernet sur un réseau de labo et Wi-Fi de la maison, plus d'Internet depuis le câble.\n$ ip route\n"
             "default via 10.50.0.1 dev eth0 proto static metric 100\ndefault via 192.168.7.1 dev wlan0 proto dhcp metric 600\nPourquoi ?")
    assert r.data["cause"] == "competing_routes" and r.data["levels"]["competing_routes"] == "probable"
    assert "part par 10.50.0.1 (eth0)" in r.text and "`ip route get 1.1.1.1`" in r.text and "métrique" in r.text


def test_two_interfaces_each_with_a_gateway_and_no_table_ask_which_route_wins():
    r = diag("Mon PC est en Ethernet (10.50.0.20/24, passerelle 10.50.0.1) et en Wi-Fi (192.168.7.20/24, passerelle 192.168.7.1). Pas d'Internet, pourquoi ?")
    assert r.data["cause"] == "competing_routes" and "Pour trancher" in r.text


def test_a_conflict_is_not_the_gateway_said_again_in_a_ping_output():
    r = diag("Windows 11 : IP 10.9.1.30/24, passerelle 10.9.1.1, DNS 10.9.1.1. Pas d'Internet.\nEnvoi d'une requête 'Ping'  10.9.1.1 avec 32 octets de données :\n"
             "Réponse de 10.9.1.1 : octets=32 temps=2 ms TTL=64\nRéponse de 10.9.1.1 : octets=32 temps=2 ms TTL=64\nPourquoi ?")
    assert r.data.get("conflict") is None and r.data["hypotheses"]["gateway_down"] == "excluded"


def test_a_multicast_gateway_is_unusable_before_being_outside():
    r = diag("IP 10.9.1.30/24, passerelle 224.0.0.9. Pas d'Internet, pourquoi ?")
    assert r.data["cause"] == "gateway_special" and r.data["levels"] == {"gateway_special": "certain"}


def test_the_primary_cause_is_the_one_upstream_whatever_its_level():
    r = diag("IP 10.9.1.30/24, passerelle 10.9.2.1, DNS 0.0.0.0. Pas d'Internet, pourquoi ?")
    assert r.data["cause"] == "gateway_outside" and r.data["roles"] == {"gateway_outside": "primary", "dns_invalid": "secondary"}
    assert r.data["levels"] == {"gateway_outside": "probable", "dns_invalid": "certain"} and "Autre erreur confirmée par le calcul" not in r.text
