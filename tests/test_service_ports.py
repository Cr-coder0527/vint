"""The ports a service card gives (dictionary_fixes.json in every card format), the IANA
registry for a service tcpcat's dictionary does not know, and a risk level no card gives."""
from vint import verify
from vint.tools import Tools


def test_dns_card_gives_udp_in_both_formats():
    for fmt in (1, 2):
        card = Tools("en", fmt=fmt).service("dns")
        assert "53/tcp" in card and "53/udp" in card


def test_snmp_card_gives_the_trap_port():
    assert "162/udp" in Tools("fr", fmt=1).service("snmp")


def test_only_port_fields_are_fixed_in_format_1():
    # http's "cleartext" correction changes what the card says: it waits for a model trained on format 2
    assert "cleartext" not in Tools("en", fmt=1).service("http")
    assert "cleartext" in Tools("en", fmt=2).service("http")


def test_a_service_outside_the_dictionary_gets_its_iana_ports():
    t = Tools("en", fmt=1)
    out = t.service("NTP server")
    assert out.startswith('"NTP server" is not in tcpcat\'s dictionary')
    assert "IANA registry ntp: 123/tcp, 123/udp" in out
    assert "IANA registry syslog: 514/udp" in t.service(" syslog server")
    assert "dhcp (bootps, bootpc): 67/tcp, 67/udp, 68/tcp, 68/udp" in t.service("le protocole DHCP")
    assert "registre IANA tftp : 69/tcp, 69/udp" in Tools("fr", fmt=1).service("tftp")


def test_no_iana_line_without_a_single_known_name():
    t = Tools("en", fmt=1)
    assert t.service("foo bar") == '"foo bar" is not in tcpcat\'s dictionary'
    assert t.service("nonexistentsvc") == '"nonexistentsvc" is not in tcpcat\'s dictionary'


def test_a_risk_level_no_card_gives_is_a_hard_problem():
    tools = Tools("fr", fmt=1)
    q = "Quel port utilise NTP ?"
    segs = [{"call": "service(\"ntp\")", "result": tools.service("ntp")},
            {"text": "NTP ne devrait jamais être joignable depuis Internet (risque élevé). Le port 123/udp : NTP."}]
    assert ("risk_unbacked", "eleve") in verify.check(q, segs, tools).hard


def test_a_risk_level_the_card_gives_is_still_checked_against_it():
    tools = Tools("fr", fmt=1)
    q = "Quel port utilise SNMP ?"
    card = tools.service("snmp")
    ok = [{"call": "service(\"snmp\")", "result": card}, {"text": "SNMP écoute sur 161/udp : risque élevé s'il est exposé."}]
    r = verify.check(q, ok, tools)
    assert not [x for x in r.hard if x[0].startswith("risk")]
    assert ("risk_ok", "") in r.verified


def test_a_risk_level_a_source_gives_is_backed():
    tools = Tools("en", fmt=1)
    segs = [{"text": "The risk is high when the service is left open."}]
    r = verify.check("Is it risky?", segs, tools, sources_text="Security guide: the risk is high for open resolvers.")
    assert not [x for x in r.hard if x[0] == "risk_unbacked"]
