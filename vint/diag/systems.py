"""The system a message is about, and the commands to check things on it.

detect() names the system only when the message says it ("sous Windows", "mon Mac", "routeur Cisco") or
shows its output (`ipconfig`, `ip route`, `show ip route`); otherwise it gives None, and the answer gives
the commands for each common system instead of choosing one. A system is never guessed.

command(system, what, **values) gives one command, or None when that system has none for it.
"""
import re

from vint.family import fold

SYSTEMS = ("windows", "linux", "macos", "cisco", "junos", "routeros")
NAMES = {"windows": "Windows", "linux": "Linux", "macos": "macOS", "cisco": "Cisco IOS", "junos": "Junos", "routeros": "RouterOS"}
DESKTOPS = ("windows", "linux", "macos")

SIGNS = {
    "windows": r"\bwindows\b|\bwin ?(?:7|8|10|11)\b|\bipconfig\b|configuration ip de windows|windows ip configuration|carte (?:ethernet|reseau sans fil)|"
               r"(?:ethernet|wireless lan) adapter|\broute print\b|\bpowershell\b|\bcmd\.exe\b|itineraires actifs|active routes:|reply from|reponse de \d|pinging \d|envoi d'une requete 'ping'",
    "linux": r"\blinux\b|\bubuntu\b|\bdebian\b|\bfedora\b|\bcentos\b|\bred ?hat\b|\brhel\b|\barch ?linux\b|\blinux mint\b|\braspbian\b|\braspberry pi\b|\bkali\b|"
             r"(?:^|\n|[$#`])\s*(?:sudo )?ip (?:-[46] )?(?:a|addr|address|r|route)(?: show)?\s*(?:$|\n|`)|\bdefault via\b|\bnmcli\b|\bnetplan\b|\bsystemd-networkd\b|\bdhclient\b|\bproto kernel\b|kernel ip routing table|connect: network is unreachable",
    "macos": r"\bmac ?os\b|\bos ?x\b|\bmacbook\b|\bimac\b|\bmac mini\b|\bmac studio\b|(?:sur|avec) (?:mon|un|le|ce) mac\b|\b(?:my|a|the) mac\b(?! address)|\bnetworksetup\b|routing tables\s+internet:|\ben\d: flags=|\blo0: flags=",
    "cisco": r"\bcisco\b|\bshow ip (?:route|interface|int)\b|gateway of last resort|\b(?:gigabit|fast)ethernet ?\d",
    "junos": r"\bjuniper\b|\bjunos\b",
    "routeros": r"\bmikrotik\b|\brouteros\b|/ip (?:address|route) print",
}


def detect(text):
    """The one system the message names or shows, else None."""
    f = fold(text)
    found = [s for s in SYSTEMS if re.search(SIGNS[s], f)]
    return found[0] if len(found) == 1 else None


COMMANDS = {
    "routes": {"windows": "route print", "linux": "ip route", "macos": "netstat -rn", "cisco": "show ip route", "junos": "show route", "routeros": "/ip route print"},
    "addresses": {"windows": "ipconfig /all", "linux": "ip addr", "macos": "ifconfig", "cisco": "show ip interface brief", "junos": "show interfaces terse", "routeros": "/ip address print"},
    "ping": {"windows": "ping {target}", "linux": "ping -c 4 {target}", "macos": "ping -c 4 {target}", "cisco": "ping {target}", "junos": "ping {target} count 4", "routeros": "/ping {target} count=4"},
    "dns": {"windows": "nslookup example.com {server}", "linux": "nslookup example.com {server}", "macos": "nslookup example.com {server}"},  # no server: the system's own
    "dhcp": {"windows": "ipconfig /release puis ipconfig /renew", "linux": "sudo dhclient -v <interface>", "macos": "sudo ipconfig set <interface> DHCP"},
    "neighbours": {"windows": "arp -a", "linux": "ip neigh", "macos": "arp -a", "cisco": "show ip arp", "junos": "show arp", "routeros": "/ip arp print"},
    "route_get": {"windows": "Find-NetRoute -RemoteIPAddress {target}", "linux": "ip route get {target}", "macos": "route -n get {target}", "cisco": "show ip route {target}",
                  "junos": "show route {target}", "routeros": "/ip route check {target}"},  # the route really used
    "default_add": {"windows": "route add 0.0.0.0 mask 0.0.0.0 {gw}", "linux": "sudo ip route add default via {gw}", "macos": "sudo route add default {gw}", "cisco": "ip route 0.0.0.0 0.0.0.0 {gw}"},
    "default_del": {"windows": "route delete 0.0.0.0 mask 0.0.0.0 {gw}", "linux": "sudo ip route del default via {gw}", "macos": "sudo route delete default {gw}", "cisco": "no ip route 0.0.0.0 0.0.0.0 {gw}"},
    "trace": {"windows": "tracert -d {target}", "linux": "traceroute -n {target}", "macos": "traceroute -n {target}", "cisco": "traceroute {target}"},
    "metric": {"windows": "Set-NetIPInterface -InterfaceAlias <interface> -InterfaceMetric <valeur>", "linux": "nmcli connection modify <connexion> ipv4.route-metric <valeur>",
               "macos": "networksetup -ordernetworkservices <service préféré> <autre service>"},
}
EN = {"ipconfig /release puis ipconfig /renew": "ipconfig /release then ipconfig /renew", "Set-NetIPInterface -InterfaceAlias <interface> -InterfaceMetric <valeur>": "Set-NetIPInterface -InterfaceAlias <interface> -InterfaceMetric <value>",
      "nmcli connection modify <connexion> ipv4.route-metric <valeur>": "nmcli connection modify <connection> ipv4.route-metric <value>",
      "networksetup -ordernetworkservices <service préféré> <autre service>": "networksetup -ordernetworkservices <preferred service> <other service>"}


# Commands of a fix that cut or change the network while they run: the answer warns before them (the checks Vint
# proposes are all read-only: routes, addresses, ping, DNS, neighbours, trace).
DISRUPTIVE = re.compile(r"ipconfig /release|ipconfig /renew|dhclient(?: -r)?\b|ipconfig set \S+ dhcp|route (?:add|delete)\b|ip route (?:add|del|replace|flush)\b|"
                        r"\bno ip route\b|ip route 0\.0\.0\.0|set-netipinterface|nmcli connection (?:modify|down|up)|networksetup -ordernetworkservices|"
                        r"systemctl (?:restart|stop)|service \S+ restart|ifdown|ifup|netsh interface \S+ set", re.I)


def disruptive(text, fr=True):
    """The warning a fix needs when it runs a command that cuts or changes the network, else None."""
    if not DISRUPTIVE.search(text or ""):
        return None
    return ("**Attention** : cette commande change la configuration réseau et peut couper la connexion quelques secondes. Lance-la sur la machine elle-même, "
            "pas depuis une session à distance (SSH, bureau à distance) qui passe par ce réseau, et note les réglages actuels avant."
            if fr else
            "**Careful**: this command changes the network settings and can cut the connection for a few seconds. Run it on the machine itself, "
            "not from a remote session (SSH, remote desktop) that goes through this network, and note the current settings first.")


def command(system, what, fr=True, **values):
    c = COMMANDS[what].get(system)
    if c is None:
        return None
    c = c if fr else EN.get(c, c)
    return c.format(**{k: ("" if v is None else v) for k, v in values.items()}).strip()


def per_system(system, what, fr=True, **values):
    """The command for the system named, or for each common one: "`route print` (Windows), `ip route` (Linux)…"."""
    if system is None and what in ("ping", "dns"):
        return f"`{generic(what, **{k: ('' if v is None else v) for k, v in values.items()})}`"  # the same on every usual system
    if system:
        c = command(system, what, fr, **values)
        return f"`{c}`".replace(" puis ", "` puis `").replace(" then ", "` then `") if c else None
    return ", ".join(f"`{command(s, what, fr, **values)}` ({NAMES[s]})".replace(" puis ", "` puis `").replace(" then ", "` then `") for s in DESKTOPS)


def generic(what, **values):
    """A form that works as it is on Windows, Linux and macOS, for a block of checks when the system is unknown."""
    return {"ping": "ping {target}", "dns": "nslookup example.com {server}"}[what].format(**values).strip()


def block(system, what, **values):
    """One line of a block of checks: the system's own form, or the form common to the usual systems."""
    if system is None:
        return generic(what, **values)
    return command(system, what, **values)
