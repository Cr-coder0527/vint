"""Builds vint/data/dictionary_more.json: the services tcpcat's dictionary does not have yet, in the same shape, each
with the page that documents its ports. Program data, read by the tools; no model learns from it.

    python training/build_services_more.py            writes the file
    python training/build_services_more.py --check    also opens each source and looks for the port on its page

A card says what a service is, who should reach it and why. Its French is impersonal ("à garder sur le réseau local"):
it is read by "tu" and by "vous"."""
import json
import os
import re
import sys

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vint", "data", "dictionary_more.json")
NOAUTH = ("It has no login of its own: whoever reaches it can use it.", "Il n'a pas d'authentification propre : quiconque l'atteint peut s'en servir.")
LAN = ("Keep it on the local network or behind a VPN.", "À garder sur le réseau local ou derrière un VPN.")
PEERS = ("Allow only the machines that need it at the firewall.", "N'autoriser au pare-feu que les machines qui en ont besoin.")
PLAY = ("Meant to be reached by the players.", "Fait pour être joint par les joueurs.")

# id, names (EN, FR), category, exposure, risk, tcp, udp, aliases, in clear text, HTTP, what, why, hint, source
S = [
    # ---------------------------------------------------------------- the network's own services
    ("ldap", ("LDAP", "LDAP"), "administration", "private", "high", [389], [389], ["openldap", "slapd", "cldap"], True, False,
     ("Directory of accounts, groups and machines (OpenLDAP, Active Directory).", "Annuaire des comptes, des groupes et des machines (OpenLDAP, Active Directory)."),
     ("Without TLS a simple login sends its password in clear text, and an open directory gives away accounts and groups; over UDP it also serves amplification attacks.",
      "Sans TLS, une connexion simple envoie son mot de passe en clair, et un annuaire ouvert révèle comptes et groupes ; en UDP, il sert aussi à des attaques par amplification."),
     ("Require StartTLS or LDAPS (636), and allow only the machines that need it.", "Exiger StartTLS ou LDAPS (636), et n'autoriser que les machines qui en ont besoin."), "https://www.rfc-editor.org/rfc/rfc4511"),
    ("ldaps", ("LDAP over TLS", "LDAP sur TLS"), "administration", "private", "medium", [636], None, None, False, False,
     ("Directory (LDAP) inside TLS.", "Annuaire (LDAP) dans TLS."),
     ("The traffic is encrypted, but whoever reaches it can still try passwords and read what the directory leaves open.", "Les échanges sont chiffrés, mais quiconque l'atteint peut encore essayer des mots de passe et lire ce que l'annuaire laisse ouvert."), PEERS,
     "https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/service-overview-and-network-port-requirements"),
    ("global-catalog", ("Active Directory global catalog", "Catalogue global Active Directory"), "windows", "private", "high", [3268, 3269], None, None, False, False,
     ("Search in all the domains of an Active Directory forest (3268, or 3269 inside TLS).", "Recherche dans tous les domaines d'une forêt Active Directory (3268, ou 3269 dans TLS)."),
     ("It describes the accounts and machines of the whole company.", "Il décrit les comptes et les machines de toute l'entreprise."), PEERS,
     "https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/service-overview-and-network-port-requirements"),
    ("kerberos", ("Kerberos", "Kerberos"), "administration", "private", "high", [88], [88], ["kdc", "krb5"], False, False,
     ("Proves who a user or a machine is, with tickets; the login of Active Directory.", "Prouve l'identité d'un utilisateur ou d'une machine avec des tickets ; l'authentification d'Active Directory."),
     ("Exposed, it lets anyone test account names and passwords against the domain.", "Exposé, il permet à n'importe qui de tester des noms de comptes et des mots de passe du domaine."), PEERS, "https://www.rfc-editor.org/rfc/rfc4120"),
    ("ntp", ("NTP", "NTP"), "administration", "restricted", "medium", None, [123], ["ntpd", "chrony", "chronyd"], False, False,
     ("Sets the clocks of the machines.", "Met les horloges des machines à l'heure."),
     ("An old or badly set server answers with far more than it is asked and serves amplification attacks.", "Un serveur ancien ou mal réglé répond bien plus qu'on ne lui demande et sert à des attaques par amplification."),
     ("A machine that only sets its own clock needs no open port. A server: up to date, and queries of its state refused from outside.", "Une machine qui met seulement sa propre horloge à l'heure n'a besoin d'aucun port ouvert. Un serveur : à jour, et les requêtes d'état refusées de l'extérieur."),
     "https://www.rfc-editor.org/rfc/rfc5905"),
    ("dhcp", ("DHCP", "DHCP"), "administration", "private", "medium", None, [67, 68], ["dhcpd", "isc-dhcp-server", "kea"], False, False,
     ("Gives machines their address, gateway and name servers (server on 67, client on 68).", "Donne aux machines leur adresse, leur passerelle et leurs serveurs de noms (serveur sur 67, client sur 68)."),
     ("The first request is broadcast on the local network, and in practice nothing proves who answers: a second server can hand out a false gateway.", "La première demande est diffusée sur le réseau local, et en pratique rien ne prouve qui répond : un second serveur peut distribuer une fausse passerelle."),
     ("Never open it on the internet side; on the switches, DHCP snooping blocks false servers, once the real server's port has been declared as trusted.", "Ne jamais l'ouvrir côté Internet ; sur les commutateurs, le DHCP snooping bloque les faux serveurs, une fois le port du vrai serveur déclaré de confiance."), "https://www.rfc-editor.org/rfc/rfc2131"),
    ("dhcpv6", ("DHCPv6", "DHCPv6"), "administration", "private", "medium", None, [546, 547], None, False, False,
     ("Gives machines IPv6 settings (server on 547, client on 546).", "Donne aux machines leurs réglages IPv6 (serveur sur 547, client sur 546)."),
     ("Like DHCP, a false server on the local network can mislead the machines.", "Comme pour DHCP, un faux serveur sur le réseau local peut tromper les machines."), LAN, "https://www.rfc-editor.org/rfc/rfc8415"),
    ("tftp", ("TFTP", "TFTP"), "file-transfer", "private", "high", None, [69], ["tftpd"], True, False,
     ("Very simple file transfer, used to start machines over the network and to update equipment.", "Transfert de fichiers très simple, utilisé pour démarrer des machines par le réseau et mettre à jour des équipements."),
     ("It has no login and no encryption: whoever reaches it can read the files it offers.", "Il n'a ni authentification ni chiffrement : quiconque l'atteint peut lire les fichiers proposés."), LAN, "https://www.rfc-editor.org/rfc/rfc1350"),
    ("syslog", ("Syslog", "Syslog"), "monitoring", "private", "medium", None, [514], ["rsyslog", "syslog-ng"], True, False,
     ("Receives the logs of other machines; many servers also listen on 514/tcp.", "Reçoit les journaux d'autres machines ; beaucoup de serveurs écoutent aussi sur 514/tcp."),
     ("Over UDP the logs travel in clear text and anyone can send false ones.", "En UDP, les journaux circulent en clair et n'importe qui peut en envoyer de faux."),
     ("Use syslog over TLS (6514) between sites, and allow only the machines that log.", "Entre sites, passer par syslog sur TLS (6514), et n'autoriser que les machines qui journalisent."), "https://www.rfc-editor.org/rfc/rfc5426"),
    ("syslog-tls", ("Syslog over TLS", "Syslog sur TLS"), "monitoring", "restricted", "low", [6514], None, None, False, False,
     ("Receives logs inside TLS.", "Reçoit des journaux dans TLS."), ("", ""), PEERS, "https://www.rfc-editor.org/rfc/rfc5425"),
    ("bgp", ("BGP", "BGP"), "administration", "restricted", "high", [179], None, ["bgpd"], False, False,
     ("Routers exchange the routes between networks through it.", "Les routeurs s'y échangent les routes entre réseaux."),
     ("A session opened by the wrong peer, or cut from outside, changes or removes routes.", "Une session ouverte par le mauvais voisin, ou coupée de l'extérieur, change ou retire des routes."),
     ("Allow only the addresses of the configured peers, and protect the sessions (TCP-AO or MD5, GTSM).", "N'autoriser que les adresses des voisins configurés, et protéger les sessions (TCP-AO ou MD5, GTSM)."), "https://www.rfc-editor.org/rfc/rfc4271"),
    ("dns-over-tls", ("DNS over TLS / QUIC", "DNS sur TLS / QUIC"), "dns", "public", "info", [853], [853], None, False, False,
     ("Encrypted DNS: over TLS (853/tcp) or QUIC (853/udp).", "DNS chiffré : sur TLS (853/tcp) ou QUIC (853/udp)."),
     ("Normal on a resolver meant for everyone.", "Normal sur un résolveur ouvert à tous."), ("A resolver for the house or the company should answer its own networks only.", "Un résolveur pour la maison ou l'entreprise ne devrait répondre qu'à ses propres réseaux."),
     "https://www.rfc-editor.org/rfc/rfc7858"),
    ("mdns", ("mDNS (Bonjour, Avahi)", "mDNS (Bonjour, Avahi)"), "dns", "private", "medium", None, [5353], ["bonjour-service", "avahi", "avahi-daemon"], True, False,
     ("Machines of one local network find each other by name (.local).", "Les machines d'un même réseau local se trouvent par leur nom (.local)."),
     ("Seen from the internet, it describes the machine and serves amplification attacks.", "Vu d'Internet, il décrit la machine et sert à des attaques par amplification."), ("Block 5353/udp on the internet side.", "Bloquer 5353/udp côté Internet."), "https://www.rfc-editor.org/rfc/rfc6762"),
    ("ssdp", ("SSDP / UPnP", "SSDP / UPnP"), "iot", "private", "high", None, [1900], ["upnp", "miniupnpd"], True, False,
     ("Announces UPnP devices on the local network: boxes, televisions, printers.", "Annonce les appareils UPnP du réseau local : box, téléviseurs, imprimantes."),
     ("Open to the internet, it serves amplification attacks and gives away the device.", "Ouvert sur Internet, il sert à des attaques par amplification et révèle l'appareil."), ("Block 1900/udp on the internet side.", "Bloquer 1900/udp côté Internet."),
     "https://openconnectivity.org/upnp-specs/UPnP-arch-DeviceArchitecture-v2.0-20200417.pdf"),
    ("radius", ("RADIUS", "RADIUS"), "administration", "private", "high", None, [1812, 1813], ["freeradius"], False, False,
     ("Checks the logins of Wi-Fi, VPN and equipment (1812), and records their sessions (1813).", "Vérifie les connexions au Wi-Fi, au VPN et aux équipements (1812), et enregistre leurs sessions (1813)."),
     ("On these ports it is only protected by a shared secret and MD5; over TLS or DTLS (2083) it is encrypted.", "Sur ces ports, il n'est protégé que par un secret partagé et MD5 ; sur TLS ou DTLS (2083), il est chiffré."), PEERS, "https://www.rfc-editor.org/rfc/rfc2865"),
    ("tacacs", ("TACACS+", "TACACS+"), "administration", "private", "high", [49], None, ["tacacs+", "tac_plus"], False, False,
     ("Checks who may administer routers and switches, command by command.", "Vérifie qui peut administrer routeurs et commutateurs, commande par commande."),
     ("Its obfuscation is not encryption: the RFC asks for a protected network.", "Son brouillage n'est pas un chiffrement : la RFC demande un réseau protégé."), PEERS, "https://www.rfc-editor.org/rfc/rfc8907"),
    ("rlogin", ("rexec, rlogin, rsh", "rexec, rlogin, rsh"), "remote-access", "private", "critical", [512, 513, 514], None, ["rsh", "rexec", "rlogind"], True, False,
     ("Remote shells from before SSH.", "Accès distants d'avant SSH."),
     ("They send everything in clear text, and rlogin and rsh can trust the mere address of the caller.", "Ils envoient tout en clair, et rlogin et rsh peuvent se fier à la seule adresse de l'appelant."), ("Remove them and use SSH.", "Les retirer et utiliser SSH."), "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.txt"),
    # ---------------------------------------------------------------- VPN and tunnels
    ("ipsec", ("IPsec (IKE)", "IPsec (IKE)"), "vpn", "public", "info", None, [500, 4500], ["ike", "ikev2", "strongswan", "libreswan"], False, False,
     ("Opens the IPsec tunnels of a VPN gateway (4500 behind NAT).", "Ouvre les tunnels IPsec d'une passerelle VPN (4500 derrière un NAT)."),
     ("A VPN gateway has to be reachable.", "Une passerelle VPN doit être joignable."), ("IKEv2, certificates or long keys, and updates.", "IKEv2, certificats ou clés longues, et mises à jour."), "https://www.rfc-editor.org/rfc/rfc7296"),
    ("l2tp", ("L2TP", "L2TP"), "vpn", "restricted", "medium", None, [1701], ["xl2tpd"], True, False,
     ("Tunnel used by older VPNs.", "Tunnel utilisé par d'anciens VPN."),
     ("It encrypts nothing by itself: it is meant to travel inside IPsec.", "Il ne chiffre rien par lui-même : il est fait pour passer dans IPsec."), ("Accept 1701/udp only inside IPsec.", "N'accepter 1701/udp que dans IPsec."), "https://www.rfc-editor.org/rfc/rfc2661"),
    ("pptp", ("PPTP", "PPTP"), "vpn", "private", "high", [1723], None, ["pptpd"], True, False,
     ("Old VPN protocol.", "Ancien protocole de VPN."), ("Its login and its encryption have been broken for years.", "Son authentification et son chiffrement sont cassés depuis des années."),
     ("Replace it with WireGuard, OpenVPN or IPsec.", "Le remplacer par WireGuard, OpenVPN ou IPsec."), "https://www.rfc-editor.org/rfc/rfc2637"),
    ("tailscale", ("Tailscale", "Tailscale"), "vpn", "public", "info", None, [41641], ["tailscaled"], False, False,
     ("Private network between machines, built on WireGuard.", "Réseau privé entre machines, bâti sur WireGuard."),
     ("It works without any open port; opening this one only helps direct connections.", "Il fonctionne sans aucun port ouvert ; ouvrir celui-ci aide seulement les connexions directes."), ("", ""), "https://tailscale.com/kb/1082/firewall-ports"),
    ("zerotier", ("ZeroTier", "ZeroTier"), "vpn", "public", "info", None, [9993], ["zerotier-one"], False, False,
     ("Private network between machines.", "Réseau privé entre machines."), ("It normally works without opening a port in the router.", "Il fonctionne normalement sans ouvrir de port dans le routeur."), ("", ""), "https://docs.zerotier.com/corporate-firewalls/"),
    ("vxlan", ("VXLAN", "VXLAN"), "administration", "private", "high", None, [4789], None, True, False,
     ("Carries a local network (layer 2) inside UDP between sites or container hosts.", "Transporte un réseau local (couche 2) dans UDP entre sites ou hôtes de conteneurs."),
     ("It has neither login nor encryption: whoever reaches it can inject traffic into the inner network.", "Il n'a ni authentification ni chiffrement : quiconque l'atteint peut injecter du trafic dans le réseau transporté."),
     ("Allow only the tunnel's ends, or carry it inside IPsec or WireGuard.", "N'autoriser que les extrémités du tunnel, ou le faire passer dans IPsec ou WireGuard."), "https://www.rfc-editor.org/rfc/rfc7348"),
    ("stun-turn", ("STUN / TURN", "STUN / TURN"), "voice", "public", "info", [3478, 5349], [3478, 5349], ["stun", "turn-server", "coturn"], False, False,
     ("Helps calls and video conferences to cross NAT (5349 inside TLS or DTLS).", "Aide les appels et visioconférences à traverser le NAT (5349 dans TLS ou DTLS)."),
     ("A TURN server relays traffic for others: without accounts it becomes an open relay.", "Un serveur TURN relaie du trafic pour d'autres : sans comptes, il devient un relais ouvert."), ("Require credentials, and refuse relaying to private addresses.", "Exiger des identifiants, et refuser le relais vers des adresses privées."), "https://www.rfc-editor.org/rfc/rfc8656"),
    # ---------------------------------------------------------------- virtualisation, administration, hosting
    ("proxmox", ("Proxmox VE", "Proxmox VE"), "administration", "private", "critical", [8006], None, ["proxmox-ve", "pve", "pveproxy"], False, True,
     ("Web administration of a Proxmox VE hypervisor (HTTPS).", "Administration web d'un hyperviseur Proxmox VE (HTTPS)."),
     ("It controls every virtual machine and container of the host.", "Elle contrôle toutes les machines virtuelles et tous les conteneurs de l'hôte."), ("Keep it behind a VPN or a few allowed addresses, with two-factor login.", "À garder derrière un VPN ou quelques adresses autorisées, avec double authentification."), "https://pve.proxmox.com/wiki/Firewall"),
    ("proxmox-backup", ("Proxmox Backup Server", "Proxmox Backup Server"), "administration", "private", "high", [8007], None, None, False, True,
     ("Web administration and backup traffic of Proxmox Backup Server (HTTPS).", "Administration web et trafic de sauvegarde de Proxmox Backup Server (HTTPS)."),
     ("It holds the backups of the machines.", "Il contient les sauvegardes des machines."), LAN, "https://pbs.proxmox.com/docs/installation.html"),
    ("cockpit", ("Cockpit web console", "Console web Cockpit"), "administration", "private", "high", [9090], None, ["cockpit-ws"], False, True,
     ("Administers a Linux server from the browser, with the system's accounts.", "Administre un serveur Linux depuis le navigateur, avec les comptes du système."),
     ("A guessed password gives the session of a system account.", "Un mot de passe deviné donne la session d'un compte du système."), LAN, "https://cockpit-project.org/running.html"),
    ("cpanel", ("cPanel and WHM", "cPanel et WHM"), "administration", "restricted", "high", [2082, 2083, 2086, 2087, 2095, 2096], None, ["whm", "cpanel/whm"], False, True,
     ("Web hosting panels: cPanel (2083), WHM (2087) and webmail (2096); 2082, 2086 and 2095 are without TLS.", "Panneaux d'hébergement web : cPanel (2083), WHM (2087) et webmail (2096) ; 2082, 2086 et 2095 sont sans TLS."),
     ("WHM administers the whole server.", "WHM administre tout le serveur."), ("Close the ports without TLS, and keep WHM to a few addresses, with two-factor login.", "Fermer les ports sans TLS, et réserver WHM à quelques adresses, avec double authentification."),
     "https://docs.cpanel.net/knowledge-base/general-systems-administration/how-to-configure-your-firewall-for-cpanel-services/"),
    ("directadmin", ("DirectAdmin", "DirectAdmin"), "administration", "restricted", "high", [2222], None, None, False, True,
     ("Web hosting panel.", "Panneau d'hébergement web."), ("It administers the sites, the mail and the databases of the server.", "Il administre les sites, la messagerie et les bases de données du serveur."), PEERS, "https://docs.directadmin.com/getting-started/installation/"),
    ("nginx-proxy-manager", ("Nginx Proxy Manager", "Nginx Proxy Manager"), "administration", "private", "high", [81], None, ["npm-proxy"], False, True,
     ("Administration page of Nginx Proxy Manager (the sites themselves use 80 and 443).", "Page d'administration de Nginx Proxy Manager (les sites, eux, utilisent 80 et 443)."),
     ("It decides where the traffic of every site goes, and holds their certificates.", "Elle décide où va le trafic de chaque site et détient leurs certificats."), LAN, "https://nginxproxymanager.com/guide/"),
    ("winbox", ("MikroTik WinBox and API", "MikroTik WinBox et API"), "administration", "private", "critical", [8291, 8728, 8729], [20561], ["mikrotik", "routeros"], False, False,
     ("Administers a MikroTik router: WinBox (8291, or 20561/udp by MAC address), API (8728, or 8729 inside TLS).", "Administre un routeur MikroTik : WinBox (8291, ou 20561/udp par adresse MAC), API (8728, ou 8729 dans TLS)."),
     ("Robots look for it, and old versions of RouterOS let anyone read the accounts (CVE-2018-14847).", "Des robots le cherchent, et d'anciennes versions de RouterOS laissaient lire les comptes (CVE-2018-14847)."),
     ("Allow it from the local network only, turn off the API if nothing uses it, and update RouterOS.", "Ne l'autoriser que depuis le réseau local, couper l'API si rien ne l'utilise, et mettre RouterOS à jour."), "https://manual.mikrotik.com/docs/management-tools/winbox"),
    ("synology-dsm", ("Synology DSM", "Synology DSM"), "administration", "private", "high", [5000, 5001], None, ["synology"], False, True,
     ("Web interface of a Synology NAS: 5000 in clear text, 5001 with HTTPS.", "Interface web d'un NAS Synology : 5000 en clair, 5001 en HTTPS."),
     ("It gives access to the files and to the administration of the NAS, a target of ransomware.", "Elle donne accès aux fichiers et à l'administration du NAS, cible de rançongiciels."), ("Reach it through a VPN, with two-factor login; never 5000 from outside.", "Y accéder par un VPN, avec double authentification ; jamais 5000 depuis l'extérieur."),
     "https://kb.synology.com/en-global/DSM/tutorial/What_network_ports_are_used_by_Synology_services"),
    ("rustdesk", ("RustDesk server", "Serveur RustDesk"), "remote-access", "public", "info", [21115, 21116, 21117, 21118, 21119], [21116], None, False, False,
     ("Self-hosted server that puts RustDesk remote desktops in touch and relays them.", "Serveur auto-hébergé qui met en relation les bureaux à distance RustDesk et les relaie."),
     ("The machines have to reach it.", "Les machines doivent pouvoir le joindre."), ("Require the server's key on the relay (hbbr -k _) as well as in the clients: it does not relay for everyone then.", "Exiger la clé du serveur sur le relais (hbbr -k _) et pas seulement dans les clients : il ne relaie alors pas pour tout le monde."), "https://rustdesk.com/docs/en/self-host/"),
    # ---------------------------------------------------------------- storage, containers
    ("iscsi", ("iSCSI", "iSCSI"), "file-transfer", "private", "high", [3260], None, ["iscsi-target"], True, False,
     ("Gives a server disks over the network.", "Fournit des disques à un serveur par le réseau."),
     ("Whoever opens the session gets the disks given to it, raw, and the traffic is not encrypted by default.", "Quiconque ouvre la session obtient les disques qui lui sont attribués, bruts, et les échanges ne sont pas chiffrés par défaut."), ("Keep it on a storage network of its own, and name the initiators allowed on each disk.", "À garder sur un réseau de stockage séparé, en nommant les clients autorisés pour chaque disque."), "https://www.rfc-editor.org/rfc/rfc7143"),
    ("ceph", ("Ceph monitors", "Moniteurs Ceph"), "file-transfer", "private", "high", [3300, 6789], None, ["ceph-mon"], False, False,
     ("Coordinates a Ceph storage cluster.", "Coordonne une grappe de stockage Ceph."), ("They hold the map and the keys of the storage.", "Ils détiennent la carte et les clés du stockage."), ("Allow only the machines that use the storage: they talk to the monitors directly.", "N'autoriser que les machines qui utilisent le stockage : elles parlent directement aux moniteurs."), "https://docs.ceph.com/en/latest/rados/configuration/network-config-ref/"),
    ("docker-swarm", ("Docker Swarm", "Docker Swarm"), "orchestration", "private", "critical", [2377, 7946], [7946], None, False, False,
     ("Management of a Docker Swarm (2377) and exchanges between its nodes (7946, and 4789/udp for the containers' networks).", "Gestion d'un Docker Swarm (2377) et échanges entre ses nœuds (7946, et 4789/udp pour les réseaux des conteneurs)."),
     ("The management port commands the whole cluster.", "Le port de gestion commande toute la grappe."), ("Allow only the nodes of the cluster.", "N'autoriser que les nœuds de la grappe."), "https://docs.docker.com/engine/swarm/swarm-tutorial/"),
    ("docker-registry", ("Docker registry", "Registre Docker"), "orchestration", "private", "high", [5000], None, ["registry:2", "distribution-registry"], False, True,
     ("Stores container images.", "Stocke des images de conteneurs."), ("Without a login set up, anyone who reaches it can read the images and replace them.", "Sans authentification configurée, quiconque l'atteint peut lire les images et les remplacer."),
     ("Put TLS and a login in front of it.", "Mettre TLS et une authentification devant."), "https://distribution.github.io/distribution/about/deploying/"),
    # ---------------------------------------------------------------- databases and Java
    ("solr", ("Apache Solr", "Apache Solr"), "database", "private", "critical", [8983], None, ["apache-solr"], False, True,
     ("Search engine with a web administration.", "Moteur de recherche avec une administration web."), ("No login by default, and flaws of old versions let anyone run code on the server.", "Aucune authentification par défaut, et des failles d'anciennes versions permettaient d'exécuter du code sur le serveur."), PEERS, "https://solr.apache.org/guide/solr/latest/deployment-guide/installing-solr.html"),
    ("pgbouncer", ("PgBouncer", "PgBouncer"), "database", "private", "high", [6432], None, None, False, False,
     ("Shares connections to PostgreSQL.", "Partage les connexions à PostgreSQL."), ("It stands in front of the databases: a weak password opens them.", "Il est placé devant les bases : un mot de passe faible les ouvre."), PEERS, "https://www.pgbouncer.org/config.html"),
    ("redis-sentinel", ("Redis Sentinel", "Redis Sentinel"), "database", "private", "high", [26379], None, ["sentinel-redis"], True, False,
     ("Watches Redis servers and chooses the new main one after a failure.", "Surveille des serveurs Redis et choisit le nouveau principal après une panne."), ("Without a password, whoever reaches it can move the application to another server.", "Sans mot de passe, quiconque l'atteint peut faire basculer l'application vers un autre serveur."), PEERS, "https://redis.io/docs/latest/operate/oss_and_stack/management/sentinel/"),
    ("ajp", ("Tomcat AJP connector", "Connecteur AJP de Tomcat"), "web", "private", "critical", [8009], None, ["ajp13"], True, False,
     ("Links a web server to Apache Tomcat.", "Relie un serveur web à Apache Tomcat."), ("Without a secret it trusts whoever talks to it; on old versions, left open, it let anyone read the application's files (CVE-2020-1938, Ghostcat).", "Sans secret, il fait confiance à qui lui parle ; sur d'anciennes versions, laissé ouvert, il laissait lire les fichiers de l'application (CVE-2020-1938, Ghostcat)."),
     ("Turn it off when unused; else set a secret, and let only the web server in front of it through (127.0.0.1 when it is the same machine).", "Le couper s'il ne sert pas ; sinon, régler un secret et ne laisser passer que le serveur web placé devant (127.0.0.1 si c'est la même machine)."), "https://tomcat.apache.org/connectors-doc/reference/workers.html"),
    ("java-rmi", ("Java RMI registry", "Registre Java RMI"), "administration", "private", "critical", [1099], None, ["rmiregistry"], True, False,
     ("Lets Java programs call each other over the network, JMX administration included.", "Permet à des programmes Java de s'appeler par le réseau, administration JMX comprise."), ("A JMX administration left without a login lets anyone run code.", "Une administration JMX laissée sans authentification permet d'exécuter du code."), PEERS, "https://docs.oracle.com/en/java/javase/17/docs/specs/man/rmiregistry.html"),
    # ---------------------------------------------------------------- monitoring
    ("zabbix-agent", ("Zabbix agent", "Agent Zabbix"), "monitoring", "private", "medium", [10050], None, ["zabbix_agentd"], True, False,
     ("Answers the questions of a Zabbix server about the machine.", "Répond aux questions d'un serveur Zabbix sur la machine."), ("It describes the machine, and runs commands if that was allowed.", "Il décrit la machine, et exécute des commandes si on l'a permis."), ("Allow only the Zabbix server, or the proxy that questions it.", "N'autoriser que le serveur Zabbix, ou le proxy qui l'interroge."), "https://www.zabbix.com/documentation/current/en/manual/installation/requirements"),
    ("zabbix-server", ("Zabbix server", "Serveur Zabbix"), "monitoring", "restricted", "medium", [10051], None, ["zabbix_server", "zabbix"], True, False,
     ("Receives the measures of the agents and proxies.", "Reçoit les mesures des agents et des proxys."), ("", ""), ("Allow only the agents, the proxies and the machines that send to it, and turn on encryption (PSK or certificates).", "N'autoriser que les agents, les proxys et les machines qui lui envoient des mesures, et activer le chiffrement (PSK ou certificats)."), "https://www.zabbix.com/documentation/current/en/manual/installation/requirements"),
    ("wazuh", ("Wazuh server", "Serveur Wazuh"), "monitoring", "restricted", "high", [1514, 1515, 1517, 55000], None, ["wazuh-manager"], False, False,
     ("Security monitoring: agents (1517 since version 5; 1514, and 1515 to enrol, for 4.x agents) and the API (55000).", "Supervision de sécurité : agents (1517 depuis la version 5 ; 1514, et 1515 pour l'inscription, pour les agents 4.x) et l'API (55000)."), ("The API commands the monitoring of every machine.", "L'API commande la surveillance de toutes les machines."), ("Allow the agents' ports from the agents only, 1516 between the nodes of a cluster, and keep 55000 private.", "N'autoriser les ports des agents que depuis les agents, 1516 entre les nœuds d'une grappe, et garder 55000 privé."),
     "https://documentation.wazuh.com/current/getting-started/architecture.html"),
    ("checkmk-agent", ("Checkmk agent", "Agent Checkmk"), "monitoring", "private", "medium", [6556], None, ["check_mk", "check-mk-agent"], False, False,
     ("Gives a Checkmk server the state of the machine.", "Donne à un serveur Checkmk l'état de la machine."), ("It describes the programs, disks and services of the machine.", "Il décrit les programmes, les disques et les services de la machine."), ("Allow only the Checkmk server.", "N'autoriser que le serveur Checkmk."), "https://docs.checkmk.com/latest/en/ports.html"),
    ("nrpe", ("Nagios NRPE", "Nagios NRPE"), "monitoring", "private", "high", [5666], None, ["nagios-nrpe"], False, False,
     ("Runs a Nagios server's checks on the machine.", "Exécute sur la machine les contrôles d'un serveur Nagios."), ("It runs commands: its list of allowed addresses is its main protection.", "Il exécute des commandes : sa liste d'adresses autorisées est sa principale protection."), ("Allow only the Nagios server (allowed_hosts and firewall).", "N'autoriser que le serveur Nagios (allowed_hosts et pare-feu)."), "https://github.com/NagiosEnterprises/nrpe"),
    ("netdata", ("Netdata", "Netdata"), "monitoring", "private", "medium", [19999], None, None, False, True,
     ("Real-time measures of a machine in the browser.", "Mesures en temps réel d'une machine dans le navigateur."), ("The local dashboard describes the machine to whoever reaches it.", "Le tableau de bord local décrit la machine à quiconque l'atteint."), LAN, "https://learn.netdata.cloud/docs/netdata-agent/configuration/securing-agents/web-server-reference"),
    ("loki", ("Grafana Loki", "Grafana Loki"), "monitoring", "private", "high", [3100], None, ["grafana-loki"], False, True,
     ("Stores the logs that Grafana shows.", "Stocke les journaux que Grafana affiche."), NOAUTH, ("Put an authenticating proxy in front of it.", "Mettre un proxy avec authentification devant."), "https://grafana.com/docs/loki/latest/operations/authentication/"),
    ("jaeger", ("Jaeger", "Jaeger"), "monitoring", "private", "medium", [16686], None, None, False, True,
     ("Shows the path of requests through applications (it receives them on 4317 and 4318).", "Montre le parcours des requêtes dans les applications (il les reçoit sur 4317 et 4318)."), ("Traces often hold internal addresses and data of the users.", "Les traces contiennent souvent des adresses internes et des données d'utilisateurs."), LAN, "https://www.jaegertracing.io/docs/latest/getting-started/"),
    ("otlp", ("OpenTelemetry (OTLP)", "OpenTelemetry (OTLP)"), "monitoring", "private", "medium", [4317, 4318], None, ["opentelemetry", "otel-collector"], False, False,
     ("Receives measures, logs and traces of applications: gRPC (4317) or HTTP (4318).", "Reçoit mesures, journaux et traces d'applications : gRPC (4317) ou HTTP (4318)."), ("Open, it lets anyone fill the monitoring with false data.", "Ouvert, il laisse n'importe qui remplir la supervision de fausses données."), PEERS, "https://opentelemetry.io/docs/specs/otlp/"),
    ("splunk", ("Splunk", "Splunk"), "monitoring", "private", "high", [8089, 9997], None, ["splunkd"], False, False,
     ("Collects and searches logs: web pages (8000), administration (8089) and reception from forwarders (9997).", "Collecte et recherche des journaux : pages web (8000), administration (8089) et réception des transmetteurs (9997)."), ("8089 administers the server that holds everyone's logs.", "8089 administre le serveur qui détient les journaux de tous."), PEERS, "https://splunk.github.io/docker-splunk/ADVANCED.html"),
    # ---------------------------------------------------------------- at home
    ("home-assistant", ("Home Assistant", "Home Assistant"), "iot", "restricted", "high", [8123], None, ["homeassistant", "hass", "hassio"], False, True,
     ("Home automation: lights, heating, locks, cameras.", "Domotique : lumières, chauffage, serrures, caméras."), ("It commands the house, and speaks plain HTTP unless TLS is set up.", "Il commande la maison, et parle en HTTP simple tant que TLS n'est pas configuré."),
     ("Reach it through a VPN, or an HTTPS proxy with two-factor login.", "Y accéder par un VPN, ou par un proxy HTTPS avec double authentification."), "https://www.home-assistant.io/integrations/http/"),
    ("jellyfin", ("Jellyfin", "Jellyfin"), "web", "restricted", "medium", [8096, 8920], [7359], ["jellyfin-server"], False, True,
     ("Media server: 8096 in HTTP, 8920 in HTTPS; 7359/udp finds it on the local network.", "Serveur multimédia : 8096 en HTTP, 8920 en HTTPS ; 7359/udp le trouve sur le réseau local."), ("On 8096 the passwords travel in clear text.", "Sur 8096, les mots de passe circulent en clair."),
     ("From outside, go through an HTTPS proxy or a VPN, and keep it up to date.", "De l'extérieur, passer par un proxy HTTPS ou un VPN, et le garder à jour."), "https://jellyfin.org/docs/general/post-install/networking/"),
    ("node-red", ("Node-RED", "Node-RED"), "iot", "private", "critical", [1880], None, ["nodered"], False, True,
     ("Builds automations by linking blocks in the browser.", "Construit des automatismes en reliant des blocs dans le navigateur."), ("The editor has no login by default, and its flows run code on the machine.", "L'éditeur n'a pas d'authentification par défaut, et ses flux exécutent du code sur la machine."),
     ("Set adminAuth in settings.js, and keep it off the internet.", "Régler adminAuth dans settings.js, et ne pas l'exposer sur Internet."), "https://nodered.org/docs/user-guide/runtime/securing-node-red"),
    ("coap", ("CoAP", "CoAP"), "iot", "private", "high", None, [5683, 5684], None, True, False,
     ("Protocol of small connected devices (5684 inside DTLS).", "Protocole de petits objets connectés (5684 dans DTLS)."), ("Without DTLS or OSCORE it has neither login nor encryption, and serves amplification attacks.", "Sans DTLS ni OSCORE, il n'a ni authentification ni chiffrement, et sert à des attaques par amplification."), LAN, "https://www.rfc-editor.org/rfc/rfc7252"),
    ("frigate", ("Frigate", "Frigate"), "iot", "private", "high", [8971], None, None, False, True,
     ("Records and analyses surveillance cameras; 8971 is the port with a login.", "Enregistre et analyse des caméras de surveillance ; 8971 est le port avec authentification."), ("Its port 5000 has no login and is for the inside only; 8554 and 8555 carry the video.", "Son port 5000 est sans authentification et réservé à l'interne ; 8554 et 8555 transportent la vidéo."), LAN, "https://docs.frigate.video/configuration/authentication/"),
    ("immich", ("Immich", "Immich"), "web", "restricted", "medium", [2283], None, ["immich-server"], False, True,
     ("Self-hosted photo library.", "Photothèque auto-hébergée."), ("It holds personal photos, and speaks plain HTTP.", "Il contient des photos personnelles, et parle en HTTP simple."), ("From outside, an HTTPS proxy or a VPN.", "De l'extérieur, un proxy HTTPS ou un VPN."), "https://docs.immich.app/administration/reverse-proxy/"),
    ("transmission-rpc", ("Transmission (BitTorrent client)", "Transmission (client BitTorrent)"), "file-transfer", "private", "high", [9091], None, ["transmission-daemon", "transmission-web"], False, True,
     ("Remote control of the Transmission download client.", "Commande à distance du client de téléchargement Transmission."), ("Whoever controls it chooses what is downloaded, and where it is written.", "Quiconque le commande choisit ce qui est téléchargé, et où c'est écrit."), LAN, "https://github.com/transmission/transmission/blob/main/docs/Editing-Configuration-Files.md"),
    ("deluge", ("Deluge", "Deluge"), "file-transfer", "private", "high", [8112, 58846], None, ["deluged", "deluge-web"], False, True,
     ("Download client: web interface (8112) and daemon (58846).", "Client de téléchargement : interface web (8112) et démon (58846)."), ("The web interface comes with a well-known default password.", "L'interface web est livrée avec un mot de passe par défaut connu."), LAN, "https://docs.linuxserver.io/images/docker-deluge/"),
    ("radarr", ("Radarr", "Radarr"), "web", "private", "high", [7878], None, None, False, True, ("Manages a film library.", "Gère une bibliothèque de films."), ("It holds the keys of the download clients.", "Il détient les clés des clients de téléchargement."), LAN, "https://docs.linuxserver.io/images/docker-radarr/"),
    ("sonarr", ("Sonarr", "Sonarr"), "web", "private", "high", [8989], None, None, False, True, ("Manages a library of series.", "Gère une bibliothèque de séries."), ("It holds the keys of the download clients.", "Il détient les clés des clients de téléchargement."), LAN, "https://docs.linuxserver.io/images/docker-sonarr/"),
    ("prowlarr", ("Prowlarr", "Prowlarr"), "web", "private", "high", [9696], None, None, False, True, ("Manages the indexers used by Radarr and Sonarr.", "Gère les indexeurs utilisés par Radarr et Sonarr."), ("It holds the accounts of the indexers.", "Il détient les comptes des indexeurs."), LAN, "https://docs.linuxserver.io/images/docker-prowlarr/"),
    ("overseerr", ("Overseerr / Jellyseerr", "Overseerr / Jellyseerr"), "web", "restricted", "medium", [5055], None, ["jellyseerr", "seerr"], False, True, ("Page where a family asks for films and series.", "Page où une famille demande des films et des séries."), ("It speaks plain HTTP.", "Il parle en HTTP simple."), ("From outside, an HTTPS proxy or a VPN.", "De l'extérieur, un proxy HTTPS ou un VPN."), "https://docs.seerr.dev/getting-started/docker"),
    ("bittorrent", ("BitTorrent", "BitTorrent"), "file-transfer", "public", "info", [6881], [6881], ["torrent-client"], False, False,
     ("Exchanges of a download client; it takes the first free port from 6881 to 6889, or any other.", "Échanges d'un client de téléchargement ; il prend le premier port libre de 6881 à 6889, ou un autre."), ("Opening it only helps other clients to connect.", "L'ouvrir aide seulement les autres clients à se connecter."), ("Do not open the client's web interface with it.", "Ne pas ouvrir avec lui l'interface web du client."), "https://www.bittorrent.org/beps/bep_0003.html"),
    # ---------------------------------------------------------------- AI
    ("qdrant", ("Qdrant", "Qdrant"), "database", "private", "high", [6333, 6334, 6335], None, None, False, True,
     ("Vector database used by AI applications: HTTP (6333), gRPC (6334), and 6335 between the nodes of a cluster.", "Base de données vectorielle d'applications d'IA : HTTP (6333), gRPC (6334), et 6335 entre les nœuds d'une grappe."), ("It has no login by default: anyone can read and erase the collections.", "Aucune authentification par défaut : n'importe qui peut lire et effacer les collections."), ("Set an API key and TLS, and keep it private.", "Régler une clé d'API et TLS, et le garder privé."), "https://qdrant.tech/documentation/guides/security/"),
    ("milvus", ("Milvus", "Milvus"), "database", "private", "high", [19530], None, None, False, False,
     ("Vector database used by AI applications.", "Base de données vectorielle d'applications d'IA."), ("Its login is off by default.", "Son authentification est désactivée par défaut."), ("Turn on authorizationEnabled, change the root account's default password, and keep it private, as well as 9091 (management).", "Activer authorizationEnabled, changer le mot de passe par défaut du compte root, et le garder privé, comme 9091 (gestion)."), "https://milvus.io/docs/authenticate.md"),
    ("gradio", ("Gradio (Stable Diffusion WebUI)", "Gradio (Stable Diffusion WebUI)"), "ai", "private", "high", [7860], None, ["stable-diffusion-webui", "automatic1111"], False, True,
     ("Web page of an AI model made with Gradio.", "Page web d'un modèle d'IA faite avec Gradio."), ("Without a login, anyone uses the machine's graphics card, and sometimes reads its files.", "Sans authentification, n'importe qui utilise la carte graphique de la machine, et lit parfois ses fichiers."), LAN, "https://www.gradio.app/docs/gradio/blocks"),
    ("lm-studio", ("LM Studio server", "Serveur LM Studio"), "ai", "private", "high", [1234], None, ["lmstudio"], False, True,
     ("Runs language models on a personal computer and answers over HTTP.", "Fait tourner des modèles de langage sur un ordinateur personnel et répond en HTTP."), ("Open to the network, anyone can use the models and the machine.", "Ouvert au réseau, n'importe qui peut utiliser les modèles et la machine."), ("Keep it on localhost.", "À garder sur localhost."), "https://lmstudio.ai/docs/developer/openai-compat"),
    # ---------------------------------------------------------------- messaging and games
    ("xmpp", ("XMPP", "XMPP"), "messaging", "public", "info", [5222, 5269], None, ["jabber", "ejabberd", "prosody"], False, False,
     ("Instant messaging: clients (5222) and other servers (5269).", "Messagerie instantanée : clients (5222) et autres serveurs (5269)."), ("A messaging server has to be reachable.", "Un serveur de messagerie doit être joignable."), ("Require TLS, and close account creation to strangers.", "Exiger TLS, et fermer la création de comptes aux inconnus."), "https://www.rfc-editor.org/rfc/rfc6120"),
    ("irc", ("IRC", "IRC"), "messaging", "public", "info", [6667, 6697], None, ["ircd"], False, False,
     ("Chat rooms: 6667 in clear text, 6697 inside TLS.", "Salons de discussion : 6667 en clair, 6697 dans TLS."), ("Passwords sent to 6667 travel in clear text.", "Les mots de passe envoyés sur 6667 circulent en clair."), ("Prefer 6697.", "Préférer 6697."), "https://www.rfc-editor.org/rfc/rfc7194"),
    ("matrix-federation", ("Matrix server (federation)", "Serveur Matrix (fédération)"), "messaging", "public", "info", [8448], None, ["matrix-synapse"], False, True,
     ("Matrix messaging servers talk to each other through it.", "Les serveurs de messagerie Matrix s'y parlent entre eux."), ("Needed only to talk with other servers.", "Utile seulement pour échanger avec d'autres serveurs."), ("Close account creation to strangers.", "Fermer la création de comptes aux inconnus."), "https://spec.matrix.org/latest/server-server-api/"),
    ("source-engine", ("Source engine server (CS2, Garry's Mod)", "Serveur Source (CS2, Garry's Mod)"), "game", "public", "info", None, [27015], ["srcds"], False, False,
     ("Game server of the Source engine.", "Serveur de jeu du moteur Source."), PLAY,
     ("Open 27015/udp only: 27015/tcp is its remote console.", "N'ouvrir que 27015/udp : 27015/tcp est sa console distante."), "https://help.steampowered.com/en/faqs/view/2EA8-4D75-DA21-31EB"),
    ("source-rcon", ("Source RCON", "RCON Source"), "game", "private", "high", [27015], None, None, True, False,
     ("Remote console of a Source game server.", "Console distante d'un serveur de jeu Source."),
     ("Its password travels in clear text, and whoever has it commands the server.", "Son mot de passe circule en clair, et qui le possède commande le serveur."),
     ("Keep it to the administrator, and set no rcon_password when it is not used.", "La réserver à l'administrateur, et ne pas régler de rcon_password si elle ne sert pas."), "https://developer.valvesoftware.com/wiki/Source_RCON_Protocol"),
    ("minecraft-bedrock", ("Minecraft Bedrock server", "Serveur Minecraft Bedrock"), "game", "public", "info", None, [19132, 19133], ["bedrock-server"], False, False,
     ("Minecraft server for phones, consoles and Windows (19133 in IPv6).", "Serveur Minecraft pour téléphones, consoles et Windows (19133 en IPv6)."), PLAY, ("Use the allow list on a private server.", "Utiliser la liste d'autorisation sur un serveur privé."), "https://learn.microsoft.com/en-us/minecraft/creator/documents/bedrockserver/server-properties?view=minecraft-bedrock-stable"),
    ("fivem", ("FiveM server", "Serveur FiveM"), "game", "public", "info", [30120], [30120], ["fxserver", "cfx-server"], False, False,
     ("Game server for GTA V with mods.", "Serveur de jeu pour GTA V avec mods."), PLAY, ("Keep txAdmin (40120) to the administrator.", "Réserver txAdmin (40120) à l'administrateur."), "https://docs.fivem.net/docs/server-manual/setting-up-a-server-vanilla/"),
    ("txadmin", ("txAdmin", "txAdmin"), "administration", "private", "high", [40120], None, None, False, True,
     ("Web administration of a FiveM or RedM server.", "Administration web d'un serveur FiveM ou RedM."), ("It starts and stops the server and edits its files.", "Elle démarre et arrête le serveur et modifie ses fichiers."), PEERS, "https://github.com/citizenfx/txAdmin/blob/master/docs/env-config.md"),
    ("valheim", ("Valheim server", "Serveur Valheim"), "game", "public", "info", None, [2456, 2457], None, False, False,
     ("Valheim game server.", "Serveur du jeu Valheim."), PLAY, ("Set a server password.", "Régler un mot de passe de serveur."), "https://github.com/lloesche/valheim-server-docker"),
    ("palworld", ("Palworld server", "Serveur Palworld"), "game", "public", "info", None, [8211], None, False, False,
     ("Palworld game server.", "Serveur du jeu Palworld."), PLAY, ("Keep its RCON and REST API private.", "Garder son RCON et son API REST privés."), "https://docs.palworldgame.com/settings-and-operation/arguments/"),
    ("terraria", ("Terraria server", "Serveur Terraria"), "game", "public", "info", [7777], None, None, False, False,
     ("Terraria game server.", "Serveur du jeu Terraria."), PLAY, ("Set a server password.", "Régler un mot de passe de serveur."), "https://terraria.wiki.gg/wiki/Server"),
]


def card(row):
    sid, (en, fr), category, exposure, risk, tcp, udp, aliases, clear, http, what, why, hint, source = row
    both = lambda t: {"EN": t[0], "FR": t[1]}  # noqa: E731
    return {"ID": sid, "Name": en, "NameFR": fr, "Category": category, "Protocol": sid, "Exposure": exposure, "Risk": risk, "Ports": tcp, "UDP": udp,
            "Aliases": aliases, "Products": None, "Banners": None, "Insecure": clear, "HTTP": http, "What": both(what), "Why": both(why), "Hint": both(hint), "Source": source}


def check(cards):
    """Opens each source: does the page answer, and does it name one of the ports? What fails is read by hand."""
    import urllib.request
    from concurrent.futures import ThreadPoolExecutor

    def one(c):
        ports = (c["Ports"] or []) + (c["UDP"] or [])
        try:
            r = urllib.request.Request(c["Source"], headers={"User-Agent": "Mozilla/5.0 (compatible; link-check)"})
            text = urllib.request.urlopen(r, timeout=20).read(3_000_000).decode("utf-8", "replace")
        except Exception as e:  # a page that is gone, or refuses programs
            return c["ID"], ports, f"{type(e).__name__} {getattr(e, 'code', '')}", c["Source"]
        found = [p for p in ports if re.search(rf"(?<!\d){p}(?!\d)", text)]
        return c["ID"], ports, "ok" if found == ports else f"names {found}" if found else "no port on the page", c["Source"]
    with ThreadPoolExecutor(16) as pool:
        for r in sorted(pool.map(one, cards), key=lambda r: r[2]):
            print(*r)


if __name__ == "__main__":
    cards = [card(r) for r in S]
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(cards, f, ensure_ascii=False, indent=0)
        f.write("\n")
    print(len(cards), "cards")
    if "--check" in sys.argv:
        check(cards)
