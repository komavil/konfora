# SPDX-License-Identifier: AGPL-3.0-or-later
"""Analyseur de configuration Cisco IOS / IOS-XE (`show running-config`) → un objet `switch`, faits sans secret.

Sources consultées le 2026-12-28 :
- Cisco, « Cisco Guide to Harden Cisco IOS Devices » (document 13608, mis à jour le 2024-09-12,
  https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html) : sections Password Management,
  Enhanced Password Security (secret de type 9 / scrypt), Use of Type 7 Passwords, Login Password Retry Lockout
  (`aaa local authentication attempts max-fail`), Disable Unused Services (`no ip http server`, `no cdp run`),
  EXEC Timeout (défaut : 10 minutes), Keepalives for TCP Sessions, Network Time Protocol (`ntp authenticate`),
  Disable Smart Install (`no vstack`), SSHv2 (`ip ssh version 2`), Control Transport for vty and tty Lines
  (`transport input ssh`), Warning Banners, TACACS+ Authentication, SNMP Community Strings with ACLs, SNMP
  Version 3, Send Logs to a Central Location (`logging host`), Configure Log Timestamps, Disable IP Source Routing.

Valeurs par défaut appliquées quand la commande est absente de la configuration (comportement documenté d'IOS ;
la configuration affichée ne montre que l'écart au défaut) : exec-timeout 10 min ; CDP actif (`no cdp run` le
coupe) ; LLDP inactif (`lldp run` l'active) ; SSH en mode compatible v1/v2 sans `ip ssh version 2` ; routage par la
source actif sans `no ip source-route`. Telnet : seulement si `transport input` est écrit (le défaut des lignes vty
varie selon la version d'IOS : sinon fait absent = inconnu). HTTP / HTTPS : seulement si la ligne `ip http …` ou
`no ip http …` est présente.

Jamais gardé : mots de passe, secrets, condensats, communautés SNMP, clés TACACS/RADIUS/NTP (seuls le type
d'algorithme, le nombre, « en écriture », « restreinte par ACL » et « nom courant public/private » sont relevés)."""
from __future__ import annotations

import re

from ..connecteurs import Objet
from . import analyseur
from ._switch import FORTS, a, algorithme_cisco, blocs, entete, nom_sur, premier, texte

OS = "cisco_ios"
_PHYSIQUE = re.compile(r"^interface\s+(?:GigabitEthernet|FastEthernet|TenGigabitEthernet|TwentyFiveGigE|"
                       r"FortyGigabitEthernet|HundredGigE|FiveGigabitEthernet|TwoGigabitEthernet|Ethernet)\d",
                       re.IGNORECASE)


def _delai(lignes: list[str]) -> int:
    """exec-timeout m [s] → secondes ; 0 = jamais ; absent = 10 min (défaut IOS documenté)."""
    for x in lignes:
        m = re.match(r"^exec-timeout\s+(\d+)(?:\s+(\d+))?$", x)
        if m:
            return int(m.group(1)) * 60 + int(m.group(2) or 0)
        if x == "no exec-timeout":
            return 0
    return 600


def _transport(lignes: list[str]) -> list[str] | None:
    for x in lignes:
        m = re.match(r"^transport input\s+(.+)$", x)
        if m:
            return m.group(1).split()
    return None


def faits_cisco(t: str) -> dict:
    bs = blocs(t)
    f: dict = {"systeme.os": OS}
    m = premier(bs, r"^version\s+(\S+)")
    if m:
        f["systeme.version"] = nom_sur(m.group(1), 40)
    m = premier(bs, r"^hostname\s+(\S+)")
    if m:
        f["systeme.nom"] = nom_sur(m.group(1))

    # --- mots de passe (type seulement) ---
    f["mdp.chiffrement_service"] = a(bs, r"^service password-encryption$")
    m = premier(bs, r"^enable secret(?:\s+level\s+\d+)?\s+(?:(\d)\s+)?\S+")
    f["enable.algorithme"] = algorithme_cisco(m.group(1) or "5") if m else "aucun"
    f["enable.mot_de_passe"] = a(bs, r"^enable password\s")
    algos = []
    for b in entete(bs, r"^username\s+\S+"):
        m = re.match(r"^username\s+\S+\s+(?:.*?\s)?(secret|password)\s+(?:(\d)\s+)?\S+", b.tete)
        if not m:
            algos.append("aucun")
        elif m.group(1) == "secret":
            algos.append(algorithme_cisco(m.group(2) or "5"))
        else:
            algos.append("type7" if m.group(2) == "7" else "clair")
    f["comptes.nombre"] = len(algos)
    f["comptes.hachage_faible.nombre"] = sum(1 for x in algos if x not in FORTS)
    f["comptes.algorithmes"] = sorted(set(algos))
    m = premier(bs, r"^security passwords min-length\s+(\d+)$")
    if m:
        f["mdp.longueur_min"] = int(m.group(1))
    f["connexion.verrouillage"] = a(bs, r"^(login block-for\s|aaa local authentication attempts max-fail\s)")

    # --- protocoles d'administration ---
    f["ssh.v2_seul"] = a(bs, r"^ip ssh version 2$")
    if a(bs, r"^no ip http server$"):
        f["http.actif"] = False
    elif a(bs, r"^ip http server$"):
        f["http.actif"] = True
    if a(bs, r"^no ip http secure-server$"):
        f["https.actif"] = False
    elif a(bs, r"^ip http secure-server$"):
        f["https.actif"] = True
    vty = entete(bs, r"^line vty\s")
    if vty:
        transports = [_transport(b.lignes) for b in vty]
        if any(x is not None and ("telnet" in x or "all" in x) for x in transports):
            f["telnet.actif"] = True
        elif all(x is not None for x in transports):
            f["telnet.actif"] = False
        f["vty.transport_ssh_seul"] = all(x == ["ssh"] for x in transports)
        delais = [_delai(b.lignes) for b in vty]
        f["session.delai_vty"] = 0 if 0 in delais else max(delais)
        f["vty.acl"] = all(any(re.match(r"^access-class\s+\S+\s+in\b", x) for x in b.lignes) for b in vty)
    con = entete(bs, r"^line con(sole)?\s")
    if con:
        f["session.delai_console"] = _delai(con[0].lignes)
    f["service.tcp_keepalives_in"] = a(bs, r"^service tcp-keepalives-in$")
    f["ip.source_route"] = not a(bs, r"^no ip source-route$")
    if a(bs, r"^no vstack$"):
        f["smart_install.actif"] = False
    elif a(bs, r"^vstack$"):
        f["smart_install.actif"] = True
    f["cdp.actif"] = not a(bs, r"^no cdp run$")
    f["lldp.actif"] = a(bs, r"^lldp run$")
    f["banniere.presente"] = a(bs, r"^banner (login|motd)$")

    # --- SNMP (jamais la communauté elle-même) ---
    coms = []
    for b in entete(bs, r"^snmp-server community\s+\S+"):
        mots = b.tete.split()[2:]
        nom, reste = mots[0], [x for x in mots[1:]]
        if "view" in reste:
            i = reste.index("view")
            del reste[i:i + 2]
        rw = any(x.lower() == "rw" for x in reste)
        acl = [x for x in reste if x.lower() not in ("ro", "rw", "ipv6")]
        coms.append({"rw": rw, "acl": bool(acl), "connue": nom.lower() in ("public", "private")})
    v3_users = len(entete(bs, r"^snmp-server user\s+\S+\s+\S+\s+v3\b"))
    groupes_v3 = [b.tete for b in entete(bs, r"^snmp-server group\s+\S+\s+v3\s")]
    f["snmp.actif"] = a(bs, r"^snmp-server\s")
    f["snmp.communautes.nombre"] = len(coms)
    f["snmp.communautes.definies"] = bool(coms)
    f["snmp.communautes.ecriture"] = any(c["rw"] for c in coms)
    f["snmp.communautes.sans_acl.nombre"] = sum(1 for c in coms if not c["acl"])
    f["snmp.communaute_connue"] = any(c["connue"] for c in coms)
    f["snmp.v3.utilisateurs"] = v3_users
    f["snmp.v3.groupes"] = len(groupes_v3)
    f["snmp.v3.priv"] = bool(groupes_v3) and all(re.search(r"\sv3\s+priv\b", g) for g in groupes_v3)

    # --- AAA ---
    f["aaa.actif"] = a(bs, r"^aaa new-model$")
    f["aaa.tacacs.serveurs"] = len(entete(bs, r"^(tacacs server\s|tacacs-server host\s)"))
    f["aaa.radius.serveurs"] = len(entete(bs, r"^(radius server\s|radius-server host\s)"))
    f["aaa.authentification_distante"] = any(" group " in f" {b.tete} "
                                             for b in entete(bs, r"^aaa authentication login\s"))
    f["aaa.comptabilite"] = a(bs, r"^aaa accounting\s")

    # --- journalisation et heure ---
    f["journal.distant.nombre"] = len(entete(bs, r"^logging (host\s+\S+|\d{1,3}(\.\d{1,3}){3}\b|[0-9a-fA-F:]+:\S*$)"))
    f["journal.horodatage"] = a(bs, r"^service timestamps log datetime\b")
    ntp = entete(bs, r"^ntp server\s")
    f["ntp.serveurs.nombre"] = len(ntp)
    f["ntp.authentification"] = bool(ntp) and a(bs, r"^ntp authenticate$") and \
        a(bs, r"^ntp trusted-key\s") and all(re.search(r"\skey\s+\d+", b.tete) for b in ntp)

    # --- couche 2 ---
    f["dhcp_snooping.actif"] = a(bs, r"^ip dhcp snooping$")
    bpdu_defaut = a(bs, r"^spanning-tree portfast (edge )?bpduguard default$")
    portfast_defaut = a(bs, r"^spanning-tree portfast (edge )?default$")
    ports = [b for b in bs if _PHYSIQUE.match(b.tete)]
    acces = [b for b in ports if "switchport mode access" in b.lignes]
    actifs = [b for b in acces if "shutdown" not in b.lignes]

    def protege(b) -> bool:
        if "spanning-tree bpduguard enable" in b.lignes:
            return True
        if "spanning-tree bpduguard disable" in b.lignes:
            return False
        portfast = portfast_defaut or any(re.match(r"^spanning-tree portfast(\s+edge)?$", x) for x in b.lignes)
        return bpdu_defaut and portfast

    f["ports.nombre"] = len(ports)
    f["ports.shutdown.nombre"] = sum(1 for b in ports if "shutdown" in b.lignes)
    f["ports.acces.nombre"] = len(acces)
    f["ports.acces.sans_bpduguard.nombre"] = sum(1 for b in actifs if not protege(b))
    return f


@analyseur(OS, "Configuration Cisco IOS / IOS-XE (show running-config)", ("reseau",))
def analyser(contenu: bytes, nom_fichier: str) -> list[Objet]:
    f = faits_cisco(texte(contenu))
    nom = f.get("systeme.nom") or nom_sur(nom_fichier) or "switch"
    return [Objet("switch", nom, nom, f)]
