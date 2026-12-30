# SPDX-License-Identifier: AGPL-3.0-or-later
"""Analyseur de configuration Dell SmartFabric OS10 (`show running-configuration`) → un objet `switch`, faits sans
secret.

Sources consultées le 2026-12-28 :
- Dell, « OS10 Enterprise Edition User Guide », release 10.4.1.0 (08 2018, Rev. A01,
  https://dl.dell.com/manuals/all-products/esuprt_ser_stor_net/esuprt_networking/networking-s5148f-on_Users-Guide_en-us.pdf
  et Reference-Guide6) : `exec-timeout` (0 à 3600 s, « Default Not configured »), `password-attributes
  min-length` (6 à 32, défaut 9), `username … password … role …` (condensat crypt `$6$`), `snmp-server community
  name {ro | rw} acl aclname`, `logging server`, `ntp server … key`, `ntp authenticate`, `ntp trusted-key`,
  `banner login` (sans configuration : bannière Dell par défaut ; `banner login disable`), `aaa authentication
  login {console | default} {local | group radius | group tacacs+}`, `tacacs-server host`, `radius-server host`,
  `no lldp enable`, `spanning-tree bpduguard enable`, `login-statistics enable`, `rest api restconf`, « SSH
  commands : … supported only for show commands » (`ssh admin@… "show …"`), `| no-more` ;
- Dell KB 000137287 « Dell EMC Networking OS10 Switches How to Enable/Disable Telnet/SSH »
  (https://www.dell.com/support/kbdoc/en-us/000137287) : serveur Telnet désactivé par défaut (`ip telnet server
  enable`), serveur SSH actif par défaut (`no ip ssh server enable` le coupe) ;
- table des matières du guide 10.5.x (dell.com/support/manuals) : `ip dhcp snooping` (global).

Valeurs par défaut appliquées quand la commande est absente (comportement documenté ci-dessus) : SSH actif, Telnet
inactif, pas de délai d'inactivité (0 = jamais), longueur minimale 9, LLDP actif, pas de verrouillage après échecs
(`password-attributes max-retry … lockout-period …`, 10.4.0E et suivantes : lockout-period 0 par défaut = aucun
verrouillage). Non vérifié : SSH v2 seul (non documenté dans les guides lus : fait absent) ; état par défaut des ports
(seuls `shutdown` / `no shutdown` écrits sont comptés).

Jamais gardé : condensats des comptes, communautés SNMP, clés TACACS/RADIUS/NTP."""
from __future__ import annotations

import re

from ..connecteurs import Objet
from . import analyseur
from ._switch import FORTS, a, algorithme_crypt, blocs, entete, nom_sur, premier, texte

OS = "dell_os10"


def faits_os10(t: str) -> dict:
    f: dict = {"systeme.os": OS}
    m = re.search(r"^! ?Version\s+(\S+)", t, re.MULTILINE)
    if m:
        f["systeme.version"] = nom_sur(m.group(1), 40)
    bs = blocs(t)
    m = premier(bs, r"^hostname\s+(\S+)")
    if m:
        f["systeme.nom"] = nom_sur(m.group(1))

    # --- comptes et mots de passe ---
    algos = []
    for b in entete(bs, r"^username\s+\S+"):
        m = re.match(r"^username\s+\S+\s+password\s+(\S+)", b.tete)
        algos.append(algorithme_crypt(m.group(1)) if m else "aucun")
    f["comptes.nombre"] = len(algos)
    f["comptes.hachage_faible.nombre"] = sum(1 for x in algos if x not in FORTS)
    f["comptes.algorithmes"] = sorted(set(algos))
    attributs = " ".join(b.tete for b in entete(bs, r"^password-attributes\s"))
    m = re.search(r"\bmin-length\s+(\d+)", attributs)
    f["mdp.longueur_min"] = int(m.group(1)) if m else 9
    m = re.search(r"\blockout-period\s+(\d+)", attributs)
    f["connexion.verrouillage"] = bool(m and int(m.group(1)) > 0)          # défaut 0 : aucun verrouillage

    # --- protocoles d'administration ---
    f["ssh.actif"] = not a(bs, r"^no ip ssh server enable$")
    f["telnet.actif"] = a(bs, r"^ip telnet server enable$")
    f["api_rest.actif"] = a(bs, r"^rest api restconf$")
    m = premier(bs, r"^exec-timeout\s+(\d+)$")
    delai = int(m.group(1)) if m else 0
    f["session.delai_vty"] = f["session.delai_console"] = delai
    f["lldp.actif"] = not a(bs, r"^no lldp enable$")
    f["banniere.presente"] = any(b.tete == "banner login" for b in bs)
    f["connexion.statistiques"] = a(bs, r"^login-statistics enable$")

    # --- SNMP ---
    coms = []
    for b in entete(bs, r"^snmp-server community\s+\S+"):
        mots = b.tete.split()[2:]
        nom, reste = mots[0], mots[1:]
        coms.append({"rw": "rw" in [x.lower() for x in reste], "acl": "acl" in reste,
                     "connue": nom.lower() in ("public", "private")})
    groupes_v3 = [b.tete for b in entete(bs, r"^snmp-server group\s+\S+\s+v?3\s")]
    f["snmp.actif"] = a(bs, r"^snmp-server\s")
    f["snmp.communautes.nombre"] = len(coms)
    f["snmp.communautes.definies"] = bool(coms)
    f["snmp.communautes.ecriture"] = any(c["rw"] for c in coms)
    f["snmp.communautes.sans_acl.nombre"] = sum(1 for c in coms if not c["acl"])
    f["snmp.communaute_connue"] = any(c["connue"] for c in coms)
    f["snmp.v3.utilisateurs"] = len(entete(bs, r"^snmp-server user\s+\S+\s+\S+\s+v?3\b"))
    f["snmp.v3.groupes"] = len(groupes_v3)
    f["snmp.v3.priv"] = bool(groupes_v3) and all(re.search(r"\sv?3\s+priv\b", g) for g in groupes_v3)

    # --- AAA ---
    f["aaa.actif"] = True                               # OS10 : AAA toujours en service (défaut : local)
    f["aaa.tacacs.serveurs"] = len(entete(bs, r"^tacacs-server host\s"))
    f["aaa.radius.serveurs"] = len(entete(bs, r"^radius-server host\s"))
    f["aaa.authentification_distante"] = any(" group " in f" {b.tete} "
                                             for b in entete(bs, r"^aaa authentication login\s"))
    f["aaa.comptabilite"] = a(bs, r"^aaa accounting\s")

    # --- journalisation et heure ---
    f["journal.distant.nombre"] = len(entete(bs, r"^logging server\s+\S+"))
    ntp = entete(bs, r"^ntp server\s")
    f["ntp.serveurs.nombre"] = len(ntp)
    f["ntp.authentification"] = bool(ntp) and a(bs, r"^ntp authenticate$") and \
        a(bs, r"^ntp trusted-key\s") and all(re.search(r"\skey\s+\d+", b.tete) for b in ntp)

    # --- couche 2 ---
    f["dhcp_snooping.actif"] = a(bs, r"^ip dhcp snooping$")
    ports = entete(bs, r"^interface ethernet\d")
    acces = [b for b in ports if "switchport mode trunk" not in b.lignes and "no switchport" not in b.lignes]
    actifs = [b for b in acces if "no shutdown" in b.lignes]
    f["ports.nombre"] = len(ports)
    f["ports.shutdown.nombre"] = sum(1 for b in ports if "shutdown" in b.lignes)
    f["ports.acces.nombre"] = len(acces)
    f["ports.acces.sans_bpduguard.nombre"] = sum(1 for b in actifs if "spanning-tree bpduguard enable" not in b.lignes)
    return f


@analyseur(OS, "Configuration Dell SmartFabric OS10 (show running-configuration)", ("reseau",))
def analyser(contenu: bytes, nom_fichier: str) -> list[Objet]:
    f = faits_os10(texte(contenu))
    nom = f.get("systeme.nom") or nom_sur(nom_fichier) or "switch"
    return [Objet("switch", nom, nom, f)]
