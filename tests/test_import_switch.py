# SPDX-License-Identifier: AGPL-3.0-or-later
"""Analyseurs de configuration de switch (Cisco IOS / IOS-XE, Dell OS10) : configurations synthétiques par défaut et
durcies, aucun secret de la configuration dans les faits."""
import json

import pytest
from app import imports
from configs_switch import CISCO_DEFAUT, CISCO_DURCI, OS10_DEFAUT, OS10_DURCI, SECRETS


def analyser(nom, config):
    objets = imports.analyser(nom, config.encode(), "sw.cfg")
    assert len(objets) == 1 and objets[0].type == "switch"
    return objets[0]


@pytest.mark.parametrize("nom,config", [("cisco_ios", CISCO_DEFAUT), ("cisco_ios", CISCO_DURCI),
                                        ("dell_os10", OS10_DEFAUT), ("dell_os10", OS10_DURCI)])
def test_aucun_secret_dans_les_faits(nom, config):
    o = analyser(nom, config)
    texte = json.dumps(o.faits) + o.ref + o.nom
    for s in SECRETS:
        assert s not in texte
    assert "public" not in texte.lower().replace("communaute_connue", "")


def test_cisco_defaut():
    f = analyser("cisco_ios", CISCO_DEFAUT).faits
    assert f["systeme.os"] == "cisco_ios" and f["systeme.version"] == "15.2" and f["systeme.nom"] == "sw-defaut"
    assert f["enable.algorithme"] == "aucun" and f["enable.mot_de_passe"] is True
    assert f["comptes.nombre"] == 1 and f["comptes.hachage_faible.nombre"] == 1 and f["comptes.algorithmes"] == ["type7"]
    assert f["mdp.chiffrement_service"] is False and "mdp.longueur_min" not in f
    assert f["ssh.v2_seul"] is False and f["telnet.actif"] is True and f["vty.transport_ssh_seul"] is False
    assert f["http.actif"] is True and f["https.actif"] is True
    assert f["session.delai_vty"] == 600 and f["session.delai_console"] == 600
    assert f["vty.acl"] is False and f["connexion.verrouillage"] is False
    assert f["cdp.actif"] is True and f["lldp.actif"] is False and f["ip.source_route"] is True
    assert f["banniere.presente"] is True                 # banner motd : contenu sauté (pas d'interface parasite)
    assert f["snmp.communautes.nombre"] == 2 and f["snmp.communautes.ecriture"] is True
    assert f["snmp.communautes.sans_acl.nombre"] == 2 and f["snmp.communaute_connue"] is True
    assert f["snmp.v3.priv"] is False and f["aaa.actif"] is False and f["aaa.tacacs.serveurs"] == 0
    assert f["journal.distant.nombre"] == 0 and f["journal.horodatage"] is False
    assert f["ntp.serveurs.nombre"] == 0 and f["ntp.authentification"] is False
    assert f["dhcp_snooping.actif"] is False
    assert f["ports.nombre"] == 3 and f["ports.acces.nombre"] == 2 and f["ports.acces.sans_bpduguard.nombre"] == 2
    assert f["ports.shutdown.nombre"] == 0 and "smart_install.actif" not in f


def test_cisco_durci():
    f = analyser("cisco_ios", CISCO_DURCI).faits
    assert f["enable.algorithme"] == "scrypt" and f["enable.mot_de_passe"] is False
    assert f["comptes.hachage_faible.nombre"] == 0 and f["mdp.longueur_min"] == 14
    assert f["connexion.verrouillage"] is True and f["mdp.chiffrement_service"] is True
    assert f["ssh.v2_seul"] is True and f["telnet.actif"] is False and f["vty.transport_ssh_seul"] is True
    assert f["http.actif"] is False and f["https.actif"] is False
    assert f["session.delai_vty"] == 300 and f["session.delai_console"] == 300 and f["vty.acl"] is True
    assert f["cdp.actif"] is False and f["lldp.actif"] is True and f["ip.source_route"] is False
    assert f["smart_install.actif"] is False and f["service.tcp_keepalives_in"] is True
    assert f["snmp.communautes.definies"] is False and f["snmp.v3.priv"] is True and f["snmp.v3.utilisateurs"] == 1
    assert f["aaa.actif"] is True and f["aaa.tacacs.serveurs"] == 1 and f["aaa.authentification_distante"] is True
    assert f["aaa.comptabilite"] is True
    assert f["journal.distant.nombre"] == 2 and f["journal.horodatage"] is True
    assert f["ntp.serveurs.nombre"] == 2 and f["ntp.authentification"] is True
    assert f["banniere.presente"] is True and f["dhcp_snooping.actif"] is True
    assert f["ports.nombre"] == 4 and f["ports.shutdown.nombre"] == 1
    assert f["ports.acces.nombre"] == 2 and f["ports.acces.sans_bpduguard.nombre"] == 0


def test_os10_defaut():
    f = analyser("dell_os10", OS10_DEFAUT).faits
    assert f["systeme.os"] == "dell_os10" and f["systeme.version"] == "10.5.4.0"
    assert f["ssh.actif"] is True and f["telnet.actif"] is True
    assert f["comptes.algorithmes"] == ["md5"] and f["comptes.hachage_faible.nombre"] == 1
    assert f["mdp.longueur_min"] == 9 and f["connexion.verrouillage"] is False
    assert f["session.delai_vty"] == 0 and f["lldp.actif"] is True and f["banniere.presente"] is False
    assert f["snmp.communautes.nombre"] == 2 and f["snmp.communautes.ecriture"] is True
    assert f["snmp.communaute_connue"] is True and f["aaa.authentification_distante"] is False
    assert f["journal.distant.nombre"] == 0 and f["ntp.authentification"] is False
    assert f["ports.nombre"] == 2 and f["ports.acces.sans_bpduguard.nombre"] == 2


def test_os10_durci():
    f = analyser("dell_os10", OS10_DURCI).faits
    assert f["telnet.actif"] is False and f["comptes.algorithmes"] == ["sha512"]
    assert f["mdp.longueur_min"] == 14 and f["connexion.verrouillage"] is True
    assert f["session.delai_vty"] == 300 and f["banniere.presente"] is True
    assert f["snmp.communautes.definies"] is False and f["snmp.v3.priv"] is True
    assert f["aaa.tacacs.serveurs"] == 1 and f["aaa.authentification_distante"] is True
    assert f["journal.distant.nombre"] == 2 and f["ntp.authentification"] is True
    assert f["dhcp_snooping.actif"] is True and f["connexion.statistiques"] is True
    assert f["ports.nombre"] == 3 and f["ports.shutdown.nombre"] == 1            # bannière : pas de port parasite
    assert f["ports.acces.nombre"] == 2 and f["ports.acces.sans_bpduguard.nombre"] == 0


def test_fichier_vide_ou_binaire():
    o = analyser("cisco_ios", "")
    assert o.faits["systeme.os"] == "cisco_ios" and o.nom == "sw.cfg"
    o = imports.analyser("dell_os10", b"\xff\xfe\x00binaire", "x")[0]
    assert o.faits["ports.nombre"] == 0
