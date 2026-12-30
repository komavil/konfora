# SPDX-License-Identifier: AGPL-3.0-or-later
"""Catalogue réseau : chargement, puis évaluation des faits produits par les analyseurs sur les configurations
synthétiques — durcies : aucune règle applicable en écart ni inconnue ; par défaut : écarts attendus."""
import shutil

import pytest
from app import catalogue, connecteurs, imports, moteur
from configs_switch import CISCO_DEFAUT, CISCO_DURCI, OS10_DEFAUT, OS10_DURCI

FICHIER = catalogue.DOSSIER / "reseau.yaml"


def actions():
    return {n: a for c in connecteurs.charger().values() for n, a in c.actions.items()}


@pytest.fixture(scope="module")
def cat(tmp_path_factory):
    d = tmp_path_factory.mktemp("catalogue")
    shutil.copy(FICHIER, d)
    return catalogue.charger(d, actions=actions())


def statuts(cat, os_, config):
    faits = imports.analyser(os_, config.encode(), "sw.cfg")[0].faits
    return {r.id: moteur.evaluer(r, faits, {k: p["defaut"] for k, p in r.parametres.items()})[0]
            for r in cat.pour_objet("switch")}


def par_statut(s: dict, statut: str) -> set:
    return {k for k, v in s.items() if v == statut}


def test_chargement(cat):
    regles = cat.pour_objet("switch")
    assert 15 <= len(regles) <= 30
    assert all(r.plateforme == "reseau" and r.id.startswith("net.") for r in regles)
    assert all(r.correction and r.correction["mode"] == "manuel" for r in regles)
    for r in regles:                                    # commandes CLI rendues sans accolade orpheline
        for c in r.correction["commandes"]:
            assert c["langage"] == "cli"
            texte = moteur.rendre_commande("cli", c["texte"], {k: p["defaut"] for k, p in r.parametres.items()})
            assert "{" not in texte and "}" not in texte, r.id


def test_chargement_avec_tout_le_catalogue():
    try:
        c = catalogue.charger(actions=actions())
    except catalogue.ErreurCatalogue as e:
        if "reseau.yaml" in str(e) or "bmc.yaml" in str(e):
            raise
        pytest.skip(f"autre fichier du catalogue en cours d'écriture : {e}")
    assert "net.telnet_desactive" in c.regles


@pytest.mark.parametrize("os_,config", [("cisco_ios", CISCO_DURCI), ("dell_os10", OS10_DURCI)])
def test_durci_sans_ecart(cat, os_, config):
    s = statuts(cat, os_, config)
    assert par_statut(s, "ecart") == set() and par_statut(s, "inconnu") == set()
    assert len(par_statut(s, "conforme")) >= 15


def test_cisco_defaut(cat):
    s = statuts(cat, "cisco_ios", CISCO_DEFAUT)
    assert par_statut(s, "ecart") >= {
        "net.telnet_desactive", "net.vty_ssh_seul", "net.ssh_v2", "net.http_desactive", "net.enable_secret",
        "net.enable_password_absent", "net.comptes_hachage", "net.verrouillage", "net.vty_acl",
        "net.snmp_communaute_connue", "net.snmp_ecriture", "net.snmp_v1v2c", "net.snmp_acl", "net.aaa_distant",
        "net.syslog", "net.ntp_serveurs", "net.cdp_desactive", "net.dhcp_snooping", "net.bpduguard"}
    assert s["net.delai_vty"] == "conforme"              # défaut IOS documenté : 10 minutes
    assert s["net.smart_install"] == "inconnu" and s["net.mdp_longueur"] == "inconnu"
    assert s["net.ntp_auth"] == "na" and s["net.snmp_v3_priv"] == "na"


def test_os10_defaut(cat):
    s = statuts(cat, "dell_os10", OS10_DEFAUT)
    assert par_statut(s, "ecart") >= {
        "net.telnet_desactive", "net.comptes_hachage", "net.mdp_longueur", "net.verrouillage", "net.delai_vty",
        "net.snmp_communaute_connue", "net.snmp_ecriture", "net.snmp_v1v2c", "net.banniere", "net.bpduguard"}
    assert s["net.vty_ssh_seul"] == "na" and s["net.enable_secret"] == "na" and s["net.cdp_desactive"] == "na"
