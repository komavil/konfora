# SPDX-License-Identifier: AGPL-3.0-or-later
"""Catalogue BMC : chargement (actions déclarées par les connecteurs), faits « durcis » tous conformes, faits « par
défaut » en écart sur les règles attendues, faits relevés par le connecteur Redfish compatibles avec les règles."""
import shutil

import pytest
from app import catalogue, connecteurs, moteur

FICHIER = catalogue.DOSSIER / "bmc.yaml"

DURCI = {
    "bmc.editeur": "hpe", "protocole.ipmi.actif": False, "protocole.telnet.actif": False,
    "protocole.http.actif": False, "protocole.ssdp.actif": False, "snmp.v1.actif": False, "snmp.v2c.actif": False,
    "snmp.communaute_connue": False, "snmp.communautes.ecriture": False, "protocole.ntp.actif": True,
    "ntp.serveurs.nombre": 2, "comptes.defaut.actif": False, "comptes.mdp.longueur_min": 15,
    "comptes.verrouillage.seuil": 5, "comptes.verrouillage.duree": 900, "auth.externe.actif": True,
    "auth.mfa.actif": True, "session.delai": 600, "interface_hote.actif": False,
    "https.certificat.auto_signe": False, "https.certificat.jours_restants": 200, "https.certificat.cle_type": "rsa",
    "https.certificat.cle_bits": 3072, "https.certificat.hachage": "sha256", "journal.syslog.nombre": 1,
    "oem.hpe.etat_securite": "HighSecurity",
}

DEFAUT = {
    "bmc.editeur": "dell", "protocole.ipmi.actif": True, "protocole.telnet.actif": True, "protocole.http.actif": True,
    "protocole.ssdp.actif": True, "snmp.v1.actif": True, "snmp.v2c.actif": True, "snmp.communaute_connue": True,
    "snmp.communautes.ecriture": False, "protocole.ntp.actif": False, "comptes.defaut.actif": True,
    "comptes.mdp.longueur_min": 0, "comptes.verrouillage.seuil": 0, "comptes.verrouillage.duree": 0,
    "auth.externe.actif": False, "session.delai": 1800, "interface_hote.actif": True,
    "https.certificat.auto_signe": True, "https.certificat.jours_restants": 3000, "https.certificat.cle_type": "rsa",
    "https.certificat.cle_bits": 2048, "https.certificat.hachage": "sha256", "journal.syslog.nombre": 0,
}

ECARTS_DEFAUT = {"bmc.ipmi_desactive", "bmc.telnet_desactive", "bmc.http_desactive", "bmc.ssdp_desactive",
                 "bmc.snmp_v1_desactive", "bmc.snmp_v2c_desactive", "bmc.snmp_communaute_connue",
                 "bmc.ntp_actif", "bmc.compte_defaut", "bmc.mdp_longueur", "bmc.verrouillage_seuil",
                 "bmc.auth_externe", "bmc.session_delai", "bmc.interface_hote", "bmc.https_auto_signe",
                 "bmc.syslog"}


def actions():
    return {n: a for c in connecteurs.charger().values() for n, a in c.actions.items()}


@pytest.fixture(scope="module")
def cat(tmp_path_factory):
    d = tmp_path_factory.mktemp("catalogue")
    shutil.copy(FICHIER, d)
    return catalogue.charger(d, actions=actions())


def statuts(cat, faits):
    out = {}
    for r in cat.pour_objet("bmc"):
        params = {k: p["defaut"] for k, p in r.parametres.items()}
        out[r.id] = moteur.evaluer(r, faits, params)[0]
    return out


def test_chargement(cat):
    regles = cat.pour_objet("bmc")
    assert 15 <= len(regles) <= 30
    assert all(r.plateforme == "bmc" and r.id.startswith("bmc.") for r in regles)
    assert all(r.correction for r in regles)
    api = {r.correction["action"] for r in regles if r.correction["mode"] == "api"}
    assert api == {"redfish.protocole", "redfish.compte_politique", "redfish.session_delai"}


def test_chargement_avec_tout_le_catalogue():
    """Le fichier cohabite avec les autres plateformes (références de même nom identiques) — si le reste charge."""
    try:
        c = catalogue.charger(actions=actions())
    except catalogue.ErreurCatalogue as e:
        if "bmc.yaml" in str(e):
            raise
        pytest.skip(f"autre fichier du catalogue en cours d'écriture : {e}")
    assert "bmc.ipmi_desactive" in c.regles


def test_durci_tout_conforme(cat):
    s = statuts(cat, DURCI)
    assert {k: v for k, v in s.items() if v != "conforme"} == {}


def test_defaut_ecarts(cat):
    s = statuts(cat, DEFAUT)
    assert {k for k, v in s.items() if v == "ecart"} == ECARTS_DEFAUT
    assert s["bmc.hpe_etat_securite"] == "na" and s["bmc.verrouillage_duree"] == "na"
    assert s["bmc.mfa"] == "inconnu" and s["bmc.ntp_serveurs"] == "na"


def test_parametres_de_correction_dans_les_bornes_du_connecteur(cat):
    from app.connecteurs.redfish import POLITIQUE, SESSION_DELAI
    for r in cat.pour_objet("bmc"):
        c = r.correction
        if c["mode"] != "api":
            continue
        v = c["params"].get("valeur")
        if isinstance(v, str) and v.startswith("$"):
            p = r.parametres[v[1:]]
            bornes = SESSION_DELAI if c["action"] == "redfish.session_delai" else POLITIQUE[c["params"]["propriete"]]
            assert bornes[0] <= p["min"] and p["max"] <= bornes[1], r.id
