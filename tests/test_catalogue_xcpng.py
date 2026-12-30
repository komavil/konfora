# SPDX-License-Identifier: AGPL-3.0-or-later
"""Catalogue XCP-ng : chargement avec les actions déclarées par les connecteurs, faits synthétiques « durci » (tout
conforme) et « par défaut » (écarts attendus)."""
import pytest
from app import catalogue, connecteurs, moteur


@pytest.fixture(scope="module")
def cat():
    actions = {n: a for c in connecteurs.charger().values() for n, a in c.actions.items()}
    return catalogue.charger(actions=actions)


def regles(cat):
    return [r for r in cat.regles.values() if r.plateforme == "xcpng"]


def statuts(cat, objet: str, faits: dict, params: dict | None = None) -> dict:
    sortie = {}
    for r in regles(cat):
        if r.objet == objet:
            p = {k: x["defaut"] for k, x in r.parametres.items()} | (params or {})
            sortie[r.id] = moteur.evaluer(r, faits, p)[0]
    return sortie


POOL_DURCI = {"pool.hotes": 3, "ha.actif": True, "ha.pannes_tolerees": 1, "ha.surcharge": False,
              "tls.verification": True, "wlb.actif": False}
HOTE_DURCI = {
    "version.produit": "XCP-ng", "version.produit_version": "8.3.0", "http.port80_ferme": True,
    "tls.ssl_legacy": False, "journal.syslog_distant": "syslog.example.org", "ntp.synchronise": True,
    "ntp.mode": "Custom", "ssh.actif": False, "ssh.delai_coupure": 0, "certificat.autosigne": False,
    "certificat.jours_restants": 200, "certificat.cle_type": "rsa", "certificat.cle_bits": 3072,
    "certificat.signature_hachage": "sha256", "maj.consignes_en_attente": [], "auth.externe": "",
}


def test_chargement(cat):
    r = regles(cat)
    assert 15 <= len(r) <= 30
    assert {x.objet for x in r} == {"xcp_pool", "xcp_hote"}
    assert all(x.id.startswith("xcp.") and x.references and x.correction for x in r)
    assert {x.correction["action"] for x in r if x.correction["mode"] == "api"} == {
        "xcp.https_only", "xcp.ssl_legacy", "xcp.syslog_distant", "xcp.ssh_delai", "xcp.ssh_desactiver"}


def test_durci_tout_conforme(cat):
    for objet, faits in (("xcp_pool", POOL_DURCI), ("xcp_hote", HOTE_DURCI)):
        s = statuts(cat, objet, faits)
        assert set(s.values()) <= {"conforme", "na"}, {k: v for k, v in s.items() if v not in ("conforme", "na")}
        assert "conforme" in s.values()


def test_par_defaut_ecarts(cat):
    s = statuts(cat, "xcp_pool", {"pool.hotes": 2, "ha.actif": False, "ha.pannes_tolerees": 0,
                                  "tls.verification": False, "wlb.actif": False})
    assert {k for k, v in s.items() if v == "ecart"} == {"xcp.pool.tls_verification", "xcp.pool.ha_actif"}
    assert s["xcp.pool.ha_pannes_tolerees"] == "na"

    hote = {"version.produit": "XCP-ng", "version.produit_version": "8.2.1", "http.port80_ferme": False,
            "tls.ssl_legacy": True, "journal.syslog_distant": "", "ntp.synchronise": False, "ntp.mode": "Disabled",
            "ssh.actif": True, "ssh.delai_coupure": 0, "certificat.autosigne": True,
            "certificat.jours_restants": 3000, "certificat.cle_type": "rsa", "certificat.cle_bits": 2048,
            "certificat.signature_hachage": "sha256", "maj.consignes_en_attente": [], "auth.externe": "AD"}
    s = statuts(cat, "xcp_hote", hote)
    assert {k for k, v in s.items() if v == "ecart"} == {
        "xcp.hote.version_supportee", "xcp.hote.port80_ferme", "xcp.hote.ssl_legacy", "xcp.hote.syslog_distant",
        "xcp.hote.ntp_synchronise", "xcp.hote.ntp_actif", "xcp.hote.ssh_coupe", "xcp.hote.ssh_delai",
        "xcp.hote.certificat_autosigne", "xcp.hote.auth_externe"}
    assert s["xcp.hote.consignes_en_attente"] == "na"            # champ vide sous XCP-ng : règle XenServer


def test_parametres_actions(cat):
    r = cat.regles["xcp.hote.syslog_distant"]
    assert r.correction["params"] == {"destination": "$serveur"}
    assert cat.regles["xcp.hote.ssh_delai"].correction["params"] == {"valeur": "$delai"}
    texte = moteur.rendre_commande("sh", r.correction["commandes"][0]["texte"],
                                   {"ref": "u1", "serveur": "x; reboot"})
    assert texte.endswith("logging:syslog_destination='x; reboot'")
