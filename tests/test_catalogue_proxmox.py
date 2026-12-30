# SPDX-License-Identifier: AGPL-3.0-or-later
"""Catalogue Proxmox VE : chargement avec les actions déclarées par les connecteurs, faits synthétiques « durci »
(tout conforme) et « par défaut » (écarts attendus)."""
import pytest
from app import catalogue, connecteurs, moteur


@pytest.fixture(scope="module")
def cat():
    actions = {n: a for c in connecteurs.charger().values() for n, a in c.actions.items()}
    return catalogue.charger(actions=actions)


def regles(cat):
    return [r for r in cat.regles.values() if r.plateforme == "proxmox"]


def statuts(cat, objet: str, faits: dict) -> dict:
    return {r.id: moteur.evaluer(r, faits, {k: p["defaut"] for k, p in r.parametres.items()})[0]
            for r in regles(cat) if r.objet == objet}


DC_DURCI = {
    "parefeu.actif": True, "parefeu.politique_entree": "DROP", "migration.type": "secure",
    "utilisateurs.root_pam.actif": True, "utilisateurs.root_pam.tfa": True, "utilisateurs.actifs_sans_tfa": [],
    "jetons.privileges_complets": [], "jetons.sans_expiration": [], "jetons.politique.expiration_requise": True,
    "sauvegarde.taches_actives": 2, "cluster.membre": True, "cluster.quorum": True, "cluster.noeuds_hors_ligne": 0,
    "options.texte_consentement": True,
}
NOEUD_DURCI = {
    "noeud.en_ligne": True, "parefeu.actif": True, "parefeu.tcpflags": True, "service.pve-firewall.actif": True,
    "depots.officiel_actif": True, "depots.standard_actifs": ["enterprise"], "depots.erreurs": 0,
    "maj.en_attente": 0, "certificat.interface.jours_restants": 300, "certificat.interface.personnalise": True,
    "certificat.interface.cle_type": "rsaEncryption", "certificat.interface.cle_bits": 3072,
    "heure.ntp_actif": True, "dns.serveurs": 2, "demarrage.mode": "efi", "demarrage.secureboot": True,
    "abonnement.statut": "active",
}


def test_chargement(cat):
    r = regles(cat)
    assert 15 <= len(r) <= 30
    assert {x.objet for x in r} == {"pve_cluster", "pve_noeud"}
    assert all(x.id.startswith("pve.") and x.references and x.correction for x in r)
    api = {x.correction["action"] for x in r if x.correction["mode"] == "api"}
    assert api == {"pve.parefeu_cluster", "pve.parefeu_noeud"}
    assert all("impact" in x.correction for x in r if x.id in ("pve.cluster.parefeu_actif",
                                                                "pve.cluster.parefeu_politique_entree"))


def test_durci_tout_conforme(cat):
    for objet, faits in (("pve_cluster", DC_DURCI), ("pve_noeud", NOEUD_DURCI)):
        s = statuts(cat, objet, faits)
        assert set(s.values()) == {"conforme"}, {k: v for k, v in s.items() if v != "conforme"}


def test_par_defaut_ecarts(cat):
    dc = {"parefeu.actif": False, "migration.type": "secure", "utilisateurs.root_pam.actif": True,
          "utilisateurs.root_pam.tfa": False, "utilisateurs.actifs_sans_tfa": ["root@pam"],
          "jetons.privileges_complets": ["root@pam!auto"], "jetons.sans_expiration": ["root@pam!auto"],
          "sauvegarde.taches_actives": 0, "cluster.membre": False, "cluster.noeuds_hors_ligne": 0,
          "options.texte_consentement": False}
    s = statuts(cat, "pve_cluster", dc)
    ecarts = {k for k, v in s.items() if v == "ecart"}
    assert ecarts == {"pve.cluster.parefeu_actif", "pve.cluster.root_tfa", "pve.cluster.utilisateurs_sans_tfa",
                      "pve.cluster.jetons_privileges_complets", "pve.cluster.jetons_expiration",
                      "pve.cluster.sauvegarde_planifiee", "pve.cluster.texte_consentement"}
    assert s["pve.cluster.parefeu_politique_entree"] == "na" and s["pve.cluster.quorum"] == "na"
    assert s["pve.cluster.jetons_politique"] == "inconnu"          # option absente : jamais conforme

    noeud = {"noeud.en_ligne": True, "parefeu.actif": True, "parefeu.tcpflags": False,
             "service.pve-firewall.actif": False, "depots.officiel_actif": False,
             "depots.standard_actifs": ["test"], "depots.erreurs": 0, "maj.en_attente": 12,
             "certificat.interface.jours_restants": 700, "certificat.interface.personnalise": False,
             "certificat.interface.cle_type": "rsaEncryption", "certificat.interface.cle_bits": 2048,
             "heure.ntp_actif": True, "dns.serveurs": 1, "demarrage.mode": "legacy-bios",
             "demarrage.secureboot": False, "abonnement.statut": "notfound"}
    s = statuts(cat, "pve_noeud", noeud)
    assert {k for k, v in s.items() if v == "ecart"} == {
        "pve.noeud.parefeu_tcpflags", "pve.noeud.service_parefeu", "pve.noeud.depot_officiel",
        "pve.noeud.depot_test", "pve.noeud.maj_en_attente", "pve.noeud.certificat_reconnu",
        "pve.noeud.dns_redondant", "pve.noeud.abonnement"}
    assert s["pve.noeud.secureboot"] == "na"


def test_commande_citee(cat):
    r = cat.regles["pve.noeud.parefeu_actif"]
    texte = moteur.rendre_commande("sh", r.correction["commandes"][0]["texte"], {"ref": "pve1$(id)"})
    assert texte == "pvesh set /nodes/'pve1$(id)'/firewall/options --enable 1"
