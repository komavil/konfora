# SPDX-License-Identifier: AGPL-3.0-or-later
"""Catalogue KVM / libvirt : chargement avec les actions déclarées par les connecteurs, faits synthétiques « durci »
(tout conforme) et « par défaut » (écarts attendus), faits absents = inconnu, conditions (TCP / TLS / consoles
exposées), cohérence avec les faits produits par l'analyseur du connecteur ssh_linux (hôte Rocky 9 synthétique)."""
import pytest
import sorties_linux as donnees
from app import catalogue, connecteurs, moteur
from app.connecteurs import ssh_linux


@pytest.fixture(scope="module")
def cat():
    actions = {n: a for c in connecteurs.charger().values() for n, a in c.actions.items()}
    return catalogue.charger(actions=actions)


def regles(cat):
    return [r for r in cat.regles.values() if r.plateforme == "kvm"]


def statuts(cat, faits: dict, actives_seulement=False) -> dict:
    return {r.id: moteur.evaluer(r, faits, {k: p["defaut"] for k, p in r.parametres.items()})[0]
            for r in regles(cat) if r.actif_defaut or not actives_seulement}


DURCI = {
    "kvm.svirt_actif": True, "kvm.domaines_sans_svirt": [], "kvm.qemu.processus_utilisateurs": ["qemu"],
    "kvm.qemu.security_default_confined": 1, "kvm.qemu.security_require_confined": 1,
    "kvm.qemu.dynamic_ownership": 1, "kvm.graphiques_exposes": [], "kvm.qemu.vnc_listen": "127.0.0.1",
    "kvm.qemu.spice_listen": "127.0.0.1", "kvm.qemu.vnc_tls": 1, "kvm.ecoute_tcp": False, "kvm.ecoute_tls": True,
    "kvm.libvirtd.auth_tcp": "sasl", "kvm.libvirtd.tls_no_verify_certificate": 0,
    "kvm.libvirtd.tls_no_sanity_certificate": 0, "kvm.libvirtd.auth_unix_rw": "polkit",
}
PAR_DEFAUT = DURCI | {
    "kvm.svirt_actif": False, "kvm.domaines_sans_svirt": ["web01"], "kvm.qemu.processus_utilisateurs": ["root"],
    "kvm.qemu.security_require_confined": 0, "kvm.graphiques_exposes": ["web01:vnc"],
    "kvm.qemu.vnc_listen": "0.0.0.0", "kvm.qemu.vnc_tls": 0, "kvm.ecoute_tcp": True,
    "kvm.libvirtd.auth_tcp": "none", "kvm.libvirtd.tls_no_verify_certificate": 1,
    "kvm.libvirtd.auth_unix_rw": "none",
}
ECARTS_ATTENDUS = {
    "kvm.svirt.actif", "kvm.svirt.domaines", "kvm.qemu.non_root", "kvm.qemu.confinement_impose",
    "kvm.consoles.exposees", "kvm.consoles.vnc_ecoute_defaut", "kvm.consoles.vnc_tls", "kvm.libvirt.tcp_ferme",
    "kvm.libvirt.auth_tcp", "kvm.libvirt.tls_verification", "kvm.libvirt.socket_local_authentifie",
}


def test_chargement(cat):
    r = regles(cat)
    assert 15 <= len(r) <= 30
    assert {x.objet for x in r} == {"kvm_hote"}
    assert all(x.id.startswith("kvm.") and x.references and x.correction for x in r)
    assert all(x.correction["mode"] == "manuel" for x in r)
    assert {x.id for x in r if not x.actif_defaut} == {"kvm.qemu.confinement_impose"}
    assert cat.regles["kvm.libvirt.auth_tcp"].gravite == "critique"
    for i in ("kvm.svirt.actif", "kvm.qemu.non_root", "kvm.consoles.exposees", "kvm.libvirt.tcp_ferme"):
        assert "impact" in cat.regles[i].correction
    for k in {ref["ref"] for x in r for ref in x.references}:
        assert cat.references[k]["url"].startswith("https://") and cat.references[k].get("licence")


def test_durci_tout_conforme(cat):
    s = statuts(cat, DURCI)
    # TCP fermé et aucune console exposée : authentification TCP et TLS des consoles ne s'appliquent pas
    assert {k: v for k, v in s.items() if v != "conforme"} == {"kvm.libvirt.auth_tcp": "na",
                                                               "kvm.consoles.vnc_tls": "na"}


def test_par_defaut_ecarts(cat):
    s = statuts(cat, PAR_DEFAUT)
    assert {k for k, v in s.items() if v == "ecart"} == ECARTS_ATTENDUS


def test_conditions_tls_et_consoles(cat):
    s = statuts(cat, DURCI | {"kvm.ecoute_tls": False, "kvm.libvirtd.tls_no_verify_certificate": 1})
    assert s["kvm.libvirt.tls_verification"] == "na" and s["kvm.libvirt.tls_controles"] == "na"
    s = statuts(cat, DURCI | {"kvm.qemu.vnc_tls": 0})
    assert s["kvm.consoles.vnc_tls"] == "na"           # aucune console exposée


def test_absent_inconnu(cat):
    assert set(statuts(cat, {}).values()) == {"inconnu"}


def test_releve_rocky9_kvm(cat):
    objets = ssh_linux.analyser(donnees.rocky9_kvm(), "kvm01.example.org")
    k = objets[1]
    assert k.type == "kvm_hote"
    for r in regles(cat):
        for f in [r.fait] + [q["fait"] for q in r.quand]:
            assert f in k.faits, (r.id, f)
    s = statuts(cat, k.faits)
    assert {v for v in s.values()} <= {"conforme", "na"}
