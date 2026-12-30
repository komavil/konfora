# SPDX-License-Identifier: AGPL-3.0-or-later
"""Catalogue Linux : chargement avec les actions déclarées par les connecteurs, faits synthétiques « durci » (tout
conforme) et « par défaut » (écarts attendus), faits absents = inconnu, cohérence avec les faits réellement produits
par l'analyseur du connecteur ssh_linux (mêmes clés, sorties synthétiques Debian 13 et Rocky 9)."""
import pytest
import sorties_linux as donnees
from app import catalogue, connecteurs, moteur
from app.connecteurs import ssh_linux


@pytest.fixture(scope="module")
def cat():
    actions = {n: a for c in connecteurs.charger().values() for n, a in c.actions.items()}
    return catalogue.charger(actions=actions)


def regles(cat):
    return [r for r in cat.regles.values() if r.plateforme == "linux"]


def statuts(cat, faits: dict) -> dict:
    return {r.id: moteur.evaluer(r, faits, {k: p["defaut"] for k, p in r.parametres.items()})[0]
            for r in regles(cat)}


DURCI = {
    "sshd.permitrootlogin": "no", "sshd.permitemptypasswords": "no", "sshd.maxauthtries": 3,
    "sshd.x11forwarding": "no", "sshd.permituserenvironment": "no",
    "sshd.ciphers": ["aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com", "aes256-ctr"],
    "sshd.macs": ["hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com"],
    "sysctl.kernel.randomize_va_space": 2, "sysctl.kernel.dmesg_restrict": 1, "sysctl.kernel.yama.ptrace_scope": 1,
    "sysctl.kernel.unprivileged_bpf_disabled": 1, "sysctl.fs.protected_symlinks": 1, "sysctl.fs.suid_dumpable": 0,
    "virt.hyperviseur": False, "sysctl.net.ipv4.ip_forward": 0, "sysctl.net.ipv4.conf.all.accept_redirects": 0,
    "sysctl.net.ipv4.conf.all.accept_source_route": 0, "reseau.ports_externes": ["tcp/22", "tcp/443"],
    "comptes.uid0": ["root"], "comptes.sans_mot_de_passe": [], "comptes.hachage_faible": [],
    "maj.securite_en_attente": 0, "os.cle": "debian-13", "temps.synchronise": True, "journal.distant": True,
    "audit.actif": True, "parefeu.actif": True, "mac.actif": True, "montage.tmp.options_manquantes": [],
    "perm.etc_shadow.mode": "0640", "boot.grub_mot_de_passe": True,
}
PAR_DEFAUT = DURCI | {
    "sshd.permitrootlogin": "prohibit-password", "sshd.maxauthtries": 6, "sshd.x11forwarding": "yes",
    "sshd.ciphers": ["aes128-cbc", "aes256-ctr"], "sysctl.kernel.yama.ptrace_scope": 0,
    "sysctl.net.ipv4.conf.all.accept_redirects": 1, "reseau.ports_externes": ["tcp/21", "tcp/22", "tcp/111"],
    "comptes.uid0": ["root", "toor"], "maj.securite_en_attente": 12, "os.cle": "debian-10",
    "temps.synchronise": False, "journal.distant": False, "audit.actif": False, "parefeu.actif": False,
    "montage.tmp.options_manquantes": ["noexec"], "perm.etc_shadow.mode": "0644", "boot.grub_mot_de_passe": False,
}
ECARTS_ATTENDUS = {
    "lin.ssh.root_interdit", "lin.ssh.tentatives", "lin.ssh.x11", "lin.ssh.chiffrements", "lin.noyau.ptrace",
    "lin.reseau.redirections_icmp", "lin.reseau.services_obsoletes", "lin.comptes.uid0_unique",
    "lin.maj.securite_en_attente", "lin.os.maintenu", "lin.temps.synchronise", "lin.journal.distant",
    "lin.audit.actif", "lin.parefeu.actif", "lin.montage.tmp_options", "lin.fichiers.shadow_droits",
    "lin.boot.grub_mot_de_passe",
}


def test_chargement(cat):
    r = regles(cat)
    assert 15 <= len(r) <= 30
    assert {x.objet for x in r} == {"linux_hote"}
    assert all(x.id.startswith("lin.") and x.references and x.correction for x in r)
    assert all(x.correction["mode"] == "manuel" for x in r)             # v0.0.1 : aucune correction par API
    assert all(x.correction["commandes"] or x.correction.get("etapes") for x in r)
    for x in r:                                                          # au moins une référence ANSSI ou DISA
        assert any(ref["ref"].startswith(("anssi-", "disa-")) for ref in x.references), x.id
    # corrections qui peuvent couper l'accès : impact décrit
    for i in ("lin.ssh.root_interdit", "lin.parefeu.actif", "lin.reseau.ip_forward", "lin.mac.actif"):
        assert "impact" in cat.regles[i].correction


def test_references_declarees(cat):
    refs = {ref["ref"] for x in regles(cat) for ref in x.references}
    for k in refs:
        assert cat.references[k]["url"].startswith("https://") and cat.references[k].get("licence")
    cis = [ref for x in regles(cat) for ref in x.references if ref["ref"].startswith("cis-")]
    assert cis and all(ref["id"] == "document" for ref in cis)          # correspondance CIS non vérifiée


def test_durci_tout_conforme(cat):
    s = statuts(cat, DURCI)
    assert set(s.values()) == {"conforme"}, {k: v for k, v in s.items() if v != "conforme"}


def test_par_defaut_ecarts(cat):
    s = statuts(cat, PAR_DEFAUT)
    assert {k for k, v in s.items() if v == "ecart"} == ECARTS_ATTENDUS
    assert {k for k, v in s.items() if v != "ecart"} == {k for k in s if k not in ECARTS_ATTENDUS}


def test_absent_inconnu_et_hyperviseur_non_applicable(cat):
    s = statuts(cat, {})
    assert set(s.values()) == {"inconnu"}
    s = statuts(cat, DURCI | {"virt.hyperviseur": True, "sysctl.net.ipv4.ip_forward": 1})
    assert s["lin.reseau.ip_forward"] == "na"


def test_commandes_rendues_citees(cat):
    r = cat.regles["lin.journal.distant"]
    c = r.correction["commandes"][0]
    texte = moteur.rendre_commande(c["langage"], c["texte"], {"serveur": "x; rm -rf /"})
    assert "'x; rm -rf /'" in texte
    r = cat.regles["lin.comptes.uid0_unique"]
    assert moteur.rendre_commande("sh", r.correction["commandes"][0]["texte"], {}) == \
        "awk -F: '$3 == 0 { print $1 }' /etc/passwd"


@pytest.mark.parametrize("jeu", ["debian13", "rocky9_kvm"])
def test_faits_lus_produits_par_l_analyseur(cat, jeu):
    """Chaque fait cité par une règle (test et conditions) existe dans les faits produits par l'analyseur pour un
    jeu complet, sauf ceux qui sont inconnus par construction sans root (Debian relevé par un compte ordinaire)."""
    faits = ssh_linux.analyser(getattr(donnees, jeu)(), "x")[0].faits
    inconnus_sans_root = {"sshd.ciphers", "sshd.macs", "comptes.hachage_faible"}
    for r in regles(cat):
        for f in [r.fait] + [q["fait"] for q in r.quand]:
            if jeu == "debian13" and f in inconnus_sans_root:
                assert f not in faits
                continue
            assert f in faits, (jeu, r.id, f)


def test_rocky9_durci_releve_conforme(cat):
    faits = ssh_linux.analyser(donnees.rocky9_kvm(), "x")[0].faits
    s = statuts(cat, faits)
    assert {k for k, v in s.items() if v not in ("conforme", "na")} == set()
    assert s["lin.reseau.ip_forward"] == "na"


def test_debian13_releve_ecarts(cat):
    faits = ssh_linux.analyser(donnees.debian13(), "x")[0].faits
    s = statuts(cat, faits)
    assert {k for k, v in s.items() if v == "inconnu"} == {"lin.ssh.chiffrements", "lin.ssh.macs",
                                                          "lin.comptes.hachage_faible"}
    assert {"lin.ssh.root_interdit", "lin.comptes.uid0_unique", "lin.comptes.sans_mot_de_passe",
            "lin.reseau.services_obsoletes", "lin.parefeu.actif", "lin.maj.securite_en_attente"} <= \
        {k for k, v in s.items() if v == "ecart"}
