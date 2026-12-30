# SPDX-License-Identifier: AGPL-3.0-or-later
"""Moteur d'évaluation et catalogue : opérateurs, statuts (inconnu jamais conforme), conditions, paramètres, score,
commandes montrées citées, contrôle des fichiers du catalogue."""
import textwrap

import pytest
from app import catalogue, moteur
from app.catalogue import ErreurCatalogue

ENTETE = """
plateforme: linux
version: "test"
objets:
  linux_hote: {fr: Système Linux, en: Linux system}
references:
  ref-test: {titre: Référence de test, editeur: Test, version: "1", url: "https://example.org/", licence: libre}
regles:
"""

REGLE = """
  - id: lin.ssh.root
    objet: linux_hote
    titre: {fr: Connexion root SSH interdite, en: SSH root login disabled}
    pourquoi: {fr: Raison maison., en: Own rationale.}
    references: [{ref: ref-test, id: "5.1.1"}]
    gravite: haute
    fait: sshd.permitrootlogin
    test: {op: in, valeur: ["no"]}
    correction:
      mode: manuel
      commandes: [{langage: sh, texte: "sed -i 's/^PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config"}]
  - id: lin.ssh.tentatives
    objet: linux_hote
    titre: {fr: Tentatives limitées, en: Limited attempts}
    pourquoi: {fr: Raison., en: Rationale.}
    references: [{ref: ref-test, id: "5.1.2"}]
    gravite: moyenne
    fait: sshd.maxauthtries
    quand: {fait: sshd.present, op: eq, valeur: true}
    test: {op: between, valeur: [1, $maxi]}
    parametres:
      maxi: {type: entier, defaut: 4, min: 1, max: 10, libelle: {fr: Maximum, en: Maximum}}
"""


def cat(tmp_path, corps=REGLE, **k):
    (tmp_path / "linux.yaml").write_text(ENTETE + textwrap.dedent(corps))
    return catalogue.charger(tmp_path, **k)


def test_chargement(tmp_path):
    c = cat(tmp_path)
    assert set(c.regles) == {"lin.ssh.root", "lin.ssh.tentatives"}
    r = c.regles["lin.ssh.tentatives"]
    assert r.parametres["maxi"]["defaut"] == 4 and r.poids == 3 and len(c.version) == 12


@pytest.mark.parametrize("remplace,message", [
    (("gravite: haute", "gravite: enorme"), "gravité"),
    (("op: in", "op: semblable"), "opérateur"),
    (("ref: ref-test, id: \"5.1.1\"", "ref: inconnue, id: x"), "référence"),
    (("objet: linux_hote\n    titre: {fr: Connexion", "objet: autre\n    titre: {fr: Connexion"), "objet"),
    (("mode: manuel", "mode: api"), "action"),
    (("defaut: 4", "defaut: 40"), "défaut"),
])
def test_catalogue_refuse(tmp_path, remplace, message):
    with pytest.raises(ErreurCatalogue) as e:
        cat(tmp_path, REGLE.replace(*remplace, 1))
    assert message in str(e.value)


def test_regex_jamais_parametre(tmp_path):
    corps = REGLE.replace("test: {op: between, valeur: [1, $maxi]}", "test: {op: regex, valeur: $maxi}")
    with pytest.raises(ErreurCatalogue):
        cat(tmp_path, corps)


def test_statuts(tmp_path):
    c = cat(tmp_path)
    root, tent = c.regles["lin.ssh.root"], c.regles["lin.ssh.tentatives"]
    assert moteur.evaluer(root, {"sshd.permitrootlogin": "no"}, {})[0] == "conforme"
    assert moteur.evaluer(root, {"sshd.permitrootlogin": "NO "}, {})[0] == "conforme"
    assert moteur.evaluer(root, {"sshd.permitrootlogin": "yes"}, {})[0] == "ecart"
    assert moteur.evaluer(root, {}, {})[0] == "inconnu"                         # jamais conforme par défaut
    p = {"maxi": 4}
    assert moteur.evaluer(tent, {"sshd.present": True, "sshd.maxauthtries": "3"}, p)[0] == "conforme"
    assert moteur.evaluer(tent, {"sshd.present": True, "sshd.maxauthtries": 6}, p)[0] == "ecart"
    assert moteur.evaluer(tent, {"sshd.present": True, "sshd.maxauthtries": 6}, {"maxi": 8})[0] == "conforme"
    assert moteur.evaluer(tent, {"sshd.present": False, "sshd.maxauthtries": 6}, p)[0] == "na"
    assert moteur.evaluer(tent, {"sshd.maxauthtries": 6}, p)[0] == "inconnu"   # condition inconnue
    assert moteur.evaluer(tent, {"sshd.present": True, "sshd.maxauthtries": "beaucoup"}, p)[0] == "inconnu"
    _, vu, attendu = moteur.evaluer(tent, {"sshd.present": True, "sshd.maxauthtries": 6}, p)
    assert vu == 6 and attendu == {"op": "between", "valeur": [1, 4]}


@pytest.mark.parametrize("op,vu,valeur,ok", [
    ("eq", True, True, True), ("eq", 1, True, False), ("ne", "a", "b", True), ("lt", 3, 4, True),
    ("ge", "10", 10, True), ("in", "TLSv1.2", ["tlsv1.2", "tlsv1.3"], True), ("not_in", "md5", ["md5"], False),
    ("regex", "aes256-ctr,aes128-ctr", r"^(aes(128|256)-(ctr|gcm)[^,]*,?)+$", True),
    ("not_regex", "3des-cbc,aes128-ctr", r"cbc", False), ("contains", ["a", "b"], "B", True),
    ("not_contains", "public", "pub", False), ("subset", ["ntp1", "ntp2"], ["ntp1", "ntp2", "ntp3"], True),
    ("subset", ["autre"], ["ntp1"], False), ("disjoint", ["telnet", "ssh"], ["telnet"], False),
    ("empty", "", None, True), ("not_empty", [], None, False), ("between", 5, [1, 10], True),
])
def test_operateurs(op, vu, valeur, ok):
    assert moteur.appliquer_op(op, vu, valeur) is ok


def test_totaux():
    r = [{"statut": "conforme", "gravite": "haute"}, {"statut": "ecart", "gravite": "basse"},
         {"statut": "inconnu", "gravite": "critique"}, {"statut": "na", "gravite": "haute"},
         {"statut": "exception", "gravite": "critique"}]
    t = moteur.totaux(r, catalogue.POIDS)
    assert t["score"] == round(100 * 6 / 7, 1) and t["conforme"] == 1 and t["inconnu"] == 1
    assert t["couverture"] == round(100 * 3 / 4, 1)
    assert moteur.totaux([], catalogue.POIDS)["score"] is None


def test_commandes_citees():
    assert moteur.rendre_commande("sh", "hostnamectl set-hostname {nom}", {"nom": "srv$(reboot)"}) == \
        "hostnamectl set-hostname 'srv$(reboot)'"
    assert moteur.rendre_commande("powershell", "Set-Item {v}", {"v": "a'b"}) == "Set-Item 'a''b'"
    # CLI d'équipement : aucune citation fiable, une valeur non sûre n'est jamais insérée (revue 0.0.1 KF-APP-09)
    assert moteur.rendre_commande("cli", "hostname {v}", {"v": "sw1;reload"}).startswith("! commande non générée")
    assert moteur.rendre_commande("cli", "hostname {v}", {"v": "sw1"}) == "hostname sw1"
    assert moteur.rendre_commande("esxcli", "-i {v} {{x}} {inconnu}", {"v": 900}) == "-i 900 {x} {inconnu}"


def test_commande_non_generee_en_anglais():
    """« commande non générée » restait en français dans l'interface anglaise : l'aperçu porte les deux langues."""
    assert moteur.rendre_commande("sh", "rm {x}", {"x": "-rf"}, "en") == \
        "# command not generated: value starting with “-” (type it by hand)"
    assert moteur.rendre_commande("cli", "hostname {v}", {"v": "sw1;reload"}, "en") == \
        "! command not generated: characters not safe for a device CLI (type it by hand)"
    assert moteur.commande_apercu("cli", "hostname {v}", {"v": "sw1;reload"}) == {
        "fr": "! commande non générée : caractères non sûrs pour une CLI d'équipement (à saisir à la main)",
        "en": "! command not generated: characters not safe for a device CLI (type it by hand)"}
    assert moteur.commande_apercu("esxcli", "x {v}", {"v": "-y"})["en"].startswith("# command not generated: ")
    # commande générée : un seul texte, identique dans les deux langues
    assert moteur.commande_apercu("sh", "hostnamectl set-hostname {nom}", {"nom": "srv$(reboot)"}) == \
        "hostnamectl set-hostname 'srv$(reboot)'"


def test_message_equipement_fr_en():
    from app.corrections import _message_ecrit, _message_lu
    m = {"fr": "SSH coupé", "en": "SSH stopped"}
    assert _message_lu(_message_ecrit(m)) == m
    assert _message_lu(_message_ecrit({"fr": "é" * 900, "en": "e" * 900})) == {"fr": "é" * 500, "en": "e" * 500}
    assert _message_lu(_message_ecrit("motif saisi")) == "motif saisi"      # texte libre : inchangé
    assert _message_lu('{"fr": cassé') == '{"fr": cassé' and _message_lu(None) is None
