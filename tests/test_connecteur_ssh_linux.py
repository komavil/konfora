# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur ssh_linux et collecteur collecteurs/linux.sh : collecte contre un serveur SSH local jetable (sorties
synthétiques Debian 13 et Rocky 9 / KVM), erreurs (identifiants refusés, clé d'hôte non approuvée → rien envoyé),
aucune action d'écriture, liste de commandes fixe et en lecture seule, script et connecteur produisant exactement les
mêmes faits (script exécuté avec un `sh` de test qui sert les sorties synthétiques), import du JSON du script."""
import base64
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import sorties_linux as donnees
from app.connecteurs import ErreurConnecteur
from app.connecteurs import ssh_linux as m
from app.imports import ErreurImport
from app.imports import analyser as importer
from outils_ssh import ServeurSSH

RACINE = Path(__file__).resolve().parent.parent
SCRIPT = RACINE / "collecteurs" / "linux.sh"
SECRET = {"utilisateur": "audit", "mot_de_passe": "secret-de-test"}


def serveur(sorties: dict) -> ServeurSSH:
    par_ligne = {m.commande_distante(n): v for n, v in sorties.items()}

    def repondre(cmd):
        code, out = par_ligne.get(cmd, (127, ""))
        return code, out, ""
    return ServeurSSH(repondre)


def collecter(sorties: dict):
    with serveur(sorties) as s:
        objets = m.SshLinux(s.cible(), SECRET).collecter()
        return objets, s


# ------------------------------------------------------------------------------------------------ collecte SSH
def test_collecte_debian13():
    objets, s = collecter(donnees.debian13())
    assert [o.type for o in objets] == ["linux_hote"]
    f = objets[0].faits
    assert objets[0].ref == "srv-deb13"
    assert f["os.cle"] == "debian-13" and f["os.famille"] == "debian" and f["collecte.root"] is False
    # sshd lu dans les fichiers : Include suivi, première valeur gagnante, Match ignoré, défauts documentés
    assert f["sshd.source"] == "fichiers"
    assert f["sshd.permitrootlogin"] == "yes" and f["sshd.maxauthtries"] == 6
    assert f["sshd.x11forwarding"] == "yes" and f["sshd.permitemptypasswords"] == "no"
    assert "sshd.ciphers" not in f                       # pas de défaut supposé pour les listes d'algorithmes
    assert f["sysctl.kernel.yama.ptrace_scope"] == 0 and f["sysctl.net.ipv4.conf.all.accept_redirects"] == 1
    assert f["comptes.uid0"] == ["root", "toor"] and f["comptes.sans_mot_de_passe"] == ["invite"]
    assert "comptes.hachage_faible" not in f             # /etc/shadow illisible sans root : inconnu
    assert f["maj.outil"] == "apt" and f["maj.en_attente"] == 3 and f["maj.securite_en_attente"] == 2
    assert f["maj.listes_age_jours"] == 7 and f["maj.automatiques"] is False
    assert f["reseau.ports_externes"] == ["tcp/21", "tcp/22", "tcp/111", "udp/111"]
    assert "tcp/127.0.0.53:53" in f["reseau.ecoute"]
    assert f["parefeu.actif"] is False and f["parefeu.source"] == "services"
    assert f["temps.ntp_actif"] is True and f["temps.synchronise"] is False
    assert f["journal.persistant"] is True and f["journal.distant"] is False
    assert f["audit.actif"] is False and "audit.regles_nombre" not in f
    assert f["mac.apparmor"] is True and f["mac.actif"] is True and f["mac.selinux_mode"] == "disabled"
    assert f["montage.tmp.separe"] is True and f["montage.tmp.options_manquantes"] == ["noexec"]
    assert f["montage.var_tmp.separe"] is False and f["montage.var_tmp.options_manquantes"] == \
        ["nodev", "nosuid", "noexec"]
    assert f["perm.etc_shadow.mode"] == "0640" and f["perm.etc_shadow.groupe"] == "shadow"
    assert f["perm.ssh_cles_hote.lisibles_par_tous"] is False
    assert f["boot.grub_mot_de_passe"] is False
    assert f["virt.proxmox"] is False and f["virt.libvirt"] is False and f["virt.hyperviseur"] is False
    assert f["service.vsftpd.actif"] is True and f["service.auditd.present"] is True
    # une seule commande par canal, chacune de la liste fixe, aucune élévation
    attendues = {m.commande_distante(n) for n in m.COMMANDES}
    assert set(s.recues) == attendues and len(s.recues) == len(attendues)
    assert not any(re.search(r"(^|[\s;&|(])sudo\s", c) for c in s.recues)


def test_collecte_rocky9_kvm():
    objets, _ = collecter(donnees.rocky9_kvm())
    assert [o.type for o in objets] == ["linux_hote", "kvm_hote"]
    f, k = objets[0].faits, objets[1].faits
    assert f["os.cle"] == "rocky-9" and f["os.famille"] == "rhel" and f["collecte.root"] is True
    assert f["sshd.source"] == "sshd -T" and f["sshd.permitrootlogin"] == "no"
    assert f["sshd.logingracetime"] == 60 and f["sshd.restriction_comptes"] is True
    assert "aes256-ctr" in f["sshd.ciphers"] and "curve25519-sha256" in f["sshd.kexalgorithms"]
    assert f["comptes.hachage_faible"] == [] and f["comptes.sans_mot_de_passe"] == []
    assert f["pwquality.minlen"] == 15 and f["faillock.deny"] == 3 and f["faillock.even_deny_root"] is True
    assert f["comptes.verrouillage_pam"] is True
    assert f["maj.outil"] == "dnf" and f["maj.securite_en_attente"] == 0 and f["maj.en_attente"] == 0
    assert f["parefeu.actif"] is True and f["parefeu.source"] == "regles"
    assert f["audit.noyau_active"] is True and f["audit.immuable"] is True and f["audit.regles_nombre"] == 57
    assert f["mac.selinux_mode"] == "enforcing" and f["mac.apparmor"] is False and f["mac.actif"] is True
    assert f["montage.proc.hidepid"] == "invisible" and f["montage.home.options_manquantes"] == []
    assert f["journal.distant"] is True and f["journal.stockage"] == "persistent"
    assert f["virt.hyperviseur"] is True and f["virt.libvirt"] is True
    assert k["kvm.libvirt.version"] == "10.10.0" and k["kvm.qemu.version"] == "9.1.0"
    assert k["kvm.svirt_actif"] is True and k["kvm.secmodel"] == ["dac", "selinux"]
    assert k["kvm.domaines_nombre"] == 2 and k["kvm.graphiques_exposes"] == []
    assert k["kvm.domaines_sans_svirt"] == []
    assert k["kvm.qemu.vnc_listen"] == "127.0.0.1" and k["kvm.qemu.vnc_tls"] == 1
    assert k["kvm.demon"] == "libvirtd" and k["kvm.libvirtd.auth_tcp"] == "sasl"
    assert k["kvm.ecoute_tcp"] is False and k["kvm.ecoute_tls"] is True
    assert k["kvm.qemu.processus_utilisateurs"] == ["qemu"] and k["os.famille"] == "rhel"


def test_faits_identiques_par_ssh_et_par_analyse():
    for jeu in (donnees.debian13(), donnees.rocky9_kvm()):
        objets, _ = collecter(jeu)
        directs = m.analyser(jeu, "x")
        assert [(o.type, o.faits) for o in objets] == [(o.type, o.faits) for o in directs]


def test_identifiants_refuses():
    with serveur(donnees.debian13()) as s:
        with pytest.raises(ErreurConnecteur) as e:
            m.SshLinux(s.cible(), {"utilisateur": "audit", "mot_de_passe": "faux"}).collecter()
        assert e.value.cle == "connecteur.ssh_linux.auth_refusee"
        assert s.recues == []


def test_cle_hote_non_approuvee_rien_envoye():
    with serveur(donnees.debian13()) as s:
        autre = ServeurSSH({})
        cible = s.cible(cle_hote=autre.empreinte())
        autre.sock.close()
        with pytest.raises(ErreurConnecteur) as e:
            m.SshLinux(cible, SECRET).collecter()
        assert e.value.cle == "connecteur.ssh_linux.cle_hote_differente"
        assert s.auths == [] and s.recues == []


def test_sortie_trop_grosse_inconnue_et_collecte_continue():
    jeu = donnees.debian13() | {"passwd": (0, "x" * (m.LIMITE_COMMANDE + 10))}
    objets, s = collecter(jeu)
    f = objets[0].faits
    assert "comptes.uid0" not in f and f["os.cle"] == "debian-13"
    assert len(s.recues) == len(m.COMMANDES)


def test_aucune_action_d_ecriture():
    assert m.SshLinux.actions == {}
    c = m.SshLinux({"hote": "192.0.2.10", "cle_hote": "SHA256:" + "A" * 43}, SECRET)
    with pytest.raises(ErreurConnecteur) as e:
        c.appliquer("srv", "lin.sysctl", {"cle": "kernel.randomize_va_space", "valeur": 2})
    assert e.value.cle == "connecteur.action_absente"
    with pytest.raises(ErreurConnecteur):
        c.lire("srv", "lin.sysctl", {})


# ------------------------------------------------------------------------------------- liste fixe des commandes
_ECRITURES = re.compile(r"(?:^|[;&|(]|\$\(|\bthen|\bdo|\belse)\s*(sudo|su|rm|mv|cp|tee|dd|chmod|chown|chattr|"
                        r"mkdir|touch|ln|install|truncate|curl|wget|nc|ncat|socat|ssh-keygen|useradd|usermod|"
                        r"passwd|yum|setenforce|ufw|systemctl\s+(?!show)|sysctl\s+-w|apt-get\s+(?!-s)|"
                        r"dnf\s+(?!-q\s+-C)|firewall-cmd\s+(?!--state))(?=\s|$)")


def test_commandes_fixes_en_lecture_seule():
    for nom, cmd in m.COMMANDES.items():
        assert re.fullmatch(r"[a-z_]{2,30}", nom)
        assert "\n" not in cmd and not cmd.startswith("#")
        assert not _ECRITURES.search(cmd), (nom, cmd)
        assert "sed -i" not in cmd and "-exec" not in cmd
        # seules redirections admises : vers /dev/null, entre descripteurs, ou lecture de /proc/cmdline
        hors_quotes = re.sub(r"'[^']*'", "''", cmd)             # programmes awk / grep entre apostrophes
        for r in re.findall(r"\d?>>?\s*[^\s;)'\"]+", hors_quotes):
            assert re.fullmatch(r"\d?>(/dev/null|&\d)", r.replace(" ", "")), (nom, r)
    # /etc/shadow n'est lu que réduit par awk (jamais le condensat)
    assert "cat /etc/shadow" not in " ".join(m.COMMANDES.values())
    assert "--security-info" not in m.COMMANDES["virsh_domaines"]
    assert all(m.commande_distante(n).startswith("LC_ALL=C PATH=") for n in m.COMMANDES)


def _liste_du_script() -> dict:
    texte = SCRIPT.read_text()
    corps = texte.split("cat <<'FIN_KONFORA'\n", 1)[1].split("\nFIN_KONFORA\n", 1)[0]
    return dict(ligne.split("|", 1) for ligne in corps.splitlines())


def test_script_meme_liste_que_le_connecteur():
    assert _liste_du_script() == m.COMMANDES
    texte = SCRIPT.read_text()
    assert texte.startswith("#!/bin/sh\n# SPDX-License-Identifier: AGPL-3.0-or-later\n")
    hors_liste = texte.split("FIN_KONFORA\n}", 1)[1]
    assert not _ECRITURES.search(hors_liste.replace("printf", "").replace("timeout", ""))
    for cible in re.findall(r">\s*([^\s;)]+)", hors_liste):       # aucune écriture de fichier
        assert cible in ("/dev/null", "&1", "&2") or cible.isdigit(), cible


@pytest.mark.skipif(shutil.which("dash") is None and shutil.which("sh") is None, reason="sh absent")
def test_script_syntaxe_posix():
    for coquille in ("dash", "busybox", "sh"):
        if shutil.which(coquille):
            args = [coquille, "sh", "-n", str(SCRIPT)] if coquille == "busybox" else [coquille, "-n", str(SCRIPT)]
            assert subprocess.run(args, capture_output=True, check=False).returncode == 0


# --------------------------------------------------------------- script exécuté avec un sh de test (bac à sable)
_FAUX_SH = """#!{python}
import base64, json, os, sys
table = json.load(open(os.environ["KONFORA_TEST_SORTIES"]))
if len(sys.argv) == 3 and sys.argv[1] == "-c" and sys.argv[2] in table:
    code, b64 = table[sys.argv[2]]
    sys.stdout.buffer.write(base64.b64decode(b64))
    sys.exit(code)
sys.exit(127)
"""


def lancer_script(tmp_path, sorties: dict) -> bytes:
    """Lance collecteurs/linux.sh avec un `sh` de test en tête du PATH : chaque commande de la liste reçoit la sortie
    synthétique voulue ; aucune commande réelle n'est exécutée (le script n'appelle lui-même que printf, tr, sed,
    awk, wc, date)."""
    bac = tmp_path / "bin"
    bac.mkdir()
    faux = bac / "sh"
    faux.write_text(_FAUX_SH.format(python=sys.executable))
    faux.chmod(faux.stat().st_mode | stat.S_IXUSR)
    table = {}
    for nom, (code, out) in sorties.items():
        brut = out if isinstance(out, bytes) else out.encode()
        table[m.COMMANDES[nom]] = [code, base64.b64encode(brut).decode()]
    (tmp_path / "sorties.json").write_text(json.dumps(table))
    coquille = shutil.which("dash") or "/bin/sh"
    # le script fixe son PATH (jamais celui de l'appelant : revue 0.0.1 KF-SYS-08) : la copie de test seulement
    # place le dossier du faux `sh` devant
    fixe = 'PATH="/usr/sbin:/usr/bin:/sbin:/bin"'
    texte = SCRIPT.read_text()
    assert texte.count(fixe) == 1 and "${PATH" not in texte
    copie = bac / "linux.sh"
    copie.write_text(texte.replace(fixe, f'PATH="{bac}:/usr/sbin:/usr/bin:/sbin:/bin"'))
    env = {"PATH": "/usr/bin:/bin", "KONFORA_TEST_SORTIES": str(tmp_path / "sorties.json")}
    r = subprocess.run([coquille, str(copie)], capture_output=True, env=env, cwd=tmp_path, timeout=120,
                       check=False)
    assert r.returncode == 0, r.stderr
    assert sorted(p.name for p in tmp_path.iterdir()) == ["bin", "sorties.json"]     # rien écrit par le script
    return r.stdout


@pytest.mark.parametrize("jeu", ["debian13", "rocky9_kvm"])
def test_script_et_connecteur_memes_faits(tmp_path, jeu):
    sorties = getattr(donnees, jeu)()
    brut = lancer_script(tmp_path, sorties)
    d = json.loads(brut.decode("utf-8", "replace"))
    assert d["konfora"] == 1 and d["collecteur"] == "linux" and set(d["sorties"]) == set(m.COMMANDES)
    importes = importer("konfora_linux", brut, f"konfora-{jeu}.json")
    generique = importer("konfora", brut, f"konfora-{jeu}.json")      # le format générique passe la main
    assert [(o.type, o.ref, o.faits) for o in generique] == [(o.type, o.ref, o.faits) for o in importes]
    objets, _ = collecter(sorties)
    assert [(o.type, o.ref) for o in importes] == [(o.type, o.ref) for o in objets]
    for a, b in zip(importes, objets):
        assert set(a.faits) == set(b.faits)               # mêmes clés…
        assert a.faits == b.faits                         # … et mêmes valeurs


def test_script_echappement_et_caracteres_speciaux(tmp_path):
    sorties = donnees.debian13() | {
        "os_release": (0, b'PRETTY_NAME="D\xc3\xa9bian \\ \t\x01 \xff fin"\nID=debian\r\nVERSION_ID="13"\n'),
        "nom": (0, 'srv "guillemets" \\ x\n'),
    }
    brut = lancer_script(tmp_path, sorties)
    importes = importer("konfora_linux", brut, "x.json")
    objets, _ = collecter(sorties)
    assert importes[0].faits == objets[0].faits
    assert importes[0].ref == objets[0].ref == 'srv "guillemets" \\ x'
    assert importes[0].faits["os.nom"] == "Débian \\   \ufffd fin"
    assert importes[0].faits["os.version_id"] == "13" and importes[0].faits["os.id"] == "debian"


def test_script_sortie_trop_grosse_inconnue(tmp_path):
    sorties = donnees.debian13() | {"passwd": (0, "x" * (m.LIMITE_COMMANDE + 10))}
    d = json.loads(lancer_script(tmp_path, sorties))
    assert d["sorties"]["passwd"] == {"code": None, "sortie": ""}


# -------------------------------------------------------------------------------------------- import du fichier
def _fichier(sorties: dict, **autres) -> bytes:
    return json.dumps({"konfora": 1, "collecteur": "linux", "version": "0.0.1", "date": "2026-12-28T10:00:00Z",
                       "sorties": {n: {"code": c, "sortie": o} for n, (c, o) in sorties.items()}} | autres).encode()


def test_import_erreurs():
    with pytest.raises(ErreurImport):
        importer("konfora_linux", b"{pas du json", "x.json")
    with pytest.raises(ErreurImport):
        importer("konfora_linux", json.dumps({"konfora": 1, "collecteur": "windows", "sorties": {}}).encode(), "")
    with pytest.raises(ErreurImport):
        importer("konfora_linux", _fichier({"uid": ("0", "0\n")}), "")
    with pytest.raises(ErreurImport):
        importer("konfora_linux", _fichier({"inconnue": (0, "x")}), "")
    with pytest.raises(ErreurImport):
        importer("konfora_linux", _fichier({"passwd": (0, "x" * (m.LIMITE_COMMANDE + 1))}), "")
    o = importer("konfora_linux", _fichier({"uid": (0, "0\n"), "inconnue": (0, "rm -rf /")}), "konfora-hote.json")
    assert o[0].ref == "hote" and o[0].faits == {"collecte.root": True}


# ---------------------------------------------------------------------------------------- cas d'analyse limites
def test_sshd_inclusion_non_lue_donne_inconnu():
    jeu = donnees.debian13() | {"sshd_fichiers": (0, ("@@konfora-fichier@@ /etc/ssh/sshd_config\n"
                                                     "Include /opt/autre/ssh.conf\nPermitRootLogin no\n"))}
    f = m.analyser(jeu)[0].faits
    assert f["sshd.source"] == "fichiers_incomplets" and "sshd.permitrootlogin" not in f


def test_sshd_ancienne_version_sans_defauts():
    jeu = donnees.debian13() | {"ssh_version": (0, "OpenSSH_6.6.1p1, OpenSSL 1.0.1f\n")}
    f = m.analyser(jeu)[0].faits
    assert f["sshd.permitrootlogin"] == "yes" and "sshd.permitemptypasswords" not in f


def test_sshd_drop_in_illisible_donne_inconnu():
    jeu = donnees.debian13() | {"sshd_fichiers": (0, donnees.SSHD_DEBIAN + "@@konfora-illisible@@ "
                                                  "/etc/ssh/sshd_config.d/60-secret.conf\n")}
    f = m.analyser(jeu)[0].faits
    assert f["sshd.source"] == "fichiers_incomplets" and "sshd.x11forwarding" not in f


def test_kvm_console_exposee_et_adresse_inconnue():
    domaines = ("@@konfora-domaine@@ u1\n<name>expose</name>\n<graphics type='vnc' port='5901' "
                "listen='0.0.0.0'>\n<listen type='address' address='0.0.0.0'/>\n</graphics>\n"
                "<seclabel type='none'/>\n")
    jeu = donnees.rocky9_kvm() | {"virsh_domaines": (0, domaines)}
    k = m.analyser(jeu)[1].faits
    assert k["kvm.graphiques_exposes"] == ["expose:vnc"] and k["kvm.domaines_sans_svirt"] == ["expose"]
    # adresse absente du XML et qemu.conf illisible : l'exposition n'est pas affirmée
    jeu = donnees.rocky9_kvm() | {"qemu_conf": (2, ""), "virsh_domaines": (0, ("@@konfora-domaine@@ u2\n"
                                                                          "<name>x</name>\n<graphics type='vnc'/>\n"))}
    k = m.analyser(jeu)[1].faits
    assert "kvm.graphiques_exposes" not in k and "kvm.qemu.vnc_listen" not in k


def test_kvm_tcp_ouvert_sans_authentification():
    jeu = donnees.rocky9_kvm() | {
        "ecoute": (0, donnees.SS_ROCKY + "tcp   LISTEN 0      50           0.0.0.0:16509      0.0.0.0:*\n"),
        "libvirtd_conf": (0, ('@@konfora-fichier@@ /etc/libvirt/libvirtd.conf\nlisten_tcp = 1\nauth_tcp = "none" '
                             '# essais\ntls_no_verify_certificate = 1\n'))}
    k = m.analyser(jeu)[1].faits
    assert k["kvm.ecoute_tcp"] is True and k["kvm.libvirtd.auth_tcp"] == "none"
    assert k["kvm.libvirtd.listen_tcp"] == 1 and k["kvm.libvirtd.tls_no_verify_certificate"] == 1


def test_sorties_vides_aucun_fait_suppose():
    f = m.analyser({}, "x")[0].faits
    assert f == {}
