# SPDX-License-Identifier: AGPL-3.0-or-later
"""Transport SSH : clé d'hôte relevée sans authentification, clé non approuvée refusée avant tout envoi
d'identifiant, mot de passe et clé privée, sortie bornée."""
import io

import paramiko
import pytest
from app import ssh
from app.connecteurs import ErreurConnecteur
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from outils_ssh import ServeurSSH


def test_relever_sans_authentification():
    with ServeurSSH({}) as s:
        r = ssh.relever(s.cible())
        assert r["empreinte"] == s.empreinte() and r["type"] == "ssh-ed25519"
        assert s.auths == []


def test_cle_non_approuvee_rien_envoye():
    with ServeurSSH({"id": (0, "uid=0\n", "")}) as s:
        autre = ServeurSSH({})
        cible = s.cible(cle_hote=autre.empreinte())
        autre.sock.close()
        with pytest.raises(ErreurConnecteur) as e:
            ssh.Connexion(cible, {"utilisateur": "audit", "mot_de_passe": "secret-de-test"})
        assert e.value.cle == "connecteur.ssh.cle_hote_differente"
        assert s.auths == [] and s.recues == []


def test_sans_cle_approuvee():
    with pytest.raises(ErreurConnecteur) as e:
        ssh.Connexion({"hote": "127.0.0.1", "port": 1}, {"utilisateur": "a", "mot_de_passe": "b"})
    assert e.value.cle == "connecteur.ssh.cle_hote_requise"


def test_mot_de_passe_et_commande():
    with ServeurSSH({"sshd -T": (0, "permitrootlogin no\n", "")}) as s:
        with ssh.Connexion(s.cible(), {"utilisateur": "audit", "mot_de_passe": "secret-de-test"}) as c:
            assert c.executer("sshd -T") == (0, "permitrootlogin no\n", "")
            assert c.executer("inconnue")[0] == 127
        with pytest.raises(ErreurConnecteur) as e:
            ssh.Connexion(s.cible(), {"utilisateur": "audit", "mot_de_passe": "faux"})
        assert e.value.cle == "connecteur.ssh.auth_refusee"


def test_cle_privee():
    k = ed25519.Ed25519PrivateKey.generate()
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                          serialization.NoEncryption()).decode()
    pk = paramiko.Ed25519Key.from_private_key(io.StringIO(pem))
    with ServeurSSH({"uname -r": (0, "6.12\n", "")}, mot_de_passe=None, cle_autorisee=pk) as s, \
            ssh.Connexion(s.cible(), {"utilisateur": "audit", "cle_privee": pem}) as c:
        assert c.executer("uname -r")[1] == "6.12\n"
    with pytest.raises(ValueError):
        ssh.charger_cle_privee("pas une clé")


def test_sortie_bornee():
    with ServeurSSH({"gros": (0, "x" * 300_000, "")}) as s, \
            ssh.Connexion(s.cible(), {"utilisateur": "audit", "mot_de_passe": "secret-de-test"}) as c:
        with pytest.raises(ErreurConnecteur) as e:
            c.executer("gros", limite=100_000)
        assert e.value.cle == "connecteur.ssh.sortie_trop_grosse"


def test_empreinte_normalisee():
    e = "SHA256:" + "A" * 43
    assert ssh.normaliser_empreinte(e + "=") == e
    assert ssh.normaliser_empreinte("A" * 43) == e
    with pytest.raises(ValueError):
        ssh.normaliser_empreinte("MD5:aa")
