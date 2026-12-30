# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur ssh_switch contre un serveur SSH local jetable : commande fixe par système, faits sans secret,
clé d'hôte non approuvée refusée sans rien envoyer, système hors liste refusé."""
import json

import pytest
from app.connecteurs import ErreurConnecteur
from app.connecteurs.ssh_switch import SshSwitch
from configs_switch import CISCO_DURCI, OS10_DEFAUT, SECRETS
from outils_ssh import ServeurSSH

SECRET = {"utilisateur": "audit", "mot_de_passe": "secret-de-test"}


def test_cisco_commande_fixe_et_faits():
    with ServeurSSH({"show running-config": (0, CISCO_DURCI, "")}) as s:
        objets = SshSwitch(s.cible(options={"os": "cisco_ios"}), SECRET).collecter()
        assert s.recues == ["show running-config"]
        o = objets[0]
        assert o.type == "switch" and o.ref == "127.0.0.1" and o.nom == "sw-durci"
        assert o.faits["ssh.v2_seul"] is True and o.faits["systeme.os"] == "cisco_ios"
        texte = json.dumps(o.faits)
        assert not any(x in texte for x in SECRETS)


def test_os10():
    with ServeurSSH({"show running-configuration | no-more": (0, OS10_DEFAUT, "")}) as s:
        o = SshSwitch(s.cible(options={"os": "dell_os10"}), SECRET).collecter()[0]
        assert s.recues == ["show running-configuration | no-more"]
        assert o.faits["telnet.actif"] is True and o.nom == "os10-defaut"


def test_os_hors_liste():
    with ServeurSSH({}) as s:
        for os_ in (None, "junos", "cisco_ios; reload"):
            with pytest.raises(ErreurConnecteur) as e:
                SshSwitch(s.cible(options={"os": os_}), SECRET).collecter()
            assert e.value.cle == "connecteur.ssh_switch.cible_invalide"
        assert s.auths == [] and s.recues == []


def test_cle_hote_non_approuvee():
    with ServeurSSH({"show running-config": (0, CISCO_DURCI, "")}) as s:
        autre = ServeurSSH({})
        autre.sock.close()
        cible = s.cible(options={"os": "cisco_ios"}, cle_hote=autre.empreinte())
        with pytest.raises(ErreurConnecteur) as e:
            SshSwitch(cible, SECRET).collecter()
        assert e.value.cle == "connecteur.ssh.cle_hote_differente"
        assert s.auths == [] and s.recues == []


def test_auth_refusee_et_sortie_partielle():
    with ServeurSSH({"show running-config": (0, "% Invalid input detected at '^' marker.\n", "")}) as s:
        with pytest.raises(ErreurConnecteur) as e:
            SshSwitch(s.cible(options={"os": "cisco_ios"}), {"utilisateur": "audit", "mot_de_passe": "x"}).collecter()
        assert e.value.cle == "connecteur.ssh.auth_refusee"
        with pytest.raises(ErreurConnecteur) as e:
            SshSwitch(s.cible(options={"os": "cisco_ios"}), SECRET).collecter()
        assert e.value.cle == "connecteur.ssh_switch.sortie_invalide"


def test_aucune_action_api():
    assert SshSwitch.actions == {}
    with pytest.raises(ErreurConnecteur) as e:
        SshSwitch({"hote": "192.0.2.1", "options": {"os": "cisco_ios"}}).appliquer("x", "redfish.protocole", {})
    assert e.value.cle == "connecteur.action_absente"
