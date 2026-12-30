# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance konfora, partie propre (appliance/konfora_socle/__init__.py) : un seul port public, 443 ; scripts de collecte livrés dans l'image. Le moteur commun est essayé par appliance/tests/commun.

Lancer : python3 -m pytest appliance/tests -q (depuis la racine du dépôt)."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / 'commun'))
from test_appliance import APPLIANCE, D, app_conf  # noqa: E402,F401  (fixture env)


def test_declaration():
    assert (D.nom, D.uid, D.var_donnees, app_conf()['SOCLE_LABEL']) == ('konfora', 973, 'KONFORA_DONNEES', 'KONFORA')


def test_cle_de_publication_figee(tmp_path):
    r = subprocess.run(['gpg', '--homedir', str(tmp_path), '--batch', '--show-keys', '--with-colons',
                        str(APPLIANCE / 'socle/konfora-publication.gpg')], capture_output=True, text=True)
    assert '354BA122514C10156B9DB2357405CDF4E6206B4C' in r.stdout


def test_port_443_seul():
    assert D.redirections == {('tcp', 443): 8443}
    t = (APPLIANCE / 'nftables.conf').read_text()
    assert 'udp dport' not in t.replace('udp sport 67 udp dport 68', '')
    assert 'ct status dnat tcp dport 8443 accept' in t
    assert 'dport 80' not in t and '8081' not in t


def test_image_avec_collecteurs_et_paramiko():
    b = (APPLIANCE / 'build-appli.sh').read_text()
    assert 'scanner' not in b and 'segno' not in b and 'dnspython' not in b
    assert 'python3-paramiko' in b and 'python3-yaml' not in b and 'KONFORA_DONNEES=$d' in b and 'backend/app/main.py' in b
    assert 'collecteurs' in b
