# SPDX-License-Identifier: AGPL-3.0-or-later
"""Import du fichier produit par `collecteurs/linux.sh` (système Linux ou hôte KVM que konfora ne joint pas en SSH).

Le script recopie les sorties brutes de la liste fixe de commandes du connecteur `ssh_linux` :

    {"konfora": 1, "collecteur": "linux", "version": "0.0.1", "date": "…",
     "sorties": {"<nom>": {"code": <entier ou null>, "sortie": "<texte>"}}}

et ce module les passe au même analyseur que la collecte SSH (`connecteurs.ssh_linux.analyser`) : les faits ont donc
les mêmes clés. Un nom de commande inconnu est ignoré ; une sortie trop grande ou de mauvaise forme est refusée. Le
script ne fait sortir aucun secret (voir l'en-tête du script) ; le fichier reçu n'est pas conservé."""
from __future__ import annotations

import json

from ..connecteurs.ssh_linux import COMMANDES, LIMITE_COMMANDE, analyser
from . import ErreurImport, analyseur


@analyseur("konfora_linux", "Collecteur Linux / KVM konfora (collecteurs/linux.sh)", ("linux", "kvm", "proxmox"))
def _linux(contenu: bytes, nom_fichier: str):
    texte = contenu.decode("utf-8", "replace")          # mêmes remplacements que la voie SSH
    try:
        d = json.loads(texte)
    except ValueError:
        raise ErreurImport("JSON illisible") from None
    if not isinstance(d, dict) or d.get("konfora") != 1 or d.get("collecteur") != "linux" \
            or not isinstance(d.get("sorties"), dict):
        raise ErreurImport("fichier du collecteur Linux attendu ({\"konfora\": 1, \"collecteur\": \"linux\", "
                           "\"sorties\": {...}})")
    sorties = {}
    for nom, s in d["sorties"].items():
        if nom not in COMMANDES:
            continue
        if not isinstance(s, dict) or not isinstance(s.get("sortie", ""), str):
            raise ErreurImport(f"sortie {nom[:40]} : {{code, sortie}} attendu")
        code = s.get("code")
        if code is not None and (isinstance(code, bool) or not isinstance(code, int) or not -1 <= code <= 255):
            raise ErreurImport(f"sortie {nom[:40]} : code de sortie entier attendu")
        sortie = s.get("sortie", "")
        if len(sortie.encode("utf-8", "replace")) > LIMITE_COMMANDE:
            raise ErreurImport(f"sortie {nom[:40]} : plus de {LIMITE_COMMANDE // 1024} Kio")
        sorties[nom] = (code, sortie)
    if not sorties:
        raise ErreurImport("aucune sortie de commande reconnue dans le fichier")
    base = (nom_fichier or "").rsplit("/", 1)[-1].removesuffix(".json").removeprefix("konfora-")
    return analyser(sorties, base or "linux")
