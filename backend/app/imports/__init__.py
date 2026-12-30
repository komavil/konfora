# SPDX-License-Identifier: AGPL-3.0-or-later
"""Import de faits par fichier, pour les systèmes que konfora ne joint pas lui-même (Windows Server / Hyper-V par le
script de collecte fourni, Linux sans accès SSH entrant, configuration de switch sauvegardée).

Chaque module de ce paquet enregistre un ou plusieurs analyseurs :

    @analyseur("cisco_ios", "Configuration Cisco IOS / IOS-XE (show running-config)", ("reseau",))
    def analyser(contenu: bytes, nom_fichier: str) -> list[Objet]: ...

L'analyseur « konfora » (ce fichier) lit le format JSON des scripts de collecte (collecteurs/) :

    {"konfora": 1, "collecteur": "windows-hyperv", "version": "0.0.1", "date": "2026-12-28T10:00:00Z",
     "objets": [{"type": "windows_hote", "ref": "…", "nom": "…", "faits": {clé: valeur}}]}

Un analyseur ne garde **jamais** de secret dans les faits (mot de passe, condensat, communauté SNMP, clé) : seulement
ce que la règle doit savoir (« communauté SNMP v1/v2c définie : vrai »). Le fichier reçu n'est pas conservé."""
from __future__ import annotations

import importlib
import json
import pkgutil
import re
from collections.abc import Callable
from dataclasses import dataclass

from ..connecteurs import Objet, verifier_faits

LIMITE_FICHIER = 8 * 1024 * 1024
LIMITE_OBJETS = 2000
_TYPE = re.compile(r"^[a-z][a-z0-9_]{1,40}$")


class ErreurImport(ValueError):
    def __init__(self, detail: str, cle: str = "import.invalide"):
        super().__init__(detail)
        self.cle, self.detail = cle, detail


@dataclass
class Analyseur:
    nom: str
    libelle: str
    plateformes: tuple[str, ...]
    fonction: Callable[[bytes, str], list[Objet]]


ANALYSEURS: dict[str, Analyseur] = {}


def analyseur(nom: str, libelle: str, plateformes: tuple[str, ...]):
    def deco(f):
        ANALYSEURS[nom] = Analyseur(nom, libelle, plateformes, f)
        return f
    return deco


def charger() -> dict[str, Analyseur]:
    for m in pkgutil.iter_modules(__path__):
        if not m.name.startswith("_"):
            importlib.import_module(f"{__name__}.{m.name}")
    return ANALYSEURS


def controler_objets(objets: list[Objet]) -> list[Objet]:
    """Forme des objets produits par un analyseur (ou lus dans le JSON) ; ErreurImport lisible sinon."""
    if len(objets) > LIMITE_OBJETS:
        raise ErreurImport(f"{LIMITE_OBJETS} objets au plus par fichier")
    vus = set()
    for o in objets:
        if not _TYPE.match(o.type or "") or not isinstance(o.ref, str) or not 1 <= len(o.ref) <= 200 \
                or not isinstance(o.nom, str) or not 1 <= len(o.nom) <= 200:
            raise ErreurImport("objet : type, ref (1 à 200 caractères) et nom requis")
        if (o.type, o.ref) in vus:
            raise ErreurImport(f"objet en double : {o.type} {o.ref[:60]}")
        vus.add((o.type, o.ref))
        try:
            o.faits = verifier_faits(o.faits)
        except ValueError as e:
            raise ErreurImport(f"{o.nom[:60]} : {e}") from None
    return objets


def analyser(nom: str, contenu: bytes, nom_fichier: str = "") -> list[Objet]:
    if len(contenu) > LIMITE_FICHIER:
        raise ErreurImport(f"fichier de plus de {LIMITE_FICHIER // (1024 * 1024)} Mio", "import.trop_gros")
    a = charger().get(nom)
    if a is None:
        raise ErreurImport(f"format inconnu : {nom[:40]}")
    try:
        objets = a.fonction(contenu, nom_fichier)
    except ErreurImport:
        raise
    except (ValueError, KeyError, TypeError, UnicodeDecodeError, RecursionError) as e:   # RecursionError : KF-ATK-06
        raise ErreurImport(f"fichier illisible ({type(e).__name__})") from None
    return controler_objets(objets)


@analyseur("konfora", "Fichier JSON des scripts de collecte konfora (Windows / Hyper-V, Linux)",
           ("windows", "hyperv", "linux", "kvm", "proxmox", "autre"))
def _json_konfora(contenu: bytes, nom_fichier: str) -> list[Objet]:
    texte = contenu.decode("utf-8-sig")                 # PowerShell 5.1 écrit souvent un BOM
    try:
        d = json.loads(texte)
    except ValueError:
        raise ErreurImport("JSON illisible") from None
    if isinstance(d, dict) and d.get("konfora") == 1 and d.get("collecteur") == "linux" and "objets" not in d:
        lin = charger().get("konfora_linux")            # sorties brutes de collecteurs/linux.sh
        if lin is not None:
            return lin.fonction(contenu, nom_fichier)
    if not isinstance(d, dict) or d.get("konfora") != 1 or not isinstance(d.get("objets"), list):
        raise ErreurImport("format konfora attendu ({\"konfora\": 1, \"objets\": [...]})")
    sortie = []
    for o in d["objets"]:
        if not isinstance(o, dict):
            raise ErreurImport("objet : dictionnaire attendu")
        sortie.append(Objet(str(o.get("type", "")), str(o.get("ref", "")), str(o.get("nom", "")),
                            o.get("faits")))
    return sortie
