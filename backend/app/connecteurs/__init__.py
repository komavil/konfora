# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteurs : relever la configuration d'un équipement (en lecture seule) sous forme de **faits**, et, quand l'API
le permet, appliquer une correction **déjà validée par un administrateur**.

Contrat commun (chaque module de ce paquet fournit une ou plusieurs classes dérivées de `Connecteur`, enregistrées
dans TYPES par le décorateur `enregistrer` ; `charger()` importe tous les modules du paquet) :

    c = TYPES[type](cible, secret)
    c.collecter() -> list[Objet]                              # lecture seule, jamais d'écriture
    c.lire(objet_ref, action, parametres) -> valeur            # valeur actuelle visée par une action (aperçu, contrôle)
    c.appliquer(objet_ref, action, parametres) -> dict         # retour(fr, en) lisible ; ErreurConnecteur sinon

`cible` : dict de la table des cibles (hote, port, verification, empreinte, autorites_pem, cle_hote, options…) ;
`secret` : dict déchiffré des identifiants (utilisateur, mot_de_passe, jeton_id, jeton, cle_privee), jamais journalisé.
Toute connexion TLS passe par `transport.client(cible, …)` (empreinte épinglée ou autorité vérifiée) ; toute connexion
SSH par `ssh.Connexion(cible, secret)` (clé d'hôte approuvée contrôlée avant l'authentification).

Faits : dictionnaire plat {clé: valeur}, clé = texte libre stable (« avance.UserVars.ESXiShellTimeOut »,
« service.TSM-SSH.en_marche », « sshd.permitrootlogin ») ; valeur = None, booléen, entier, flottant, texte (4096
caractères au plus) ou liste de scalaires (1000 éléments au plus) ; `verifier_faits` contrôle la forme. Une clé absente
= fait inconnu (la règle qui la lit donne « inconnu », jamais « conforme »).

Actions (mode « api » des corrections) : chaque connecteur déclare dans `actions` les actions qu'il sait appliquer,
avec le schéma de leurs paramètres ; le catalogue ne peut citer qu'une action déclarée (contrôlé au chargement).
`appliquer` est appelé seulement par le flux de correction (`corrections.py`), après validation explicite d'un
administrateur, et après avoir relu la valeur actuelle (`lire`) : si elle a changé depuis l'aperçu, rien n'est
appliqué."""
from __future__ import annotations

import contextlib
import importlib
import pkgutil
import threading
import time
from dataclasses import dataclass, field

LIMITE_TEXTE = 4096
LIMITE_LISTE = 1000
LIMITE_FAITS = 5000


class ErreurConnecteur(Exception):
    """Erreur lisible (affichée telle quelle) : `cle` = identifiant stable pour l'interface (FR/EN)."""

    def __init__(self, cle: str, detail: str):
        super().__init__(detail)
        self.cle, self.detail = cle, detail


# Échéance de la collecte en cours (thread courant) : une collecte entière ne dépasse jamais DUREE_COLLECTE, même
# si l'équipement répond goutte à goutte requête après requête (revue 0.0.1 KF-ATK-02). Posée par l'auditeur autour
# de collecter() ; lue par les transports HTTP (_commun.Session) et SSH (ssh.Connexion.executer).
DUREE_COLLECTE = 300.0
_ECHEANCE = threading.local()


@contextlib.contextmanager
def echeance_collecte(duree: float = DUREE_COLLECTE):
    _ECHEANCE.t = time.monotonic() + duree
    try:
        yield
    finally:
        _ECHEANCE.t = None


def temps_restant(defaut: float, type_: str = "collecte") -> float:
    """Durée encore permise pour une opération (au plus `defaut`) ; ErreurConnecteur si l'échéance est passée."""
    t = getattr(_ECHEANCE, "t", None)
    if t is None:
        return defaut
    reste = t - time.monotonic()
    if reste <= 0:
        raise ErreurConnecteur(f"connecteur.{type_}.delai",
                               f"collecte trop longue (plus de {DUREE_COLLECTE:g} s au total) : abandonnée")
    return min(defaut, reste)


@dataclass
class Objet:
    """Un objet audité relevé sur une cible (hôte ESXi, nœud Proxmox, pool XCP-ng, BMC, système Linux, switch…)."""
    type: str                        # type d'objet du catalogue (esxi_hote, vcenter, pve_noeud, bmc, linux_hote…)
    ref: str                         # identifiant stable sur la cible (moref, nom de nœud, uuid…)
    nom: str                         # nom lisible
    faits: dict = field(default_factory=dict)


@dataclass
class Action:
    """Action de correction qu'un connecteur sait appliquer par l'API de l'équipement."""
    nom: str                         # ex. « esxi.option », « redfish.protocole »
    parametres: dict                 # {nom: {"type": "texte"|"entier"|"booleen"|"valeur", "requis": bool}}
    libelle: str = ""


def retour(fr: str, en: str) -> dict:
    """Réponse de l'équipement après une correction, en français et en anglais : l'interface montre celle de sa
    langue (le texte français seul restait affiché dans l'interface anglaise)."""
    return {"fr": fr, "en": en}


def _scalaire(v) -> bool:
    return v is None or isinstance(v, (bool, int, float)) or (isinstance(v, str) and len(v) <= LIMITE_TEXTE)


def verifier_faits(faits) -> dict:
    """Forme des faits (relevés ou importés) : ValueError avec un message lisible si elle ne convient pas."""
    if not isinstance(faits, dict):
        raise ValueError("faits : objet attendu")
    if len(faits) > LIMITE_FAITS:
        raise ValueError(f"faits : {LIMITE_FAITS} au plus par objet")
    sortie = {}
    for k, v in faits.items():
        if not isinstance(k, str) or not 1 <= len(k) <= 200 or any(ord(c) < 32 for c in k):
            raise ValueError("faits : clé de 1 à 200 caractères imprimables attendue")
        if isinstance(v, float) and v != v:
            raise ValueError(f"fait {k} : nombre invalide")
        if isinstance(v, list):
            if len(v) > LIMITE_LISTE or not all(_scalaire(x) and not isinstance(x, list) for x in v):
                raise ValueError(f"fait {k} : liste de {LIMITE_LISTE} scalaires au plus")
        elif not _scalaire(v):
            raise ValueError(f"fait {k} : scalaire ou liste de scalaires attendu")
        sortie[k] = v
    return sortie


class Connecteur:
    type = ""
    libelle = ""
    plateformes: tuple[str, ...] = ()
    port_defaut: int | None = 443
    transport = "tls"                # tls | ssh | aucun (import de fichier)
    actions: dict[str, Action] = {}

    def __init__(self, cible: dict, secret: dict | None = None):
        self.cible = cible
        self.secret = secret or {}

    @property
    def base(self) -> str:
        port = int(self.cible.get("port") or self.port_defaut)
        hote = self.cible["hote"]
        if ":" in hote and not hote.startswith("["):
            hote = f"[{hote}]"
        return f"https://{hote}:{port}"

    def collecter(self) -> list[Objet]:
        raise NotImplementedError

    def lire(self, objet_ref: str, action: str, parametres: dict):
        raise ErreurConnecteur("connecteur.action_absente", f"le type {self.type} ne sait pas relire « {action} »")

    def appliquer(self, objet_ref: str, action: str, parametres: dict) -> dict:
        """Applique l'action ; renvoie la réponse de l'équipement en français et en anglais (`retour(fr, en)`)."""
        raise ErreurConnecteur("connecteur.action_absente",
                               f"le type {self.type} ne sait pas appliquer « {action} » par son API")


TYPES: dict[str, type[Connecteur]] = {}


def enregistrer(cls: type[Connecteur]) -> type[Connecteur]:
    TYPES[cls.type] = cls
    return cls


def charger() -> dict[str, type[Connecteur]]:
    """Importe tous les modules du paquet (chacun enregistre ses types) ; les modules « _… » sont des outils."""
    for m in pkgutil.iter_modules(__path__):
        if not m.name.startswith("_"):
            importlib.import_module(f"{__name__}.{m.name}")
    return TYPES
