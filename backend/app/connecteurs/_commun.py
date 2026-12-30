# SPDX-License-Identifier: AGPL-3.0-or-later
"""Outils communs aux connecteurs d'API : requêtes bornées, erreurs lisibles.

- Toute connexion passe par `transport.client()` (empreinte épinglée ou autorité vérifiée, pas de redirection suivie).
- Une réponse est lue par morceaux et abandonnée au-delà de `LIMITE_OCTETS` ; une liste au-delà de `LIMITE_ELEMENTS`.
- Toute anomalie devient une `ErreurConnecteur` de clé `connecteur.<type>.<cas>` et de détail en français ; le détail
  ne contient jamais d'identifiant, de jeton ni de clé privée (`nettoyer` retire les valeurs secrètes connues)."""
from __future__ import annotations

import json as _json
import ssl
import time
from dataclasses import dataclass, field

import httpx

from .. import transport
from . import ErreurConnecteur, temps_restant

DUREE_MAX_REPONSE = 60.0                 # lecture complète d'une réponse, secondes au plus
LIMITE_OCTETS = 4 * 1024 * 1024
LIMITE_ELEMENTS = 1000
LIMITE_DETAIL = 300

def erreur(type_: str, cas: str, detail: str) -> ErreurConnecteur:
    return ErreurConnecteur(f"connecteur.{type_}.{cas}", detail)


def nettoyer(texte, secrets=()) -> str:
    """Texte venu d'un équipement, rendu affichable : secrets connus masqués, caractères de contrôle retirés, borné."""
    s = str(texte if texte is not None else "")
    for v in secrets:
        if isinstance(v, str) and len(v) >= 3:
            s = s.replace(v, "***")
    s = "".join(c if c.isprintable() else " " for c in s)
    return s[:LIMITE_DETAIL]


def _cause(e: BaseException, classe):
    vus = set()
    while e is not None and id(e) not in vus:
        if isinstance(e, classe):
            return e
        vus.add(id(e))
        e = e.__cause__ or e.__context__
    return None


@dataclass
class Reponse:
    code: int
    entetes: httpx.Headers
    corps: bytes
    der_presente: bytes | None = None          # certificat feuille présenté par le serveur (si demandé)
    type_: str = ""

    def json(self, quoi: str = "réponse"):
        try:
            return _json.loads(self.corps.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):      # RecursionError : KF-ATK-06
            raise erreur(self.type_, "reponse_invalide", f"{quoi} : JSON attendu (code HTTP {self.code})") from None


@dataclass
class Session:
    """Client HTTP d'un connecteur : `requete()` lève une ErreurConnecteur lisible au lieu d'une exception brute."""
    connecteur: object
    secrets: tuple = field(default_factory=tuple)

    def __post_init__(self):
        self.t = self.connecteur.type
        try:
            self.h = transport.client(self.connecteur.cible, self.connecteur.base)
        except (ValueError, KeyError, ssl.SSLError) as e:
            raise erreur(self.t, "cible_invalide", f"cible mal définie : {nettoyer(e)}") from None
        self.entetes: dict[str, str] = {}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.fermer()

    def fermer(self):
        try:
            self.h.close()
        except Exception:  # noqa: BLE001 - fermeture best-effort
            pass

    def requete(self, methode: str, chemin: str, *, entetes: dict | None = None, json=None, data=None, auth=None,
                presente: bool = False, contenu: bytes | None = None) -> Reponse:
        """`data` : formulaire (dict) ; `contenu` : corps brut déjà encodé (XML SOAP…)."""
        tous = dict(self.entetes)
        tous.update(entetes or {})
        try:
            req = self.h.build_request(methode, chemin, headers=tous, json=json, data=data, content=contenu)
            r = self.h.send(req, auth=auth, stream=True)
        except Exception as e:  # noqa: BLE001 - toute erreur réseau devient une ErreurConnecteur
            raise self._erreur_reseau(e) from None
        try:
            der = None
            if presente:
                der = _der_presente(r)
            morceaux, total = [], 0
            duree = temps_restant(DUREE_MAX_REPONSE, self.t)          # échéance de la collecte entière
            echeance = time.monotonic() + duree
            codage = r.headers.get("content-encoding", "identity").strip().lower()
            if codage not in ("", "identity"):          # jamais décompressé (bombe zstd / gzip : KF-ATK-01)
                raise erreur(self.t, "reponse_invalide", f"réponse compressée refusée ({codage[:20]})")
            for m in r.iter_raw():                       # octets reçus tels quels, comptés avant tout décodage
                if time.monotonic() > echeance:          # octets au compte-gouttes (revue 0.0.1 R-02)
                    raise erreur(self.t, "injoignable", f"réponse trop lente (plus de {duree:g} s)")
                total += len(m)
                if total > LIMITE_OCTETS:
                    raise erreur(self.t, "reponse_invalide",
                                 f"réponse trop volumineuse (plus de {LIMITE_OCTETS // (1024 * 1024)} Mio)")
                morceaux.append(m)
        except ErreurConnecteur:
            raise
        except Exception as e:  # noqa: BLE001
            raise self._erreur_reseau(e) from None
        finally:
            r.close()
        if 300 <= r.status_code < 400:
            raise erreur(self.t, "reponse_invalide",
                         f"redirection refusée (code HTTP {r.status_code}) : l'adresse ou le port de la cible est à "
                         "corriger")
        return Reponse(r.status_code, r.headers, b"".join(morceaux), der, self.t)

    def _erreur_reseau(self, e: BaseException) -> ErreurConnecteur:
        ep = _cause(e, transport.EmpreinteDifferente)
        if ep is not None:
            return erreur(self.t, "empreinte_differente",
                          f"le certificat présenté (SHA-256 {ep.vue}) n'est pas celui qui a été approuvé : aucune "
                          "donnée envoyée")
        if _cause(e, ssl.SSLCertVerificationError) is not None:
            return erreur(self.t, "certificat_refuse",
                          "le certificat présenté n'est pas reconnu par les autorités configurées : aucune donnée "
                          "envoyée")
        if _cause(e, httpx.TimeoutException) is not None:
            return erreur(self.t, "injoignable", "délai dépassé")
        return erreur(self.t, "injoignable", f"connexion impossible ({type(e).__name__} : {nettoyer(e, self.secrets)})")


def _der_presente(r: httpx.Response) -> bytes | None:
    flux = r.extensions.get("network_stream")
    ssl_obj = flux.get_extra_info("ssl_object") if flux is not None else None
    return ssl_obj.getpeercert(True) if ssl_obj is not None else None


def liste_bornee(type_: str, valeur, quoi: str) -> list:
    if not isinstance(valeur, list):
        raise erreur(type_, "reponse_invalide", f"{quoi} : liste attendue")
    if len(valeur) > LIMITE_ELEMENTS:
        raise erreur(type_, "reponse_invalide", f"{quoi} : plus de {LIMITE_ELEMENTS} éléments")
    return valeur


def texte(type_: str, valeur, quoi: str, maxi: int = 512) -> str:
    if not isinstance(valeur, str) or not valeur or len(valeur) > maxi:
        raise erreur(type_, "reponse_invalide", f"{quoi} : texte attendu")
    return valeur


def entier(type_: str, valeur, quoi: str, mini: int | None = None, maxi: int | None = None) -> int:
    if isinstance(valeur, bool) or not isinstance(valeur, int) or (mini is not None and valeur < mini) or \
            (maxi is not None and valeur > maxi):
        raise erreur(type_, "reponse_invalide", f"{quoi} : entier attendu")
    return valeur
