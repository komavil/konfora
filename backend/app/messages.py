# SPDX-License-Identifier: AGPL-3.0-or-later
"""Messages d'erreur FR/EN propres à konfora, ajoutés à la table du socle (ksocle.admin.messages.MESSAGES) : l'API
répond `{"detail": <message dans la langue de la requête>, "key": <clé stable>}`, jamais une trace brute.

Les erreurs des moteurs (connecteur, SSH, import, correction) portent une clé précise (`connecteur.proxmox.auth_refusee`,
`correction.etat_change`…) et un détail technique ; la clé est rattachée ici à sa famille, le détail est ajouté au
message."""
from __future__ import annotations

from ksocle.admin.messages import MESSAGES, Refus

from .textes import traduire

PROPRES: dict[str, tuple[str, str]] = {
    "kf.introuvable": ("{quoi} introuvable", "{quoi} not found"),
    "kf.invalide": ("Valeur invalide : {detail}", "Invalid value: {detail}"),
    "kf.existe": ("{quoi} existe déjà", "{quoi} already exists"),
    "kf.trop_gros": ("Contenu trop gros ({max})", "Content too large ({max})"),
    "kf.en_cours": ("Opération déjà en cours : {detail}", "Operation already in progress: {detail}"),
    "kf.identite_requise": ("Cible sans identité approuvée : relever puis approuver le certificat (TLS) ou la clé "
                            "d'hôte (SSH) de l'équipement",
                            "Target without an approved identity: read then approve the device certificate (TLS) or "
                            "host key (SSH)"),
    "kf.profil_defaut": ("Le profil par défaut ne se supprime pas", "The default profile cannot be deleted"),
    "correction.confirmation": ("Confirmation requise : retaper « {detail} »", "Confirmation required: type “{detail}”"),
    "correction.destination": ("Destination du journal à retaper : « {detail} »", "Type the log destination: “{detail}”"),
    "reglages.quatre_yeux_import": ("Ce fichier ou cette révision couperait la validation à quatre yeux : la couper d'abord dans Réglages",
                                    "This file or revision would turn off four-eyes approval: turn it off in Settings first"),
    "correction.quatre_yeux": ("Un autre administrateur que le demandeur doit valider cette correction",
                               "An administrator other than the requester must approve this correction"),
    "correction.sceau": ("L'aperçu validé n'est plus celui de la proposition : recharger l'aperçu",
                         "The approved preview no longer matches the proposal: reload the preview"),
    "correction.expiree": ("Proposition ou validation trop ancienne : la refaire",
                           "Proposal or approval too old: start again"),
    "correction.etat_change": ("La valeur a changé sur l'équipement depuis l'aperçu : rien n'a été appliqué",
                               "The value changed on the device since the preview: nothing was applied"),
    "correction.humain_requis": ("Valider ou appliquer une correction demande une personne connectée, pas un jeton "
                                 "d'API", "Approving or applying a correction requires a signed-in person, not an API "
                                 "token"),
    "correction.cible_changee": ("La cible a changé (hôte, port ou identité) depuis l'aperçu : rien n'a été appliqué",
                                 "The target changed (host, port or identity) since the preview: nothing was applied"),
    "import.format_plateforme": ("Ce format de fichier ne correspond pas à la plateforme de la cible : {detail}",
                                 "This file format does not match the target platform: {detail}"),
    "import.type_hors_plateforme": ("Fichier refusé : {detail}", "File refused: {detail}"),
    # familles des moteurs
    "connecteur": ("API de l'équipement : {detail}", "Device API: {detail}"),
    "collecte": ("Collecte : {detail}", "Collection: {detail}"),
    "import": ("Fichier importé : {detail}", "Imported file: {detail}"),
    "correction": ("Correction : {detail}", "Correction: {detail}"),
    "catalogue": ("Catalogue des règles : {detail}", "Rule catalog: {detail}"),
    "reglages": ("Réglages : {detail}", "Settings: {detail}"),
    "coffre": ("Coffre des secrets : {detail}", "Secret store: {detail}"),
    "certificat": ("Certificat illisible : {detail}", "Unreadable certificate: {detail}"),
}

QUOI = {
    "cible": ("Cible", "Target"), "objet": ("Objet", "Object"), "regle": ("Règle", "Rule"),
    "profil": ("Profil", "Profile"), "exception": ("Exception", "Exception"), "audit": ("Audit", "Audit"),
    "resultat": ("Résultat", "Finding"), "correction": ("Correction", "Correction"),
    "collecteur": ("Script de collecte", "Collection script"),
}


def installer() -> None:
    MESSAGES.update(PROPRES)


# champs des réponses écrits en français par les moteurs, traduits selon la langue de la requête (textes.py)
CHAMPS_MOTEUR = frozenset({"erreur", "detail", "message", "titre", "licence", "version", "editeur"})


def texte_saisi(d: dict) -> bool:
    """Motif saisi par le valideur : jamais traduit."""
    return d.get("etat") == "refusee"


class RefusMoteur(Refus):
    """Refus dont le détail vient d'un moteur, en français : traduit avec le message (textes.py)."""

    def corps(self, langue: str) -> dict:
        r = Refus(self.code, self.cle, **{k: traduire(v, langue) for k, v in self.params.items()})
        r.extra = self.extra
        return r.corps(langue)


def refus(code: int, cle: str, detail: str = "", **params) -> Refus:
    """Refus lisible : clé exacte si elle a un message, sinon sa famille (préfixe avant le premier point)."""
    famille = cle if cle in MESSAGES else cle.split(".", 1)[0]
    if famille not in MESSAGES:
        famille = "kf.invalide"
    r = RefusMoteur(code, famille, detail=detail, **params)
    r.extra = {"key": cle}
    return r


def introuvable(quoi: str) -> Refus:
    fr, en = QUOI.get(quoi, (quoi, quoi))
    from ksocle.admin.routes import LANGUE
    return Refus(404, "kf.introuvable", quoi=en if LANGUE.get() == "en" else fr)
