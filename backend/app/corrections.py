# SPDX-License-Identifier: AGPL-3.0-or-later
"""Corrections : proposées avec un aperçu, **jamais appliquées sans la validation explicite d'un administrateur**.

Cycle :
1. `proposer` (opérateur ou administrateur) : à partir d'un écart, construit l'aperçu — règle, objet, valeur relevée
   (relue en direct par l'API quand le mode est « api »), valeur visée, action et paramètres exacts, commandes
   équivalentes (citées), impact, redémarrage — et son **sceau** (SHA-256 de l'aperçu canonique) ; état `proposee`.
2. `valider` (administrateur) : l'administrateur renvoie le sceau de l'aperçu qu'il a sous les yeux (un aperçu
   recalculé entre-temps ne passe pas), retape le nom de l'objet (confirmation) et, pour un compte local, son mot de
   passe ou un code TOTP (contrôlé par l'API) ; en mode « quatre yeux » le valideur doit être un autre compte que le
   demandeur ; état `validee`. Une proposition trop ancienne (réglage `validite_proposition_h`) doit être refaite.
3. `appliquer` (administrateur, mode « api » seulement, dans le délai `validite_validation_h`) : relit la valeur
   actuelle ; si elle n'est plus celle de l'aperçu (quelqu'un a changé l'équipement entre-temps), rien n'est appliqué
   (`echec`, clé `correction.etat_change`) ; sinon le connecteur applique l'action, la cible est relevée de nouveau et
   la règle réévaluée (`verification`) ; état `appliquee` ou `echec`.
   Mode « manuel » : l'exploitant passe lui-même les commandes ; `verifier` relève la cible et réévalue la règle ;
   conforme → `appliquee`.
4. `refuser` / `annuler` (administrateur) avant application ; la base n'accepte le changement que si la correction
   est encore proposée ou validée (jamais pendant une application).

Le sceau couvre aussi l'identité de la cible (hôte, port, empreinte TLS ou clé d'hôte SSH) : une cible repointée
entre la validation et l'application n'est jamais modifiée (`correction.cible_changee`).

Tout passage est inscrit au journal d'audit du socle par l'appelant (main.py)."""
from __future__ import annotations

import hashlib
import json

from . import moteur
from ksocle.appliance import travaux
from .audit import Auditeur
from .connecteurs import ErreurConnecteur
from .db import Base, dj, j, maintenant


class ErreurCorrection(Exception):
    def __init__(self, cle: str, detail: str = "", code: int = 409):
        super().__init__(detail or cle)
        self.cle, self.detail, self.code = cle, detail, code


def identite_cible(cible: dict) -> dict:
    """Ce qui désigne l'équipement réellement visé : figé dans l'aperçu scellé, comparé avant d'appliquer."""
    d = {k: cible.get(k) for k in ("type", "hote", "port", "verification", "empreinte", "cle_hote")}
    pem = cible.get("autorites_pem") or ""
    d["autorites"] = hashlib.sha256(pem.encode()).hexdigest()[:16] if pem else None
    return d


def sceau(apercu: dict) -> str:
    return hashlib.sha256(json.dumps(apercu, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":")).encode()).hexdigest()


def _visee(regle, attendu: dict, params: dict):
    """Valeur visée par la correction : paramètre « valeur » de l'action, sinon la valeur du test quand elle est
    unique (eq, ou premier choix d'un « in »)."""
    corr = regle.correction or {}
    p = corr.get("params") or {}
    if "valeur" in p:
        v = p["valeur"]
        return attendu.get("valeur") if v == "$valeur" else moteur.resoudre(v, params)
    op, v = attendu.get("op"), attendu.get("valeur")
    if op == "eq":
        return v
    if op == "in" and isinstance(v, list) and v:
        return v[0]
    if op in ("le", "ge"):
        return v
    if op == "between" and isinstance(v, list):
        return v[1]
    if op == "absent":
        return None
    return {"op": op, "valeur": v}


class Corrections:
    def __init__(self, base: Base, auditeur: Auditeur, reglages):
        self.base, self.aud, self.reglages = base, auditeur, reglages     # reglages() -> dict

    # ------------------------------------------------------------------ proposer
    def proposer(self, resultat_id: int, demandeur: str) -> dict:
        res = self.base.un("SELECT r.*, a.cible_id FROM resultats r JOIN audits a ON a.id=r.audit_id WHERE r.id=?",
                           (resultat_id,))
        if res is None:
            raise ErreurCorrection("correction.resultat_introuvable", code=404)
        if res["statut"] != "ecart":
            raise ErreurCorrection("correction.pas_un_ecart", "seul un écart se corrige")
        regle = self.aud.cat.regles.get(res["regle_id"])
        if regle is None or not regle.correction:
            raise ErreurCorrection("correction.sans_correction", "cette règle ne propose pas de correction")
        cible = self.base.un("SELECT * FROM cibles WHERE id=?", (res["cible_id"],))
        objet = self.base.un("SELECT * FROM objets WHERE id=?", (res["objet_id"],)) if res["objet_id"] else None
        if cible is None or objet is None:
            raise ErreurCorrection("correction.objet_absent", "l'objet n'existe plus sur la cible", 404)
        if self.base.un("SELECT 1 FROM corrections WHERE objet_id=? AND regle_id=? AND etat IN ('proposee','validee')",
                        (objet["id"], regle.id)):
            raise ErreurCorrection("correction.deja_proposee", "une correction est déjà en cours pour cet écart")
        profil = self.aud.profil(cible)
        _, params = self.aud.regles_effectives(profil).get(regle.id, (regle, {k: p["defaut"] for k, p in
                                                                          regle.parametres.items()}))
        attendu = dj(res["attendu"], {})
        avant = dj(res["vu"])
        corr = regle.correction
        action_params = {k: (attendu.get("valeur") if v == "$valeur" else moteur.resoudre(v, params))
                         for k, v in (corr.get("params") or {}).items()}
        lu_en_direct = False
        if corr["mode"] == "api":
            try:
                avant = self.aud.connecteur(cible).lire(objet["ref"], corr["action"], action_params)
                lu_en_direct = True
            except ErreurConnecteur as e:
                raise ErreurCorrection(e.cle, f"valeur actuelle illisible : {e.detail}", 502) from None
        visee = _visee(regle, attendu, params)
        valeurs = {k: v for k, v in params.items()} | {k: v for k, v in action_params.items()} | \
            {"objet": objet["nom"], "nom": objet["nom"], "ref": objet["ref"], "valeur": visee if not isinstance(visee, dict) else ""}
        commandes = [{"langage": c["langage"], "texte": moteur.commande_apercu(c["langage"], c["texte"], valeurs)}
                     for c in corr.get("commandes") or []]
        apercu = {
            "regle": {"id": regle.id, "titre": regle.titre, "gravite": regle.gravite, "fait": regle.fait,
                      "references": regle.references},
            "cible": {"id": cible["id"], "nom": cible["nom"], "type": cible["type"],
                      "identite": identite_cible(cible)},
            "objet": {"id": objet["id"], "type": objet["type"], "ref": objet["ref"], "nom": objet["nom"]},
            "avant": avant, "apres": visee, "attendu": attendu, "lu_en_direct": lu_en_direct,
            "mode": corr["mode"], "action": corr.get("action"), "parametres": action_params,
            "commandes": commandes, "etapes": corr.get("etapes"), "impact": corr.get("impact"),
            "redemarrage": corr.get("redemarrage", False), "catalogue": self.aud.cat.version,
        }
        s = sceau(apercu)
        cid = self.base.ecrire(
            "INSERT INTO corrections (cible_id, objet_id, objet_ref, objet_nom, regle_id, mode, action, parametres, "
            "apercu, sceau, etat, demandeur, cree) VALUES (?,?,?,?,?,?,?,?,?,?, 'proposee', ?,?)",
            (cible["id"], objet["id"], objet["ref"], objet["nom"], regle.id, corr["mode"], corr.get("action"),
             j(action_params), j(apercu), s, demandeur, maintenant()))
        return self.lire(cid)

    # ------------------------------------------------------------------ lire
    def reprendre(self) -> int:
        """Au démarrage : correction coupée au milieu par un arrêt (alimentation, redémarrage). L'écriture a pu passer ou
        non : l'état le dit au lieu de rester « en cours » pour toujours ; un nouvel audit tranche."""
        return self.base.ecrire("UPDATE corrections SET etat='echec', applique_le=?, erreur_cle='correction.interrompue', "
                                "erreur='service arrêté pendant la correction' WHERE etat='en_cours'", (maintenant(),))

    def lire(self, cid: int) -> dict:
        c = self.base.un("SELECT * FROM corrections WHERE id=?", (cid,))
        if c is None:
            raise ErreurCorrection("correction.introuvable", code=404)
        c["apercu"] = dj(c["apercu"], {})
        c["parametres"] = dj(c["parametres"], {})
        c["message"] = _message_lu(c.get("message"))
        c["expire"] = self._echeance(c)
        return c

    def _echeance(self, c: dict) -> float | None:
        r = self.reglages()
        if c["etat"] == "proposee":
            return c["cree"] + r["validite_proposition_h"] * 3600
        if c["etat"] == "validee":
            return (c["valide_le"] or c["cree"]) + r["validite_validation_h"] * 3600
        return None

    def _etat(self, cid: int, attendus: tuple[str, ...]) -> dict:
        c = self.lire(cid)
        if c["etat"] not in attendus:
            raise ErreurCorrection("correction.etat", f"correction « {c['etat']} »")
        if c["expire"] is not None and maintenant() > c["expire"]:
            raise ErreurCorrection("correction.expiree", "proposition ou validation trop ancienne : la refaire")
        return c

    # ------------------------------------------------------------------ valider / refuser / annuler
    def valider(self, cid: int, valideur: str, sceau_vu: str, confirmation: str, destination: str | None = None) -> dict:
        c = self._etat(cid, ("proposee",))
        if not isinstance(sceau_vu, str) or sceau_vu != c["sceau"] or sceau(c["apercu"]) != c["sceau"]:
            raise ErreurCorrection("correction.sceau", "l'aperçu validé n'est pas celui de la proposition", 400)
        if str(confirmation or "").strip() != c["objet_nom"]:
            raise ErreurCorrection("correction.confirmation", c["objet_nom"], 400)
        d = (c["parametres"] or {}).get("destination")          # envoi du journal vers un autre serveur : adresse retapée (KF-ATK-07)
        if d and str(destination or "").strip() != str(d):
            raise ErreurCorrection("correction.destination", str(d), 400)
        if self.reglages()["quatre_yeux"] and valideur == c["demandeur"]:
            raise ErreurCorrection("correction.quatre_yeux", "un autre administrateur doit valider", 403)
        n = self.base.ecrire("UPDATE corrections SET etat='validee', valideur=?, valide_le=? WHERE id=? AND "
                             "etat='proposee'", (valideur, maintenant(), cid))
        if not n:
            raise ErreurCorrection("correction.etat", "correction modifiée entre-temps")
        return self.lire(cid)

    def refuser(self, cid: int, auteur: str, motif: str = "") -> dict:
        self._etat_sans_delai(cid, ("proposee", "validee"))
        if not self.base.ecrire("UPDATE corrections SET etat='refusee', valideur=?, valide_le=?, message=? WHERE id=? "
                                "AND etat IN ('proposee','validee')", (auteur, maintenant(), str(motif)[:500], cid)):
            raise ErreurCorrection("correction.etat", "correction modifiée entre-temps")      # KF-APP-07
        return self.lire(cid)

    def annuler(self, cid: int, auteur: str, admin: bool) -> dict:
        c = self._etat_sans_delai(cid, ("proposee", "validee"))
        if not admin and c["demandeur"] != auteur:
            raise ErreurCorrection("correction.pas_demandeur", "seul le demandeur ou un administrateur annule", 403)
        if not self.base.ecrire("UPDATE corrections SET etat='annulee', message=? WHERE id=? AND "
                                "etat IN ('proposee','validee')", (f"annulée par {auteur}", cid)):
            raise ErreurCorrection("correction.etat", "correction modifiée entre-temps")      # KF-APP-07
        return self.lire(cid)

    def _etat_sans_delai(self, cid: int, attendus: tuple[str, ...]) -> dict:
        c = self.lire(cid)
        if c["etat"] not in attendus:
            raise ErreurCorrection("correction.etat", f"correction « {c['etat']} »")
        return c

    # ------------------------------------------------------------------ appliquer / vérifier
    def appliquer(self, cid: int, auteur: str) -> dict:
        with travaux.en_cours("correction"):         # pas de redémarrage planifié entre l'écriture et la relecture
            return self._appliquer(cid, auteur)

    def _appliquer(self, cid: int, auteur: str) -> dict:
        c = self._etat(cid, ("validee",))
        if c["mode"] != "api":
            raise ErreurCorrection("correction.manuelle", "correction manuelle : passer les commandes puis vérifier")
        # une seule application : l'état passe « en_cours » de façon atomique
        if not self.base.ecrire("UPDATE corrections SET etat='en_cours', applique_par=? WHERE id=? AND etat='validee'",
                                (auteur, cid)):
            raise ErreurCorrection("correction.etat", "correction déjà en cours d'application")
        cible = self.base.un("SELECT * FROM cibles WHERE id=?", (c["cible_id"],))
        if cible is None or identite_cible(cible) != (c["apercu"].get("cible") or {}).get("identite"):
            return self._fin(cid, "echec", "correction.cible_changee",           # revue 0.0.1 KF-APP-05
                             "la cible a changé (hôte, port ou identité) depuis l'aperçu : rien n'a été appliqué")
        try:
            conn = self.aud.connecteur(cible)
            actuel = conn.lire(c["objet_ref"], c["action"], c["parametres"])
            if j(actuel) != j(c["apercu"]["avant"]):
                return self._fin(cid, "echec", "correction.etat_change",
                                 "la valeur a changé sur l'équipement depuis l'aperçu : rien n'a été appliqué")
            message = conn.appliquer(c["objet_ref"], c["action"], c["parametres"])
        except ErreurConnecteur as e:
            return self._fin(cid, "echec", e.cle, e.detail)
        except Exception as e:
            import logging
            logging.getLogger("konfora.corrections").exception("application de la correction %s", cid)
            return self._fin(cid, "echec", "correction.echec", f"erreur inattendue ({type(e).__name__})")
        verif = self._verifier(cible, c)
        return self._fin(cid, "appliquee", None, None, message=_message_ecrit(message), verification=verif)

    def verifier(self, cid: int, auteur: str) -> dict:
        """Correction manuelle : relève la cible et réévalue la règle ; conforme → appliquée."""
        with travaux.en_cours("audit"):
            return self._verifier_manuelle(cid, auteur)

    def _verifier_manuelle(self, cid: int, auteur: str) -> dict:
        c = self._etat_sans_delai(cid, ("validee", "appliquee"))
        cible = self.base.un("SELECT * FROM cibles WHERE id=?", (c["cible_id"],))
        verif = self._verifier(cible, c)
        if c["etat"] == "validee" and verif == "conforme":
            self.base.ecrire("UPDATE corrections SET etat='appliquee', applique_par=?, applique_le=? WHERE id=? AND "
                             "etat='validee'", (auteur, maintenant(), cid))
        self.base.ecrire("UPDATE corrections SET verification=? WHERE id=?", (verif, cid))
        return self.lire(cid)

    def _verifier(self, cible: dict, c: dict) -> str:
        r = self.aud.collecter(cible)
        if r["etat"] != "ok" or not c["objet_id"]:
            return "inconnu"
        return self.aud.reevaluer_regle(c["objet_id"], c["regle_id"])

    def _fin(self, cid: int, etat: str, cle, detail, message=None, verification=None) -> dict:
        self.base.ecrire("UPDATE corrections SET etat=?, applique_le=?, erreur_cle=?, erreur=?, message=?, "
                         "verification=? WHERE id=?",
                         (etat, maintenant(), cle, (detail or "")[:500] or None, message, verification, cid))
        return self.lire(cid)


def _message_ecrit(message) -> str:
    """Réponse de l'équipement à enregistrer : `{"fr": …, "en": …}` (connecteurs de konfora) gardé en JSON, sinon
    texte ; 500 caractères au plus par langue."""
    if isinstance(message, dict) and isinstance(message.get("fr"), str) and isinstance(message.get("en"), str):
        return j({"fr": message["fr"][:500], "en": message["en"][:500]})
    return str(message)[:500]


def _message_lu(v):
    """Inverse de `_message_ecrit` : dict FR/EN si le message en est un, texte sinon (motif de refus saisi, ancien
    message)."""
    if isinstance(v, str) and v.startswith('{"fr"'):
        d = dj(v, None)
        if isinstance(d, dict) and isinstance(d.get("fr"), str) and isinstance(d.get("en"), str):
            return {"fr": d["fr"], "en": d["en"]}
    return v
