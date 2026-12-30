# SPDX-License-Identifier: AGPL-3.0-or-later
"""Collecte et audit : relève les objets d'une cible (connecteur ou fichier importé), range leurs faits, puis évalue
les règles du profil de la cible et enregistre un audit (résultats, totaux, score).

Une collecte ratée garde le dernier relevé, note l'erreur sur la cible et enregistre un audit « erreur » sans
résultat : un équipement injoignable ne paraît jamais conforme."""
from __future__ import annotations

import logging
import time

from . import moteur
from ksocle.appliance import travaux
from .catalogue import POIDS, Catalogue, valider_valeur_param
from .coffre import Coffre
from .connecteurs import ErreurConnecteur, Objet, charger, echeance_collecte
from .db import Base, dj, j, maintenant

log = logging.getLogger("konfora.audit")


class Auditeur:
    def __init__(self, base: Base, coffre: Coffre, cat: Catalogue):
        self.base, self.coffre, self.cat = base, coffre, cat

    # ------------------------------------------------------------------ cibles et profils
    def secret(self, cible: dict) -> dict:
        return self.coffre.dechiffrer(cible.get("secret"), f"cibles:secret:{cible['id']}") or {}

    def connecteur(self, cible: dict):
        types = charger()
        if cible["type"] not in types:
            raise ErreurConnecteur("connecteur.type_inconnu", f"type de cible inconnu : {cible['type']}")
        c = dict(cible)
        c["options"] = dj(cible.get("options"), {})
        return types[cible["type"]](c, self.secret(cible))

    def profil(self, cible: dict | None) -> dict:
        p = None
        if cible and cible.get("profil_id"):
            p = self.base.un("SELECT * FROM profils WHERE id=?", (cible["profil_id"],))
        if p is None:
            p = self.base.un("SELECT * FROM profils WHERE defaut=1 ORDER BY id LIMIT 1")
        if p is None:
            return {"id": None, "nom": "", "choix": {}}
        return p | {"choix": dj(p["choix"], {})}

    def regles_effectives(self, profil: dict) -> dict[str, tuple]:
        """{id: (règle, paramètres effectifs)} des règles actives du profil (choix du profil, sinon catalogue)."""
        sortie = {}
        for r in self.cat.regles.values():
            ch = profil["choix"].get(r.id) or {}
            if not ch.get("actif", r.actif_defaut):
                continue
            params = {k: p["defaut"] for k, p in r.parametres.items()}
            for k, v in (ch.get("parametres") or {}).items():
                if k in r.parametres:
                    try:
                        params[k] = valider_valeur_param(r.parametres[k], v)
                    except ValueError:
                        log.warning("profil %s : paramètre %s.%s ignoré (invalide)", profil.get("nom"), r.id, k)
            sortie[r.id] = (r, params)
        return sortie

    # ------------------------------------------------------------------ objets
    def ranger(self, cible_id: int, objets: list[Objet]) -> dict:
        """Range les objets relevés ; ceux qui ne sont plus vus passent « absents » (gardés pour l'historique)."""
        t = maintenant()
        vus, nouveaux = set(), 0
        with self.base.transaction() as tx:
            for o in objets:
                r = tx.execute("SELECT id FROM objets WHERE cible_id=? AND type=? AND ref=?",
                               (cible_id, o.type, o.ref)).fetchone()
                if r is None:
                    oid = tx.execute("INSERT INTO objets (cible_id, type, ref, nom, faits, present, premier_vu, "
                                     "dernier_vu) VALUES (?,?,?,?,?,1,?,?)",
                                     (cible_id, o.type, o.ref, o.nom[:200], j(o.faits), t, t)).lastrowid
                    nouveaux += 1
                else:
                    oid = r["id"]
                    tx.execute("UPDATE objets SET nom=?, faits=?, present=1, dernier_vu=? WHERE id=?",
                               (o.nom[:200], j(o.faits), t, oid))
                vus.add(oid)
            for r in tx.execute("SELECT id FROM objets WHERE cible_id=? AND present=1", (cible_id,)).fetchall():
                if r["id"] not in vus:
                    tx.execute("UPDATE objets SET present=0 WHERE id=?", (r["id"],))
        return {"objets": len(vus), "nouveaux": nouveaux}

    def collecter(self, cible: dict) -> dict:
        """Relève la cible par son connecteur ; {"etat": "ok", …} ou {"etat": "erreur", "cle", "detail"}."""
        if cible["type"] == "import":
            return {"etat": "ok", "objets": self.base.un("SELECT count(*) AS n FROM objets WHERE cible_id=? AND "
                                                         "present=1", (cible["id"],))["n"], "import": True}
        self.base.ecrire("UPDATE cibles SET derniere_tentative=? WHERE id=?", (maintenant(), cible["id"]))
        try:
            with echeance_collecte():
                objets = self.connecteur(cible).collecter()
        except ErreurConnecteur as e:
            self._erreur(cible["id"], e.cle, e.detail)
            return {"etat": "erreur", "cle": e.cle, "detail": e.detail}
        except Exception as e:            # jamais de trace brute vers l'interface ; détail au journal
            log.exception("collecte de la cible %s", cible["id"])
            self._erreur(cible["id"], "collecte.echec", f"erreur inattendue ({type(e).__name__})")
            return {"etat": "erreur", "cle": "collecte.echec", "detail": type(e).__name__}
        from .imports import ErreurImport, controler_objets
        try:
            controler_objets(objets)
        except ErreurImport as e:
            self._erreur(cible["id"], "collecte.invalide", e.detail)
            return {"etat": "erreur", "cle": "collecte.invalide", "detail": e.detail}
        bilan = self.ranger(cible["id"], objets)
        self.base.ecrire("UPDATE cibles SET derniere_collecte=?, etat='ok', erreur_cle=NULL, erreur=NULL WHERE id=?",
                         (maintenant(), cible["id"]))
        return {"etat": "ok", **bilan}

    def _erreur(self, cid: int, cle: str, detail: str) -> None:
        self.base.ecrire("UPDATE cibles SET derniere_collecte=?, etat='erreur', erreur_cle=?, erreur=? WHERE id=?",
                         (maintenant(), cle, detail[:500], cid))

    def importer(self, cible: dict, objets: list[Objet]) -> dict:
        bilan = self.ranger(cible["id"], objets)
        self.base.ecrire("UPDATE cibles SET derniere_collecte=?, etat='ok', erreur_cle=NULL, erreur=NULL WHERE id=?",
                         (maintenant(), cible["id"]))
        return bilan

    # ------------------------------------------------------------------ évaluation
    def exceptions_actives(self, cible_id: int) -> list[dict]:
        t = maintenant()
        return self.base.lire("SELECT * FROM exceptions WHERE actif=1 AND (cible_id IS NULL OR cible_id=?) AND "
                              "(expire IS NULL OR expire>?)", (cible_id, t))

    @staticmethod
    def _exception(excs: list[dict], regle_id: str, ref: str) -> dict | None:
        for e in excs:
            if e["regle_id"] == regle_id and (e["objet_ref"] in (None, "") or e["objet_ref"] == ref):
                return e
        return None

    def evaluer_objet(self, objet: dict, regles: dict, excs: list[dict]) -> list[dict]:
        faits = dj(objet["faits"], {})
        sortie = []
        for rid, (r, params) in regles.items():
            if r.objet != objet["type"]:
                continue
            statut, vu, attendu = moteur.evaluer(r, faits, params)
            e = self._exception(excs, rid, objet["ref"]) if statut == "ecart" else None
            sortie.append({"regle_id": rid, "statut": "exception" if e else statut, "vu": vu, "attendu": attendu,
                           "exception_id": e["id"] if e else None, "gravite": r.gravite})
        return sortie

    def auditer(self, cible_id: int, declencheur: str = "manuel", auteur: str = "") -> dict:
        with travaux.en_cours("audit"):
            return self._auditer(cible_id, declencheur, auteur)

    def _auditer(self, cible_id: int, declencheur: str, auteur: str) -> dict:
        cible = self.base.un("SELECT * FROM cibles WHERE id=?", (cible_id,))
        if cible is None:
            raise KeyError(cible_id)
        profil = self.profil(cible)
        aid = self.base.ecrire("INSERT INTO audits (cible_id, profil_id, debut, etat, declencheur, auteur, catalogue) "
                               "VALUES (?,?,?, 'en_cours', ?,?,?)",
                               (cible_id, profil["id"], maintenant(), declencheur, auteur, self.cat.version))
        c = self.collecter(cible)
        if c["etat"] != "ok":
            self.base.ecrire("UPDATE audits SET fin=?, etat='erreur', erreur_cle=?, erreur=? WHERE id=?",
                             (maintenant(), c["cle"], str(c["detail"])[:500], aid))
            return {"id": aid, "etat": "erreur", "cle": c["cle"], "detail": c["detail"]}
        regles = self.regles_effectives(profil)
        excs = self.exceptions_actives(cible_id)
        tous = []
        with self.base.transaction() as tx:
            for o in tx.execute("SELECT * FROM objets WHERE cible_id=? AND present=1", (cible_id,)).fetchall():
                o = dict(o)
                for x in self.evaluer_objet(o, regles, excs):
                    tx.execute("INSERT INTO resultats (audit_id, objet_id, objet_ref, objet_nom, regle_id, statut, "
                               "vu, attendu, exception_id) VALUES (?,?,?,?,?,?,?,?,?)",
                               (aid, o["id"], o["ref"], o["nom"], x["regle_id"], x["statut"], j(x["vu"]),
                                j(x["attendu"]), x["exception_id"]))
                    tous.append(x)
        t = moteur.totaux(tous, POIDS)
        self.base.ecrire("UPDATE audits SET fin=?, etat='ok', score=?, totaux=? WHERE id=?",
                         (maintenant(), t["score"], j(t), aid))
        return {"id": aid, "etat": "ok", "score": t["score"], "totaux": t, "objets": c.get("objets")}

    def reevaluer_regle(self, objet_id: int, regle_id: str) -> str:
        """Statut actuel d'une règle sur un objet (après une correction et une nouvelle collecte)."""
        o = self.base.un("SELECT o.*, c.profil_id FROM objets o JOIN cibles c ON c.id=o.cible_id WHERE o.id=?",
                         (objet_id,))
        if o is None:
            return "inconnu"
        regles = self.regles_effectives(self.profil(o))
        if regle_id not in regles:
            r = self.cat.regles.get(regle_id)
            if r is None:
                return "inconnu"
            regles = {regle_id: (r, {k: p["defaut"] for k, p in r.parametres.items()})}
        r, params = regles[regle_id]
        return moteur.evaluer(r, dj(o["faits"], {}), params)[0]

    def dernier_audit(self, cible_id: int) -> dict | None:
        return self.base.un("SELECT * FROM audits WHERE cible_id=? AND etat='ok' ORDER BY id DESC LIMIT 1",
                            (cible_id,))

    def purger(self, jours: int) -> int:
        """Audits plus vieux que `jours` supprimés, sauf le dernier réussi de chaque cible."""
        limite = time.time() - jours * 86400
        return self.base.ecrire("DELETE FROM audits WHERE debut<? AND id NOT IN (SELECT max(id) FROM audits WHERE "
                                "etat='ok' GROUP BY cible_id)", (limite,))
