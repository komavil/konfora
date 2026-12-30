# SPDX-License-Identifier: AGPL-3.0-or-later
"""Réglages de konfora (section `settings` du fichier de configuration unique) et problèmes remontés à la page
Alertes du socle (e-mail à chaque nouveau problème, rapport du jour).

Les problèmes sont groupés (un pour les écarts critiques, un pour les cibles sous le seuil de score…) : cent écarts
sur le même parc font une alerte, pas cent e-mails."""
from __future__ import annotations

from .db import Base, dj, maintenant

REGLAGES_DEFAUT = {
    "intervalle_audit_h": 24,            # audit automatique de chaque cible active (collecte comprise)
    "delai_connexion_s": 15,             # délai des connexions aux équipements
    "seuil_score": 80,                   # alerte si le score d'une cible passe sous ce seuil
    "alerte_critique": True,             # alerte dès qu'un écart de gravité critique est relevé
    "quatre_yeux": False,                # le valideur d'une correction doit être un autre compte que le demandeur
    "validite_proposition_h": 24,        # au-delà, une proposition doit être refaite (aperçu périmé)
    "validite_validation_h": 4,          # au-delà, une validation non appliquée doit être refaite
    "conservation_jours": 400,           # historique des audits (le dernier de chaque cible est toujours gardé)
}

SCHEMA_REGLAGES = {
    "type": "object", "additionalProperties": False,
    "properties": {
        "intervalle_audit_h": {"type": "integer", "minimum": 1, "maximum": 720},
        "delai_connexion_s": {"type": "integer", "minimum": 2, "maximum": 120},
        "seuil_score": {"type": "integer", "minimum": 0, "maximum": 100},
        "alerte_critique": {"type": "boolean"},
        "quatre_yeux": {"type": "boolean"},
        "validite_proposition_h": {"type": "integer", "minimum": 1, "maximum": 168},
        "validite_validation_h": {"type": "integer", "minimum": 1, "maximum": 72},
        "conservation_jours": {"type": "integer", "minimum": 30, "maximum": 3650},
    },
}

TITRES = {
    "critique": ("{n} écart(s) critique(s) : {liste}", "{n} critical finding(s): {liste}"),
    "score": ("{n} cible(s) sous le seuil de score ({seuil} %) : {liste}",
              "{n} target(s) below the score threshold ({seuil}%): {liste}"),
    "cibles_erreur": ("{n} cible(s) non auditée(s) : {liste}", "{n} target(s) could not be audited: {liste}"),
    "identite": ("{n} cible(s) présentent un certificat ou une clé d'hôte non approuvés (connexion refusée) : {liste}",
                 "{n} target(s) present an unapproved certificate or host key (connection refused): {liste}"),
    "exceptions": ("{n} exception(s) expirée(s) : {liste}", "{n} expired exception(s): {liste}"),
    "corrections": ("{n} correction(s) en échec : {liste}", "{n} failed correction(s): {liste}"),
    "attente": ("{n} correction(s) attendent une validation", "{n} correction(s) awaiting approval"),
}


def valider_reglages(d: dict) -> dict:
    """Contrôle côté serveur (types et bornes du schéma) ; ValueError avec un message lisible."""
    if not isinstance(d, dict):
        raise ValueError("réglages : objet attendu")
    r = dict(REGLAGES_DEFAUT)
    for k, v in d.items():
        if k not in REGLAGES_DEFAUT:
            raise ValueError(f"réglage inconnu : {k}")
        p = SCHEMA_REGLAGES["properties"][k]
        if p["type"] == "boolean":
            if not isinstance(v, bool):
                raise ValueError(f"{k} : vrai ou faux")
        elif not isinstance(v, int) or isinstance(v, bool) or not p["minimum"] <= v <= p["maximum"]:
            raise ValueError(f"{k} : entier de {p['minimum']} à {p['maximum']}")
        r[k] = v
    return r


def _liste(noms: list[str], n: int = 5) -> str:
    return ", ".join(noms[:n]) + (f" (+{len(noms) - n})" if len(noms) > n else "")


def derniers_audits(base: Base) -> list[dict]:
    """Dernier audit réussi de chaque cible active."""
    return base.lire("SELECT a.*, c.nom AS cible, c.plateforme FROM audits a JOIN cibles c ON c.id=a.cible_id "
                     "WHERE c.actif=1 AND a.id IN (SELECT max(id) FROM audits WHERE etat='ok' GROUP BY cible_id)")


def problemes(base: Base, reglages: dict, catalogue) -> list[dict]:
    p = []
    derniers = derniers_audits(base)
    if reglages.get("alerte_critique", True) and derniers:
        ids = ",".join(str(int(a["id"])) for a in derniers)
        crit = []
        for r in base.lire(f"SELECT r.regle_id, r.objet_nom, c.nom AS cible FROM resultats r JOIN audits a ON "
                           f"a.id=r.audit_id JOIN cibles c ON c.id=a.cible_id WHERE r.audit_id IN ({ids}) AND "
                           f"r.statut='ecart' ORDER BY c.nom, r.objet_nom"):
            g = catalogue.regles.get(r["regle_id"])
            if g is not None and g.gravite == "critique":
                crit.append(f"{r['cible']} — {r['objet_nom']} — {r['regle_id']}")
        if crit:
            p.append({"cle": "critique", "niveau": "danger", "code": "critique",
                      "params": {"n": len(crit), "liste": _liste(crit)}})
    seuil = reglages.get("seuil_score", 80)
    bas = [f"{a['cible']} ({a['score']:g} %)" for a in derniers if a["score"] is not None and a["score"] < seuil]
    if bas:
        p.append({"cle": "score", "niveau": "warn", "code": "score",
                  "params": {"n": len(bas), "seuil": seuil, "liste": _liste(bas)}})
    err = base.lire("SELECT nom, erreur_cle FROM cibles WHERE actif=1 AND etat='erreur' ORDER BY nom")
    ident = [c["nom"] for c in err if (c["erreur_cle"] or "").endswith(("empreinte_differente",
                                                                         "cle_hote_differente"))]
    autres = [c["nom"] for c in err if c["nom"] not in ident]
    if ident:
        p.append({"cle": "identite", "niveau": "danger", "code": "identite",
                  "params": {"n": len(ident), "liste": _liste(ident)}})
    if autres:
        p.append({"cle": "cibles_erreur", "niveau": "warn", "code": "cibles_erreur",
                  "params": {"n": len(autres), "liste": _liste(autres)}})
    t = maintenant()
    exp = base.lire("SELECT regle_id FROM exceptions WHERE actif=1 AND expire IS NOT NULL AND expire<=? AND "
                    "expire>?", (t, t - 30 * 86400))
    if exp:
        p.append({"cle": "exceptions", "niveau": "warn", "code": "exceptions",
                  "params": {"n": len(exp), "liste": _liste([e["regle_id"] for e in exp])}})
    ech = base.lire("SELECT objet_nom, regle_id FROM corrections WHERE etat='echec' AND applique_le>?",
                    (t - 7 * 86400,))
    if ech:
        p.append({"cle": "corrections", "niveau": "danger", "code": "corrections",
                  "params": {"n": len(ech), "liste": _liste([f"{e['objet_nom']} — {e['regle_id']}" for e in ech])}})
    att = base.un("SELECT count(*) AS n FROM corrections WHERE etat='proposee'")["n"]
    if att:
        p.append({"cle": "attente", "niveau": "info", "code": "attente", "params": {"n": att}})
    return p


def rapport(base: Base, reglages: dict, catalogue, langue: str) -> tuple[str, str]:
    ps = problemes(base, reglages, catalogue)
    derniers = derniers_audits(base)
    scores = [a["score"] for a in derniers if a["score"] is not None]
    moyen = f"{sum(scores) / len(scores):.0f}" if scores else "—"
    if langue == "en":
        titre = f"konfora — daily report: {len(derniers)} target(s) audited, score {moyen}, {len(ps)} problem(s)"
        lignes = [TITRES[p["code"]][1].format(**p["params"]) for p in ps] or ["Nothing to report."]
    else:
        titre = f"konfora — rapport du jour : {len(derniers)} cible(s) auditée(s), score {moyen}, {len(ps)} problème(s)"
        lignes = [TITRES[p["code"]][0].format(**p["params"]) for p in ps] or ["Rien à signaler."]
    return titre, "\n".join(f"- {x}" for x in lignes) + "\n"


def tendance(base: Base, jours: int = 30) -> list[dict]:
    """Score moyen par jour (derniers audits réussis de chaque jour), sur `jours` jours."""
    debut = maintenant() - jours * 86400
    lignes = base.lire("SELECT date(debut, 'unixepoch', 'localtime') AS jour, avg(score) AS score, count(*) AS n "
                       "FROM audits WHERE etat='ok' AND score IS NOT NULL AND debut>=? GROUP BY jour ORDER BY jour",
                       (debut,))
    return [{"jour": x["jour"], "score": round(x["score"], 1), "audits": x["n"]} for x in lignes]


def totaux_parc(base: Base) -> dict:
    """Agrégat des derniers audits : statuts et poids par gravité, score du parc (même formule que par cible)."""
    somme: dict = {}
    for a in derniers_audits(base):
        t = dj(a["totaux"], {})
        for k in ("conforme", "ecart", "inconnu", "na", "exception"):
            somme[k] = somme.get(k, 0) + int(t.get(k, 0))
        for g, d in (t.get("par_gravite") or {}).items():
            pg = somme.setdefault("par_gravite", {}).setdefault(g, {})
            for k, v in d.items():
                pg[k] = pg.get(k, 0) + int(v)
    return somme
