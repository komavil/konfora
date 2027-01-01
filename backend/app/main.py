# SPDX-License-Identifier: AGPL-3.0-or-later
"""konfora — API FastAPI + interface : audit de conformité et de durcissement d'une infrastructure (hyperviseurs
VMware, Proxmox, Hyper-V, XCP-ng, KVM ; systèmes Linux et Windows Server ; BMC ; switchs), score, écarts, correction
proposée avec aperçu, appliquée seulement après la validation explicite d'un administrateur.

Administration commune : ksocle (copie figée dans app/_vendor) — premier démarrage, Accès & sécurité, Système,
Mises à jour, Sécurité, Configuration (fichier unique : section `settings`), Alertes, Journal d'audit, Sauvegarde de
l'application (.kbak), Ports, À propos. Tables du socle dans <données>/socle.sqlite, celles de konfora dans
<données>/konfora.sqlite.

API : /api/v1/* ; sans identité : 401 (public : /api/v1/health). Rôles : reader (consultation) ⊂ operator (+ lancer
un audit, importer un fichier de collecte, proposer une correction) ⊂ admin (tout le reste : cibles et identifiants,
profils, exceptions, validation / refus / application des corrections, réglages)."""
from __future__ import annotations

import asyncio
import csv
import functools
import datetime as dt
import hashlib
import inspect
import io
import ipaddress
import json
import logging
import os
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path

import ksocle
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from ksocle.admin import Appli, Socle, restauration_au_demarrage, assainir_au_demarrage
from ksocle.admin.scelles import exiger
from ksocle.admin.acces import verifier_mdp
from ksocle.admin.messages import Refus
from ksocle.admin.routes import LANGUE, lire_ports_js
from ksocle.cache import installer_cache

from . import catalogue as catalogue_mod
from . import identite, imports, messages, surveillance, textes
from ksocle.appliance import sante as sante_service
from ksocle.appliance import travaux
from .audit import Auditeur
from .coffre import Coffre, ErreurCoffre, cle_maitresse, verifier_temoin
from .connecteurs import ErreurConnecteur, charger
from .corrections import Corrections, ErreurCorrection
from .db import Base, chemin, dj, j, maintenant
from .ssh import normaliser_empreinte as normaliser_cle_hote
from .transport import normaliser_empreinte

VERSION = "0.0.1-alpha"
HERE = Path(__file__).resolve().parent
STATIC = HERE / "static"
# scripts de collecte : <dépôt>/collecteurs en développement, /app/app/collecteurs dans l'image
COLLECTEURS = HERE / "collecteurs" if (HERE / "collecteurs").is_dir() else HERE.parent.parent / "collecteurs"
MAX_CORPS = 2 * 1024 * 1024

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("konfora")
messages.installer()

HOTE_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
PLATEFORMES = catalogue_mod.PLATEFORMES


def secrets_en_fichiers(noms: tuple[str, ...], env=os.environ) -> None:
    """Secrets Docker : <NOM>_FILE lu au démarrage quand <NOM> est vide (4 Kio au plus, absent = erreur)."""
    for nom in noms:
        f = env.get(f"{nom}_FILE", "").strip()
        if not f or env.get(nom, "").strip():
            continue
        with open(f, "rb") as h:
            v = h.read(4097)
        if len(v) > 4096:
            raise RuntimeError(f"{nom}_FILE : fichier de plus de 4 Kio")
        env[nom] = v.decode().strip()


secrets_en_fichiers(("KONFORA_CLE_PASSERELLE",))


def donnees() -> Path:
    return Path(os.environ.get("KONFORA_DONNEES") or "/data")


# ---------------------------------------------------------------------------------------------- assemblage
DONNEES = donnees()
DONNEES.mkdir(parents=True, exist_ok=True)
os.environ["KONFORA_DONNEES"] = str(DONNEES)
os.environ.setdefault("KONFORA_DEPOT_MAJ", "komavil/konfora")
restauration_au_demarrage(DONNEES)                    # restauration posée en attente : avant d'ouvrir les bases
assainir_au_demarrage("konfora", DONNEES / "socle.sqlite")     # appliance : base écrite machine éteinte, avant de l'ouvrir
base = Base(chemin(DONNEES))
coffre = Coffre(cle_maitresse(DONNEES))
verifier_temoin(coffre, base)
TYPES = charger()
ACTIONS = {n: a for c in TYPES.values() for n, a in c.actions.items()}
CATALOGUE = catalogue_mod.charger(actions=ACTIONS)    # catalogue incohérent : le service ne démarre pas
imports.charger()
appli = Appli.depuis_env("konfora", VERSION, base=DONNEES / "socle.sqlite")
appli.confirmer_acces = True             # identité redemandée pour ouvrir un accès, changer ou lire une sauvegarde
appli.corps_max = MAX_CORPS
socle = Socle(appli, surveillance.TITRES)
socle.envois["/api/v1/imports/{cid}"] = None          # lu en flux et borné par la route (imports.LIMITE_FICHIER)
auditeur = Auditeur(base, coffre, CATALOGUE)


def reglages() -> dict:
    v = socle.stock.reglage("konfora_reglages") or {}
    try:
        return surveillance.valider_reglages(v)
    except ValueError:
        return dict(surveillance.REGLAGES_DEFAUT)


def _ecrire_reglages(v: dict) -> None:
    socle.stock.poser("konfora_reglages", surveillance.valider_reglages(v))


corrections = Corrections(base, auditeur, reglages)

if base.un("SELECT 1 FROM profils WHERE defaut=1") is None:
    t0 = maintenant()
    base.ecrire("INSERT OR IGNORE INTO profils (nom, description, choix, defaut, cree, modifie) VALUES "
                "('Référence', 'Règles du catalogue avec leurs valeurs par défaut', '{}', 1, ?, ?)", (t0, t0))

socle.config.section("settings", reglages, _ecrire_reglages, surveillance.SCHEMA_REGLAGES)


def _garder_quatre_yeux() -> None:
    """Import de configuration, retour à une révision : ils ne coupent jamais les quatre yeux. Seule la page Réglages le fait, avec une
    ré-authentification et une action à part au journal."""
    c = socle.config
    appliquer, defaire = c.appliquer, c.defaire

    def controler(voulu) -> None:
        s = voulu.get("settings") if isinstance(voulu, dict) else None
        if isinstance(s, dict) and s.get("quatre_yeux") is False and reglages()["quatre_yeux"]:
            raise messages.refus(409, "reglages.quatre_yeux_import")

    def appliquer_controle(jeton: str, *a, **k):
        controler((c._apercus.get(jeton or "") or {}).get("voulu"))
        return appliquer(jeton, *a, **k)

    def defaire_controle(rid: int, *a, **k):
        r = socle.stock.lire("SELECT avant FROM socle_revisions WHERE id=?", (rid,))
        controler(json.loads(r[0]["avant"]) if r else None)
        return defaire(rid, *a, **k)
    c.appliquer, c.defaire = appliquer_controle, defaire_controle


_garder_quatre_yeux()
socle.alertes.verifier = lambda: surveillance.problemes(base, reglages(), CATALOGUE)
socle.alertes.rapport_texte = lambda langue: surveillance.rapport(base, reglages(), CATALOGUE, langue)
socle.ports = lambda: lire_ports_js(STATIC / "ports-data.js")
socle.publiques |= {"/api/v1/health"}
socle.regles += [
    (("POST",), "/api/v1/run", "operator"),           # lancer un audit (une cible ou toutes)
    (("POST",), "/api/v1/imports", "operator"),       # importer le fichier d'un script de collecte
    (("POST",), "/api/v1/proposals", "operator"),     # proposer une correction (aperçu) ; valider = administrateur
    (("POST",), "/api/v1/corrections/", "admin"),
]


def _decrire(racine: Path) -> list:
    """Aperçu d'une sauvegarde (.kbak) : contenu de konfora.sqlite."""
    import sqlite3
    f = racine / "konfora.sqlite"
    if not f.is_file():
        return []
    c = sqlite3.connect(f"file:{f}?mode=ro", uri=True)
    try:
        return [(fr, en, c.execute(f"SELECT count(*) FROM {t}").fetchone()[0])
                for t, fr, en in (("cibles", "Cibles", "Targets"), ("objets", "Objets audités", "Audited objects"),
                                  ("audits", "Audits", "Audits"), ("profils", "Profils", "Profiles"),
                                  ("exceptions", "Exceptions", "Exceptions"),
                                  ("corrections", "Corrections", "Corrections"))]
    except sqlite3.Error:
        return []
    finally:
        c.close()


socle.sauvegarde.decrire = _decrire


def _durcissement() -> list[dict]:
    return [{"id": "konfora_coffre", "etat": "ok", "titre_fr": "Identifiants chiffrés",
             "titre_en": "Encrypted credentials",
             "detail_fr": "mots de passe, jetons et clés SSH des cibles : AES-256-GCM",
             "detail_en": "target passwords, tokens and SSH keys: AES-256-GCM"},
            {"id": "konfora_identite", "etat": "ok", "titre_fr": "Connexions aux équipements vérifiées",
             "titre_en": "Verified device connections",
             "detail_fr": "certificat ou clé d'hôte approuvés avant tout envoi d'identifiant",
             "detail_en": "approved certificate or host key before any credential is sent"},
            {"id": "konfora_corrections", "etat": "ok" if reglages()["quatre_yeux"] else "info",
             "titre_fr": "Corrections validées par un administrateur",
             "titre_en": "Corrections approved by an administrator",
             "detail_fr": "aperçu scellé, validation explicite, valeur relue avant application" +
                          (" ; quatre yeux exigés" if reglages()["quatre_yeux"] else " ; quatre yeux : désactivé"),
             "detail_en": "sealed preview, explicit approval, value re-read before applying" +
                          ("; four-eyes required" if reglages()["quatre_yeux"] else "; four-eyes: off")}]


socle.securite.durcissement = _durcissement


# ---------------------------------------------------------------------------------------------- tâches de fond
def auditer_dues() -> int:
    if travaux.en_pause():               # mise à jour en train d'être mise en service : au tour suivant
        return 0
    h = reglages()["intervalle_audit_h"] * 3600
    t = maintenant()
    n = 0
    for c in base.lire("SELECT id, type, derniere_collecte, derniere_tentative FROM cibles WHERE actif=1"):
        if c["type"] == "import":
            continue                     # fichiers importés : audités à chaque import
        # une cible en échec (ou qui a fait tomber le service) n'est retentée qu'après min(intervalle, 1 h) :
        # jamais de boucle de collectes à chaque tour (revue 0.0.1 KF-ATK-01)
        if c["derniere_tentative"] is not None and t - c["derniere_tentative"] < min(h, 3600):
            continue
        if c["derniere_collecte"] is None or t - c["derniere_collecte"] >= h:
            auditeur.auditer(c["id"], "auto", "")
            n += 1
    auditeur.purger(reglages()["conservation_jours"])
    return n


async def boucle_audit():
    await asyncio.sleep(30)
    while True:
        try:
            await asyncio.to_thread(auditer_dues)
        except Exception:
            log.exception("tour d'audit en échec")
        await asyncio.sleep(300)


@asynccontextmanager
async def lifespan(_app):
    socle.demarre = time.time()
    # ici et pas à l'import : konfora-ctl importe ce module pendant que le service tourne
    travaux.demarrer(DONNEES, "konfora")
    corrections.reprendre()
    base.ecrire("UPDATE audits SET fin=?, etat='erreur', erreur_cle='audit.interrompu', erreur='service arrêté pendant "
                "l''audit' WHERE etat='en_cours'", (maintenant(),))
    log.info("catalogue %s : %d règle(s), %d référentiel(s)", CATALOGUE.version, len(CATALOGUE.regles),
             len(CATALOGUE.references))
    app.state.taches = taches = [asyncio.create_task(x) for x in (
        sante_service.relancee(socle.maj.boucle), socle.alertes.boucle(), socle.sauvegarde.boucle(), sante_service.relancee(socle.securite.boucle), sante_service.relancee(socle.coupure.boucle), boucle_audit())]
    yield
    for t in taches:
        t.cancel()


travaux.suivre_sauvegarde(socle.sauvegarde)
app = FastAPI(title="konfora", version=VERSION, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
socle.installer(app)

# appliance immuable (.iso / .ova) : page Système immuable, relais du moteur root (absent dans le conteneur)
from ksocle.appliance.page import installer as installer_immuable

immuable = installer_immuable(app, socle, "konfora")
# administration du système de l'appliance : réservée à une personne, jamais à un jeton d'API (comme kuvago)
socle.humains.append((("POST", "PUT", "PATCH", "DELETE"), "/api/v1/immuable", False))
installer_cache(app)


def route(methode: str, *chemins: str):
    def deco(f):
        if inspect.iscoroutinefunction(f):
            @functools.wraps(f)
            async def servi(*a, **k):
                return textes.reponse(await f(*a, **k), messages.CHAMPS_MOTEUR, messages.texte_saisi)
        else:
            @functools.wraps(f)
            def servi(*a, **k):
                return textes.reponse(f(*a, **k), messages.CHAMPS_MOTEUR, messages.texte_saisi)
        for c in chemins:
            app.add_api_route(c, servi, methods=[methode])
        return f
    return deco


def ident(request: Request):
    return request.state.identite


def _ip(request: Request) -> str:
    return request.client.host if request.client else ""


def audit_journal(request: Request, action: str, objet: str = "", detail=None, resultat: str = "ok") -> None:
    i = ident(request)
    socle.audit.ecrire(i.utilisateur if i else "?", i.methode if i else "", action, objet, detail, resultat,
                       _ip(request))


async def lire_borne(request: Request, maxi: int, cle: str, taille: str) -> bytes:
    """Corps de la requête lu en flux et compté : refus 413 dès que `maxi` est dépassé, sans tout charger en
    mémoire (revue 0.0.1 KF-ATK-03) ; Content-Length annoncé trop grand refusé avant toute lecture."""
    lg = request.headers.get("content-length", "")
    if lg.isdigit() and int(lg) > maxi:
        raise messages.refus(413, cle, max=taille)
    morceaux, n = [], 0
    async for m in request.stream():
        n += len(m)
        if n > maxi:
            raise messages.refus(413, cle, max=taille)
        morceaux.append(m)
    return b"".join(morceaux)


async def corps(request: Request) -> dict:
    brut = await lire_borne(request, MAX_CORPS, "kf.trop_gros", "2 Mio")
    if not brut:
        return {}
    try:
        d = json.loads(brut)
    except (ValueError, RecursionError):
        raise messages.refus(400, "kf.invalide", "JSON illisible") from None
    if not isinstance(d, dict):
        raise messages.refus(400, "kf.invalide", "objet JSON attendu")
    return d


def th(f, *a, **k):
    return asyncio.to_thread(f, *a, **k)


def _err(e: Exception, code: int = 422):
    """Erreur d'un moteur → réponse lisible."""
    cle = getattr(e, "cle", "kf.invalide")
    return messages.refus(code, cle, getattr(e, "detail", str(e)))


def _entier(v, quoi: str, mini: int, maxi: int) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise messages.refus(400, "kf.invalide", f"{quoi} : entier") from None
    if isinstance(v, bool) or not mini <= n <= maxi:
        raise messages.refus(400, "kf.invalide", f"{quoi} : {mini} à {maxi}")
    return n


def _reauth(request: Request, valeur) -> None:
    """Ré-authentification avant un geste sensible (valider, appliquer une correction ; couper les quatre yeux) ;
    refus 401 auth.reauth : l'interface redemande et rejoue. Essais freinés et comptés comme les connexions
    (revue 0.0.1 KF-APP-08). Compte local : mot de passe ou code TOTP. Compte AD : mot de passe revérifié par une
    liaison LDAP (KF-APP-04). Compte OIDC : nouvelle connexion chez le fournisseur faite depuis cette session
    (ksocle, POST /api/v1/auth/reauth/oidc : prompt=login, max_age=0, même compte, auth_time récent), preuve à usage
    unique consommée ici ; sinon 401 auth.reauth_oidc, l'interface ouvre la fenêtre du fournisseur puis rejoue
    (KF-APP-04). Jeton d'API : refusé (403), un geste sensible demande une personne (KF-APP-03). Passerelle SSO : le
    mandataire porte l'exigence (limite documentée, docs/securite/0.0.1.md)."""
    i = ident(request)
    if i.methode == "jeton":
        raise messages.refus(403, "correction.humain_requis")
    if i.methode == "oidc":
        if socle.acces.oidc_reauth_consommer(i, request.cookies):
            return
        raise Refus(401, "auth.reauth_oidc")
    if i.methode not in ("local", "ad"):
        return
    acc, ip = socle.acces, _ip(request)
    with acc.essai(ip, i.utilisateur, session=True) as essai:
        if not _secret_valable(i, valeur):
            acc.echec(ip, i.utilisateur, i.methode, "reauth", essai=essai)
            raise Refus(401, "auth.reauth")


def _secret_valable(i, valeur) -> bool:
    acc = socle.acces
    v = valeur if isinstance(valeur, str) else ""
    if v and len(v) <= 1024:
        exiger(socle.garde, *(("comptes", i.utilisateur) if i.methode == "local" else ("connexions", "ad")))
        if i.methode == "local":
            r = socle.stock.lire("SELECT hash, totp_secret, totp_etat FROM socle_comptes WHERE utilisateur=?",
                                 (i.utilisateur,))
            if r and (verifier_mdp(v, r[0]["hash"]) or
                      (r[0]["totp_etat"] == "on" and acc._totp_ok(r[0]["totp_secret"], v, i.utilisateur))):
                return True
        else:
            try:
                nom, _ = acc.ad_authentifier(acc.ad_cfg(), i.utilisateur, v)
                if nom == i.utilisateur.lower():
                    return True
            except Refus as e:
                if e.code != 401:
                    raise
    return False


# ---------------------------------------------------------------------------------------------- santé, types
@route("GET", "/api/v1/health")
def sante():
    return sante_service.reponse({"version": VERSION, "appli": "konfora"},
                                 [lambda: base.un("SELECT count(*) AS n FROM cibles"), lambda: socle.stock.reglage("oidc")],
                                 getattr(app.state, "taches", ()), garde=socle.garde)


@route("GET", "/api/v1/types")
def types():
    return {
        "types": [{"id": k, "libelle": v.libelle, "plateformes": list(v.plateformes), "transport": v.transport,
                   "port": v.port_defaut, "actions": sorted(v.actions)} for k, v in sorted(TYPES.items())] +
                 [{"id": "import", "libelle": "Fichier importé", "plateformes": list(PLATEFORMES),
                   "transport": "aucun", "port": None, "actions": []}],
        "plateformes": list(PLATEFORMES), "gravites": list(catalogue_mod.GRAVITES), "poids": catalogue_mod.POIDS,
        "objets": CATALOGUE.objets,
        "analyseurs": [{"id": a.nom, "libelle": a.libelle, "plateformes": list(a.plateformes)}
                       for a in imports.ANALYSEURS.values()],
        "collecteurs": _collecteurs(),
        "catalogue": {"version": CATALOGUE.version, "regles": len(CATALOGUE.regles), "fichiers": CATALOGUE.fichiers},
    }


# ---------------------------------------------------------------------------------------------- tableau de bord
def _derniers() -> dict[int, dict]:
    return {a["cible_id"]: a for a in surveillance.derniers_audits(base)}


@route("GET", "/api/v1/dashboard")
def tableau():
    derniers = _derniers()
    cibles = base.lire("SELECT id, nom, plateforme, type, etat, derniere_collecte, erreur_cle FROM cibles "
                       "WHERE actif=1 ORDER BY nom")
    par_plateforme: dict[str, dict] = {}
    lignes = []
    for c in cibles:
        a = derniers.get(c["id"])
        t = dj(a["totaux"], {}) if a else {}
        x = c | {"score": a["score"] if a else None, "audit": a["fin"] if a else None,
                 "ecarts": t.get("ecart", 0), "conformes": t.get("conforme", 0), "inconnus": t.get("inconnu", 0),
                 "critiques": (t.get("par_gravite") or {}).get("critique", {}).get("ecart", 0)}
        lignes.append(x)
        p = par_plateforme.setdefault(c["plateforme"], {"cibles": 0, "ponderes": [], "ecarts": 0})
        p["cibles"] += 1
        p["ecarts"] += x["ecarts"]
        if x["score"] is not None:
            p["ponderes"].append(x["score"])
    for p in par_plateforme.values():
        s = p.pop("ponderes")
        p["score"] = round(sum(s) / len(s), 1) if s else None
    tot = surveillance.totaux_parc(base)
    pg = tot.get("par_gravite") or {}
    pc = sum(catalogue_mod.POIDS[g] * d.get("conforme", 0) for g, d in pg.items() if g in catalogue_mod.POIDS)
    pe = sum(catalogue_mod.POIDS[g] * d.get("ecart", 0) for g, d in pg.items() if g in catalogue_mod.POIDS)
    ids = [a["id"] for a in derniers.values()]
    top = []
    if ids:
        q = ",".join("?" * len(ids))
        for r in base.lire(f"SELECT regle_id, count(*) AS n FROM resultats WHERE audit_id IN ({q}) AND "
                           f"statut='ecart' GROUP BY regle_id", ids):
            g = CATALOGUE.regles.get(r["regle_id"])
            if g:
                top.append({"regle_id": r["regle_id"], "titre": g.titre, "gravite": g.gravite, "n": r["n"],
                            "poids": g.poids * r["n"]})
        top.sort(key=lambda x: (-x["poids"], -x["n"]))
    return {
        "score": round(100.0 * pc / (pc + pe), 1) if pc + pe else None, "totaux": tot, "cibles": lignes,
        "plateformes": par_plateforme, "principaux_ecarts": top[:10], "tendance": surveillance.tendance(base, 30),
        "corrections": {e["etat"]: e["n"] for e in base.lire("SELECT etat, count(*) AS n FROM corrections GROUP BY "
                                                             "etat")},
        "exceptions": base.un("SELECT count(*) AS n FROM exceptions WHERE actif=1 AND (expire IS NULL OR expire>?)",
                              (maintenant(),))["n"],
        "catalogue": {"version": CATALOGUE.version, "regles": len(CATALOGUE.regles)},
        "seuil_score": reglages()["seuil_score"],
    }


# ---------------------------------------------------------------------------------------------- cibles
def _cible_publique(c: dict) -> dict:
    d = {k: v for k, v in c.items() if k != "secret"}
    d["options"] = dj(c.get("options"), {})
    d["identifiants"] = bool(c.get("secret"))
    d["nb_objets"] = base.un("SELECT count(*) AS n FROM objets WHERE cible_id=? AND present=1", (c["id"],))["n"]
    a = auditeur.dernier_audit(c["id"])
    d["score"] = a["score"] if a else None
    d["dernier_audit"] = a["id"] if a else None
    return d


def _valider_hote(h: str) -> str:
    h = (h or "").strip()
    try:
        return str(ipaddress.ip_address(h.strip("[]")))
    except ValueError:
        pass
    if not HOTE_RE.match(h) or ".." in h:
        raise messages.refus(400, "kf.invalide", "nom d'hôte ou adresse IP invalide")
    return h.lower()


def _transport(typ: str) -> str:
    return "aucun" if typ == "import" else TYPES[typ].transport


def _valider_cible(d: dict, ancienne: dict | None = None) -> dict:
    a = ancienne or {}
    nom = str(d.get("nom", a.get("nom", ""))).strip()
    if not 1 <= len(nom) <= 80 or any(ord(ch) < 32 for ch in nom):
        raise messages.refus(400, "kf.invalide", "nom : 1 à 80 caractères")
    typ = d.get("type", a.get("type", ""))
    if typ != "import" and typ not in TYPES:
        raise messages.refus(400, "kf.invalide", f"type : {', '.join(sorted(TYPES))}, import")
    plateforme = d.get("plateforme", a.get("plateforme", "autre"))
    if plateforme not in PLATEFORMES or (typ != "import" and plateforme not in TYPES[typ].plateformes):
        raise messages.refus(400, "kf.invalide", "plateforme inconnue ou non prise en charge par ce type")
    hote, port = None, None
    if typ != "import":
        hote = _valider_hote(d.get("hote", a.get("hote", "")))
        port = d.get("port", a.get("port"))
        port = None if port in ("", None) else _entier(port, "port", 1, 65535)
    verification = d.get("verification", a.get("verification", "epingle"))
    if verification not in ("epingle", "autorite"):
        raise messages.refus(400, "kf.invalide", "vérification : epingle ou autorite")
    autorites_pem = d.get("autorites_pem", a.get("autorites_pem")) or None
    if autorites_pem is not None:
        if not isinstance(autorites_pem, str) or len(autorites_pem) > 200_000 or \
                "-----BEGIN CERTIFICATE-----" not in autorites_pem:
            raise messages.refus(400, "kf.invalide", "autorites_pem : certificats PEM")
        try:
            import ssl
            ssl.create_default_context(cadata=autorites_pem)
        except (ssl.SSLError, ValueError):
            raise messages.refus(400, "certificat", "autorités PEM illisibles") from None
    options = d.get("options", dj(a.get("options"), {})) or {}
    if not isinstance(options, dict) or len(json.dumps(options)) > 4000 or \
            not all(isinstance(k, str) and (v is None or isinstance(v, (str, int, bool))) for k, v in options.items()):
        raise messages.refus(400, "kf.invalide", "options : objet simple de 4 Ko au plus")
    profil_id = d.get("profil_id", a.get("profil_id"))
    if profil_id not in (None, ""):
        profil_id = _entier(profil_id, "profil_id", 1, 2**31)
        if base.un("SELECT 1 FROM profils WHERE id=?", (profil_id,)) is None:
            raise messages.introuvable("profil")
    else:
        profil_id = None
    return {"nom": nom, "type": typ, "plateforme": plateforme, "hote": hote, "port": port,
            "verification": verification, "autorites_pem": autorites_pem, "options": j(options),
            "profil_id": profil_id, "actif": int(bool(d.get("actif", a.get("actif", True))))}


def _identifiants(d: dict) -> dict | None:
    v = d.get("identifiants")
    if v is None:
        return None
    if not isinstance(v, dict):
        raise messages.refus(400, "kf.invalide", "identifiants : objet")
    propres = {k: str(v[k]) for k in ("utilisateur", "mot_de_passe", "jeton_id", "jeton", "cle_privee", "phrase")
               if v.get(k)}
    if any(len(x) > (16384 if k == "cle_privee" else 1024) for k, x in propres.items()):
        raise messages.refus(400, "kf.invalide", "identifiant trop long")
    if "cle_privee" in propres:
        from .ssh import charger_cle_privee
        try:
            charger_cle_privee(propres["cle_privee"], propres.get("phrase"))
        except ValueError as e:
            raise messages.refus(400, "kf.invalide", str(e)) from None
    return propres


def _identite(v: dict, d: dict, ancienne: dict | None = None) -> dict:
    """Empreinte TLS (mode epingle) ou clé d'hôte SSH approuvée, exigée pour toute cible jointe par le réseau."""
    a = ancienne or {}
    tr = _transport(v["type"])
    v["empreinte"], v["cle_hote"] = a.get("empreinte"), a.get("cle_hote")
    if tr == "tls":
        v["cle_hote"] = None
        if v["verification"] == "epingle":
            e = d.get("empreinte") or (None if (v["hote"], v["port"]) != (a.get("hote"), a.get("port"))
                                       else a.get("empreinte"))
            try:
                v["empreinte"] = normaliser_empreinte(str(e or ""))
            except ValueError:
                raise messages.refus(400, "kf.identite_requise") from None
        else:
            v["empreinte"] = None
    elif tr == "ssh":
        v["empreinte"] = None
        e = d.get("cle_hote") or (None if (v["hote"], v["port"]) != (a.get("hote"), a.get("port"))
                                  else a.get("cle_hote"))
        try:
            v["cle_hote"] = normaliser_cle_hote(str(e or ""))
        except ValueError:
            raise messages.refus(400, "kf.identite_requise") from None
    else:
        v["empreinte"] = v["cle_hote"] = None
    return v


@route("GET", "/api/v1/targets")
def liste_cibles():
    return [_cible_publique(c) for c in base.lire("SELECT * FROM cibles ORDER BY nom")]


@route("GET", "/api/v1/targets/{cid}")
def une_cible(cid: int):
    c = base.un("SELECT * FROM cibles WHERE id=?", (cid,))
    if c is None:
        raise messages.introuvable("cible")
    return _cible_publique(c)


@route("POST", "/api/v1/targets/read-identity")
async def relever_identite(request: Request):
    """Certificat TLS ou clé d'hôte SSH présentés par une cible (avant de les approuver) — aucun identifiant envoyé."""
    d = await corps(request)
    v = _valider_cible({**d, "nom": d.get("nom") or "relevé"})
    if v["type"] == "import":
        raise messages.refus(400, "kf.invalide", "une cible « import » ne se joint pas")
    try:
        return await th(identite.relever, v, _transport(v["type"]), TYPES[v["type"]].port_defaut,
                        float(reglages()["delai_connexion_s"]))
    except ErreurConnecteur as e:
        raise _err(e, 502) from None


@route("POST", "/api/v1/targets")
async def creer_cible(request: Request):
    d = await corps(request)
    v = _identite(_valider_cible(d), d)
    if base.un("SELECT 1 FROM cibles WHERE nom=?", (v["nom"],)):
        raise messages.refus(409, "kf.existe", quoi=v["nom"])
    ids = _identifiants(d)               # contrôlés avant toute écriture : un refus ne laisse aucune cible à moitié
    t = maintenant()
    cols = list(v) + ["cree", "modifie"]
    with base.transaction() as cx:
        cid = cx.execute(f"INSERT INTO cibles ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                         (*v.values(), t, t)).lastrowid
        if ids:
            cx.execute("UPDATE cibles SET secret=? WHERE id=?", (coffre.chiffrer(ids, f"cibles:secret:{cid}"), cid))
    audit_journal(request, "target.create", v["nom"], {"type": v["type"], "hote": v["hote"], "port": v["port"]})
    return une_cible(cid)


@route("PUT", "/api/v1/targets/{cid}")
async def modifier_cible(cid: int, request: Request):
    a = base.un("SELECT * FROM cibles WHERE id=?", (cid,))
    if a is None:
        raise messages.introuvable("cible")
    d = await corps(request)
    if "type" in d and d["type"] != a["type"]:
        raise messages.refus(400, "kf.invalide", "le type d'une cible ne change pas (en créer une autre)")
    v = _identite(_valider_cible(d, a), d, a)
    if v["nom"] != a["nom"] and base.un("SELECT 1 FROM cibles WHERE nom=? AND id<>?", (v["nom"], cid)):
        raise messages.refus(409, "kf.existe", quoi=v["nom"])
    # identifiants contrôlés AVANT d'écrire la cible (revue 0.0.1 KF-APP-11) : un refus après coup laissait la cible
    # repointée avec les identifiants de l'ancien équipement
    ids = _identifiants(d)
    # identifiants liés à l'équipement approuvé : changer d'hôte, de port ou de confiance (empreinte, clé d'hôte,
    # vérification, autorités) les efface, sauf s'ils sont redonnés dans la même requête ; cible et identifiants
    # écrits dans la même transaction
    confiance = (v["hote"], v["port"], v["verification"], v["empreinte"], v["cle_hote"], v["autorites_pem"]) != \
        (a["hote"], a["port"], a["verification"], a["empreinte"], a["cle_hote"], a["autorites_pem"])
    efface = ids is None and confiance and a["secret"] is not None
    sets = ", ".join(f"{k}=?" for k in v)
    with base.transaction() as cx:
        cx.execute(f"UPDATE cibles SET {sets}, modifie=? WHERE id=?", (*v.values(), maintenant(), cid))
        if ids is not None or efface:
            cx.execute("UPDATE cibles SET secret=? WHERE id=?",
                       (coffre.chiffrer(ids, f"cibles:secret:{cid}") if ids else None, cid))
    audit_journal(request, "target.update", v["nom"], {"identite_changee": confiance,
                                                       "identifiants_changes": ids is not None,
                                                       "identifiants_effaces": efface})
    return une_cible(cid)


@route("DELETE", "/api/v1/targets/{cid}")
def supprimer_cible(cid: int, request: Request):
    a = base.un("SELECT nom FROM cibles WHERE id=?", (cid,))
    if a is None:
        raise messages.introuvable("cible")
    base.ecrire("DELETE FROM cibles WHERE id=?", (cid,))
    audit_journal(request, "target.delete", a["nom"])
    return {"ok": True}


# ---------------------------------------------------------------------------------------------- audits
@route("POST", "/api/v1/run/{cid}")
async def auditer_une(cid: int, request: Request):
    if base.un("SELECT 1 FROM cibles WHERE id=?", (cid,)) is None:
        raise messages.introuvable("cible")
    r = await th(auditeur.auditer, cid, "manuel", ident(request).utilisateur)
    audit_journal(request, "target.audit", str(cid), {"etat": r["etat"], "score": r.get("score")},
                  "ok" if r["etat"] == "ok" else "echec")
    return r


@route("POST", "/api/v1/run")
async def auditer_tout(request: Request):
    ids = [c["id"] for c in base.lire("SELECT id FROM cibles WHERE actif=1 AND type<>'import'")]
    res = {"ok": 0, "erreur": 0}
    for i in ids:
        res[(await th(auditeur.auditer, i, "manuel", ident(request).utilisateur))["etat"]] += 1
    audit_journal(request, "target.audit_all", str(len(ids)), res)
    return res



# plateformes voisines : un même hôte porte les deux familles d'objets (Linux + KVM, Windows + Hyper-V, Proxmox VE
# + son système Debian)
FAMILLES = {"linux": {"linux", "kvm"}, "kvm": {"linux", "kvm"}, "windows": {"windows", "hyperv"},
            "hyperv": {"windows", "hyperv"}, "proxmox": {"proxmox", "linux"}}


def types_de_plateforme(plateforme: str) -> set[str]:
    """Types d'objets qu'un fichier importé sur une cible de cette plateforme peut contenir : ceux des règles du
    catalogue de la plateforme (et de ses voisines). Un fichier ne peut donc pas glisser des objets d'une autre
    plateforme (fausse conformité, commandes d'une autre famille ; revue 0.0.1 KF-ATK-04)."""
    fam = FAMILLES.get(plateforme, {plateforme})
    return {r.objet for r in CATALOGUE.regles.values() if r.plateforme in fam}


@route("POST", "/api/v1/imports/{cid}")
async def importer(cid: int, request: Request, format: str = "konfora"):
    """Fichier d'un script de collecte (JSON konfora) ou configuration de switch : analysé, faits rangés, audité.
    Le fichier lui-même n'est pas gardé."""
    c = base.un("SELECT * FROM cibles WHERE id=?", (cid,))
    if c is None:
        raise messages.introuvable("cible")
    if c["type"] != "import":
        raise messages.refus(400, "kf.invalide", "import réservé aux cibles de type « import »")
    a = imports.charger().get(format[:40])
    if a is None or c["plateforme"] not in a.plateformes:         # revue 0.0.1 KF-ATK-04
        raise messages.refus(400, "import.format_plateforme", f"{format[:40]} / {c['plateforme']}")
    brut = await lire_borne(request, imports.LIMITE_FICHIER, "import.trop_gros",
                            f"{imports.LIMITE_FICHIER // (1024 * 1024)} Mio")
    nom_fichier = request.headers.get("x-nom-fichier", "")[:120]
    try:
        objets = await th(imports.analyser, format[:40], brut, nom_fichier)
        permis = types_de_plateforme(c["plateforme"])
        hors = sorted({o.type for o in objets} - permis)
        if hors:
            raise imports.ErreurImport(f"objets d'une autre plateforme que {c['plateforme']} : {', '.join(hors)[:200]}",
                                       "import.type_hors_plateforme")
    except imports.ErreurImport as e:
        audit_journal(request, "target.import", c["nom"], {"format": format[:40], "erreur": e.cle}, "echec")
        raise _err(e, 413 if e.cle == "import.trop_gros" else 400) from None
    with travaux.en_cours("audit"):                      # faits rangés et audités d'un bloc
        bilan = await th(auditeur.importer, c, objets)
        r = await th(auditeur.auditer, cid, "import", ident(request).utilisateur)
    audit_journal(request, "target.import", c["nom"], {"format": format[:40], **bilan, "score": r.get("score")})
    return {"import": bilan, "audit": r}


def _resultat_public(r: dict) -> dict:
    g = CATALOGUE.regles.get(r["regle_id"])
    d = dict(r)
    d["vu"], d["attendu"] = dj(r["vu"]), dj(r["attendu"])
    if g:
        d |= {"titre": g.titre, "gravite": g.gravite, "plateforme": g.plateforme, "objet_type": g.objet,
              "corrigeable": g.correction["mode"] if g.correction else None, "fait": g.fait}
    else:
        d |= {"titre": {"fr": r["regle_id"], "en": r["regle_id"]}, "gravite": "info", "corrigeable": None}
    return d


@route("GET", "/api/v1/audits")
def liste_audits(cible: int | None = None, limite: int = 100):
    sql, p = ("SELECT a.id, a.cible_id, c.nom AS cible, a.debut, a.fin, a.etat, a.declencheur, a.auteur, a.score, "
              "a.totaux, a.catalogue, a.erreur_cle, a.erreur FROM audits a LEFT JOIN cibles c ON c.id=a.cible_id"), []
    if cible is not None:
        sql += " WHERE a.cible_id=?"
        p.append(cible)
    sql += " ORDER BY a.id DESC LIMIT ?"
    p.append(max(1, min(int(limite), 1000)))
    return [x | {"totaux": dj(x["totaux"], {})} for x in base.lire(sql, p)]


@route("GET", "/api/v1/audits/{aid}")
def un_audit(aid: int):
    a = base.un("SELECT a.*, c.nom AS cible FROM audits a LEFT JOIN cibles c ON c.id=a.cible_id WHERE a.id=?", (aid,))
    if a is None:
        raise messages.introuvable("audit")
    a["totaux"] = dj(a["totaux"], {})
    a["resultats"] = [_resultat_public(r) for r in base.lire("SELECT * FROM resultats WHERE audit_id=?", (aid,))]
    return a


@route("GET", "/api/v1/findings")
def constats(statut: str = "", gravite: str = "", plateforme: str = "", cible: int | None = None, q: str = "",
             regle: str = "", tri: str = "gravite", limite: int = 200, debut: int = 0):
    """Résultats des derniers audits réussis de chaque cible (filtrables)."""
    derniers = _derniers()
    ids = [a["id"] for a in derniers.values() if cible is None or a["cible_id"] == cible]
    if not ids:
        return {"total": 0, "elements": []}
    qs = ",".join("?" * len(ids))
    sql = (f"SELECT r.*, a.cible_id, c.nom AS cible, c.plateforme AS cible_plateforme FROM resultats r JOIN audits a "
           f"ON a.id=r.audit_id JOIN cibles c ON c.id=a.cible_id WHERE r.audit_id IN ({qs})")
    p: list = list(ids)
    if statut:
        sql += " AND r.statut=?"
        p.append(statut)
    if regle:
        sql += " AND r.regle_id=?"
        p.append(regle[:100])
    lignes = [_resultat_public(r) for r in base.lire(sql, p)]
    q = q.strip().lower()[:100]
    sortie = []
    for x in lignes:
        if gravite and x["gravite"] != gravite or plateforme and x.get("plateforme") != plateforme:
            continue
        if q and q not in " ".join([x["cible"], x["objet_nom"], x["regle_id"], x["titre"]["fr"],
                                    x["titre"]["en"]]).lower():
            continue
        sortie.append(x)
    rang = {g: i for i, g in enumerate(catalogue_mod.GRAVITES)}
    rang_s = {"ecart": 0, "inconnu": 1, "exception": 2, "conforme": 3, "na": 4}
    cles = {"gravite": lambda x: (rang_s.get(x["statut"], 9), rang.get(x["gravite"], 9), x["cible"], x["objet_nom"]),
            "cible": lambda x: (x["cible"].lower(), x["objet_nom"].lower(), rang.get(x["gravite"], 9)),
            "regle": lambda x: (x["regle_id"], x["cible"])}
    sortie.sort(key=cles.get(tri.lstrip("-"), cles["gravite"]), reverse=tri.startswith("-"))
    limite = max(1, min(int(limite), 2000))
    return {"total": len(sortie), "elements": sortie[max(0, debut):max(0, debut) + limite]}


@route("GET", "/api/v1/findings/{rid}")
def un_constat(rid: int):
    r = base.un("SELECT r.*, a.cible_id, c.nom AS cible FROM resultats r JOIN audits a ON a.id=r.audit_id JOIN "
                "cibles c ON c.id=a.cible_id WHERE r.id=?", (rid,))
    if r is None:
        raise messages.introuvable("resultat")
    x = _resultat_public(r)
    g = CATALOGUE.regles.get(r["regle_id"])
    x["regle"] = g.publique(CATALOGUE.references) if g else None
    x["historique"] = base.lire(
        "SELECT a.id AS audit_id, a.debut, r.statut, r.vu FROM resultats r JOIN audits a ON a.id=r.audit_id WHERE "
        "a.cible_id=? AND r.objet_ref=? AND r.regle_id=? ORDER BY a.id DESC LIMIT 20",
        (r["cible_id"], r["objet_ref"], r["regle_id"]))
    x["corrections"] = base.lire("SELECT id, etat, cree, demandeur, valideur, verification FROM corrections WHERE "
                                 "objet_id=? AND regle_id=? ORDER BY id DESC LIMIT 10", (r["objet_id"], r["regle_id"]))
    x["exception"] = base.un("SELECT * FROM exceptions WHERE id=?", (r["exception_id"],)) if r["exception_id"] else None
    return x


# ---------------------------------------------------------------------------------------------- objets
@route("GET", "/api/v1/objects")
def liste_objets(cible: int | None = None):
    sql, p = ("SELECT o.id, o.cible_id, c.nom AS cible, o.type, o.ref, o.nom, o.present, o.premier_vu, o.dernier_vu "
              "FROM objets o JOIN cibles c ON c.id=o.cible_id"), []
    if cible is not None:
        sql += " WHERE o.cible_id=?"
        p.append(cible)
    return base.lire(sql + " ORDER BY c.nom, o.type, o.nom LIMIT 5000", p)


@route("GET", "/api/v1/objects/{oid}")
def un_objet(oid: int):
    o = base.un("SELECT o.*, c.nom AS cible FROM objets o JOIN cibles c ON c.id=o.cible_id WHERE o.id=?", (oid,))
    if o is None:
        raise messages.introuvable("objet")
    o["faits"] = dj(o["faits"], {})
    return o


# ---------------------------------------------------------------------------------------------- règles et profils
@route("GET", "/api/v1/rules")
def liste_regles(profil: int | None = None):
    p = auditeur.profil({"profil_id": profil} if profil else None)
    effectives = auditeur.regles_effectives(p)
    sortie = []
    for r in CATALOGUE.regles.values():
        x = r.publique(CATALOGUE.references)
        x["actif"] = r.id in effectives
        x["valeurs"] = effectives[r.id][1] if r.id in effectives else {k: q["defaut"] for k, q in r.parametres.items()}
        sortie.append(x)
    return {"profil": {"id": p["id"], "nom": _texte_profil(p, "nom")}, "version": CATALOGUE.version, "regles": sortie,
            "references": CATALOGUE.references, "objets": CATALOGUE.objets}


@route("GET", "/api/v1/rules/{rid}")
def une_regle(rid: str):
    r = CATALOGUE.regles.get(rid)
    if r is None:
        raise messages.introuvable("regle")
    return r.publique(CATALOGUE.references)


def _valider_choix(choix) -> dict:
    if not isinstance(choix, dict) or len(choix) > 5000:
        raise messages.refus(400, "kf.invalide", "choix : objet {règle: {actif, parametres}}")
    propre = {}
    for rid, ch in choix.items():
        r = CATALOGUE.regles.get(rid)
        if r is None or not isinstance(ch, dict) or set(ch) - {"actif", "parametres"}:
            raise messages.refus(400, "kf.invalide", f"choix de {str(rid)[:80]} : règle inconnue ou forme invalide")
        x = {}
        if "actif" in ch:
            if not isinstance(ch["actif"], bool):
                raise messages.refus(400, "kf.invalide", f"{rid}.actif : vrai ou faux")
            x["actif"] = ch["actif"]
        if "parametres" in ch:
            if not isinstance(ch["parametres"], dict):
                raise messages.refus(400, "kf.invalide", f"{rid}.parametres : objet")
            x["parametres"] = {}
            for k, v in ch["parametres"].items():
                if k not in r.parametres:
                    raise messages.refus(400, "kf.invalide", f"{rid} : paramètre inconnu {str(k)[:40]}")
                try:
                    x["parametres"][k] = catalogue_mod.valider_valeur_param(r.parametres[k], v)
                except ValueError as e:
                    raise messages.refus(400, "kf.invalide", f"{rid}.{k} : {e}") from None
        propre[rid] = x
    return propre


# profil livré avec konfora : nom et description suivent la langue tant que personne ne les a changés
PROFIL_LIVRE = {"nom": ("Référence", "Reference"),
                "description": ("Règles du catalogue avec leurs valeurs par défaut", "Catalog rules with their default values")}


def _texte_profil(p: dict, champ: str) -> str:
    fr, en = PROFIL_LIVRE[champ]
    return en if p["defaut"] and p[champ] == fr and LANGUE.get() == "en" else p[champ]


def _profil_public(p: dict) -> dict:
    d = dict(p, nom=_texte_profil(p, "nom"), description=_texte_profil(p, "description"))
    d["choix"] = dj(p["choix"], {})
    d["defaut"] = bool(p["defaut"])
    d["cibles"] = base.un("SELECT count(*) AS n FROM cibles WHERE profil_id=?", (p["id"],))["n"]
    return d


@route("GET", "/api/v1/profiles")
def liste_profils():
    return [_profil_public(p) for p in base.lire("SELECT * FROM profils ORDER BY defaut DESC, nom")]


@route("POST", "/api/v1/profiles")
async def creer_profil(request: Request):
    d = await corps(request)
    nom = str(d.get("nom", "")).strip()
    if not 1 <= len(nom) <= 80 or any(ord(c) < 32 for c in nom):
        raise messages.refus(400, "kf.invalide", "nom : 1 à 80 caractères")
    if base.un("SELECT 1 FROM profils WHERE nom=?", (nom,)):
        raise messages.refus(409, "kf.existe", quoi=nom)
    choix = _valider_choix(d.get("choix") or {})
    t = maintenant()
    pid = base.ecrire("INSERT INTO profils (nom, description, choix, defaut, cree, modifie) VALUES (?,?,?,0,?,?)",
                      (nom, str(d.get("description", ""))[:500], j(choix), t, t))
    audit_journal(request, "profile.create", nom)
    return _profil_public(base.un("SELECT * FROM profils WHERE id=?", (pid,)))


@route("PUT", "/api/v1/profiles/{pid}")
async def modifier_profil(pid: int, request: Request):
    p = base.un("SELECT * FROM profils WHERE id=?", (pid,))
    if p is None:
        raise messages.introuvable("profil")
    d = await corps(request)
    nom = str(d.get("nom", p["nom"])).strip()
    if not 1 <= len(nom) <= 80 or any(ord(c) < 32 for c in nom):
        raise messages.refus(400, "kf.invalide", "nom : 1 à 80 caractères")
    if nom != p["nom"] and base.un("SELECT 1 FROM profils WHERE nom=? AND id<>?", (nom, pid)):
        raise messages.refus(409, "kf.existe", quoi=nom)
    choix = _valider_choix(d["choix"]) if "choix" in d else dj(p["choix"], {})
    base.ecrire("UPDATE profils SET nom=?, description=?, choix=?, modifie=? WHERE id=?",
                (nom, str(d.get("description", p["description"]))[:500], j(choix), maintenant(), pid))
    audit_journal(request, "profile.update", nom, {"regles_modifiees": len(choix)})
    return _profil_public(base.un("SELECT * FROM profils WHERE id=?", (pid,)))


@route("DELETE", "/api/v1/profiles/{pid}")
def supprimer_profil(pid: int, request: Request):
    p = base.un("SELECT * FROM profils WHERE id=?", (pid,))
    if p is None:
        raise messages.introuvable("profil")
    if p["defaut"]:
        raise messages.refus(400, "kf.profil_defaut")
    base.ecrire("DELETE FROM profils WHERE id=?", (pid,))
    audit_journal(request, "profile.delete", p["nom"])
    return {"ok": True}


# ---------------------------------------------------------------------------------------------- exceptions
@route("GET", "/api/v1/exceptions")
def liste_exceptions():
    t = maintenant()
    return [e | {"en_vigueur": bool(e["actif"]) and (e["expire"] is None or e["expire"] > t)}
            for e in base.lire("SELECT e.*, c.nom AS cible FROM exceptions e LEFT JOIN cibles c ON c.id=e.cible_id "
                               "ORDER BY e.id DESC")]


@route("POST", "/api/v1/exceptions")
async def creer_exception(request: Request):
    """Écart accepté : règle, portée (toutes les cibles, une cible, un objet), justification, échéance (365 j au
    plus par défaut). Sans échéance seulement si demandé explicitement."""
    d = await corps(request)
    rid = str(d.get("regle_id", ""))
    if rid not in CATALOGUE.regles:
        raise messages.introuvable("regle")
    cid = d.get("cible_id")
    if cid not in (None, ""):
        cid = _entier(cid, "cible_id", 1, 2**31)
        if base.un("SELECT 1 FROM cibles WHERE id=?", (cid,)) is None:
            raise messages.introuvable("cible")
    else:
        cid = None
    ref = d.get("objet_ref") or None
    if ref is not None and (cid is None or not isinstance(ref, str) or len(ref) > 200):
        raise messages.refus(400, "kf.invalide", "objet_ref : texte, avec une cible")
    just = str(d.get("justification", "")).strip()
    if not 10 <= len(just) <= 2000:
        raise messages.refus(400, "kf.invalide", "justification : 10 à 2000 caractères")
    expire = d.get("expire")
    if expire in (None, ""):
        if not d.get("sans_echeance"):
            raise messages.refus(400, "kf.invalide", "échéance requise (ou sans_echeance explicite)")
        expire = None
    else:
        try:
            jour = dt.date.fromisoformat(str(expire)[:10])
        except ValueError:
            raise messages.refus(400, "kf.invalide", "échéance : date AAAA-MM-JJ") from None
        expire = dt.datetime.combine(jour, dt.time(23, 59, 59)).timestamp()
        if expire <= maintenant():
            raise messages.refus(400, "kf.invalide", "échéance dans le futur")
    eid = base.ecrire("INSERT INTO exceptions (regle_id, cible_id, objet_ref, justification, auteur, cree, expire, "
                      "actif) VALUES (?,?,?,?,?,?,?,1)", (rid, cid, ref, just, ident(request).utilisateur, maintenant(),
                                                          expire))
    audit_journal(request, "exception.create", rid, {"cible_id": cid, "objet_ref": ref, "expire": expire})
    return base.un("SELECT * FROM exceptions WHERE id=?", (eid,))


@route("DELETE", "/api/v1/exceptions/{eid}")
def retirer_exception(eid: int, request: Request):
    e = base.un("SELECT * FROM exceptions WHERE id=?", (eid,))
    if e is None:
        raise messages.introuvable("exception")
    base.ecrire("UPDATE exceptions SET actif=0 WHERE id=?", (eid,))
    audit_journal(request, "exception.revoke", e["regle_id"], {"id": eid})
    return {"ok": True}


# ---------------------------------------------------------------------------------------------- corrections
def _correction_publique(c: dict) -> dict:
    return c | {"cible": (base.un("SELECT nom FROM cibles WHERE id=?", (c["cible_id"],)) or {}).get("nom")}


@route("GET", "/api/v1/corrections")
def liste_corrections(etat: str = "", limite: int = 200):
    sql, p = "SELECT id FROM corrections", []
    if etat:
        sql += " WHERE etat=?"
        p.append(etat[:20])
    sql += " ORDER BY id DESC LIMIT ?"
    p.append(max(1, min(int(limite), 1000)))
    return [_correction_publique(corrections.lire(r["id"])) for r in base.lire(sql, p)]


@route("GET", "/api/v1/corrections/{cid}")
def une_correction(cid: int):
    try:
        return _correction_publique(corrections.lire(cid))
    except ErreurCorrection as e:
        raise _err(e, e.code) from None


@route("POST", "/api/v1/proposals")
async def proposer(request: Request):
    d = await corps(request)
    rid = _entier(d.get("resultat_id"), "resultat_id", 1, 2**62)
    try:
        c = await th(corrections.proposer, rid, ident(request).utilisateur)
    except ErreurCorrection as e:
        raise _err(e, e.code) from None
    audit_journal(request, "correction.propose", f"{c['objet_nom']} — {c['regle_id']}", {"id": c["id"],
                                                                                        "mode": c["mode"]})
    return _correction_publique(c)


async def _action_correction(request: Request, cid: int, action: str):
    d = await corps(request)
    i = ident(request)
    try:
        if action == "approve":
            try:
                _reauth(request, d.get("reauth"))
            except Refus:
                audit_journal(request, "correction.approve", str(cid), None, "refus")
                raise
            c = await th(corrections.valider, cid, i.utilisateur, d.get("sceau"), d.get("confirmation"),
                         d.get("destination"))
        elif action == "apply":
            try:
                _reauth(request, d.get("reauth"))
            except Refus:
                audit_journal(request, "correction.apply", str(cid), None, "refus")
                raise
            c = await th(corrections.appliquer, cid, i.utilisateur)
        elif action == "verify":
            c = await th(corrections.verifier, cid, i.utilisateur)
        elif action == "reject":
            c = await th(corrections.refuser, cid, i.utilisateur, str(d.get("motif", "")))
        else:
            c = await th(corrections.annuler, cid, i.utilisateur, True)
    except ErreurCorrection as e:
        audit_journal(request, f"correction.{action}", str(cid), {"cle": e.cle}, "refus")
        raise _err(e, e.code) from None
    ok = c["etat"] not in ("echec",)
    audit_journal(request, f"correction.{action}", f"{c['objet_nom']} — {c['regle_id']}",
                  {"id": cid, "etat": c["etat"], "verification": c.get("verification"), "cle": c.get("erreur_cle")},
                  "ok" if ok else "echec")
    return _correction_publique(c)


@route("POST", "/api/v1/corrections/{cid}/approve")
async def valider(cid: int, request: Request):
    return await _action_correction(request, cid, "approve")


@route("POST", "/api/v1/corrections/{cid}/apply")
async def appliquer(cid: int, request: Request):
    return await _action_correction(request, cid, "apply")


@route("POST", "/api/v1/corrections/{cid}/verify")
async def verifier(cid: int, request: Request):
    return await _action_correction(request, cid, "verify")


@route("POST", "/api/v1/corrections/{cid}/reject")
async def refuser(cid: int, request: Request):
    return await _action_correction(request, cid, "reject")


@route("POST", "/api/v1/corrections/{cid}/cancel")
async def annuler(cid: int, request: Request):
    return await _action_correction(request, cid, "cancel")


# ---------------------------------------------------------------------------------------------- rapport
def _cellule(v) -> str:
    """Cellule CSV : jamais interprétée comme une formule par un tableur (=, +, -, @, tabulation, retour)."""
    s = "" if v is None else (json.dumps(v, ensure_ascii=False) if isinstance(v, (list, dict)) else str(v))
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


@route("GET", "/api/v1/report")
def rapport(format: str = "csv", cible: int | None = None, langue: str = "fr"):
    lignes = constats(cible=cible, limite=2000, tri="cible")["elements"]
    lg = "en" if langue == "en" else "fr"
    horodatage = dt.datetime.now().strftime("%Y%m%d-%H%M")
    if format == "json":
        return Response(json.dumps({"konfora": VERSION, "catalogue": CATALOGUE.version, "date": horodatage,
                                    "resultats": lignes}, ensure_ascii=False, indent=1),
                        media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="konfora-{horodatage}.json"'})
    f = io.StringIO()
    w = csv.writer(f, delimiter=";")
    w.writerow(["cible", "objet", "regle", "titre", "gravite", "statut", "vu", "attendu", "references"]
               if lg == "fr" else ["target", "object", "rule", "title", "severity", "status", "found", "expected",
                                   "references"])
    for x in lignes:
        g = CATALOGUE.regles.get(x["regle_id"])
        refs = " ; ".join(f"{CATALOGUE.references.get(r['ref'], {}).get('titre', r['ref'])} {r['id']}"
                          for r in (g.references if g else []))
        w.writerow([_cellule(v) for v in (x["cible"], x["objet_nom"], x["regle_id"], x["titre"][lg], x["gravite"],
                                          x["statut"], x["vu"], x["attendu"], refs)])
    return Response("\ufeff" + f.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="konfora-{horodatage}.csv"'})


# ---------------------------------------------------------------------------------------------- collecteurs
def _collecteurs() -> list[dict]:
    if not COLLECTEURS.is_dir():
        return []
    # empreinte SHA-256 affichée : à comparer (Get-FileHash / sha256sum) avant de lancer le script en administrateur
    # (revue 0.0.1 KF-SYS-06)
    return [{"nom": f.name, "taille": f.stat().st_size, "sha256": hashlib.sha256(f.read_bytes()).hexdigest()}
            for f in sorted(COLLECTEURS.iterdir()) if f.is_file() and f.suffix in (".ps1", ".sh")]


@route("GET", "/api/v1/collectors/{nom}")
def collecteur(nom: str):
    """Scripts de collecte en lecture seule (Windows / Hyper-V, Linux), à lancer par l'exploitant puis importer."""
    if nom not in {c["nom"] for c in _collecteurs()}:
        raise messages.introuvable("collecteur")
    return FileResponse(COLLECTEURS / nom, media_type="text/plain; charset=utf-8", filename=nom,
                        headers={"Cache-Control": "no-store"})


# ---------------------------------------------------------------------------------------------- réglages
@route("GET", "/api/v1/settings")
def lire_reglages():
    return reglages()


@route("PUT", "/api/v1/settings")
async def poser_reglages(request: Request):
    d = await corps(request)
    reauth = d.pop("reauth", None)
    avant = reglages()
    nouveaux = avant | d                    # PUT partiel : les autres réglages sont gardés (revue 0.0.1 KF-APP-06)
    if avant.get("quatre_yeux") and not nouveaux.get("quatre_yeux"):
        _reauth(request, reauth)            # couper les quatre yeux : ré-authentification et action journalisée à part
    try:
        _ecrire_reglages(nouveaux)
    except ValueError as e:
        raise messages.refus(400, "reglages", str(e)) from None
    if avant.get("quatre_yeux") and not nouveaux.get("quatre_yeux"):
        audit_journal(request, "settings.four_eyes_off", "", None)
    audit_journal(request, "settings.update", "", d)
    return lire_reglages()


@app.exception_handler(ErreurCoffre)
async def erreur_coffre(request: Request, e: ErreurCoffre):
    log.error("coffre : %s", e)
    r = messages.refus(500, "coffre", str(e))
    from ksocle.admin.routes import LANGUE
    return JSONResponse(r.corps(LANGUE.get()), status_code=500)


@app.exception_handler(ErreurConnecteur)
async def erreur_connecteur(request: Request, e: ErreurConnecteur):
    r = _err(e, 502)
    from ksocle.admin.routes import LANGUE
    return JSONResponse(r.corps(LANGUE.get()), status_code=502)


@app.get("/api/{rest:path}")
def api_404(rest: str):
    raise messages.introuvable(rest[:40])


# interface commune (socle d'administration, composant Ports) servie depuis la copie figée de ksocle
app.mount("/socle", StaticFiles(directory=Path(ksocle.chemin_web()) / "socle"), name="ksocle-socle")
app.mount("/charte", StaticFiles(directory=Path(ksocle.chemin_web()) / "charte"), name="ksocle-charte")


@app.get("/ports-view.js", include_in_schema=False)
def ports_view():
    return FileResponse(Path(ksocle.chemin_web()) / "ports-view.js", media_type="text/javascript")


app.mount("/", StaticFiles(directory=STATIC, html=True, check_dir=False), name="static")
