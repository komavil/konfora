# SPDX-License-Identifier: AGPL-3.0-or-later
"""Instance de démonstration de konfora, pour les captures d'écran et les essais de l'interface.

  .venv/bin/python tools/demo/demo.py [--port 18103] [--donnees <dossier>]

Remplit une base neuve (dossier temporaire par défaut) avec des cibles fictives — noms en example.org / example.net,
adresses des plages de documentation 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 —, leurs objets et des faits
synthétiques construits à partir du vrai catalogue (backend/app/catalogue/*.yaml : chaque fait est contrôlé par le
moteur d'évaluation), trente jours d'audits dont le score progresse, des exceptions, un second profil et des corrections
dans tous les états. Lance ensuite uvicorn sur 127.0.0.1 seulement. Compte : konfora-admin / demo-mot-de-passe-2026
(sans TOTP).

Aucune connexion réseau sortante : toute connexion vers autre chose que 127.0.0.1 / ::1 est refusée dans ce processus ;
les connecteurs (collecte, relecture, application d'une correction) et le relevé d'identité sont simulés sur un magasin
de faits en mémoire ; les tâches de fond (audit planifié, mises à jour, suivi des vulnérabilités, alertes, sauvegarde)
sont arrêtées. Le catalogue peut évoluer : la démo s'adapte aux plateformes, types d'objet et règles qu'il contient.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import os
import random
import socket
import sys
import tempfile
import time
from pathlib import Path

RACINE = Path(__file__).resolve().parents[2]
MDP = "demo-mot-de-passe-2026"
ADMIN = "konfora-admin"
OPERATEUR = "ops-exploitation"
LOCAL = {"127.0.0.1", "::1", "localhost"}
JOURS = 30


# ---------------------------------------------------------------- aucune connexion hors de la machine
def _hote(adresse):
    return adresse[0] if isinstance(adresse, tuple) else adresse


_connect = socket.socket.connect
_connect_ex = socket.socket.connect_ex
_create = socket.create_connection


def _garde(adresse):
    if socket.AF_UNIX and isinstance(adresse, (str, bytes)):
        return
    h = str(_hote(adresse))
    if h not in LOCAL:
        raise ConnectionRefusedError(f"démo : connexion vers {h} refusée (127.0.0.1 seulement)")


def _connect_garde(self, adresse):
    _garde(adresse)
    return _connect(self, adresse)


def _connect_ex_garde(self, adresse):
    _garde(adresse)
    return _connect_ex(self, adresse)


def _create_garde(adresse, *a, **k):
    _garde(adresse)
    return _create(adresse, *a, **k)


socket.socket.connect = _connect_garde
socket.socket.connect_ex = _connect_ex_garde
socket.create_connection = _create_garde


# ---------------------------------------------------------------- environnement de l'appli
def preparer(donnees: Path):
    donnees.mkdir(parents=True, exist_ok=True)
    mdp = donnees / "admin-password.txt"
    mdp.write_text(MDP + "\n", encoding="utf-8")
    os.environ.update({
        "KONFORA_DONNEES": str(donnees),
        "KONFORA_DEPOT_MAJ": "",            # aucune recherche de mise à jour
        "KONFORA_ADMIN_PASSWORD_FILE": str(mdp),
    })
    for v in ("KONFORA_CLE_PASSERELLE", "KONFORA_CATALOGUE"):
        os.environ.pop(v, None)
    sys.path.insert(0, str(RACINE / "backend"))


def arreter_taches(main):
    async def rien():
        # sans fin, comme les vraies boucles : une tâche terminée est une panne pour /api/v1/health (503)
        await asyncio.Event().wait()
    for o in (main.socle.maj, main.socle.alertes, main.socle.sauvegarde, main.socle.securite):
        o.boucle = rien
    main.boucle_audit = rien


# ---------------------------------------------------------------- cibles fictives
# (nom, type, plateforme, hôte, port) ; « import » : sans hôte, faits envoyés en fichier
CIBLES = [
    ("vcsa-01.example.org", "vsphere", "vmware", "192.0.2.10", 443),
    ("pve-cluster.example.net", "proxmox", "proxmox", "198.51.100.21", 8006),
    ("xcp-pool.example.org", "xapi", "xcpng", "192.0.2.40", 443),
    ("idrac-r750-01.example.org", "redfish", "bmc", "192.0.2.61", 443),
    ("ilo-dl380-02.example.org", "redfish", "bmc", "192.0.2.62", 443),
    ("srv-web-01.example.org", "ssh_linux", "linux", "203.0.113.15", 22),
    ("kvm-01.example.org", "ssh_linux", "kvm", "203.0.113.31", 22),
    ("sw-core-01.example.net", "ssh_switch", "reseau", "198.51.100.2", 22),
    ("srv-ad-01.example.net", "import", "windows", None, None),
    ("hv-01.example.net", "import", "hyperv", None, None),
]
EN_ERREUR = "ilo-dl380-02.example.org"       # dernier audit en erreur : identifiants refusés
NOMS = {
    "vcenter": ["vcsa-01.example.org"], "esxi": ["esx-01.example.org", "esx-02.example.org", "esx-03.example.org"],
    "cluster": ["cluster-prod"], "vds": ["vds-prod"], "pve_cluster": ["cluster-pve"],
    "pve_noeud": ["pve-01.example.net", "pve-02.example.net", "pve-03.example.net"],
    "xcp_pool": ["pool-xcp-prod"], "xcp_hote": ["xcp-01.example.org", "xcp-02.example.org"],
    "vm": ["vm-web-01", "vm-sql-01"], "bmc": None, "linux": None, "kvm": None, "libvirt": None, "switch": None, "windows": None, "hyperv": None,
}


def noms_objets(type_objet: str, cible: str, plateforme: str) -> list[str]:
    for cle, noms in NOMS.items():
        if cle in type_objet and noms:
            return noms
    if plateforme in ("bmc", "linux", "kvm", "reseau", "windows", "hyperv") or type_objet.endswith(("_hote", "_systeme")):
        return [cible]
    return [f"{type_objet.replace('_', '-')}-01"]


# ---------------------------------------------------------------- faits synthétiques à partir du catalogue
OPPOSES = {"true": "false", "false": "true", "enabled": "disabled", "disabled": "enabled", "on": "off", "off": "on",
           "yes": "no", "no": "yes", "running": "stopped", "stopped": "running", "1": "0", "0": "1",
           "strict": "permissive", "active": "inactive", "inactive": "active", "deny": "allow", "drop": "accept"}


def _plausible(fait: str) -> str:
    """Valeur textuelle vraisemblable d'un fait renseigné, d'après son nom (adresses de documentation seulement)."""
    f = fait.lower()
    for motif, val in (("ntp", "ntp1.example.org, ntp2.example.org"), ("syslog", "udp://syslog.example.org:514"),
                       ("loghost", "udp://syslog.example.org:514"), ("dns", "192.0.2.53, 192.0.2.54"),
                       ("snmp", "trap.example.org"), ("ldap", "ldaps://ad.example.org"), ("radius", "192.0.2.80"),
                       ("tacacs", "192.0.2.81"), ("banniere", "Accès réservé aux administrateurs."),
                       ("banner", "Authorized access only."), ("domaine", "example.org"), ("proxy", "http://proxy.example.org:3128"),
                       ("serveur", "srv.example.org"), ("host", "srv.example.org"), ("mail", "alertes@example.org")):
        if motif in f:
            return val
    return "standard"


def _valeur(op: str, v, ok: bool, rnd: random.Random, fait: str = ""):
    """Valeur d'un fait qui satisfait (ok) ou non le test {op, valeur} ; None = fait à omettre."""
    if op == "present":
        return _plausible(fait) if ok else None
    if op == "absent":
        return None if ok else _plausible(fait)
    if op == "empty":
        return "" if ok else _plausible(fait)
    if op == "not_empty":
        return _plausible(fait) if ok else ""
    if op in ("eq", "ne"):
        egal = ok if op == "eq" else not ok
        if egal:
            return v
        if isinstance(v, bool):
            return not v
        if isinstance(v, (int, float)):
            return v + (1 if v < 10 else v // 2) if v >= 0 else 0
        s = str(v)
        return OPPOSES.get(s.lower(), "default" if s else "x")
    if op in ("lt", "le", "gt", "ge"):
        v = float(v) if isinstance(v, float) else int(v)
        pas = max(1, abs(v) // 2) if isinstance(v, int) else max(1.0, abs(v) / 2)
        if op in ("lt", "le"):
            return (v - 1 if op == "lt" else v) if ok else v + pas
        return (v + 1 if op == "gt" else v) if ok else v - pas
    if op == "between" and isinstance(v, list):
        return v[1] if ok else (v[1] + max(1, abs(v[1]) // 2) if isinstance(v[1], (int, float)) else v[1])
    if op == "in":
        if ok:
            return v[0] if v else None
        if v and all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in v):
            return max(v) + 1
        return "legacy"
    if op == "not_in":
        return ("autre" if not v or isinstance(v[0], str) else max(v) + 1) if ok else (v[0] if v else None)
    if op == "contains":
        return [v] if ok else []
    if op == "not_contains":
        return [] if ok else [v]
    if op == "subset":
        return list(v[:2]) if ok else list(v[:1]) + ["telnet"]
    if op == "disjoint":
        return ["autre"] if ok else list(v[:1])
    if op in ("regex", "not_regex"):
        for c in ("", "x", "0", "1", "true", "false", "TLSv1.2", "TLSv1.3", "sha256", "AES256", "enabled",
                  "disabled", "admin", "ntp.example.org", "10", "900", "yes", "no"):
            try:
                import re
                if bool(re.search(v, c)) == (ok if op == "regex" else not ok):
                    return c
            except re.error:
                return None
        return None
    return None


def faits_objet(regles: list, etat: dict[str, str], rnd: random.Random) -> dict:
    """Faits d'un objet : pour chaque règle, statut voulu (conforme / ecart / inconnu) → fait construit puis vérifié."""
    from app import moteur
    faits: dict = {}
    for r in regles:
        params = {k: p["defaut"] for k, p in r.parametres.items()}
        for c in r.quand:
            if c["fait"] not in faits:
                val = _valeur(c["op"], moteur.resoudre(c.get("valeur"), params), True, rnd, c["fait"])
                if val is not None:
                    faits[c["fait"]] = val
    for r in regles:
        voulu = etat.get(r.id, "conforme")
        if r.fait in faits or voulu == "inconnu":
            continue
        params = {k: p["defaut"] for k, p in r.parametres.items()}
        val = _valeur(r.test["op"], moteur.resoudre(r.test.get("valeur"), params), voulu == "conforme", rnd, r.fait)
        if val is None and r.test["op"] not in ("absent", "present"):
            continue
        if val is not None:
            faits[r.fait] = val
            if moteur.evaluer(r, faits, params)[0] not in ("conforme", "ecart", "na"):
                del faits[r.fait]
    return faits


# ---------------------------------------------------------------- magasin des faits et connecteurs simulés
MAGASIN: dict[int, dict[tuple[str, str], tuple[str, dict]]] = {}   # cible_id -> {(type, ref): (nom, faits)}
PANNES: dict[int, tuple[str, str]] = {}                            # cible_id -> (clé, détail)


def simuler(main):
    from app import connecteurs, identite
    from app.connecteurs import ErreurConnecteur, Objet

    cat = main.CATALOGUE

    def _regles_action(action, parametres, faits):
        for r in cat.regles.values():
            c = r.correction or {}
            if c.get("action") != action:
                continue
            params = {k: p["defaut"] for k, p in r.parametres.items()}
            from app import moteur
            att = {"op": r.test["op"], "valeur": moteur.resoudre(r.test.get("valeur"), params)}
            ap = {k: (att.get("valeur") if v == "$valeur" else moteur.resoudre(v, params))
                  for k, v in (c.get("params") or {}).items()}
            if ap == parametres and r.fait in faits:
                yield r, params, att

    class Simule(connecteurs.Connecteur):
        def collecter(self):
            cid = self.cible["id"]
            if cid in PANNES:
                raise ErreurConnecteur(*PANNES[cid])
            return [Objet(t, ref, nom, dict(f)) for (t, ref), (nom, f) in MAGASIN.get(cid, {}).items()]

        def _faits(self, objet_ref):
            for (t, ref), (nom, f) in MAGASIN.get(self.cible["id"], {}).items():
                if ref == objet_ref:
                    return f
            raise ErreurConnecteur(f"connecteur.{self.cible['type']}.objet_absent", f"objet {objet_ref} absent")

        def lire(self, objet_ref, action, parametres):
            f = self._faits(objet_ref)
            for r, _, _ in _regles_action(action, parametres, f):
                return f.get(r.fait)
            raise ErreurConnecteur("connecteur.action_absente", action)

        def appliquer(self, objet_ref, action, parametres):
            from app.corrections import _visee
            f = self._faits(objet_ref)
            for r, params, att in _regles_action(action, parametres, f):
                v = _visee(r, att, params)
                f[r.fait] = v if not isinstance(v, dict) else _valeur(att["op"], att.get("valeur"), True, random.Random(1), r.fait)
                return "200 OK"
            raise ErreurConnecteur("connecteur.action_absente", action)

    def connecteur(self, cible):
        c = dict(cible)
        c["options"] = {}
        return Simule(c, {})
    main.auditeur.connecteur = connecteur.__get__(main.auditeur)

    def relever(cible, transport, port_defaut, delai=10.0):
        h = hashlib.sha256(f"{cible.get('hote')}:{cible.get('port')}".encode()).digest()
        if transport == "ssh":
            return {"transport": "ssh", "type": "ssh-ed25519", "bits": 256,
                    "empreinte": "SHA256:" + base64.b64encode(h).decode().rstrip("=")}
        hote = str(cible.get("hote") or "")
        nom = hote if not hote[:1].isdigit() else "esx-04.example.org"
        return {"transport": "tls", "empreinte": h.hex(), "sujet": f"CN={nom}", "emetteur": "CN=Example Root CA 2026, O=Example",
                "debut": "2026-09-14T08:00:00+00:00", "fin": "2027-12-17T08:00:00+00:00", "noms": [nom],
                "auto_signe": False, "version_tls": "TLSv1.3"}
    identite.relever = relever
    main.identite.relever = relever


# ---------------------------------------------------------------- données
def remplir(main):
    from app.connecteurs import Objet
    from app.db import j

    base, coffre, cat, aud = main.base, main.coffre, main.CATALOGUE, main.auditeur
    rnd = random.Random(2026)
    now = time.time()
    t0 = now - (JOURS - 1) * 86400
    main.socle.stock.poser("konfora_reglages", main.surveillance.valider_reglages(
        dict(main.surveillance.REGLAGES_DEFAUT) | {"seuil_score": 80, "quatre_yeux": True, "validite_proposition_h": 72,
                                                   "validite_validation_h": 24}))

    par_plateforme: dict[str, dict[str, list]] = {}
    for r in cat.regles.values():
        par_plateforme.setdefault(r.plateforme, {}).setdefault(r.objet, []).append(r)

    # second profil : production stricte (seuils resserrés, règles d'info désactivées)
    choix = {}
    for r in cat.regles.values():
        if r.gravite == "info":
            choix[r.id] = {"actif": False}
        for k, p in r.parametres.items():
            if p["type"] == "entier" and "min" in p and isinstance(p["defaut"], int) and p["defaut"] > p["min"]:
                choix.setdefault(r.id, {})["parametres"] = {k: max(p["min"], int(p["defaut"] * 0.75))}
                break
    pid_strict = base.ecrire("INSERT INTO profils (nom, description, choix, defaut, cree, modifie) VALUES (?,?,?,0,?,?)",
                             ("Production stricte", "Seuils resserrés pour la zone de production ; règles d'information "
                              "désactivées.", j(choix), now - 40 * 86400, now - 6 * 86400))
    base.ecrire("INSERT INTO profils (nom, description, choix, defaut, cree, modifie) VALUES (?,?,?,0,?,?)",
                ("Laboratoire", "Bancs d'essai : règles critiques et hautes seulement.",
                 j({r.id: {"actif": False} for r in cat.regles.values() if r.gravite in ("basse", "info")}),
                 now - 20 * 86400, now - 20 * 86400))

    # cibles
    ids: dict[str, int] = {}
    types_reg = main.TYPES
    for nom, typ, plat, hote, port in CIBLES:
        if typ != "import" and typ not in types_reg:
            continue
        if plat not in par_plateforme and not (plat == "kvm" and "linux" in par_plateforme):
            continue
        h = hashlib.sha256(f"{hote}:{port}".encode()).digest()
        ssh = typ.startswith("ssh_")
        cid = base.ecrire(
            "INSERT INTO cibles (nom, type, plateforme, hote, port, verification, empreinte, cle_hote, options, profil_id,"
            " actif, cree, modifie) VALUES (?,?,?,?,?, 'epingle', ?,?, '{}', ?, 1, ?, ?)",
            (nom, typ, plat, hote, port, None if ssh or typ == "import" else h.hex(),
             "SHA256:" + base64.b64encode(h).decode().rstrip("=") if ssh else None,
             pid_strict if nom in ("vcsa-01.example.org", "srv-ad-01.example.net") else None, t0 - 5 * 86400, t0))
        if typ != "import":
            ids_ = {"utilisateur": "audit@vsphere.local" if typ == "vsphere" else "audit", "mot_de_passe": "demo-secret"}
            if typ == "proxmox":
                ids_ = {"jeton_id": "audit@pve!konfora", "jeton": "00000000-0000-4000-8000-000000000000"}
            base.ecrire("UPDATE cibles SET secret=? WHERE id=?", (coffre.chiffrer(ids_, f"cibles:secret:{cid}"), cid))
        ids[nom] = cid
        plats = [plat] + (["linux"] if plat == "kvm" else [])
        mag = MAGASIN.setdefault(cid, {})
        for p in plats:
            for typ_obj in par_plateforme.get(p, {}):
                for i, n in enumerate(noms_objets(typ_obj, nom, p)):
                    mag[(typ_obj, f"{typ_obj}:{n}")] = (n, {})

    # trente jours d'audits : chaque règle part en écart avec une probabilité qui décroît, puis se corrige
    tirage = {}                         # (cible, ref, règle) -> seuil de correction (0..1) ; inconnu fixe
    def etat_regles(cid, ref, regles, avancement):
        e = {}
        for r in regles:
            k = (cid, ref, r.id)
            if k not in tirage:
                x = rnd.random()
                g = {"critique": .55, "haute": .45, "moyenne": .40, "basse": .35, "info": .3}[r.gravite]
                tirage[k] = ("inconnu" if x > .93 else ("ecart", rnd.random()) if x < g else ("conforme", 0))
            v = tirage[k]
            if v == "inconnu":
                e[r.id] = "inconnu"
            else:
                e[r.id] = "ecart" if v[0] == "ecart" and v[1] > avancement * .62 else "conforme"
        return e

    jours = list(range(0, JOURS, 3)) + [JOURS - 1]
    jours = sorted(set(jours))
    audits_dates: list[tuple[int, float]] = []
    for n, jour in enumerate(jours):
        avancement = jour / (JOURS - 1)
        for nom, cid in ids.items():
            mag = MAGASIN[cid]
            cible = base.un("SELECT * FROM cibles WHERE id=?", (cid,))
            for (typ_obj, ref), (n_, _) in list(mag.items()):
                p = next(pl for pl, ty in par_plateforme.items() if typ_obj in ty)
                regles = par_plateforme[p][typ_obj]
                mag[(typ_obj, ref)] = (n_, faits_objet(regles, etat_regles(cid, ref, regles, avancement),
                                                       random.Random(hash((cid, ref)) & 0xffff)))
            if nom == EN_ERREUR and jour == jours[-1]:
                PANNES[cid] = ("connecteur.redfish.auth_refusee", "le BMC a refusé les identifiants")
            if cible["type"] == "import":
                aud.importer(cible, [Objet(t, ref, n_, dict(f)) for (t, ref), (n_, f) in mag.items()])
                r = aud.auditer(cid, "import", OPERATEUR)
            else:
                r = aud.auditer(cid, "manuel" if jour == jours[-1] and nom == "sw-core-01.example.net" else "auto",
                                ADMIN if jour == jours[-1] and nom == "sw-core-01.example.net" else "")
            d = t0 + jour * 86400 + rnd.randint(1, 5) * 3600 + rnd.randint(0, 3000)
            if jour == jours[-1]:                       # dernier passage : ce matin
                d = now - rnd.randint(9, 12) * 3600 - rnd.randint(0, 3000)
            audits_dates.append((r["id"], d))
        if n == len(jours) - 3:
            exceptions(main, ids, t0 + jour * 86400)
    for aid, d in audits_dates:
        base.ecrire("UPDATE audits SET debut=?, fin=? WHERE id=?", (d, d + rnd.randint(3, 40), aid))
    base.ecrire("UPDATE cibles SET derniere_collecte=(SELECT max(fin) FROM audits WHERE cible_id=cibles.id)")
    base.ecrire("UPDATE objets SET premier_vu=? , dernier_vu=(SELECT max(fin) FROM audits WHERE cible_id=objets.cible_id)",
                (t0 - 2 * 86400,))
    corrections(main, ids, now)


def exceptions(main, ids, quand):
    base = main.base
    ecarts = base.lire("SELECT r.regle_id, r.objet_ref, a.cible_id FROM resultats r JOIN audits a ON a.id=r.audit_id "
                       "WHERE r.statut='ecart' AND a.id IN (SELECT max(id) FROM audits WHERE etat='ok' GROUP BY cible_id) "
                       "ORDER BY r.id")
    n = 0
    textes = [
        ("objet", 120, "Service requis par l'outil de sauvegarde jusqu'à sa migration (ticket CHG-2041) ; accès limité "
                       "au VLAN d'administration."),
        ("cible", 60, "Équipement en fin de vie, remplacement planifié au prochain trimestre ; aucune exposition hors du "
                      "réseau d'administration."),
        ("objet", None, "Choix d'architecture validé en comité : la redondance est assurée au niveau du cluster."),
        ("objet", -5, "Dérogation temporaire pendant la mise à jour du micrologiciel."),
        ("toutes", 200, "Supervision assurée par la plateforme centrale ; ce paramètre n'est pas utilisé sur le parc."),
    ]
    cibles_vues = set()
    for e in ecarts:
        if e["cible_id"] in cibles_vues or e["cible_id"] == ids.get(EN_ERREUR) or n >= len(textes):
            continue
        cibles_vues.add(e["cible_id"])
        portee, jours, txt = textes[n]
        expire = None if jours is None else quand + jours * 86400
        base.ecrire("INSERT INTO exceptions (regle_id, cible_id, objet_ref, justification, auteur, cree, expire, actif) "
                    "VALUES (?,?,?,?,?,?,?,1)", (e["regle_id"], None if portee == "toutes" else e["cible_id"],
                                                 e["objet_ref"] if portee == "objet" else None,
                                                 txt, ADMIN, quand - (40 if jours == -5 else 0) * 86400, expire))
        n += 1
    # une exception retirée (historique)
    if ecarts:
        base.ecrire("INSERT INTO exceptions (regle_id, cible_id, objet_ref, justification, auteur, cree, expire, actif) "
                    "VALUES (?,?,?,?,?,?,?,0)", (ecarts[-1]["regle_id"], ecarts[-1]["cible_id"], None,
                                                 "Exception posée par erreur sur la mauvaise cible.", OPERATEUR,
                                                 quand - 9 * 86400, quand + 80 * 86400))


def corrections(main, ids, now):
    base, cor, aud = main.base, main.corrections, main.auditeur
    derniers = base.lire("SELECT max(id) AS id FROM audits WHERE etat='ok' GROUP BY cible_id")
    ecarts = base.lire("SELECT r.*, a.cible_id FROM resultats r JOIN audits a ON a.id=r.audit_id WHERE r.statut='ecart' "
                       f"AND r.audit_id IN ({','.join(str(d['id']) for d in derniers) or '0'}) ORDER BY r.id")
    api, manuels = [], []
    for e in ecarts:
        r = main.CATALOGUE.regles.get(e["regle_id"])
        if not r or not r.correction or e["cible_id"] == ids.get(EN_ERREUR):
            continue
        (api if r.correction["mode"] == "api" else manuels).append(e)
    plan = ["appliquee", "echec", "validee", "proposee", "proposee", "refusee", "annulee", "appliquee"]
    faits_cibles = set()
    def une(e, etat, demandeur=OPERATEUR):
        try:
            c = cor.proposer(e["id"], demandeur)
        except Exception as x:          # écart sans relecture possible (action absente) : on passe au suivant
            print("démo : proposition impossible", e["regle_id"], x, file=sys.stderr)
            return None
        cid = c["id"]
        if etat in ("validee", "appliquee", "echec"):
            c = cor.valider(cid, ADMIN, c["sceau"], c["objet_nom"])
        if etat == "echec":
            mag = MAGASIN[e["cible_id"]]
            for k, (n, f) in mag.items():
                if k[1] == e["objet_ref"]:
                    r = main.CATALOGUE.regles[e["regle_id"]]
                    v = f.get(r.fait)
                    f[r.fait] = (v + 1) if isinstance(v, int) and not isinstance(v, bool) else (not v if isinstance(v, bool) else "modifié")
            cor.appliquer(cid, ADMIN)
        elif etat == "appliquee":
            if c["mode"] == "api":
                cor.appliquer(cid, ADMIN)
            faits_cibles.add(e["cible_id"])
        elif etat == "refusee":
            cor.refuser(cid, ADMIN, "Fenêtre de maintenance requise : à reproposer pendant l'arrêt du 14.")
        elif etat == "annulee":
            cor.annuler(cid, OPERATEUR, False)
        return cid
    faits = []
    utilises = set()
    for etat in plan:
        for e in api:
            if (e["objet_id"], e["regle_id"]) in utilises:
                continue
            utilises.add((e["objet_id"], e["regle_id"]))
            cid = une(e, etat)
            if cid:
                faits.append((cid, etat))
                break
    for e in manuels[:2]:
        cid = une(e, "validee" if not faits or len(faits) % 2 else "proposee")
        if cid:
            faits.append((cid, "manuel"))
    # dates : proposées récemment, appliquées hier…
    for i, (cid, etat) in enumerate(faits):
        # en attente : dans leur délai de validité (proposition 72 h, validation 24 h) ; closes : la veille ou avant
        cree = now - (1.2 + i * 0.4) * 3600 if etat in ("proposee", "validee", "manuel") else now - (7 + i * 0.5) * 3600
        base.ecrire("UPDATE corrections SET cree=?, valide_le=CASE WHEN valide_le IS NULL THEN NULL ELSE ? END, "
                    "applique_le=CASE WHEN applique_le IS NULL THEN NULL ELSE ? END WHERE id=?",
                    (cree, cree + 900, cree + 1800, cid))
    # nouvel audit des cibles corrigées : l'écart corrigé disparaît
    for cid in faits_cibles:
        r = aud.auditer(cid, "correction", ADMIN)
        base.ecrire("UPDATE audits SET debut=?, fin=? WHERE id=?", (now - 1800, now - 1800 + 12, r["id"]))
    base.ecrire("UPDATE cibles SET derniere_collecte=(SELECT max(fin) FROM audits WHERE cible_id=cibles.id)")
    base.ecrire("UPDATE objets SET dernier_vu=(SELECT max(fin) FROM audits WHERE cible_id=objets.cible_id)")


def main_():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--port", type=int, default=18103)
    p.add_argument("--donnees", type=Path, default=None)
    a = p.parse_args()
    donnees = a.donnees or Path(tempfile.mkdtemp(prefix="konfora-demo-"))
    neuf = not (donnees / "konfora.sqlite").exists()
    preparer(donnees)
    from app import main as m
    arreter_taches(m)
    simuler(m)
    if neuf:
        remplir(m)
    else:                               # base existante : le magasin des faits repart des objets enregistrés
        for o in m.base.lire("SELECT cible_id, type, ref, nom, faits FROM objets WHERE present=1"):
            MAGASIN.setdefault(o["cible_id"], {})[(o["type"], o["ref"])] = (o["nom"], json.loads(o["faits"]))
    print(json.dumps({"url": f"http://127.0.0.1:{a.port}/", "donnees": str(donnees), "utilisateur": ADMIN,
                      "mot_de_passe": MDP}, ensure_ascii=False), flush=True)
    import uvicorn
    uvicorn.run(m.app, host="127.0.0.1", port=a.port, log_level="warning")


if __name__ == "__main__":
    main_()
