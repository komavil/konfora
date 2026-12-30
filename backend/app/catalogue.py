# SPDX-License-Identifier: AGPL-3.0-or-later
"""Catalogue des règles de konfora : fichiers `app/catalogue/*.yaml` livrés avec le code, contrôlés au chargement.

**Règles maison.** Chaque règle est écrite par le projet, dans ses propres mots (titre, raison, correction) ; elle
**cite** la ou les références qu'elle recoupe par leur seul identifiant de contrôle (ex. « CIS VMware ESXi 8.0
Benchmark, contrôle 3.1 », « vSphere Security Configuration Guide 8, esxi-8.shell-timeout »). Aucun texte des
benchmarks CIS (licence CC BY-NC-SA 4.0 et conditions d'utilisation du CIS : pas de reproduction dans un produit
diffusé) ni d'un autre guide n'est recopié ; la valeur attendue d'un réglage technique (un nombre, un booléen) est un
fait, pas une expression protégée. Voir docs/etude-technique.md § Licences des référentiels.

Forme d'un fichier :

    plateforme: vmware
    version: "2026.12.1"
    objets:                     # types d'objets décrits par ce fichier
      esxi_hote: {fr: Hôte ESXi, en: ESXi host}
    references:                 # référentiels cités (id → titre, éditeur, version, url, licence)
      vsphere-scg-8: {titre: …, editeur: Broadcom, version: "8.0", url: https://…, licence: …}
    regles:
      - id: vmw.esxi.shell_delai
        objet: esxi_hote
        titre: {fr: …, en: …}
        pourquoi: {fr: …, en: …}
        references: [{ref: vsphere-scg-8, id: esxi-8.shell-timeout}]
        gravite: moyenne                          # critique | haute | moyenne | basse | info
        fait: avance.UserVars.ESXiShellTimeOut
        quand: {fait: version, op: regex, valeur: "^[78]\\."}    # facultatif : sinon « non applicable »
        test: {op: between, valeur: [1, $delai]}
        parametres:
          delai: {type: entier, defaut: 900, min: 1, max: 86400, libelle: {fr: …, en: …}}
        correction:
          mode: api                               # api (konfora l'applique) | manuel (commandes montrées)
          action: esxi.option                     # action déclarée par le connecteur
          params: {cle: UserVars.ESXiShellTimeOut, valeur: $delai}
          commandes: [{langage: esxcli, texte: "esxcli system settings advanced set -o /UserVars/ESXiShellTimeOut -i {delai}"}]
          impact: {fr: …, en: …}

Valeurs de `correction.params` : un texte `$<paramètre>` est remplacé par la valeur du paramètre de profil ;
`$valeur` (réservé) par la valeur attendue du `test` (déjà résolue) ; le reste est passé tel quel. Le paramètre
`valeur` de l'action, s'il existe, est la valeur visée affichée dans l'aperçu (sinon la valeur du test). Les
`{nom}` d'une commande citée reçoivent les paramètres, `{objet}` ou `{nom}` (nom de l'objet), `{ref}` et `{valeur}` (visée), cités
pour leur langage.
Limite v0.0.1 : une action reçoit l'objet visé, jamais un élément d'un fait-liste (un compte, un jeton) ; ces
corrections restent manuelles.

Opérateurs de `test` et `quand` : voir moteur.OPERATEURS."""
from __future__ import annotations

import hashlib
import os as _os
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from . import moteur

DOSSIER = Path(__file__).resolve().parent / "catalogue"
# autre dossier de catalogue (tests, préparation d'un catalogue maison) : variable KONFORA_CATALOGUE
PLATEFORMES = ("vmware", "proxmox", "hyperv", "xcpng", "kvm", "linux", "windows", "bmc", "reseau", "autre")
GRAVITES = ("critique", "haute", "moyenne", "basse", "info")
POIDS = {"critique": 10, "haute": 6, "moyenne": 3, "basse": 1, "info": 0}
MODES = ("api", "manuel")
LANGAGES = ("sh", "powershell", "esxcli", "cli", "texte")
TYPES_PARAM = ("entier", "texte", "booleen", "liste")

_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{2,80}$")
_OBJET = re.compile(r"^[a-z][a-z0-9_]{1,40}$")
_REF = re.compile(r"^[a-z0-9][a-z0-9._-]{1,60}$")
_PARAM = re.compile(r"^[a-z][a-z0-9_]{0,30}$")


class ErreurCatalogue(ValueError):
    pass


@dataclass
class Regle:
    id: str
    plateforme: str
    objet: str
    titre: dict
    pourquoi: dict
    references: list
    gravite: str
    fait: str
    test: dict
    quand: list = field(default_factory=list)
    parametres: dict = field(default_factory=dict)
    correction: dict | None = None
    actif_defaut: bool = True
    fichier: str = ""

    @property
    def poids(self) -> int:
        return POIDS[self.gravite]

    def publique(self, references: dict) -> dict:
        return {"id": self.id, "plateforme": self.plateforme, "objet": self.objet, "titre": self.titre,
                "pourquoi": self.pourquoi, "gravite": self.gravite, "poids": self.poids, "fait": self.fait,
                "test": self.test, "quand": self.quand, "parametres": self.parametres,
                "references": [r | {"source": references.get(r["ref"], {})} for r in self.references],
                "correction": self.correction, "actif_defaut": self.actif_defaut}


@dataclass
class Catalogue:
    regles: dict[str, Regle]
    references: dict[str, dict]
    objets: dict[str, dict]
    version: str
    fichiers: list[str]

    def pour_objet(self, type_objet: str) -> list[Regle]:
        return [r for r in self.regles.values() if r.objet == type_objet]


def _texte_fr_en(v, quoi: str, maxi: int = 2000) -> dict:
    if not isinstance(v, dict) or set(v) != {"fr", "en"} or \
            not all(isinstance(x, str) and 1 <= len(x.strip()) <= maxi for x in v.values()):
        raise ErreurCatalogue(f"{quoi} : {{fr, en}} attendu (textes de 1 à {maxi} caractères)")
    return {"fr": v["fr"].strip(), "en": v["en"].strip()}


def _param(nom: str, p, quoi: str) -> dict:
    if not _PARAM.match(nom) or not isinstance(p, dict):
        raise ErreurCatalogue(f"{quoi} : paramètre {nom!r} mal formé")
    t = p.get("type")
    if t not in TYPES_PARAM:
        raise ErreurCatalogue(f"{quoi} : paramètre {nom} : type parmi {', '.join(TYPES_PARAM)}")
    d = {"type": t, "defaut": p.get("defaut"), "libelle": _texte_fr_en(p.get("libelle"), f"{quoi}.{nom}.libelle", 200)}
    for k in ("min", "max"):
        if k in p:
            if t != "entier" or isinstance(p[k], bool) or not isinstance(p[k], int):
                raise ErreurCatalogue(f"{quoi} : paramètre {nom} : {k} entier (type entier seulement)")
            d[k] = p[k]
    if "choix" in p:
        if not isinstance(p["choix"], list) or not p["choix"]:
            raise ErreurCatalogue(f"{quoi} : paramètre {nom} : choix = liste non vide")
        d["choix"] = p["choix"]
    try:
        d["defaut"] = valider_valeur_param(d, d["defaut"])
    except ValueError as e:
        raise ErreurCatalogue(f"{quoi} : paramètre {nom} : défaut invalide ({e})") from None
    return d


def valider_valeur_param(p: dict, v):
    """Valeur d'un paramètre (défaut du catalogue ou choix d'un profil) ; ValueError lisible sinon."""
    t = p["type"]
    if t == "entier":
        if isinstance(v, bool) or not isinstance(v, int):
            raise ValueError("entier attendu")
        if "min" in p and v < p["min"] or "max" in p and v > p["max"]:
            raise ValueError(f"entier de {p.get('min', '…')} à {p.get('max', '…')}")
    elif t == "booleen":
        if not isinstance(v, bool):
            raise ValueError("vrai ou faux attendu")
    elif t == "texte":
        if not isinstance(v, str) or len(v) > 500:
            raise ValueError("texte de 500 caractères au plus")
    else:
        if not isinstance(v, list) or len(v) > 200 or \
                not all(isinstance(x, (str, int)) and not isinstance(x, bool) and len(str(x)) <= 200 for x in v):
            raise ValueError("liste de 200 valeurs au plus")
    if "choix" in p:
        valeurs = v if t == "liste" else [v]
        if any(x not in p["choix"] for x in valeurs):
            raise ValueError("valeur hors des choix proposés")
    return v


def _condition(c, quoi: str, params: dict) -> dict:
    if not isinstance(c, dict) or not isinstance(c.get("op"), str):
        raise ErreurCatalogue(f"{quoi} : {{op, valeur}} attendu")
    try:
        moteur.verifier_test(c, params)
    except ValueError as e:
        raise ErreurCatalogue(f"{quoi} : {e}") from None
    return {k: c[k] for k in ("fait", "op", "valeur") if k in c}


def _correction(c, quoi: str, params: dict, actions: dict | None) -> dict | None:
    if c is None:
        return None
    if not isinstance(c, dict) or c.get("mode") not in MODES:
        raise ErreurCatalogue(f"{quoi} : correction.mode parmi {', '.join(MODES)}")
    sortie: dict = {"mode": c["mode"]}
    if c["mode"] == "api":
        a = c.get("action")
        if not isinstance(a, str) or not a:
            raise ErreurCatalogue(f"{quoi} : correction.action requise en mode api")
        if actions is not None and a not in actions:
            raise ErreurCatalogue(f"{quoi} : action {a!r} déclarée par aucun connecteur")
        sortie["action"] = a
        p = c.get("params") or {}
        if not isinstance(p, dict):
            raise ErreurCatalogue(f"{quoi} : correction.params = objet")
        for k, v in p.items():
            if isinstance(v, str) and v.startswith("$") and v[1:] not in params and v != "$valeur":
                raise ErreurCatalogue(f"{quoi} : correction.params.{k} cite un paramètre inconnu {v}")
        if actions is not None:
            attendus = actions[a].parametres
            for k, spec in attendus.items():
                if spec.get("requis") and k not in p:
                    raise ErreurCatalogue(f"{quoi} : action {a} : paramètre {k} requis")
            inconnus = set(p) - set(attendus)
            if inconnus:
                raise ErreurCatalogue(f"{quoi} : action {a} : paramètre(s) inconnu(s) {', '.join(sorted(inconnus))}")
        sortie["params"] = p
    cmds = c.get("commandes") or []
    if not isinstance(cmds, list) or len(cmds) > 20:
        raise ErreurCatalogue(f"{quoi} : correction.commandes = liste (20 au plus)")
    for x in cmds:
        if not isinstance(x, dict) or x.get("langage") not in LANGAGES or not isinstance(x.get("texte"), str) \
                or not 1 <= len(x["texte"]) <= 4000:
            raise ErreurCatalogue(f"{quoi} : commande = {{langage ({', '.join(LANGAGES)}), texte}}")
        dedans = moteur.emplacement_entre_guillemets(x["texte"], x["langage"]) if x["langage"] != "texte" else None
        if dedans:
            raise ErreurCatalogue(f"{quoi} : commande : {{{dedans}}} placé entre apostrophes ou guillemets "
                                  "(la valeur citée fermerait la citation du modèle)")
    if c["mode"] == "manuel" and not cmds and "etapes" not in c:
        raise ErreurCatalogue(f"{quoi} : correction manuelle sans commandes ni étapes")
    sortie["commandes"] = [{"langage": x["langage"], "texte": x["texte"]} for x in cmds]
    if "etapes" in c:
        sortie["etapes"] = _texte_fr_en(c["etapes"], f"{quoi}.correction.etapes", 4000)
    if "impact" in c:
        sortie["impact"] = _texte_fr_en(c["impact"], f"{quoi}.correction.impact")
    sortie["redemarrage"] = bool(c.get("redemarrage", False))
    return sortie


def _regle(d, fichier: str, plateforme: str, objets: dict, references: dict, actions: dict | None) -> Regle:
    if not isinstance(d, dict) or not isinstance(d.get("id"), str) or not _ID.match(d["id"]):
        raise ErreurCatalogue(f"{fichier} : règle sans id valide ({str(d)[:60]})")
    q = f"{fichier} : {d['id']}"
    connus = {"id", "objet", "titre", "pourquoi", "references", "gravite", "fait", "quand", "test", "parametres",
              "correction", "actif_defaut", "plateforme"}
    inconnus = set(d) - connus
    if inconnus:
        raise ErreurCatalogue(f"{q} : champ(s) inconnu(s) {', '.join(sorted(inconnus))}")
    pf = d.get("plateforme", plateforme)
    if pf not in PLATEFORMES:
        raise ErreurCatalogue(f"{q} : plateforme inconnue")
    if d.get("objet") not in objets:
        raise ErreurCatalogue(f"{q} : objet {d.get('objet')!r} non décrit dans « objets »")
    if d.get("gravite") not in GRAVITES:
        raise ErreurCatalogue(f"{q} : gravité parmi {', '.join(GRAVITES)}")
    if not isinstance(d.get("fait"), str) or not 1 <= len(d["fait"]) <= 200:
        raise ErreurCatalogue(f"{q} : fait (clé) requis")
    refs = d.get("references") or []
    if not isinstance(refs, list) or not refs:
        raise ErreurCatalogue(f"{q} : au moins une référence citée")
    propres = []
    for r in refs:
        if not isinstance(r, dict) or r.get("ref") not in references or not isinstance(r.get("id"), str) \
                or not 1 <= len(r["id"]) <= 120:
            raise ErreurCatalogue(f"{q} : référence {r!r} : {{ref (déclarée), id}} attendu")
        propres.append({"ref": r["ref"], "id": r["id"]})
    params = {}
    for nom, p in (d.get("parametres") or {}).items():
        params[nom] = _param(nom, p, q)
    test = _condition(d.get("test"), f"{q} : test", params)
    if "fait" in test:
        raise ErreurCatalogue(f"{q} : test sans « fait » (le fait de la règle est lu)")
    quand = d.get("quand") or []
    if isinstance(quand, dict):
        quand = [quand]
    if not isinstance(quand, list):
        raise ErreurCatalogue(f"{q} : quand = condition ou liste de conditions")
    quand = [_condition(c, f"{q} : quand", params) for c in quand]
    if any("fait" not in c for c in quand):
        raise ErreurCatalogue(f"{q} : chaque condition « quand » cite son fait")
    return Regle(id=d["id"], plateforme=pf, objet=d["objet"], titre=_texte_fr_en(d.get("titre"), f"{q}.titre", 200),
                 pourquoi=_texte_fr_en(d.get("pourquoi"), f"{q}.pourquoi"), references=propres, gravite=d["gravite"],
                 fait=d["fait"], test=test, quand=quand, parametres=params,
                 correction=_correction(d.get("correction"), q, params, actions),
                 actif_defaut=bool(d.get("actif_defaut", True)), fichier=fichier)


def charger(dossier: Path | None = None, actions: dict | None = None) -> Catalogue:
    """Lit et contrôle tous les fichiers du catalogue ; ErreurCatalogue au premier défaut (le service ne démarre pas
    avec un catalogue incohérent). `actions` : {nom: Action} de tous les connecteurs (None = non contrôlé)."""
    regles: dict[str, Regle] = {}
    references: dict[str, dict] = {}
    objets: dict[str, dict] = {}
    h = hashlib.sha256()
    versions = []
    if dossier is None:
        dossier = Path(_os.environ["KONFORA_CATALOGUE"]) if _os.environ.get("KONFORA_CATALOGUE") else DOSSIER
    fichiers = sorted(Path(dossier).glob("*.yaml"))
    for f in fichiers:
        brut = f.read_bytes()
        h.update(f.name.encode() + b"\0" + brut)
        try:
            d = yaml.safe_load(brut)
        except yaml.YAMLError as e:
            raise ErreurCatalogue(f"{f.name} : YAML illisible ({e})") from None
        if not isinstance(d, dict) or d.get("plateforme") not in PLATEFORMES:
            raise ErreurCatalogue(f"{f.name} : « plateforme » requise")
        versions.append(str(d.get("version", "")))
        for k, v in (d.get("objets") or {}).items():
            if not _OBJET.match(str(k)):
                raise ErreurCatalogue(f"{f.name} : type d'objet {k!r} mal formé")
            objets[k] = _texte_fr_en(v, f"{f.name} : objets.{k}", 80)
        for k, v in (d.get("references") or {}).items():
            if not _REF.match(str(k)) or not isinstance(v, dict) or not isinstance(v.get("titre"), str) \
                    or not str(v.get("url", "https://")).startswith("https://"):
                raise ErreurCatalogue(f"{f.name} : référence {k!r} : {{titre, editeur, version, url https, licence}}")
            if k in references and references[k] != v:
                raise ErreurCatalogue(f"{f.name} : référence {k} déclarée deux fois différemment")
            references[k] = {x: str(v[x]) for x in ("titre", "editeur", "version", "url", "licence") if x in v}
    for f in fichiers:
        d = yaml.safe_load(f.read_bytes())
        for r in d.get("regles") or []:
            regle = _regle(r, f.name, d["plateforme"], objets, references, actions)
            if regle.id in regles:
                raise ErreurCatalogue(f"{f.name} : règle {regle.id} déjà définie dans {regles[regle.id].fichier}")
            regles[regle.id] = regle
    return Catalogue(regles, references, objets, h.hexdigest()[:12], [f.name for f in fichiers])
