# SPDX-License-Identifier: AGPL-3.0-or-later
"""Moteur d'évaluation : une règle du catalogue + les faits d'un objet → statut, et score pondéré d'un audit.

Statuts :
- `conforme` : le fait relevé satisfait le test ;
- `ecart` : il ne le satisfait pas (une correction peut être proposée) ;
- `inconnu` : le fait n'a pas été relevé (droits insuffisants, version qui ne l'expose pas…) ou n'a pas le type
  attendu — jamais compté conforme ;
- `na` : non applicable (une condition `quand` est fausse : autre version, rôle absent…) ;
- `exception` : écart accepté par une exception en cours de validité (justifiée, datée, signée par son auteur).

Score d'un ensemble de résultats = 100 × Σ poids des conformes / Σ poids des conformes et des écarts (poids par
gravité : critique 10, haute 6, moyenne 3, basse 1, info 0). Les inconnus, non applicables et exceptions ne comptent
ni pour ni contre : ils sont donnés à part (couverture = évalués / applicables), pour qu'un audit sans droits ne
paraisse pas « conforme ».

Valeur d'un test : littérale, ou `$nom` = paramètre de la règle (défaut du catalogue, ou choix du profil)."""
from __future__ import annotations

import re
import shlex

OPERATEURS = {
    # op: (forme de la valeur, description)
    "eq": ("scalaire", "égal à"), "ne": ("scalaire", "différent de"),
    "lt": ("nombre", "inférieur à"), "le": ("nombre", "inférieur ou égal à"),
    "gt": ("nombre", "supérieur à"), "ge": ("nombre", "supérieur ou égal à"),
    "between": ("intervalle", "entre (bornes comprises)"),
    "in": ("liste", "parmi"), "not_in": ("liste", "hors de"),
    "regex": ("regex", "correspond à l'expression"), "not_regex": ("regex", "ne correspond pas à l'expression"),
    "contains": ("scalaire", "contient"), "not_contains": ("scalaire", "ne contient pas"),
    "subset": ("liste", "toutes ses valeurs parmi"), "disjoint": ("liste", "aucune de ses valeurs parmi"),
    "present": ("aucune", "relevé"), "absent": ("aucune", "absent"),
    "empty": ("aucune", "vide"), "not_empty": ("aucune", "non vide"),
}
STATUTS = ("conforme", "ecart", "inconnu", "na", "exception")
LIMITE_REGEX = 300
_PARAM = re.compile(r"^\$([a-z][a-z0-9_]{0,30})$")


class TypeIncompatible(Exception):
    pass


def resoudre(v, params: dict):
    """`$nom` → valeur du paramètre (récursif dans les listes)."""
    if isinstance(v, str):
        m = _PARAM.match(v)
        if m:
            if m.group(1) not in params:
                raise ValueError(f"paramètre inconnu {v}")
            return params[m.group(1)]
        return v
    if isinstance(v, list):
        return [resoudre(x, params) for x in v]
    return v


def _est_nombre(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def verifier_test(t: dict, params: dict) -> None:
    """Forme d'un test (au chargement du catalogue) : opérateur connu, valeur de la bonne forme ; ValueError sinon.
    `params` : {nom: description} (les défauts servent à contrôler la forme)."""
    op = t.get("op")
    if op not in OPERATEURS:
        raise ValueError(f"opérateur inconnu {op!r} (parmi {', '.join(OPERATEURS)})")
    forme = OPERATEURS[op][0]
    if forme == "aucune":
        if "valeur" in t:
            raise ValueError(f"{op} : pas de valeur")
        return
    if "valeur" not in t:
        raise ValueError(f"{op} : valeur requise")
    if forme == "regex" and not isinstance(t["valeur"], str) or forme == "regex" and t["valeur"].startswith("$"):
        raise ValueError(f"{op} : expression écrite dans le catalogue (jamais un paramètre de profil)")
    v = resoudre(t["valeur"], {k: p["defaut"] for k, p in params.items()})
    if forme == "nombre" and not _est_nombre(v):
        raise ValueError(f"{op} : nombre attendu")
    if forme == "intervalle" and (not isinstance(v, list) or len(v) != 2 or not all(_est_nombre(x) for x in v)):
        raise ValueError(f"{op} : [min, max] attendu")
    if forme == "liste" and not isinstance(v, list):
        raise ValueError(f"{op} : liste attendue")
    if forme == "regex":
        if not isinstance(v, str) or len(v) > LIMITE_REGEX:
            raise ValueError(f"{op} : expression de {LIMITE_REGEX} caractères au plus")
        try:
            re.compile(v)
        except re.error as e:
            raise ValueError(f"{op} : expression invalide ({e})") from None
    if forme == "scalaire" and isinstance(v, (list, dict)):
        raise ValueError(f"{op} : valeur simple attendue")


def _egal(a, b) -> bool:
    if isinstance(a, str) and isinstance(b, str):
        return a.strip().lower() == b.strip().lower()
    if _est_nombre(a) and _est_nombre(b):
        return a == b
    if isinstance(a, str) and _est_nombre(b):            # « 900 » relevé en texte (options avancées, sysctl…)
        try:
            return float(a.strip()) == b
        except ValueError:
            return False
    return a == b and type(a) is type(b)


def _nombre(v):
    if _est_nombre(v):
        return v
    if isinstance(v, str):
        try:
            return float(v.strip())
        except ValueError:
            pass
    raise TypeIncompatible("nombre attendu")


def _texte(v) -> str:
    if v is None or isinstance(v, (list, dict)):
        raise TypeIncompatible("texte attendu")
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def appliquer_op(op: str, vu, valeur) -> bool:
    """Le fait `vu` (présent) satisfait-il le test ? TypeIncompatible si le type ne s'y prête pas."""
    if op == "present":
        return True
    if op == "absent":
        return False
    if op == "empty":
        return vu in (None, "", [])
    if op == "not_empty":
        return vu not in (None, "", [])
    if op == "eq":
        return _egal(vu, valeur)
    if op == "ne":
        return not _egal(vu, valeur)
    if op in ("lt", "le", "gt", "ge"):
        a, b = _nombre(vu), _nombre(valeur)
        return {"lt": a < b, "le": a <= b, "gt": a > b, "ge": a >= b}[op]
    if op == "between":
        a = _nombre(vu)
        return _nombre(valeur[0]) <= a <= _nombre(valeur[1])
    if op in ("in", "not_in"):
        if isinstance(vu, list):
            raise TypeIncompatible("valeur simple attendue")
        dedans = any(_egal(vu, x) for x in valeur)
        return dedans if op == "in" else not dedans
    if op in ("regex", "not_regex"):
        t = _texte(vu)[:4096]
        ok = re.search(valeur, t) is not None
        return ok if op == "regex" else not ok
    if op in ("contains", "not_contains"):
        if isinstance(vu, list):
            dedans = any(_egal(x, valeur) for x in vu)
        else:
            dedans = _texte(valeur).lower() in _texte(vu).lower()
        return dedans if op == "contains" else not dedans
    if op in ("subset", "disjoint"):
        liste = vu if isinstance(vu, list) else ([] if vu in (None, "") else [vu])
        if op == "subset":
            return all(any(_egal(x, y) for y in valeur) for x in liste)
        return not any(any(_egal(x, y) for y in valeur) for x in liste)
    raise ValueError(f"opérateur inconnu {op}")


def _condition(c: dict, faits: dict, params: dict) -> bool | None:
    """Vrai / faux, ou None si le fait est inconnu (absent) ou de type incompatible."""
    op = c["op"]
    if c["fait"] not in faits:
        return True if op == "absent" else (False if op == "present" else None)
    try:
        return appliquer_op(op, faits[c["fait"]], resoudre(c.get("valeur"), params))
    except TypeIncompatible:
        return None


def evaluer(regle, faits: dict, params: dict) -> tuple[str, object, dict]:
    """(statut sans les exceptions, valeur vue, attendu lisible) ; `params` = paramètres effectifs de la règle."""
    attendu = {"op": regle.test["op"]}
    if "valeur" in regle.test:
        attendu["valeur"] = resoudre(regle.test["valeur"], params)
    for c in regle.quand:
        v = _condition(c, faits, params)
        if v is None:
            return "inconnu", faits.get(c["fait"]), attendu
        if not v:
            return "na", faits.get(regle.fait), attendu
    if regle.fait not in faits:
        op = regle.test["op"]
        if op == "absent":
            return "conforme", None, attendu
        if op == "present":
            return "ecart", None, attendu
        return "inconnu", None, attendu
    vu = faits[regle.fait]
    try:
        ok = appliquer_op(regle.test["op"], vu, attendu.get("valeur"))
    except TypeIncompatible:
        return "inconnu", vu, attendu
    return ("conforme" if ok else "ecart"), vu, attendu


def totaux(resultats: list[dict], poids: dict[str, int]) -> dict:
    """resultats : [{statut, gravite}] ; poids : {gravité: poids}. Score None si rien d'évalué."""
    t = {s: 0 for s in STATUTS}
    par_gravite = {g: {s: 0 for s in STATUTS} for g in poids}
    pc = pe = 0
    for r in resultats:
        t[r["statut"]] += 1
        par_gravite[r["gravite"]][r["statut"]] += 1
        w = poids[r["gravite"]]
        if r["statut"] == "conforme":
            pc += w
        elif r["statut"] == "ecart":
            pe += w
    applicables = t["conforme"] + t["ecart"] + t["inconnu"] + t["exception"]
    score = round(100.0 * pc / (pc + pe), 1) if pc + pe else None
    couverture = round(100.0 * (t["conforme"] + t["ecart"] + t["exception"]) / applicables, 1) if applicables else None
    return t | {"score": score, "couverture": couverture, "par_gravite": par_gravite, "total": len(resultats)}


# ---------------------------------------------------------------------------------------------- commandes montrées
_SUR = re.compile(r"[A-Za-z0-9._,:/=@+-]+")
# apostrophes que PowerShell reconnaît en plus de « ' » (U+2018 à U+201B) : à doubler aussi (revue 0.0.1 KF-APP-01)
_APOSTROPHES_PS = "'\u2018\u2019\u201a\u201b"


class ValeurNonSure(ValueError):
    """Valeur qui ne peut pas être insérée sans risque dans une commande de ce langage ; raison en français et en
    anglais (montrée dans la langue de l'interface)."""

    def __init__(self, fr: str, en: str):
        super().__init__(fr)
        self.fr, self.en = fr, en


def citer(langage: str, v) -> str:
    """Valeur insérée dans une commande montrée à l'administrateur (qui pourra la copier) : citée selon le langage,
    pour qu'un nom d'objet venu de l'équipement (« srv$(…) », « vm’; … ») ne devienne jamais une commande ni une
    option. ValeurNonSure quand aucune citation n'est sûre (valeur qui commence par « - » en sh / esxcli / CLI, valeur
    hors caractères sûrs en CLI de switch) : la commande n'est alors pas générée."""
    s = "" if v is None else (("true" if v else "false") if isinstance(v, bool) else str(v))
    s = "".join(c for c in s if c.isprintable())[:500]
    if langage in ("sh", "esxcli"):
        if s.startswith("-"):
            raise ValeurNonSure("valeur qui commence par « - »", "value starting with “-”")
        return s if _SUR.fullmatch(s) else shlex.quote(s)
    if langage == "powershell":                          # toujours entre apostrophes : ni code, ni paramètre « -X »
        return "'" + "".join(c * 2 if c in _APOSTROPHES_PS else c for c in s) + "'"
    if langage == "cli":                                 # CLI de switch / BMC : pas de citation fiable (KF-APP-09)
        if not _SUR.fullmatch(s) or s.startswith("-"):
            raise ValeurNonSure("caractères non sûrs pour une CLI d'équipement", "characters not safe for a device CLI")
        return s
    return s


def rendre_commande(langage: str, modele: str, valeurs: dict, langue: str = "fr") -> str:
    """`{nom}` → valeur citée ; `{{` / `}}` → accolades ; nom inconnu laissé tel quel. Une valeur non sûre remplace
    toute la commande par un commentaire (rien à copier-coller qui ferait autre chose que prévu), rédigé dans
    `langue` (« fr » ou « en ») ; une commande générée est la même dans les deux langues."""
    def remplacer(m: re.Match) -> str:
        n = m.group(1)
        return citer(langage, valeurs[n]) if n in valeurs else m.group(0)
    try:
        s = re.sub(r"(?<!\{)\{([a-z_][a-z0-9_]{0,30})\}(?!\})", remplacer, modele)
    except ValeurNonSure as e:
        c = "!" if langage == "cli" else "#"
        if langue == "en":
            return f"{c} command not generated: {e.en} (type it by hand)"
        return f"{c} commande non générée : {e.fr} (à saisir à la main)"
    return s.replace("{{", "{").replace("}}", "}")


def commande_apercu(langage: str, modele: str, valeurs: dict) -> str | dict:
    """Texte d'une commande de l'aperçu : la commande générée (identique en français et en anglais), sinon le
    commentaire « commande non générée » dans les deux langues, `{"fr": …, "en": …}`, que l'interface affiche dans
    sa langue."""
    fr = rendre_commande(langage, modele, valeurs, "fr")
    en = rendre_commande(langage, modele, valeurs, "en")
    return fr if fr == en else {"fr": fr, "en": en}


def emplacement_entre_guillemets(modele: str, langage: str = "sh") -> str | None:
    """Premier `{nom}` placé entre apostrophes ou guillemets dans un modèle de commande (la citation de la valeur
    fermerait alors celle du modèle : revue 0.0.1 KF-APP-02) ; None sinon. Analyse ligne par ligne ; les lignes de
    commentaire (« # », ou « ! » en CLI d'équipement) sont ignorées."""
    commentaire = "!" if langage == "cli" else "#"
    for ligne in modele.splitlines():
        if ligne.lstrip().startswith(commentaire):
            continue
        for m in re.finditer(r"(?<!\{)\{([a-z_][a-z0-9_]{0,30})\}(?!\})", ligne):
            avant = ligne[:m.start()]
            if avant.count("'") % 2 or avant.count('"') % 2:
                return m.group(1)
    return None
