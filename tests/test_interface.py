# SPDX-License-Identifier: AGPL-3.0-or-later
"""Interface web (backend/app/static) : textes en français et en anglais, aucun texte en dur, aucune clé d'erreur
de l'API sans traduction, fichiers référencés par index.html présents, CSP stricte (aucun script ni style en
ligne, aucun gestionnaire on*= dans le HTML), en-tête SPDX, thème clair et sombre, et aucune mention d'un produit
dont l'interface se serait inspirée (les noms de produits n'apparaissent que comme plateformes auditées), et aucune
revendication de conformité à un référentiel (le score est un score konfora, les référentiels sont cités)."""
import json
import re
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[1]
STATIC = RACINE / "backend" / "app" / "static"
VENDOR = RACINE / "backend" / "app" / "_vendor" / "ksocle" / "web"
APP = (STATIC / "app.js").read_text(encoding="utf-8")
LIT = r"'((?:[^'\\\n]|\\.)*)'"


def _node(code: str) -> str:
    return subprocess.run(["node", "-e", code], check=True, capture_output=True, text=True, timeout=30).stdout


@pytest.fixture(scope="module")
def dico():
    """Dictionnaires I18N après chargement de i18n.js (konfora), socle/i18n.js et immuable.js, comme le navigateur."""
    fichiers = [STATIC / "i18n.js", VENDOR / "socle" / "i18n.js"]
    code = ("global.document={documentElement:{lang:'fr',dataset:{}},addEventListener(){},querySelector(){return null}};"
            "global.window=global;global.localStorage={getItem(){return null},setItem(){}};const fs=require('fs');"
            + "const imm=fs.readFileSync(" + json.dumps(str(VENDOR / "appliance" / "immuable.js")) + ",'utf8');"
            + "eval([" + ",".join(f"fs.readFileSync({json.dumps(str(f))},'utf8')" for f in fichiers) + "].join('\\n')"
            + "+'\\n'+imm.slice(0, imm.indexOf('const IMMUABLE'))"
            + "+';process.stdout.write(JSON.stringify(I18N));');")
    try:
        return json.loads(_node(code))
    except FileNotFoundError:
        pytest.skip("node absent")


def test_cles_fr_en_identiques(dico):
    fr, en = set(dico["fr"]), set(dico["en"])
    assert not fr - en, f"sans anglais : {sorted(fr - en)[:20]}"
    assert not en - fr, f"sans français : {sorted(en - fr)[:20]}"
    vides = [k for l in ("fr", "en") for k, v in dico[l].items() if not str(v).strip()]
    assert not vides, vides


def test_cles_utilisees_definies(dico):
    """Chaque t('clé') / tn('clé', …) littéral de app.js, noyau.js et immuable.js existe dans les deux langues."""
    manquantes, vues = set(), 0
    for f in ("app.js", "noyau.js", "immuable.js"):
        src = (VENDOR / "appliance" / f if f == "immuable.js" else STATIC / f).read_text(encoding="utf-8")
        for m in re.findall(r"(?<![\w.$])tn?\(\s*" + LIT, src):
            if "${" in m or m.endswith((".", "_")):     # préfixe d'une famille lue par construction
                continue
            vues += 1
            for l in ("fr", "en"):
                if m not in dico[l] and not (m + ".1" in dico[l] and m + ".n" in dico[l]):
                    manquantes.add((f, l, m))
        # t(condition ? 'a' : 'b') : les deux branches
        for a, b in re.findall(r"(?<![\w.$])tn?\([^()'\"`]*\?\s*" + LIT + r"\s*:\s*" + LIT, src):
            for m in (a, b):
                for l in ("fr", "en"):
                    if m not in dico[l]:
                        manquantes.add((f, l, m))
    assert vues > 400, f"extraction des clés cassée ({vues} vues)"
    assert not manquantes, sorted(manquantes)[:30]


def test_familles_par_construction(dico):
    """Les familles lues par construction (t('plat.' + x)…) ont leurs valeurs connues."""
    cat = (RACINE / "backend" / "app" / "catalogue.py").read_text(encoding="utf-8")
    attendues = {
        "plat.": re.search(r"PLATEFORMES = \(([^)]*)\)", cat)[1].replace('"', "").replace(" ", "").split(","),
        "grav.": ["critique", "haute", "moyenne", "basse", "info"],
        "statut.": ["conforme", "ecart", "inconnu", "na", "exception"],
        "corr.e_": ["proposee", "validee", "en_cours", "appliquee", "echec", "refusee", "annulee"],
        "co.verif_": ["conforme", "ecart", "inconnu", "na", "exception"],
        "fc.explique_": ["conforme", "ecart", "inconnu", "na", "exception"],
        "decl.": ["auto", "manuel", "import", "correction"],
        "db.k_": ["conforme", "ecart", "inconnu"],
        "db.corr_": ["proposee", "validee", "en_cours", "echec", "appliquee"],
        "ex.v_": ["vigueur", "expirees", "retirees", "toutes"],
        "ex.e_": ["vigueur", "expirees", "retirees"],
        "reg.c_": ["audit", "score", "corrections", "conservation"],
        "op.": ["eq", "ne", "lt", "le", "gt", "ge", "between", "in", "not_in", "contains", "subset", "disjoint",
                "present", "absent", "empty", "not_empty"],
    }
    for prefixe, valeurs in attendues.items():
        for v in valeurs:
            for l in ("fr", "en"):
                assert prefixe + v in dico[l], (l, prefixe + v)
    # chaque réglage du serveur a son libellé et son aide
    main = (RACINE / "backend" / "app" / "main.py").read_text(encoding="utf-8")
    for k in re.findall(r'"([a-z_]+)": \((?:int|bool)', main):
        for l in ("fr", "en"):
            assert "reg." + k in dico[l] and "reg." + k + "_aide" in dico[l], (l, k)


def test_types_et_analyseurs_traduits(dico):
    """Chaque type de cible (connecteur enregistré ou import) et chaque analyseur de fichier a son libellé."""
    app = RACINE / "backend" / "app"
    types = {"import"}
    for p in (app / "connecteurs").glob("*.py"):
        s = p.read_text(encoding="utf-8")
        t = re.search(r'^T = "([a-z_]+)"', s, re.M) or re.search(r'^\s+type = "([a-z_]+)"', s, re.M)
        if t and "@enregistrer" in s:
            types.add(t[1])
    analyseurs = set()
    for p in (app / "imports").glob("*.py"):
        s = p.read_text(encoding="utf-8")
        os_ = re.search(r'^OS = "([a-z_0-9]+)"', s, re.M)
        for m in re.findall(r'^@analyseur\((?:"([a-z_0-9]+)"|OS)', s, re.M):
            analyseurs.add(m or (os_[1] if os_ else ""))
    assert len(types) >= 5 and analyseurs, (types, analyseurs)
    for l in ("fr", "en"):
        for ty in types:
            assert "type." + ty in dico[l] and "type." + ty + "_d" in dico[l], (l, ty)
        for a in analyseurs:
            assert "ana." + a in dico[l], (l, a)


def test_cles_erreur_api_traduites(dico):
    """Chaque clé d'erreur `key` levée par le serveur konfora a son texte : err.<clé>, sinon (connecteurs, dont le
    type figure dans la clé) err.connecteur.<cas>. Les clés auth.* et les messages du socle arrivent déjà traduits."""
    app = RACINE / "backend" / "app"
    src = "".join(p.read_text(encoding="utf-8") for p in app.rglob("*.py") if "_vendor" not in p.parts)
    cles = {f"{a}.{b}" for a, b in re.findall(r"[\"'](kf|correction|collecte|import|connecteur|catalogue|reglages"
                                              r"|coffre)\.([a-z_0-9.]+)[\"']", src)}
    # cas des connecteurs : erreur(T, "cas"), _erreur("cas") (ssh, switch), connecteur.{T}.faute
    cas = set(re.findall(r"\berreur\((?:self\.t|T|self\.type|type_), \"([a-z_]+)\"", src))
    cas |= set(re.findall(r"\b_erreur\(\"([a-z_]+)\"", src))
    cas |= set(re.findall(r"connecteur\.\{[A-Za-z_.]+\}\.([a-z_]+)", src))
    journal = {"correction.apply", "correction.approve", "correction.propose", "correction.reject",
               "correction.cancel", "correction.verify"}              # événements du journal d'audit
    manquantes = []
    for cle in sorted(cles):
        if cle in journal or cle.endswith((".", "_")):
            continue
        repli = "err.connecteur." + cle.split(".")[-1] if cle.count(".") >= 2 and cle.startswith("connecteur.") else None
        for l in ("fr", "en"):
            if "err." + cle not in dico[l] and (repli is None or repli not in dico[l]):
                manquantes.append((l, cle))
    for c in sorted(cas):
        for l in ("fr", "en"):
            if "err.connecteur." + c not in dico[l]:
                manquantes.append((l, "connecteur.*." + c))
    assert len(cas) >= 15, f"extraction des cas des connecteurs cassée : {sorted(cas)}"
    assert not manquantes, manquantes
    for l in ("fr", "en"):
        for k in ("err.inconnue", "err.connecteur", "err.collecte", "err.import", "err.correction", "err.kf"):
            assert k in dico[l], (l, k)


def test_anglais_sans_francais(dico):
    """Aucune traduction anglaise ne garde des mots français évidents."""
    mots = re.compile(r"\b(le|la|les|des|une|avec|pour|sans|est|sont|aucun|cible|règle|écart|correctif|échéance|objet)\b", re.I)
    fautifs = [(k, v) for k, v in dico["en"].items() if mots.search(str(v)) and not k.startswith(("lang.", "langue."))]
    assert not fautifs, fautifs[:15]


def test_aucun_texte_en_dur_dans_app_js():
    """Les textes visibles passent par t() : aucun littéral de phrase en paramètre de h(), textContent, title,
    aria-label, toast() ou confirmer()."""
    fautes = []
    for n, ligne in enumerate(APP.splitlines(), 1):
        code = ligne.split("//")[0]
        for m in re.finditer(r"(?:textContent\s*=|title:|'aria-label':|toast\(|confirmer\()\s*" + LIT, code):
            if re.search(r"[A-Za-zÀ-ÿ]{3,}\s+[A-Za-zÀ-ÿ]{2,}", m[1]):
                fautes.append((n, m[1]))
        for m in re.finditer(r"\bh\('[a-z0-9]+',\s*(?:null|\{[^{}]*\}),\s*" + LIT, code):
            if re.search(r"[a-zà-ÿ]{3,}", m[1]) and not re.fullmatch(r"[\w.:/#-]+", m[1]):
                fautes.append((n, m[1]))
    assert not fautes, fautes[:20]


def test_textes_du_serveur_dans_la_langue():
    """Commande non générée et réponse de l'équipement arrivent en {fr, en} : l'interface les passe par txt(), jamais
    l'objet brut (qui s'afficherait « [object Object] ») ni le seul texte français."""
    bloc = APP[APP.index("function blocCode("):]
    bloc = bloc[:bloc.index("\n}\n")]
    assert "txt(brut)" in bloc and "typeof brut === 'object'" in bloc        # ni affiché brut, ni bouton Copier
    assert "t('co.retour_eq', { m: txt(c.message) })" in APP
    assert "t('co.motif_lib', { m: txt(c.message) })" in APP
    assert "non générée" not in APP


class _Refs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.refs, self.scripts_ligne, self.styles, self.on = [], 0, 0, []
        self._script = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script":
            if a.get("src"):
                self.refs.append(a["src"])
            elif a.get("type") != "application/json":
                self._script = True
        if tag == "link" and a.get("href"):
            self.refs.append(a["href"])
        if tag == "img" and a.get("src"):
            self.refs.append(a["src"])
        if tag == "style":
            self.styles += 1
        if "style" in a:
            self.styles += 1
        self.on += [k for k in a if k.startswith("on")]

    def handle_data(self, data):
        if self._script and data.strip():
            self.scripts_ligne += 1

    def handle_endtag(self, tag):
        if tag == "script":
            self._script = False


def _index():
    p = _Refs()
    p.feed((STATIC / "index.html").read_text(encoding="utf-8"))
    return p


def test_index_fichiers_presents():
    manquants = []
    for ref in _index().refs:
        if ref.startswith(("http:", "https:", "data:")):
            manquants.append(("externe", ref))
            continue
        chemin = ref.split("?")[0].lstrip("/")
        if chemin.startswith("ksocle/"):
            cible = VENDOR / chemin.removeprefix("ksocle/")
        elif chemin.startswith(("socle/", "charte/")) or chemin == "ports-view.js":
            cible = VENDOR / chemin
        else:
            cible = STATIC / chemin
        if not cible.is_file():
            manquants.append(("absent", ref))
    assert not manquants, manquants


def test_csp_rien_en_ligne():
    p = _index()
    assert p.scripts_ligne == 0, "script en ligne dans index.html"
    assert p.styles == 0, "style en ligne dans index.html"
    assert not p.on, f"gestionnaires en ligne : {p.on}"
    for f in ("app.js", "noyau.js"):      # immuable.js : fichier commun des appliances, gabarits échappés par esc()
        src = (STATIC / f).read_text(encoding="utf-8")
        # innerHTML seulement pour le HTML produit par le socle (libellés échappés par esc())
        propre = re.sub(r"\.innerHTML = (htmlTuileSauvegarde|socleNavAdmin)\(\)", "", src).replace("innerHTML = ''", "")
        assert not re.search(r"\beval\(|new Function\(|\.innerHTML\s*=", propre), f
        assert not re.search(r"setAttribute\('on|\.style\.cssText|setAttribute\('style'", src), f


def test_ordre_des_scripts_du_socle():
    """aide.js avant socle.js (menu d'aide), noyau.js avant socle.js, app.js en dernier, prefs.js dans <head>."""
    refs = [r for r in _index().refs if r.endswith(".js")]
    pos = {r: i for i, r in enumerate(refs)}
    assert pos["/socle/aide.js"] < pos["/socle/socle.js"]
    assert pos["/noyau.js"] < pos["/socle/socle.js"]
    assert pos["/i18n.js"] < pos["/socle/i18n.js"]
    assert refs[-1] == "/app.js"
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert html.index("/socle/prefs.js") < html.index("</head>")
    assert 'data-appli="konfora"' in html


def test_en_tete_spdx():
    for f in sorted(STATIC.iterdir()):
        if f.suffix not in (".js", ".css", ".html") or f.name == "ports-data.js":   # logos .svg : copies de docs/logo
            continue
        debut = f.read_text(encoding="utf-8")[:300]
        assert "SPDX-License-Identifier: AGPL-3.0-or-later" in debut, f.name
    assert "SPDX-License-Identifier: AGPL-3.0-or-later" in (RACINE / "tools" / "demo" / "demo.py").read_text()[:200]


def test_theme_clair_et_sombre():
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    assert re.search(r'\[data-theme="?clair"?\]', css), "aucune variante claire dans app.css"
    assert "#3bbf6e" in css.lower(), "couleur de konfora (émeraude) absente"
    tailles = [float(x) for x in re.findall(r"font-size:\s*([\d.]+)px", css)]
    assert tailles and min(tailles) >= 12, f"police sous 12 px : {min(tailles)}"
    for f in ("logo-sombre.svg", "logo-clair.svg", "favicon.svg"):
        assert (STATIC / f).is_file(), f


def test_faire_pas_dire():
    """Aucun texte ni commentaire ne dit que l'interface s'inspire d'un autre produit."""
    motif = re.compile(r"(inspir|façon|à la manière|look|style|charte|comme)[^\n]{0,40}\b(NSX|Clarity|vSphere Client|vCenter)\b"
                       r"|\b(NSX|Clarity|vSphere Client)\b", re.I)
    for f in list(STATIC.glob("*.js")) + list(STATIC.glob("*.css")) + list(STATIC.glob("*.html")) + [RACINE / "docs" / "interface.md"]:
        if f.name == "ports-data.js" or not f.is_file():
            continue
        m = motif.search(f.read_text(encoding="utf-8"))
        assert not m, (f.name, m[0])


def test_demo_sans_adresse_reelle():
    """Données de démonstration : noms en example.org / example.net, IP des plages de documentation seulement."""
    src = (RACINE / "tools" / "demo" / "demo.py").read_text(encoding="utf-8")
    for ip in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", src):
        assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "127.0.0.1", "0.0.0.0")), ip
    assert not re.search(r"\bprod[_-][a-z]", src, re.I)
    for nom in re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:org|net|com|eu|fr|lab)\b", src):
        assert nom.endswith((".example.org", ".example.net")) or nom in ("example.org", "example.net"), nom


def test_aucune_revendication_de_conformite(dico):
    """Licence des référentiels : aucun texte ne revendique une conformité ou une certification (CIS, STIG…)."""
    motif = re.compile(r"(conforme|conformité|compliant|compliance|certifi\w*)\s+(au\s+|à\s+|with\s+|to\s+)?"
                       r"(CIS|STIG|ANSSI|DISA|NIST|SCG)\b|\b(CIS|STIG|ANSSI)[- ](compliant|certifi\w*)", re.I)
    for l in ("fr", "en"):
        fautifs = [(k, v) for k, v in dico[l].items() if motif.search(str(v))]
        assert not fautifs, fautifs[:5]
    for l in ("fr", "en"):
        assert "aucune conformité" in dico["fr"]["rg.mention"] and "does not certify" in dico["en"]["rg.mention"]
    assert "rg.mention" in APP


def test_revue_securite_api(dico):
    """Suites de la revue de sécurité de l'API : réglages avec ré-authentification (quatre yeux désactivé), commande non
    générée sans bouton copier, équipement visé dans l'aperçu, formats d'import filtrés par plateforme, erreurs traduites."""
    src = (STATIC / "app.js").read_text(encoding="utf-8")
    assert re.search(r"avecReauthKf\(v => api\('/api/v1/settings', \{ method: 'PUT'", src)
    assert "/^\\s*[#!]/.test(texte) ? null" in src
    assert "a.cible && a.cible.identite" in src and "function equipementVise" in src
    assert "a.plateformes.includes(c.plateforme)" in src and "analyseurs.length ? analyseurs : ty.analyseurs" not in src
    for cle in ("auth.trop_essais", "auth.reauth", "auth.reauth_oidc", "correction.humain_requis", "correction.cible_changee",
                "import.format_plateforme", "import.type_hors_plateforme", "connecteur.delai"):
        for l in ("fr", "en"):
            assert "err." + cle in dico[l], (l, cle)
    # revue KF-APP-04 : un compte OIDC confirme son identité chez le fournisseur (fenêtre à part) avant le geste rejoué
    corps = re.search(r"async function avecReauthKf\(appel\) \{(.*?)\n\}", src, re.S).group(1)
    assert re.search(r"e\.cle === 'auth\.reauth_oidc'\) \{\s*if \(!await demanderReauthOidc\(\)\)", corps)
    assert "const REAUTH_OIDC = '/api/v1/auth/reauth/oidc'" in src
    oidc = re.search(r"function demanderReauthOidc\(\) \{(.*?)\n\}", src, re.S).group(1)
    assert "api(REAUTH_OIDC, { method: 'POST', body: {} })" in oidc and "api(REAUTH_OIDC)" in oidc
    assert "window.open(" in oidc and "setInterval(suivre, 1500)" in oidc and "5 * 60 * 1000" in oidc
    for k in ("reoidc.titre", "reoidc.texte", "reoidc.confirmer", "reoidc.attente", "reoidc.confirme", "reoidc.bloquee",
              "reoidc.lien", "reoidc.expire", "reoidc.fenetre_fermee", "reoidc.recommencer"):
        assert f"t('{k}')" in oidc, k
        for l in ("fr", "en"):
            assert dico[l].get(k), (l, k)


def test_empreinte_des_scripts_de_collecte(dico):
    """Revue KF-SYS-06 : l'empreinte SHA-256 de chaque script de collecte est affichée, sélectionnable, avec la
    commande de comparaison (Get-FileHash / sha256sum) en français et en anglais."""
    src = (STATIC / "app.js").read_text(encoding="utf-8")
    assert "s_.sha256" in src and "sc-sha" in src and "t('imp.comparer_sha')" in src
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    assert re.search(r"\.sc-sha \{[^}]*user-select: all", css)
    for l in ("fr", "en"):
        assert "Get-FileHash" in dico[l]["imp.comparer_sha"] and "sha256sum" in dico[l]["imp.comparer_sha"]


def test_aucun_ecran_ne_cache_celui_de_l_administration_commune():
    """« Journal d'audit » ouvrait le détail d'un audit de conformité inexistant (GET /api/v1/audits/0, 404)."""
    js = (Path(__file__).parents[1] / 'backend/app/static/app.js').read_text(encoding='utf-8')
    commun = (Path(__file__).parents[1] / 'backend/app/_vendor/ksocle/web/socle/socle.js').read_text(encoding='utf-8')

    def routes(t, debut, fin):
        t = t[t.index(debut):]
        return set(re.findall(r"^\s+'?([\w-]+)'?: \{ fn", t[:t.index(fin)], re.M))
    app, socle = routes(js, 'const ECRANS = {', '\n};'), routes(commun, 'SOCLE_ECRANS = {', '\n};')
    assert 'audit' in socle and 'audits' in app and app & socle == set()
    assert "if (!(id > 0))" in js
