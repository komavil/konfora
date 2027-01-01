# SPDX-License-Identifier: AGPL-3.0-or-later
"""Captures d'écran de l'interface sur l'instance de démonstration (données d'exemple seulement).

  1. .venv/bin/python tools/demo/demo.py --port 18103          (autre terminal ; 127.0.0.1 seulement)
  2. .venv/bin/python tools/demo/captures.py [http://127.0.0.1:18103] [dossier-copie]

Quatre variantes (fr/en × clair/sombre), 1440 × 900 : connexion, tableau de bord, constats, fiche d'un constat (vue
d'ensemble, règle et références), création d'une exception, corrections, aperçu d'une correction, fenêtre de
validation, cibles, ajout de cible (types, approbation de l'identité), import d'un fichier, objets, fiche d'un objet
(faits), règles (et détail d'une règle), profils, exceptions, audits, détail d'un audit, réglages, Ports, À propos ;
puis tableau de bord, constats et aperçu d'une correction à 1024 px. Chaque page est aussi contrôlée : aucune erreur
JavaScript, aucun défilement horizontal de la page. Images : docs/captures/<écran>-<fr|en>-<clair|sombre>.png, à relire
à l'œil avant publication. Navigateur : Chromium de Playwright (PLAYWRIGHT_CHROMIUM=<chemin> pour un navigateur déjà
installé).
"""
import os
import shutil
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

RACINE = Path(__file__).resolve().parents[2]
URL = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:18103"
COPIE = Path(sys.argv[2]) if len(sys.argv) > 2 else None
OUT = RACINE / "docs" / "captures"
UTILISATEUR, MDP = "konfora-admin", "demo-mot-de-passe-2026"
VARIANTES = [("fr", "clair"), ("fr", "sombre"), ("en", "clair"), ("en", "sombre")]
DEFAUTS = []


def prendre(page, nom, lang, theme, attente=700):
    page.wait_for_timeout(attente)
    largeur = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
    if largeur > 0:
        DEFAUTS.append(f"{nom}-{lang}-{theme} : défilement horizontal de {largeur} px")
    if not nom.endswith("-1024"):
        tbl = page.evaluate("[...document.querySelectorAll('.page .tbl-wrap')].filter(w => w.scrollWidth > w.clientWidth + 1).length")
        if tbl:
            DEFAUTS.append(f"{nom}-{lang}-{theme} : {tbl} tableau(x) plus large(s) que la page à 1440 px")
    page.screenshot(path=str(OUT / f"{nom}-{lang}-{theme}.png"))


def ouvrir(page, ancre, attendre=".page h1, .ph h1"):
    page.goto(URL + "/#/" + ancre)
    page.wait_for_selector(attendre)


def entrer(page):
    page.fill("#cx-u", UTILISATEUR)
    page.fill("#cx-p", MDP)
    page.press("#cx-p", "Enter")
    page.wait_for_selector(".db-score")


def api(page, chemin):
    return page.evaluate("async (c) => fetch(c, { credentials: 'same-origin', headers: { 'X-Requested-With': 'konfora' } })"
                         ".then(x => x.json())", chemin)


def ids(page):
    """Un écart corrigeable par l'API, une correction proposée, un objet et un audit de la démo."""
    ko = {c["id"] for c in api(page, "/api/v1/targets") if c["etat"] == "erreur"}
    f = [x for x in api(page, "/api/v1/findings?statut=ecart&limite=2000&tri=gravite")["elements"] if x["cible_id"] not in ko]
    constat = next((x for x in f if x["corrigeable"] == "api"), f[0])
    cor = api(page, "/api/v1/corrections?limite=100")
    prop = next((c for c in cor if c["etat"] == "proposee" and c["mode"] == "api"), cor[0])
    obj = next(o for o in api(page, "/api/v1/objects") if o["id"] == constat["objet_id"])
    aud = api(page, "/api/v1/audits?limite=20")
    audit = next(a for a in aud if a["etat"] == "ok")
    return constat["id"], prop["id"], obj["id"], audit["id"], constat["cible_id"]


def parcours(page, lang, theme, suffixe=""):
    n = lambda x: x + suffixe
    constat, corr, objet, audit, cible = ids(page)
    ouvrir(page, "", ".db-score")
    prendre(page, n("tableau-de-bord"), lang, theme, 1200)
    ouvrir(page, "findings?statut=ecart", ".tbl-constats")
    prendre(page, n("constats"), lang, theme)
    ouvrir(page, f"correction?id={corr}", ".carte-apercu")
    prendre(page, n("correction-apercu"), lang, theme)
    if suffixe:
        return
    ouvrir(page, f"finding?id={constat}", ".k-onglets")
    prendre(page, "constat", lang, theme)
    ouvrir(page, f"finding?id={constat}&onglet=regle", ".k-onglets")
    prendre(page, "constat-regle", lang, theme)
    ouvrir(page, f"finding?id={constat}", ".k-onglets")
    btn = page.locator(".actions-pile .btn", has=page.locator("use[href='#i-exception']"))
    if btn.count():
        btn.first.click()
        page.wait_for_selector(".dlg form")
        page.fill(".dlg textarea", "Service requis par la supervision jusqu'à sa migration (CHG-2107).")
        prendre(page, "exception-creation", lang, theme, 400)
        page.keyboard.press("Escape")
    ouvrir(page, "corrections", ".tbl-corr")
    prendre(page, "corrections", lang, theme)
    ouvrir(page, f"correction?id={corr}", ".carte-apercu")
    v = page.locator(".carte-validation .btn-primary")
    if v.count() and v.first.is_enabled():
        v.first.click()
        page.wait_for_selector(".dlg form")
        nom = page.locator(".dlg .a-retaper").inner_text()
        page.fill(".dlg form input.mono", nom)
        prendre(page, "correction-validation", lang, theme, 400)
        page.keyboard.press("Escape")
    ouvrir(page, "targets", ".tbl-cibles")
    prendre(page, "cibles", lang, theme)
    page.locator(".ph-actions .btn-primary").click()
    page.wait_for_selector(".svc")
    prendre(page, "cible-ajout-type", lang, theme, 400)
    page.locator(".svc").first.click()
    page.fill(".assistant input.mono", "esx-04.example.org")
    page.locator(".assistant form .btn-primary").click()
    page.wait_for_selector(".approbation")
    page.locator(".approbation .btn-primary").click()
    page.wait_for_selector(".releve-carte")
    page.locator(".releve-carte input[type=checkbox]").check()
    prendre(page, "cible-ajout-approbation", lang, theme, 400)
    page.keyboard.press("Escape")
    ouvrir(page, "targets", ".tbl-cibles")
    imp = page.locator(".tbl-cibles button", has=page.locator("use[href='#i-upload']"))
    if imp.count():
        imp.first.click()
        page.wait_for_selector(".etapes-import")
        prendre(page, "cible-import", lang, theme, 400)
        page.keyboard.press("Escape")
    ouvrir(page, f"objects?cible={cible}", ".tbl")
    prendre(page, "objets", lang, theme)
    ouvrir(page, f"object?id={objet}&onglet=faits", ".tbl-faits")
    prendre(page, "objet-faits", lang, theme)
    ouvrir(page, "rules", ".tbl-regles")
    prendre(page, "regles", lang, theme)
    page.locator(".tbl-regles tbody tr").first.click()
    page.wait_for_selector(".detail")
    prendre(page, "regle-detail", lang, theme, 500)
    page.keyboard.press("Escape")
    strict = next((x["id"] for x in api(page, "/api/v1/profiles") if not x["defaut"] and x["cibles"]), "")
    ouvrir(page, f"profiles?id={strict}", ".tbl-profil")
    prendre(page, "profils", lang, theme)
    ouvrir(page, "exceptions?vue=toutes", ".tbl-exc")
    prendre(page, "exceptions", lang, theme)
    ouvrir(page, "audits", ".tbl-audits")
    prendre(page, "audits", lang, theme)
    ouvrir(page, f"audit-detail?id={audit}", ".kpi-audit")
    prendre(page, "audit", lang, theme)
    ouvrir(page, "settings", ".grille-reglages")
    prendre(page, "reglages", lang, theme)
    ouvrir(page, "ports", ".ports-vue svg")
    prendre(page, "ports", lang, theme, 1000)
    ouvrir(page, "about", ".apropos")
    prendre(page, "a-propos", lang, theme, 800)


def clavier(page):
    """Onglets de la fiche au clavier : flèche droite = onglet suivant, focus visible, Tab vers le panneau."""
    constat = ids(page)[0]
    ouvrir(page, f"finding?id={constat}", ".k-onglets")
    page.focus("#fc-t-apercu")
    page.keyboard.press("ArrowRight")
    actif = page.evaluate("document.activeElement.id")
    visible = page.evaluate("!document.getElementById('fc-p-regle').hidden")
    if actif != "fc-t-regle" or not visible:
        DEFAUTS.append(f"clavier : onglets ({actif}, panneau visible {visible})")
    page.keyboard.press("Tab")
    if page.evaluate("document.activeElement.id") != "fc-p-regle":
        DEFAUTS.append("clavier : Tab ne mène pas au panneau de l'onglet")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    opts = {"executable_path": os.environ["PLAYWRIGHT_CHROMIUM"]} if os.environ.get("PLAYWRIGHT_CHROMIUM") else {}
    with sync_playwright() as p:
        nav = p.chromium.launch(**opts)
        for lang, theme in VARIANTES:
            for largeur, suffixe in ((1440, ""), (1024, "-1024")):
                ctx = nav.new_context(viewport={"width": largeur, "height": 900}, device_scale_factor=1,
                                      color_scheme="light" if theme == "clair" else "dark",
                                      locale="fr-FR" if lang == "fr" else "en-GB")
                ctx.add_init_script(f"localStorage.setItem('konfora.lang', '{lang}');"
                                    f"localStorage.setItem('konfora.theme', '{theme}');")
                page = ctx.new_page()
                page.on("pageerror", lambda e, l=lang, t=theme: DEFAUTS.append(f"{l}-{t} : erreur JS {e}"))
                page.goto(URL + "/")
                page.wait_for_selector("#cx-u")
                if not suffixe:
                    prendre(page, "connexion", lang, theme, 400)
                entrer(page)
                parcours(page, lang, theme, suffixe)
                if not suffixe and (lang, theme) == VARIANTES[0]:
                    clavier(page)
                ctx.close()
        nav.close()
    if COPIE:
        COPIE.mkdir(parents=True, exist_ok=True)
        for f in sorted(OUT.glob("*.png")):
            shutil.copy2(f, COPIE / f.name)
    print(f"{len(list(OUT.glob('*.png')))} captures dans {OUT}")
    print("\n".join(DEFAUTS) or "aucun défaut détecté")
    return 1 if DEFAUTS else 0


if __name__ == "__main__":
    sys.exit(main())
