# SPDX-License-Identifier: AGPL-3.0-or-later
"""Captures de la page Administration › Système immuable sur l'instance de démonstration.

  1. .venv/bin/python tools/demo/demo.py --port 18103          (autre terminal ; 127.0.0.1 seulement)
  2. .venv/bin/python tools/demo/captures_immuable.py [http://127.0.0.1:18103] [dossier-copie]

La démonstration n'est pas une appliance : les réponses de /api/v1/immuable* sont simulées dans le navigateur (aucune
machine, aucun moteur root). Quatre états du socle, en quatre variantes (fr/en × clair/sombre), page entière à
1440 px : nominal (disque de données lié par l'UUID et le jeton de liaison), disque refusé au démarrage (configuration
signée invérifiable), dernier enregistrement en échec (machine liée par l'UUID seul), clé de signature absente
(disque neuf, plusieurs disques candidats). Chaque page est contrôlée : aucune erreur JavaScript, aucun défilement
horizontal, texte d'erreur du système affiché comme du texte. Images : docs/captures/systeme-immuable[-<état>]-
<fr|en>-<clair|sombre>.png, à relire à l'œil.
"""
import copy
import json
import os
import shutil
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

RACINE = Path(__file__).resolve().parents[2]
URL = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:18103"
COPIE = Path(sys.argv[2]) if len(sys.argv) > 2 else None
OUT = RACINE / "docs" / "captures"
UTILISATEUR, MDP = "konfora-admin", "demo-mot-de-passe-2026"
VARIANTES = [("fr", "clair"), ("fr", "sombre"), ("en", "clair"), ("en", "sombre")]
DEFAUTS = []
UUID = "0f3c2a1e-6b7d-4c58-9a10-5e2d7b8c9f41"
MAINTENANT = int(time.time())


def etat_nominal() -> dict:
    return {
        "actif": True, "hostname": "konfora-01a", "version": "0.0.1", "essai": False, "secours": False, "propres": [],
        "emplacements": [{"partition": "/dev/sda2", "version": "0.0.1", "en_service": True},
                         {"partition": "/dev/sda3", "vide": True}],
        "deux_images": {"support": "courante", "compatibilite": {"ok": True}, "en_attente": [], "socle_seul": False, "images": [
            {"couche": "socle", "version": "0.0.3", "noyau": "6.12.74+deb13-amd64"},
            {"couche": "appli", "nom": "konfora", "version": "0.0.1", "ksocle": "0.6.0", "autre_version": "0.0.2", "socle_min": "0.0.3",
             "socle_max": "0.0.3", "emplacements": [{"version": "0.0.1", "en_service": True}, {"version": "0.0.2"}]}]},
        "integrite": {"ok": True, "ts": MAINTENANT - 1500}, "alertes": {}, "maintenance": {},
        "conf": {"partition": "/dev/sda5", "taille": 256 << 20, "libre": 231 << 20},
        "donnees": {"partition": "/dev/sdb1", "taille": 20 << 30, "libre": 18 << 30, "lie": UUID, "jeton": True,
                    "refuse": None, "candidats": 1},
        "config": {"n": 3, "refusees": [], "cle_absente": False, "indisponible": False, "echec_enregistrement": None},
    }


def versions(raison=None) -> list:
    v = [{"n": 3, "auteur": "konfora-admin", "motif": "modifiée depuis l'interface", "age": 2 * 3600},
         {"n": 2, "auteur": "console", "motif": "console : IPv4", "age": 3 * 86400},
         {"n": 1, "auteur": "konfora", "motif": "premier démarrage", "age": 9 * 86400}]
    return [{"n": x["n"], "valide": raison is None, "raison": raison, "courante": x["n"] == 3 and raison is None,
             "ts": MAINTENANT - x["age"], "auteur": x["auteur"], "motif": x["motif"]} for x in v]


def alerte(titre: str, titre_en: str, message: str, message_en: str = "") -> dict:
    return {"niveau": "danger", "ts": MAINTENANT - 600, "titre": titre, "titre_en": titre_en, "message": message,
            **({"message_en": message_en} if message_en else {})}


def moteur():
    """Vrai moteur de l'appliance, chargé sans rien exécuter : ses réponses simulées passent par sa vraie traduction."""
    sys.path[:0] = [str(RACINE / "appliance"), str(RACINE / "backend" / "app" / "_vendor")]
    import konfora_socle  # noqa: F401  (déclaration de l'appliance)
    from ksocle.appliance import moteur as m
    m.SOCLE_PY = str(RACINE / "appliance" / "socle-immuable" / "bin" / "socle.py")
    return m


ACTIONS = {"": "etat", "/config": "config_liste", "/maj": "maj_statut", "/voie": "voie_etat", "/certificat": "certificat_lire"}
CRT = {"sujet": "CN=konfora-01a", "emetteur": "CN=konfora-01a", "autosigne": True, "fin": "2029-03-09 08:00:00",
       "noms": ["konfora-01a", "192.0.2.20"], "sha256": ":".join(["1A", "C9", "5E", "07"] * 8)}


def etats() -> dict:
    """Nom de l'état → (état rendu par GET /api/v1/immuable, versions de la configuration)."""
    out = {"": (etat_nominal(), versions())}
    e = etat_nominal()                                   # disque portant l'UUID mais pas le jeton : écarté, rien monté
    e["donnees"] = {"partition": None, "lie": UUID, "jeton": True, "refuse": "/dev/sdc1", "candidats": 0}
    e["config"] = {"n": None, "refusees": [3, 2, 1], "cle_absente": False, "indisponible": True, "echec_enregistrement": None}
    e["alertes"] = {"konfora-donnees": alerte("Disque de données absent", "Data disk missing",
                                              "disque de données absent ou non monté : konfora n'est pas démarré (rattacher le disque de "
                                              "données de l'appliance puis redémarrer)",
                                              "data disk missing or not mounted: konfora is not started (attach the data disk of the "
                                              "appliance, then restart)"),
                    "socle-config-indisponible": alerte(
                        "Configuration signée invérifiable : disque de données absent ou refusé",
                        "Signed configuration cannot be verified: data disk missing or rejected",
                        "configuration : disque de données absent ou refusé : la configuration signée ne peut pas être vérifiée ; 3 version(s) "
                        "présente(s), aucune appliquée — voir l'état de liaison du disque de données (page Système immuable)")}
    out["refuse"] = (e, versions("indisponible"))
    e = etat_nominal()                                   # socle d'avant le jeton + enregistrement en échec
    e["donnees"]["jeton"] = False
    e["config"]["echec_enregistrement"] = {
        "ts": MAINTENANT - 240, "depuis": MAINTENANT - 5400, "echecs": 6, "derniere_version": 3,
        "erreur": "[Errno 28] No space left on device: '<b>gen/4.yaml</b>'"}
    e["alertes"] = {"socle-config-enregistrement": alerte(
        "Enregistrement de la configuration en échec", "Saving the configuration failed",
        "la configuration n'a pas pu être enregistrée : [Errno 28] No space left on device: 'gen/4.yaml' — au prochain "
        "démarrage, la dernière version signée (n° 3) serait réappliquée, sans les changements faits depuis")}
    out["enregistrement"] = (e, versions())
    e = etat_nominal()                                   # disque de données neuf, un second disque étiqueté présent
    e["donnees"].update(lie=None, jeton=False, candidats=2)
    e["config"] = {"n": None, "refusees": [3, 2, 1], "cle_absente": True, "indisponible": False, "echec_enregistrement": None}
    e["alertes"] = {"socle-donnees-ambigu": alerte(
        "Plusieurs disques de données candidats : liaison refusée", "Several candidate data disks: binding refused",
        "2 disques portent l'étiquette et l'identifiant du disque de données : liaison refusée, retirer le disque en "
        "trop puis redémarrer (ou « socle lier-donnees --forcer » en maintenance)")}
    out["cle-absente"] = (e, versions("cle_absente"))
    return out


VOIE = {"attente": {"couche": "appli", "nom": "konfora", "de": "0.0.1", "version": "0.0.2", "paire": "0.0.2:0.0.2"},
        "permises": ["services", "soft-reboot", "kexec", "complet"], "occupe": ["audit en cours"], "bloques": [], "pause": False,
        "reglages": {"services": True, "soft_reboot": True, "kexec": True}, "a_prouver": None, "kexec_materiel": None,
        "suivi": None, "historique": [{"id": "1", "voie": "services", "resultat": "reussie", "fin": MAINTENANT - 9 * 86400,
                                       "coupure_s": 11.4, "cible": {"couche": "appli", "nom": "konfora", "de": "0.0.0", "version": "0.0.1"}}]}


def simuler(page, etat: dict, vers: list, lang: str):
    traduire = moteur().traduire

    def repondre(route):
        chemin = route.request.url.split("/api/v1/immuable", 1)[1].split("?")[0]
        if chemin == "":
            corps = etat
        elif chemin == "/config":
            corps = {"versions": traduire({"ok": True, "result": vers}, "config_liste", lang)["result"], "courante": {"n": etat["config"]["n"],
                                                    "config": {"syslog": "journal.exemple.lan:514", "langue": "fr"}}}
        elif chemin == "/maj":
            corps = {"etat": "inactive", "envoyes": []}
        elif chemin == "/voie":
            corps = VOIE
        elif chemin == "/certificat":
            corps = CRT
        else:
            corps = []
        if chemin in ACTIONS and chemin != "/config":
            corps = traduire({"ok": True, "result": corps}, ACTIONS[chemin], lang)["result"]
        route.fulfill(status=200, content_type="application/json", body=json.dumps(corps))
    page.route("**/api/v1/immuable**", repondre)


def prendre(page, nom, lang, theme):
    page.wait_for_selector("#im-zone .mv [data-mv]")
    page.wait_for_timeout(500)
    largeur = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
    if largeur > 0:
        DEFAUTS.append(f"{nom}-{lang}-{theme} : défilement horizontal de {largeur} px")
    if page.evaluate("document.querySelectorAll('#im-zone .note b b, #im-zone .specs .v b').length"):
        DEFAUTS.append(f"{nom}-{lang}-{theme} : texte d'erreur du système interprété comme du HTML")
    petits = page.evaluate("[...document.querySelectorAll('#im-zone *')].filter(e => e.childNodes.length && [...e.childNodes]"
                           ".some(n => n.nodeType === 3 && n.textContent.trim()) && parseFloat(getComputedStyle(e).fontSize) < 12).length")
    if petits:
        DEFAUTS.append(f"{nom}-{lang}-{theme} : {petits} texte(s) sous 12 px")
    # page entière : la fenêtre prend la hauteur du contenu (le menu de gauche reste entier)
    page.set_viewport_size({"width": 1440, "height": page.evaluate("document.documentElement.scrollHeight")})
    page.wait_for_timeout(200)
    page.screenshot(path=str(OUT / f"{nom}-{lang}-{theme}.png"))


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    opts = {"executable_path": os.environ["PLAYWRIGHT_CHROMIUM"]} if os.environ.get("PLAYWRIGHT_CHROMIUM") else {}
    faits = []
    with sync_playwright() as p:
        nav = p.chromium.launch(**opts)
        for lang, theme in VARIANTES:
            for etat_nom, (etat, vers) in etats().items():
                ctx = nav.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=1,
                                      color_scheme="light" if theme == "clair" else "dark",
                                      locale="fr-FR" if lang == "fr" else "en-GB")
                ctx.add_init_script(f"localStorage.setItem('konfora.lang', '{lang}');"
                                    f"localStorage.setItem('konfora.theme', '{theme}');")
                page = ctx.new_page()
                page.on("pageerror", lambda e, l=lang, t=theme: DEFAUTS.append(f"{l}-{t} : erreur JS {e}"))
                simuler(page, copy.deepcopy(etat), vers, lang)
                page.goto(URL + "/")
                page.wait_for_selector("#cx-u")
                page.fill("#cx-u", UTILISATEUR)
                page.fill("#cx-p", MDP)
                page.press("#cx-p", "Enter")
                page.wait_for_selector(".db-score")
                page.goto(URL + "/#/immuable")
                nom = "systeme-immuable" + (f"-{etat_nom}" if etat_nom else "")
                prendre(page, nom, lang, theme)
                faits.append(OUT / f"{nom}-{lang}-{theme}.png")
                ctx.close()
        nav.close()
    if COPIE:
        COPIE.mkdir(parents=True, exist_ok=True)
        for f in faits:
            shutil.copy2(f, COPIE / f.name)
    print(f"{len(faits)} captures de la page Système immuable dans {OUT}")
    print("\n".join(DEFAUTS) or "aucun défaut détecté")
    return 1 if DEFAUTS else 0


if __name__ == "__main__":
    sys.exit(main())
