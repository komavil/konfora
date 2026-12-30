# SPDX-License-Identifier: AGPL-3.0-or-later
"""Catalogue windows.yaml : chargement contrôlé (actions déclarées par les connecteurs), faits synthétiques « durci » →
tout conforme, « par défaut » → écarts attendus, faits absents → inconnu, références et corrections bien formées."""
import re
import shutil

import pytest
from app import catalogue, connecteurs, moteur
from donnees_windows import DEFAUT_WIN, DURCI_WIN, ECARTS_DEFAUT_WIN

PLATEFORME, PREFIXE, OBJET = "windows", "win.", "windows_hote"


@pytest.fixture(scope="module")
def cat(tmp_path_factory):
    # Seuls windows.yaml et hyperv.yaml sont chargés : d'autres fichiers du catalogue peuvent être en cours d'écriture.
    d = tmp_path_factory.mktemp("catalogue")
    for nom in ("windows.yaml", "hyperv.yaml"):
        shutil.copy(catalogue.DOSSIER / nom, d / nom)
    return catalogue.charger(d, actions={n: a for c in connecteurs.charger().values() for n, a in c.actions.items()})


@pytest.fixture(scope="module")
def regles(cat):
    r = [x for x in cat.regles.values() if x.plateforme == PLATEFORME]
    assert r, "aucune règle chargée"
    return r


def statuts(regles, faits):
    return {r.id: moteur.evaluer(r, faits, {k: p["defaut"] for k, p in r.parametres.items()})[0] for r in regles}


def test_forme(regles, cat):
    assert "windows.yaml" in cat.fichiers
    for r in regles:
        assert r.id.startswith(PREFIXE) and r.objet == OBJET
        assert r.references and all(cat.references[x["ref"]]["url"].startswith("https://") for x in r.references)
        assert all(x["id"] != "document" or x["ref"].startswith("cis-") for x in r.references)
        assert r.correction and r.correction["mode"] == "manuel"
        assert r.correction["commandes"] or r.correction.get("etapes")


def test_durci_tout_conforme(regles):
    s = statuts(regles, DURCI_WIN)
    assert {i: v for i, v in s.items() if v != "conforme"} == {}


def test_defaut_ecarts_attendus(regles):
    s = statuts(regles, DEFAUT_WIN)
    assert {i for i, v in s.items() if v == "ecart"} == ECARTS_DEFAUT_WIN
    assert "inconnu" not in s.values()


def test_faits_absents_inconnus(regles):
    assert set(statuts(regles, {}).values()) == {"inconnu"}


def test_commandes_rendues(regles):
    """Chaque commande montrée se rend avec les paramètres par défaut, sans accolade de paramètre restante."""
    for r in regles:
        for c in r.correction["commandes"]:
            valeurs = {k: p["defaut"] for k, p in r.parametres.items()}
            texte = moteur.rendre_commande(c["langage"], c["texte"], valeurs)
            assert not any(f"{{{k}}}" in texte for k in r.parametres), (r.id, texte)
            assert not re.search(r"(?<!\{)\{[a-z_][a-z0-9_]*\}(?!\})", texte), (r.id, texte)
