# SPDX-License-Identifier: AGPL-3.0-or-later
"""Collecte Windows Server / Hyper-V par script fourni : fichier JSON importé par l'analyseur « konfora » → faits →
évaluation ; contrôle statique du script collecteurs/windows-hyperv.ps1 (chaque fait cité par le catalogue y est
produit ; aucune commande d'écriture) ; analyse syntaxique PowerShell (sans exécution) si pwsh est installé."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from app import catalogue, connecteurs, imports, moteur
from app.imports import ErreurImport
from donnees_windows import (
    DEFAUT_HV,
    DEFAUT_WIN,
    DURCI_HV,
    DURCI_WIN,
    ECARTS_DEFAUT_HV,
    ECARTS_DEFAUT_WIN,
    NA_DEFAUT_HV,
    NOM,
)

RACINE = Path(__file__).resolve().parent.parent
SCRIPT = RACINE / "collecteurs" / "windows-hyperv.ps1"
TEXTE = SCRIPT.read_text(encoding="utf-8-sig")


@pytest.fixture(scope="module")
def cat(tmp_path_factory):
    # Seuls windows.yaml et hyperv.yaml sont chargés : d'autres fichiers du catalogue peuvent être en cours d'écriture.
    d = tmp_path_factory.mktemp("catalogue")
    for nom in ("windows.yaml", "hyperv.yaml"):
        shutil.copy(catalogue.DOSSIER / nom, d / nom)
    return catalogue.charger(d, actions={n: a for c in connecteurs.charger().values() for n, a in c.actions.items()})


def document(win: dict, hv: dict | None) -> bytes:
    objets = [{"type": "windows_hote", "ref": NOM, "nom": NOM, "faits": win}]
    if hv is not None:
        objets.append({"type": "hyperv_hote", "ref": NOM, "nom": NOM, "faits": hv})
    d = {"konfora": 1, "collecteur": "windows-hyperv", "version": "0.0.1", "date": "2026-12-28T10:00:00Z",
         "objets": objets}
    return b"\xef\xbb\xbf" + json.dumps(d, ensure_ascii=False, indent=2).encode("utf-8")   # BOM comme PowerShell 5.1


def evaluer(cat, objets) -> dict[str, str]:
    statuts = {}
    for o in objets:
        for r in cat.pour_objet(o.type):
            params = {k: p["defaut"] for k, p in r.parametres.items()}
            statuts[r.id] = moteur.evaluer(r, o.faits, params)[0]
    return statuts


def test_import_par_defaut(cat):
    objets = imports.analyser("konfora", document(DEFAUT_WIN, DEFAUT_HV), "srv01.json")
    assert [(o.type, o.ref) for o in objets] == [("windows_hote", NOM), ("hyperv_hote", NOM)]
    s = evaluer(cat, objets)
    ecarts = {i for i, v in s.items() if v == "ecart"}
    assert ecarts == ECARTS_DEFAUT_WIN | ECARTS_DEFAUT_HV
    assert {i for i, v in s.items() if v == "na"} >= NA_DEFAUT_HV
    assert not [i for i, v in s.items() if v == "inconnu"]


def test_import_durci(cat):
    objets = imports.analyser("konfora", document(DURCI_WIN, DURCI_HV), "srv01.json")
    s = evaluer(cat, objets)
    assert {i for i, v in s.items() if v not in ("conforme", "na")} == set()
    assert sum(v == "conforme" for v in s.values()) == len(s)          # tout est applicable sur ce serveur durci


def test_sans_hyperv_et_sans_droits(cat):
    """Serveur sans le rôle Hyper-V, script lancé sans élévation : ce qui n'est pas lu reste inconnu, jamais conforme."""
    reduit = {k: v for k, v in DEFAUT_WIN.items() if not k.startswith(("audit.", "bitlocker.", "winrm.service."))}
    reduit["collecte.administrateur"] = False
    objets = imports.analyser("konfora", document(reduit, None), "srv01.json")
    assert [o.type for o in objets] == ["windows_hote"]
    s = evaluer(cat, objets)
    for i in ("win.audit.validation_identifiants", "win.bitlocker.systeme", "win.winrm.basic"):
        assert s[i] == "inconnu"
    assert not any(i.startswith("hyv.") for i in s)


def test_import_refuse_forme():
    with pytest.raises(ErreurImport):
        imports.analyser("konfora", b'{"konfora": 2, "objets": []}', "x.json")
    mauvais = json.dumps({"konfora": 1, "objets": [{"type": "windows_hote", "ref": NOM, "nom": NOM,
                                                     "faits": {"x": {"imbrique": 1}}}]}).encode()
    with pytest.raises(ErreurImport):
        imports.analyser("konfora", mauvais, "x.json")


def test_donnees_synthetiques_produites_par_le_script():
    """Les faits des jeux d'essai sont tous des clés que le script sait produire (pas de fait imaginaire)."""
    for faits in (DEFAUT_WIN, DURCI_WIN, DEFAUT_HV, DURCI_HV):
        for k in faits:
            assert f"'{k}'" in TEXTE, k


# --------------------------------------------------------------------------------------- contrôle du script
def test_faits_du_catalogue_produits_par_le_script(cat):
    manquants = set()
    for r in cat.regles.values():
        if r.objet not in ("windows_hote", "hyperv_hote"):
            continue
        for k in [r.fait] + [c["fait"] for c in r.quand]:
            if f"'{k}'" not in TEXTE:
                manquants.add(k)
    assert not manquants, f"faits cités par le catalogue mais jamais produits par le script : {sorted(manquants)}"


INTERDITS = [
    (r"\b(Set|Remove|Enable|Disable|Stop|Restart|Install|Uninstall|New|Add|Clear|Rename|Register|Unregister|Start"
    r"|Suspend|Resume|Update|Copy|Move|Mount|Dismount|Grant|Revoke|Invoke|Import|Export|Reset|Repair|Lock|Unlock"
    r"|Publish|Unpublish|Send|Tee|Push|Pop)-[A-Za-z]"),
    r"\bOut-File\b", r"\breg(\.exe)?\s+(add|delete|import|load|restore|copy)\b", r"\bsecedit\b",
    r"\bauditpol(\.exe)?\s+/(set|clear|remove|restore|backup)\b", r"\bnetsh\b", r"\bsc(\.exe)?\s+(config|stop|start|delete)\b",
    r"\bbcdedit\b", r"\bwmic\b", r"\biex\b", r"\.(Put|SetInfo|Delete|DeleteTree|SetValue|CreateSubKey|DeleteValue)\(",
    r"\bAppendAllText\b", r"\bWriteAllBytes\b", r"\bWriteAllLines\b", r"\bStart-Process\b",
]


def test_script_sans_ecriture():
    for motif in INTERDITS:
        trouve = re.search(motif, TEXTE, re.IGNORECASE)
        assert trouve is None, f"commande d'écriture interdite : {trouve.group(0)!r}"
    # une seule écriture, atomique (CreateNew : ni lien ni jonction suivis, revue 0.0.1 KF-SYS-07)
    assert "WriteAllText(" not in TEXTE and TEXTE.count("[IO.File]::Open(") == 1
    assert "[IO.File]::Open($chemin, [IO.FileMode]::CreateNew" in TEXTE
    assert "#Requires -RunAsAdministrator" not in TEXTE
    assert TEXTE.lstrip("\ufeff").startswith("# SPDX-License-Identifier: AGPL-3.0-or-later")
    assert "DefaultPassword" in TEXTE and "LireReg $CleWl 'DefaultPassword'" not in TEXTE   # nom lu, jamais la valeur


VERBES = {"Get", "Where", "Select", "ForEach", "Sort", "Measure", "ConvertTo", "ConvertFrom", "Test", "Write", "Out"}


@pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh absent : analyse syntaxique PowerShell non faite")
def test_script_syntaxe_powershell():
    """Analyse par le parseur PowerShell (le script n'est pas exécuté) : aucune erreur, et seules des commandes de
    lecture (verbes Get / Where / Select / … et Out-Null) ou les fonctions du script sont appelées."""
    code = (
        "$t = $null; $e = $null; "
        f"$a = [System.Management.Automation.Language.Parser]::ParseFile('{SCRIPT}', [ref]$t, [ref]$e); "
        "$c = $a.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | "
        "ForEach-Object { $_.GetCommandName() } | Where-Object { $_ } | Sort-Object -Unique; "
        "$f = $a.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | "
        "ForEach-Object { $_.Name }; "
        "ConvertTo-Json -Compress -InputObject @{ erreurs = @($e | ForEach-Object { $_.Message }); "
        "commandes = @($c); fonctions = @($f) }")
    sortie = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", code], capture_output=True,
                            text=True, timeout=120, check=True).stdout
    d = json.loads(sortie)
    assert d["erreurs"] == []
    propres = set(d["fonctions"])
    hors = [c for c in d["commandes"] if c not in propres and c.lower() not in ("auditpol.exe",)
            and (c.split("-")[0] not in VERBES or c.startswith("Out-") and c != "Out-Null")]
    assert hors == [], f"commandes hors liste de lecture : {hors}"
