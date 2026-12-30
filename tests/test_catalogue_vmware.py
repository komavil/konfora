# SPDX-License-Identifier: AGPL-3.0-or-later
"""Catalogue VMware : chargement avec les actions déclarées, références citées, faits produits par le connecteur,
profil « durci » tout conforme, profil « par défaut » en écart."""
import re
import shutil
import tempfile
from pathlib import Path

from app import catalogue, connecteurs, moteur
from app.connecteurs import vsphere

ACTIONS = {n: a for c in connecteurs.charger().values() for n, a in c.actions.items()}
FIXES = {
    "esxi_hote": {"version", "build", "nom_complet", "etat_connexion", "verrouillage.mode", "ntp.serveurs", "ntp.nombre",
                  "pare_feu.entrant_bloque", "pare_feu.sortant_bloque", "pare_feu.regles_actives",
                  "pare_feu.regles_ouvertes_a_tous", "demarrage_securise.actif", "logiciel.niveau_acceptation"},
    "vm_vsphere": {"materiel.version", "materiel.version_num", "vm.geree_par", "vm.modele", "micrologiciel",
                   "demarrage_securise.actif", "chiffrement.vmotion", "chiffrement.ft", "extra.filtres_dvfilter",
                   "peripheriques.superflus", "peripheriques.passthrough"},
    "vcenter": {"version", "build", "nom_complet", "acces.ssh", "acces.shell", "acces.shell.delai", "acces.dcui",
                "temps.mode", "temps.ntp", "temps.ntp.nombre", "comptes_locaux.max_jours", "comptes_locaux.min_jours",
                "comptes_locaux.avertissement_jours", "journal.transfert.nombre", "journal.transfert.protocoles"},
}

DURCI_HOTE = {
    "service.TSM-SSH.desactive": True, "service.TSM.desactive": True, "service.slpd.desactive": True,
    "service.snmpd.desactive": True, "service.sfcbd-watchdog.desactive": True, "service.ntpd.en_marche": True,
    "avance.UserVars.ESXiShellTimeOut": 600, "avance.UserVars.ESXiShellInteractiveTimeOut": 900,
    "avance.UserVars.HostClientSessionTimeout": 900, "avance.Config.HostAgent.plugins.solo.enableMob": False,
    "avance.Security.AccountLockFailures": 5,
    "avance.Security.PasswordQualityControl": "similar=deny retry=3 min=disabled,disabled,disabled,disabled,15 max=64",
    "avance.Syslog.global.logHost": "tls://syslog.example.org:6514",
    "avance.Syslog.global.certificate.strictX509Compliance": True, "avance.Syslog.global.auditRecord.remoteEnable": True,
    "avance.VMkernel.Boot.execInstalledOnly": True, "logiciel.niveau_acceptation": "partner",
    "verrouillage.mode": "lockdownNormal", "ntp.nombre": 2, "pare_feu.entrant_bloque": True,
    "pare_feu.regles_ouvertes_a_tous": [], "demarrage_securise.actif": True, "version": "8.0.3",
    "avance.Net.DVFilterBindIpAddress": "", "avance.Mem.ShareForceSalting": 2,
}
DEFAUT_HOTE = {
    "service.TSM-SSH.desactive": False, "service.TSM.desactive": False, "service.slpd.desactive": False,
    "service.snmpd.desactive": False, "service.sfcbd-watchdog.desactive": False, "service.ntpd.en_marche": False,
    "avance.UserVars.ESXiShellTimeOut": 0, "avance.UserVars.ESXiShellInteractiveTimeOut": 0,
    "avance.UserVars.HostClientSessionTimeout": 0, "avance.Config.HostAgent.plugins.solo.enableMob": True,
    "avance.Security.AccountLockFailures": 0,
    "avance.Security.PasswordQualityControl": "retry=3 min=disabled,disabled,disabled,7,7",
    "avance.Syslog.global.logHost": "", "avance.Syslog.global.certificate.strictX509Compliance": False,
    "avance.Syslog.global.auditRecord.remoteEnable": False, "avance.VMkernel.Boot.execInstalledOnly": False,
    "logiciel.niveau_acceptation": "community", "verrouillage.mode": "lockdownDisabled", "ntp.nombre": 0,
    "pare_feu.entrant_bloque": False, "pare_feu.regles_ouvertes_a_tous": ["sshServer", "CIMHttpServer"],
    "demarrage_securise.actif": False, "version": "7.0.3", "avance.Net.DVFilterBindIpAddress": "192.0.2.9",
    "avance.Mem.ShareForceSalting": 0,
}
DURCI_VM = {
    "vm.geree_par": None, "micrologiciel": "efi", "demarrage_securise.actif": True, "materiel.version_num": 21,
    "chiffrement.vmotion": "required", "peripheriques.superflus": [], "peripheriques.passthrough": False,
    "extra.filtres_dvfilter": [], "extra.isolation.tools.copy.disable": None, "extra.isolation.tools.paste.disable": "TRUE",
    "extra.isolation.tools.dnd.disable": None, "extra.isolation.device.connectable.disable": None,
    "extra.RemoteDisplay.maxConnections": "1", "extra.tools.guestlib.enableHostInfo": None,
}
DEFAUT_VM = {
    "vm.geree_par": None, "micrologiciel": "efi", "demarrage_securise.actif": False, "materiel.version_num": 13,
    "chiffrement.vmotion": "opportunistic", "peripheriques.superflus": ["VirtualFloppy"],
    "peripheriques.passthrough": True, "extra.filtres_dvfilter": ["ethernet0.filter0.name"],
    "extra.isolation.tools.copy.disable": "FALSE", "extra.isolation.tools.paste.disable": "false",
    "extra.isolation.tools.dnd.disable": "FALSE", "extra.isolation.device.connectable.disable": "FALSE",
    "extra.RemoteDisplay.maxConnections": None, "extra.tools.guestlib.enableHostInfo": "TRUE",
}
DURCI_VC = {"acces.ssh": False, "temps.mode": "NTP", "temps.ntp.nombre": 2, "journal.transfert.nombre": 1,
            "avance.vpxd.event.syslog.enabled": "true", "avance.VirtualCenter.VimPasswordExpirationInDays": 30}
DEFAUT_VC = {"acces.ssh": True, "temps.mode": "HOST", "temps.ntp.nombre": 0, "journal.transfert.nombre": 0,
             "avance.vpxd.event.syslog.enabled": False, "avance.VirtualCenter.VimPasswordExpirationInDays": 0}


def _cat():
    """Ce fichier seul (copié dans un dossier temporaire), pour ne pas dépendre des autres plateformes en cours."""
    with tempfile.TemporaryDirectory() as d:
        shutil.copy(catalogue.DOSSIER / "vmware.yaml", d)
        return catalogue.charger(Path(d), actions=ACTIONS)


def _regles():
    return [r for r in _cat().regles.values() if r.plateforme == "vmware"]


def _evaluer(objet: str, faits: dict) -> dict:
    sortie = {}
    for r in _regles():
        if r.objet == objet:
            params = {k: p["defaut"] for k, p in r.parametres.items()}
            sortie[r.id] = moteur.evaluer(r, faits, params)[0]
    return sortie


def test_chargement_et_references():
    c = _cat()
    regles = _regles()
    assert 30 <= len(regles) <= 60
    assert {r.objet for r in regles} == {"esxi_hote", "vm_vsphere", "vcenter"}
    assert all(r.id.startswith("vmw.") for r in regles)
    assert all(any(x["ref"] == "vsphere-scg-8" for x in r.references) for r in regles)
    for r in regles:
        assert r.correction is not None
        for x in r.references:
            if x["ref"].startswith("disa-stig-"):
                assert x["id"].split("-")[0] in ("ESXI", "VMCH", "VCSA")
    assert c.references["vsphere-scg-8"]["url"].startswith("https://github.com/vmware/")
    api = {r.correction["action"] for r in regles if r.correction["mode"] == "api"}
    assert api == {"esxi.option", "esxi.service", "vcenter.acces"}


def test_corrections_api_dans_la_liste_blanche():
    for r in _regles():
        cor = r.correction
        if cor["mode"] != "api":
            continue
        p = {k: (r.parametres[v[1:]]["defaut"] if isinstance(v, str) and v.startswith("$") else v)
             for k, v in cor["params"].items()}
        if cor["action"] == "esxi.option":
            assert vsphere.VSphere._option(p) == (p["cle"], p["valeur"]), r.id
            assert r.fait == f"avance.{p['cle']}"
        elif cor["action"] == "esxi.service":
            assert vsphere.VSphere._service(p) in vsphere.SERVICES_ARRETABLES
            assert r.fait == f"service.{p['service']}.desactive"
        else:
            assert vsphere.VSphere._acces(p) in vsphere.ACCES_VC and p["actif"] is False


def test_faits_produits_par_le_connecteur():
    for r in _regles():
        for f in [r.fait] + [q["fait"] for q in r.quand]:
            if f.startswith("avance."):
                assert f[7:] in vsphere.AVANCES + vsphere.AVANCES_VC, (r.id, f)
            elif f.startswith("service."):
                assert f.rsplit(".", 1)[1] in ("en_marche", "politique", "desactive"), (r.id, f)
            elif f.startswith("extra.") and f != "extra.filtres_dvfilter":
                assert f[6:] in vsphere.EXTRA_VM, (r.id, f)
            else:
                assert f in FIXES[r.objet], (r.id, f)


def test_commandes_rendues():
    for r in _regles():
        for cmd in r.correction["commandes"]:
            params = {k: p["defaut"] for k, p in r.parametres.items()} | {"nom": "esx01.example.org"}
            texte = moteur.rendre_commande(cmd["langage"], cmd["texte"], params)
            assert not re.search(r"\{[a-z_][a-z0-9_]*\}", texte), (r.id, texte)


def test_durci_tout_conforme():
    for objet, faits in (("esxi_hote", DURCI_HOTE), ("vm_vsphere", DURCI_VM), ("vcenter", DURCI_VC)):
        res = _evaluer(objet, faits)
        assert res and all(s == "conforme" for s in res.values()), {k: v for k, v in res.items() if v != "conforme"}


def test_defaut_en_ecart():
    for objet, faits in (("esxi_hote", DEFAUT_HOTE), ("vm_vsphere", DEFAUT_VM), ("vcenter", DEFAUT_VC)):
        res = _evaluer(objet, faits)
        assert all(s == "ecart" for s in res.values()), {k: v for k, v in res.items() if v != "ecart"}


def test_cas_particuliers():
    # VM gérée par une solution VMware (vCLS…) : non applicable ; VM en BIOS : démarrage sécurisé non applicable
    res = _evaluer("vm_vsphere", DEFAUT_VM | {"vm.geree_par": "com.vmware.vim.eam"})
    assert set(res.values()) == {"na"}
    res = _evaluer("vm_vsphere", DURCI_VM | {"micrologiciel": "bios", "demarrage_securise.actif": False})
    assert res["vmw.vm.demarrage_securise"] == "na"
    # fait non relevé (droits, version sans uefiSecureBoot) : inconnu, jamais conforme
    res = _evaluer("esxi_hote", {k: v for k, v in DURCI_HOTE.items() if k != "demarrage_securise.actif"})
    assert res["vmw.esxi.demarrage_securise"] == "inconnu"
    # jeu de règles admis ouvert à tous par le profil
    r = _cat().regles["vmw.esxi.pare_feu_restreint"]
    assert moteur.evaluer(r, {"pare_feu.regles_ouvertes_a_tous": ["ntpClient"]}, {"autorisees": ["ntpClient"]})[0] == \
        "conforme"
