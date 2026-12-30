# SPDX-License-Identifier: AGPL-3.0-or-later
"""Faits synthétiques d'un Windows Server 2022 / hôte Hyper-V (aucune machine réelle), tels que les produit
collecteurs/windows-hyperv.ps1 : un serveur « par défaut » (installation standard membre d'un domaine, rôle Hyper-V)
et le même « durci ». Noms d'exemple seulement (example.org)."""

NOM = "srv01.example.org"

DEFAUT_WIN = {
    "collecte.administrateur": True,
    "systeme.version": "Microsoft Windows Server 2022 Datacenter", "systeme.build": 20348, "systeme.ubr": 2700,
    "systeme.produit": "2022", "systeme.installation": "Server", "systeme.membre_domaine": True,
    "systeme.role_domaine": 3, "systeme.controleur_domaine": False, "systeme.serveur_impression": False,
    "powershell.v2_installe": True,
    "smb.smb1.installe": False, "smb.serveur.smb1": False, "smb.serveur.signature_requise": False,
    "smb.serveur.chiffrement": False, "smb.client.signature_requise": False, "smb.client.invite_non_securise": False,
    "smb.client.smb1": False,
    "reseau.llmnr.actif": True, "reseau.netbios.cartes_actives": 1,
    "ntlm.lmcompatibilitylevel": 3, "ntlm.lmcompatibilitylevel.source": "defaut",
    "lsa.runasppl": 0, "cred.wdigest_actif": False, "cred.vbs_actif": False, "cred.credential_guard": False,
    "tls.ssl2.serveur": "defaut", "tls.ssl3.serveur": "defaut", "tls.tls10.serveur": "defaut",
    "tls.tls11.serveur": "defaut", "tls.tls12.serveur": "defaut", "tls.tls13.serveur": "defaut",
    "rdp.actif": True, "rdp.nla": True, "rdp.niveau_chiffrement": 2, "rdp.couche_securite": 2, "rdp.rpc_securise": False,
    "parefeu.domaine.actif": True, "parefeu.prive.actif": True, "parefeu.public.actif": True,
    "parefeu.domaine.entrant_defaut": "Block",
    "defender.present": True, "defender.service": True, "defender.temps_reel": True, "defender.signatures_age_jours": 1,
    "bitlocker.systeme.protege": False,
    "powershell.scriptblock": False, "powershell.transcription": False,
    "audit.validation_identifiants": "succes", "audit.ouverture_session": "succes_echec",
    "audit.verrouillage_compte": "succes", "audit.creation_processus": "aucun", "audit.gestion_groupes": "succes",
    "audit.forcer_sous_categories": True,
    "mdp.longueur_min": 0, "mdp.historique": 0, "mdp.age_max_jours": 42, "mdp.age_min_jours": 0,
    "verrouillage.seuil": 0, "verrouillage.duree_min": 30, "verrouillage.fenetre_min": 30,
    "comptes.administrateur.active": True, "comptes.administrateur.renomme": False,
    "comptes.invite.active": False, "comptes.invite.renomme": False,
    "systeme.ouverture_auto": False, "systeme.ouverture_auto_mdp_stocke": False, "uac.actif": True,
    "laps.source": "aucun", "laps.actif": False,
    "maj.dernier_correctif": "KB5000001", "maj.dernier_correctif_date": "2026-08-30",
    "maj.jours_depuis_dernier_correctif": 120,
    "service.spooler.demarrage": "Automatic", "service.spooler.en_marche": True,
    "winrm.en_marche": True, "winrm.service.non_chiffre": False, "winrm.service.basic": False,
    "winrm.ecoute_http": True, "winrm.ecoute_https": False,
    "hyperv.role_present": True,
    "collecte.remarques": [],
}

DURCI_WIN = DEFAUT_WIN | {
    "systeme.installation": "Server Core", "powershell.v2_installe": False,
    "smb.serveur.signature_requise": True, "smb.client.signature_requise": True,
    "reseau.llmnr.actif": False, "reseau.netbios.cartes_actives": 0,
    "ntlm.lmcompatibilitylevel": 5, "ntlm.lmcompatibilitylevel.source": "registre",
    "lsa.runasppl": 1, "cred.vbs_actif": True, "cred.credential_guard": True,
    "tls.ssl3.serveur": "desactive", "tls.tls10.serveur": "desactive", "tls.tls11.serveur": "desactive",
    "rdp.niveau_chiffrement": 3, "rdp.rpc_securise": True,
    "bitlocker.systeme.protege": True, "powershell.scriptblock": True,
    "audit.validation_identifiants": "succes_echec", "audit.verrouillage_compte": "echec",
    "audit.creation_processus": "succes",
    "mdp.longueur_min": 14, "mdp.historique": 24, "mdp.age_max_jours": 90,
    "verrouillage.seuil": 5, "verrouillage.duree_min": 15,
    "comptes.administrateur.active": False, "comptes.administrateur.renomme": True,
    "laps.source": "windows_laps_gpo", "laps.actif": True,
    "maj.jours_depuis_dernier_correctif": 12,
    "service.spooler.demarrage": "Disabled", "service.spooler.en_marche": False,
    "winrm.ecoute_http": False, "winrm.ecoute_https": True,
}

# Écarts attendus sur le serveur « par défaut » (le reste : conforme ou non applicable)
ECARTS_DEFAUT_WIN = {
    "win.smb.signature_serveur", "win.smb.signature_client", "win.reseau.llmnr", "win.ntlm.niveau_lm",
    "win.cred.lsa_ppl", "win.cred.credential_guard", "win.tls.tls10_serveur", "win.tls.tls11_serveur",
    "win.rdp.chiffrement", "win.rdp.rpc_securise", "win.bitlocker.systeme", "win.ps.scriptblock", "win.ps.v2",
    "win.audit.validation_identifiants", "win.audit.verrouillage_compte", "win.audit.creation_processus",
    "win.mdp.longueur", "win.verrouillage.seuil", "win.comptes.admin_renomme", "win.laps", "win.maj.recence",
    "win.service.spooler",
}

DEFAUT_HV = {
    "collecte.administrateur": True, "hyperv.installation": "Server",
    "hyperv.migration.active": False, "hyperv.migration.authentification": "CredSSP",
    "hyperv.migration.tous_reseaux": True, "hyperv.migration.performance": "Compression",
    "hyperv.migration.simultanees": 2, "hyperv.migration.reseaux": [],
    "hyperv.numa_spanning": True, "hyperv.session_amelioree": False,
    "hyperv.chemin_vhd_defaut": "C:\\ProgramData\\Microsoft\\Windows\\Virtual Hard Disks",
    "hyperv.chemin_vm_defaut": "C:\\ProgramData\\Microsoft\\Windows\\Hyper-V", "hyperv.chemins_sur_systeme": True,
    "vm.total": 4, "vm.lues": 4, "vm.lecture_tronquee": False,
    "vm.generation1": 2, "vm.generation1.noms": ["vm-ancienne-01", "vm-ancienne-02"],
    "vm.sans_demarrage_securise": 1, "vm.sans_demarrage_securise.noms": ["vm-linux-01"],
    "vm.sans_tpm": 2, "vm.sans_tpm.noms": ["vm-linux-01", "vm-web-01"],
    "vm.service_invite_actif": 0, "vm.service_invite_actif.noms": [],
    "vm.imbrication": 0, "vm.imbrication.noms": [], "vm.peripheriques_attribues": 0,
    "vm.peripheriques_attribues.noms": [], "vm.blindees": 0, "vm.erreurs_lecture": 0,
    "cluster.membre": False,
}

DURCI_HV = DEFAUT_HV | {
    "hyperv.installation": "Server Core", "hyperv.migration.active": True,
    "hyperv.migration.authentification": "Kerberos", "hyperv.migration.tous_reseaux": False,
    "hyperv.migration.reseaux": ["198.51.100.0/24"],
    "hyperv.chemin_vhd_defaut": "D:\\Hyper-V\\Disques", "hyperv.chemin_vm_defaut": "D:\\Hyper-V",
    "hyperv.chemins_sur_systeme": False,
    "vm.generation1": 0, "vm.generation1.noms": [], "vm.sans_demarrage_securise": 0,
    "vm.sans_demarrage_securise.noms": [], "vm.sans_tpm": 0, "vm.sans_tpm.noms": [],
    "cluster.membre": True, "cluster.nom": "cl01", "cluster.securite_comm": 1,
}

ECARTS_DEFAUT_HV = {"hyv.hote.server_core", "hyv.hote.chemins", "hyv.vm.generation1", "hyv.vm.demarrage_securise",
                    "hyv.vm.tpm"}
NA_DEFAUT_HV = {"hyv.migration.kerberos", "hyv.migration.reseaux", "hyv.cluster.securite_comm"}
