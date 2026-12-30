# SPDX-License-Identifier: AGPL-3.0-or-later
# konfora - collecte de la configuration d'un Windows Server (2022, 2025) et, si le rôle est présent, d'un hôte Hyper-V
# (seul ou nœud de cluster de basculement), pour import dans konfora (format JSON « konfora »).
#
# LECTURE SEULE : ce script ne modifie rien sur le serveur. Il lit le registre, des classes CIM/WMI et la sortie
# d'outils en lecture (auditpol /get). La seule écriture est le fichier JSON choisi par -Sortie (jamais écrasé sans
# -Remplacer). Aucun secret n'est relevé : ni mot de passe, ni condensat, ni clé ; seulement des indicateurs
# (« mot de passe d'ouverture automatique stocké : oui/non » est lu par le NOM de la valeur, jamais par son contenu).
#
# Droits : lancé en administrateur local, il lit tout. Sans élévation, ce qui exige les droits (audit, BitLocker,
# configuration SMB, WinRM, Hyper-V…) est simplement absent du fichier : konfora l'affiche « inconnu », jamais
# « conforme ». Compatible Windows PowerShell 5.1 et PowerShell 7.
#
# Usage (comparer d'abord l'empreinte à celle affichée par konfora : Get-FileHash .\windows-hyperv.ps1) :
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows-hyperv.ps1 -Sortie C:\temp\srv01.json
# puis importer le fichier dans konfora (Imports > format « konfora »).
[CmdletBinding()]
param(
    [string]$Sortie = "",
    [ValidateRange(1, 2000)]
    [int]$MaxVM = 500,
    [switch]$Remplacer
)

$ErrorActionPreference = 'Stop'
$VersionCollecteur = '0.0.1'

# ------------------------------------------------------------------------------------------------------- outils
function LireReg([string]$Cle, [string]$Nom) {
    # Valeur d'une entrée du registre, ou $null si la clé ou l'entrée n'existe pas (ou n'est pas lisible).
    try {
        $p = Get-ItemProperty -LiteralPath ('Registry::' + $Cle) -Name $Nom -ErrorAction Stop
        return $p.$Nom
    } catch {
        return $null
    }
}

function NomsReg([string]$Cle) {
    # Noms des entrées d'une clé (sans lire leurs valeurs), ou liste vide.
    try {
        return @((Get-Item -LiteralPath ('Registry::' + $Cle) -ErrorAction Stop).GetValueNames())
    } catch {
        return @()
    }
}

function Entier($v) {
    if ($null -eq $v) { return $null }
    try { return [int64]$v } catch { return $null }
}

function Texte($v, [int]$Max = 200) {
    if ($null -eq $v) { return $null }
    $s = [string]$v
    $s = -join ($s.ToCharArray() | Where-Object { -not [char]::IsControl($_) })
    if ($s.Length -gt $Max) { $s = $s.Substring(0, $Max) }
    return $s
}

function Commande([string]$Nom) {
    return [bool](Get-Command -Name $Nom -ErrorAction SilentlyContinue)
}

function SansAccent([string]$s) {
    $d = $s.Normalize([Text.NormalizationForm]::FormD)
    return -join ($d.ToCharArray() | Where-Object {
        [Globalization.CharUnicodeInfo]::GetUnicodeCategory($_) -ne [Globalization.UnicodeCategory]::NonSpacingMark })
}

function EtatAudit([string]$Libelle) {
    # Réglage d'audit d'auditpol (libellé traduit selon la langue du système) -> aucun | succes | echec | succes_echec.
    # Langues reconnues : anglais, français, allemand, espagnol, italien ; sinon $null (fait absent = inconnu).
    $t = (SansAccent $Libelle).ToLowerInvariant()
    if ($t -match 'no auditing|aucun audit|pas d.audit|keine uberwachung|sin auditoria|nessun controllo') { return 'aucun' }
    $s = $t -match 'success|succes|erfolg|exito|operazioni riuscite|riuscit'
    $e = $t -match 'failure|echec|fehler|error|non riuscit'
    if ($s -and $e) { return 'succes_echec' }
    if ($s) { return 'succes' }
    if ($e) { return 'echec' }
    return $null
}

$Faits = [ordered]@{}
$Hv = [ordered]@{}
$Remarques = [System.Collections.Generic.List[string]]::new()

function Remarque([string]$m) { $script:Remarques.Add($m) | Out-Null }

# ---------------------------------------------------------------------------------------------- droits, système
$Admin = $false
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $Admin = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { $Admin = $false }
$Faits['collecte.administrateur'] = $Admin
if (-not $Admin) {
    Write-Warning 'Script lancé sans élévation : les réglages réservés aux administrateurs seront « inconnus » dans konfora.'
}

$os = $null; $cs = $null
try { $os = Get-CimInstance -ClassName Win32_OperatingSystem } catch { Remarque 'Win32_OperatingSystem illisible' }
try { $cs = Get-CimInstance -ClassName Win32_ComputerSystem } catch { Remarque 'Win32_ComputerSystem illisible' }

$CleCV = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$build = $null
if ($os) {
    $build = Entier $os.BuildNumber
    $Faits['systeme.version'] = Texte $os.Caption
    $Faits['systeme.build'] = $build
    $Faits['systeme.type_produit'] = Entier $os.ProductType
}
$ubr = Entier (LireReg $CleCV 'UBR')
if ($null -ne $ubr) { $Faits['systeme.ubr'] = $ubr }
$v = Texte (LireReg $CleCV 'DisplayVersion'); if ($v) { $Faits['systeme.version_affichee'] = $v }
$v = Texte (LireReg $CleCV 'EditionID'); if ($v) { $Faits['systeme.edition'] = $v }
$v = Texte (LireReg $CleCV 'InstallationType'); if ($v) { $Faits['systeme.installation'] = $v }
if ($null -ne $build) {
    $produit = switch ($build) { 26100 { '2025' } 20348 { '2022' } 17763 { '2019' } 14393 { '2016' } default { 'autre' } }
    $Faits['systeme.produit'] = $produit
}
$nom = $env:COMPUTERNAME
$fqdn = $nom
if ($cs) {
    $Faits['systeme.membre_domaine'] = [bool]$cs.PartOfDomain
    $role = Entier $cs.DomainRole
    $Faits['systeme.role_domaine'] = $role
    $Faits['systeme.controleur_domaine'] = ($role -ge 4)
    if ($cs.PartOfDomain -and $cs.Domain) { $fqdn = ('{0}.{1}' -f $cs.Name, $cs.Domain) }
}
$fqdn = (Texte $fqdn 200).ToLowerInvariant()

# Rôles et fonctionnalités (module ServerManager, présent sur Windows Server)
$Fonctions = @{}
if (Commande 'Get-WindowsFeature') {
    try {
        foreach ($w in @(Get-WindowsFeature -Name FS-SMB1, Print-Server, PowerShell-V2, BitLocker, Hyper-V, Failover-Clustering)) {
            $Fonctions[$w.Name] = [bool]$w.Installed
        }
    } catch { Remarque 'Get-WindowsFeature illisible (droits ?)' }
}
if ($Fonctions.ContainsKey('Print-Server')) { $Faits['systeme.serveur_impression'] = $Fonctions['Print-Server'] }
if ($Fonctions.ContainsKey('PowerShell-V2')) { $Faits['powershell.v2_installe'] = $Fonctions['PowerShell-V2'] }

# -------------------------------------------------------------------------------------------------------- SMB
if ($Fonctions.ContainsKey('FS-SMB1')) { $Faits['smb.smb1.installe'] = $Fonctions['FS-SMB1'] }
$CleSrv = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
$CleCli = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
$smbSrv = $null; $smbCli = $null
if (Commande 'Get-SmbServerConfiguration') {
    try { $smbSrv = Get-SmbServerConfiguration } catch { Remarque 'Get-SmbServerConfiguration illisible (droits ?)' }
}
if (Commande 'Get-SmbClientConfiguration') {
    try { $smbCli = Get-SmbClientConfiguration } catch { Remarque 'Get-SmbClientConfiguration illisible (droits ?)' }
}
if ($smbSrv) {
    $Faits['smb.serveur.smb1'] = [bool]$smbSrv.EnableSMB1Protocol
    $Faits['smb.serveur.signature_requise'] = [bool]$smbSrv.RequireSecuritySignature
    $Faits['smb.serveur.chiffrement'] = [bool]$smbSrv.EncryptData
} else {
    $x = LireReg $CleSrv 'SMB1'; if ($null -ne $x) { $Faits['smb.serveur.smb1'] = ((Entier $x) -ne 0) }
    $x = LireReg $CleSrv 'RequireSecuritySignature'; if ($null -ne $x) { $Faits['smb.serveur.signature_requise'] = ((Entier $x) -eq 1) }
}
if ($smbCli) {
    $Faits['smb.client.signature_requise'] = [bool]$smbCli.RequireSecuritySignature
    $Faits['smb.client.invite_non_securise'] = [bool]$smbCli.EnableInsecureGuestLogons
} else {
    $x = LireReg $CleCli 'RequireSecuritySignature'; if ($null -ne $x) { $Faits['smb.client.signature_requise'] = ((Entier $x) -eq 1) }
}
$x = LireReg 'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' 'AllowInsecureGuestAuth'
if ($null -ne $x) { $Faits['smb.client.invite_non_securise'] = ((Entier $x) -eq 1) }
# Pilote client SMBv1 (mrxsmb10) : clé absente = composant non installé ; Start = 4 = désactivé
$CleMrx = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\mrxsmb10'
$start = LireReg $CleMrx 'Start'
if ($null -ne $start) {
    $Faits['smb.client.smb1'] = ((Entier $start) -ne 4)
} elseif (-not (Test-Path -LiteralPath ('Registry::' + $CleMrx))) {
    $Faits['smb.client.smb1'] = $false
}

# --------------------------------------------------------------------------------- résolution de noms locale
# LLMNR : actif tant que la stratégie « Turn off multicast name resolution » ne vaut pas 0 (comportement par défaut)
$x = LireReg 'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
$Faits['reseau.llmnr.actif'] = -not ($null -ne $x -and (Entier $x) -eq 0)
try {
    $cartes = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = True')
    # TcpipNetbiosOptions : 0 = selon DHCP, 1 = activé, 2 = désactivé
    $Faits['reseau.netbios.cartes_actives'] = @($cartes | Where-Object { (Entier $_.TcpipNetbiosOptions) -ne 2 }).Count
} catch { Remarque 'Win32_NetworkAdapterConfiguration illisible' }

# ------------------------------------------------------------------------------------------ NTLM, LSA, WDigest
$CleLsa = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa'
$x = Entier (LireReg $CleLsa 'LmCompatibilityLevel')
if ($null -ne $x) {
    $Faits['ntlm.lmcompatibilitylevel'] = $x; $Faits['ntlm.lmcompatibilitylevel.source'] = 'registre'
} else {
    # Valeur non définie : Windows Server applique 3 (« envoyer uniquement NTLMv2 »), documenté par Microsoft
    $Faits['ntlm.lmcompatibilitylevel'] = 3; $Faits['ntlm.lmcompatibilitylevel.source'] = 'defaut'
}
foreach ($p in @(@('RestrictReceivingNTLMTraffic', 'ntlm.restreindre_entrant'), @('RestrictSendingNTLMTraffic', 'ntlm.restreindre_sortant'),
                 @('NTLMMinServerSec', 'ntlm.session_min_serveur'), @('NTLMMinClientSec', 'ntlm.session_min_client'))) {
    $x = Entier (LireReg ($CleLsa + '\MSV1_0') $p[0]); if ($null -ne $x) { $Faits[$p[1]] = $x }
}
$x = Entier (LireReg $CleLsa 'SCENoApplyLegacyAuditPolicy'); if ($null -ne $x) { $Faits['audit.forcer_sous_categories'] = ($x -eq 1) }
$x = Entier (LireReg $CleLsa 'RunAsPPL')
if ($null -ne $x) {
    $Faits['lsa.runasppl'] = $x
} elseif ($null -ne $build -and $build -lt 26100) {
    $Faits['lsa.runasppl'] = 0      # Windows Server 2022 et antérieurs : protection LSA désactivée tant qu'elle n'est pas configurée
}
# WDigest : UseLogonCredential absent = mots de passe non gardés en mémoire (comportement par défaut depuis 2012 R2)
$x = Entier (LireReg 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential')
$Faits['cred.wdigest_actif'] = ($null -ne $x -and $x -eq 1)
try {
    $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard
    $Faits['cred.vbs_actif'] = ((Entier $dg.VirtualizationBasedSecurityStatus) -eq 2)
    $Faits['cred.credential_guard'] = (@($dg.SecurityServicesRunning) -contains 1)
} catch { Remarque 'Win32_DeviceGuard illisible' }

# ------------------------------------------------------------------------------------------- SCHANNEL (TLS/SSL)
$CleSch = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
# Clé de fait écrite en entier (table) : konfora vérifie que chaque fait cité par son catalogue figure dans ce script.
$Protocoles = @(
    @('SSL 2.0', 'Server', 'tls.ssl2.serveur'), @('SSL 2.0', 'Client', 'tls.ssl2.client'),
    @('SSL 3.0', 'Server', 'tls.ssl3.serveur'), @('SSL 3.0', 'Client', 'tls.ssl3.client'),
    @('TLS 1.0', 'Server', 'tls.tls10.serveur'), @('TLS 1.0', 'Client', 'tls.tls10.client'),
    @('TLS 1.1', 'Server', 'tls.tls11.serveur'), @('TLS 1.1', 'Client', 'tls.tls11.client'),
    @('TLS 1.2', 'Server', 'tls.tls12.serveur'), @('TLS 1.2', 'Client', 'tls.tls12.client'),
    @('TLS 1.3', 'Server', 'tls.tls13.serveur'), @('TLS 1.3', 'Client', 'tls.tls13.client'))
foreach ($p in $Protocoles) {
    # Enabled = 0 -> desactive ; Enabled <> 0 -> active ; DisabledByDefault = 1 seul -> desactive ; rien -> defaut du système
    $cle = '{0}\{1}\{2}' -f $CleSch, $p[0], $p[1]
    $en = LireReg $cle 'Enabled'; $dbd = LireReg $cle 'DisabledByDefault'
    if ($null -ne $en) { $etat = $(if ((Entier $en) -eq 0) { 'desactive' } else { 'active' }) }
    elseif ($null -ne $dbd -and (Entier $dbd) -eq 1) { $etat = 'desactive' }
    else { $etat = 'defaut' }
    $Faits[$p[2]] = $etat
}

# ---------------------------------------------------------------------------------------------------- RDP
$CleTS = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server'
$CleRdp = $CleTS + '\WinStations\RDP-Tcp'
$ClePolTS = 'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
function RegleTS([string]$Nom) {
    $p = LireReg $script:ClePolTS $Nom
    if ($null -ne $p) { return (Entier $p) }
    return (Entier (LireReg $script:CleRdp $Nom))
}
$deny = Entier (LireReg $ClePolTS 'fDenyTSConnections'); if ($null -eq $deny) { $deny = Entier (LireReg $CleTS 'fDenyTSConnections') }
if ($null -ne $deny) { $Faits['rdp.actif'] = ($deny -eq 0) }
$x = RegleTS 'UserAuthentication'; if ($null -ne $x) { $Faits['rdp.nla'] = ($x -eq 1) }
$x = RegleTS 'MinEncryptionLevel'; if ($null -ne $x) { $Faits['rdp.niveau_chiffrement'] = $x }
$x = RegleTS 'SecurityLayer'; if ($null -ne $x) { $Faits['rdp.couche_securite'] = $x }
$x = Entier (LireReg $ClePolTS 'fEncryptRPCTraffic'); $Faits['rdp.rpc_securise'] = ($null -ne $x -and $x -eq 1)

# ---------------------------------------------------------------------------------------------- pare-feu
if (Commande 'Get-NetFirewallProfile') {
    try {
        foreach ($pr in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) {
            $n = switch ([string]$pr.Name) {
                'Domain' { @('parefeu.domaine.actif', 'parefeu.domaine.entrant_defaut') }
                'Private' { @('parefeu.prive.actif', 'parefeu.prive.entrant_defaut') }
                'Public' { @('parefeu.public.actif', 'parefeu.public.entrant_defaut') }
                default { $null } }
            if ($n) {
                $Faits[$n[0]] = ([string]$pr.Enabled -eq 'True')
                $Faits[$n[1]] = Texte $pr.DefaultInboundAction
            }
        }
    } catch { Remarque 'Get-NetFirewallProfile illisible' }
}

# ---------------------------------------------------------------------------------------------- Defender
$svcDef = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
if (-not $svcDef) {
    $Faits['defender.present'] = $false
} elseif (Commande 'Get-MpComputerStatus') {
    try {
        $mp = Get-MpComputerStatus
        $Faits['defender.present'] = $true
        $Faits['defender.service'] = [bool]$mp.AMServiceEnabled
        $Faits['defender.temps_reel'] = [bool]$mp.RealTimeProtectionEnabled
        $age = Entier $mp.AntivirusSignatureAge; if ($null -ne $age) { $Faits['defender.signatures_age_jours'] = $age }
    } catch { Remarque 'Get-MpComputerStatus illisible' }
}

# ---------------------------------------------------------------------------------------------- BitLocker
try {
    $ns = @(Get-CimInstance -Namespace 'root\cimv2\Security' -ClassName __NAMESPACE -Filter "Name='MicrosoftVolumeEncryption'")
    if ($ns.Count -eq 0) {
        $Faits['bitlocker.systeme.protege'] = $false          # fonction BitLocker absente : volume système non chiffré
    } else {
        $lettre = $env:SystemDrive
        $vol = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter ("DriveLetter='{0}'" -f $lettre)
        if ($vol) {
            $ps = Entier $vol.ProtectionStatus               # 0 = non protégé, 1 = protégé, 2 = inconnu
            if ($ps -eq 0 -or $ps -eq 1) { $Faits['bitlocker.systeme.protege'] = ($ps -eq 1) }
        }
    }
} catch { Remarque 'BitLocker illisible (droits ?)' }

# ------------------------------------------------------------------------------------------- PowerShell
$ClePS = 'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
$x = Entier (LireReg ($ClePS + '\ScriptBlockLogging') 'EnableScriptBlockLogging'); $Faits['powershell.scriptblock'] = ($null -ne $x -and $x -eq 1)
$x = Entier (LireReg ($ClePS + '\Transcription') 'EnableTranscripting'); $Faits['powershell.transcription'] = ($null -ne $x -and $x -eq 1)

# --------------------------------------------------------------------------------------------- audit avancé
# auditpol /get ne fait que lire (droits administrateur nécessaires) ; sous-catégories repérées par leur GUID
$SousCategories = @{
    '{0CCE923F-69AE-11D9-BED3-505054503030}' = 'audit.validation_identifiants'
    '{0CCE9215-69AE-11D9-BED3-505054503030}' = 'audit.ouverture_session'
    '{0CCE9217-69AE-11D9-BED3-505054503030}' = 'audit.verrouillage_compte'
    '{0CCE922B-69AE-11D9-BED3-505054503030}' = 'audit.creation_processus'
    '{0CCE9237-69AE-11D9-BED3-505054503030}' = 'audit.gestion_groupes'
    '{0CCE9235-69AE-11D9-BED3-505054503030}' = 'audit.gestion_comptes'
    '{0CCE922F-69AE-11D9-BED3-505054503030}' = 'audit.modif_strategie_audit'
    '{0CCE9228-69AE-11D9-BED3-505054503030}' = 'audit.privileges_sensibles'
}
if ($Admin) {
    try {
        $csv = & "$env:SystemRoot\System32\auditpol.exe" /get /category:* /r
        if ($LASTEXITCODE -eq 0 -and $csv) {
            $nonReconnus = 0
            foreach ($l in @($csv | Where-Object { $_ -match '\S' } | ConvertFrom-Csv)) {
                $props = @($l.PSObject.Properties)
                if ($props.Count -lt 5) { continue }
                $guid = ([string]$props[3].Value).ToUpperInvariant()
                if ($SousCategories.ContainsKey($guid)) {
                    $etat = EtatAudit ([string]$props[4].Value)
                    if ($etat) { $Faits[$SousCategories[$guid]] = $etat } else { $nonReconnus++ }
                }
            }
            if ($nonReconnus) { Remarque ('auditpol : {0} libellé(s) dans une langue non reconnue' -f $nonReconnus) }
        }
    } catch { Remarque 'auditpol illisible' }
}

# ----------------------------------------------------------------- mots de passe et verrouillage (comptes locaux)
# Fournisseur ADSI WinNT : valeurs numériques, indépendantes de la langue, sans fichier temporaire.
try {
    $sam = [ADSI]('WinNT://{0}' -f $env:COMPUTERNAME)
    $lg = Entier $sam.MinPasswordLength.Value; if ($null -ne $lg) { $Faits['mdp.longueur_min'] = $lg }
    $hi = Entier $sam.PasswordHistoryLength.Value; if ($null -ne $hi) { $Faits['mdp.historique'] = $hi }
    $mx = Entier $sam.MaxPasswordAge.Value
    if ($null -ne $mx) { $Faits['mdp.age_max_jours'] = $(if ($mx -le 0 -or $mx -ge 4294967295) { 0 } else { [int64][math]::Floor($mx / 86400) }) }
    $mn = Entier $sam.MinPasswordAge.Value; if ($null -ne $mn -and $mn -ge 0) { $Faits['mdp.age_min_jours'] = [int64][math]::Floor($mn / 86400) }
    $sb = Entier $sam.MaxBadPasswordsAllowed.Value; if ($null -ne $sb) { $Faits['verrouillage.seuil'] = $sb }
    $du = Entier $sam.AutoUnlockInterval.Value; if ($null -ne $du) { $Faits['verrouillage.duree_min'] = [int64][math]::Floor($du / 60) }
    $fe = Entier $sam.LockoutObservationInterval.Value; if ($null -ne $fe) { $Faits['verrouillage.fenetre_min'] = [int64][math]::Floor($fe / 60) }
} catch { Remarque 'stratégie de comptes locale illisible (ADSI WinNT)' }

# --------------------------------------------------------------------------------------- comptes intégrés
if ($cs -and -not $Faits['systeme.controleur_domaine']) {
    try {
        $locaux = @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount = True')
        $adm = $locaux | Where-Object { $_.SID -like 'S-1-5-21-*-500' } | Select-Object -First 1
        $inv = $locaux | Where-Object { $_.SID -like 'S-1-5-21-*-501' } | Select-Object -First 1
        $nomsAdm = @('administrator', 'administrateur', 'administrador', 'administratör', 'administratore', 'администратор')
        $nomsInv = @('guest', 'invité', 'invite', 'gast', 'invitado', 'guest account', 'ospite')
        if ($adm) {
            $Faits['comptes.administrateur.active'] = -not [bool]$adm.Disabled
            $Faits['comptes.administrateur.renomme'] = -not ($nomsAdm -contains ([string]$adm.Name).ToLowerInvariant())
        }
        if ($inv) {
            $Faits['comptes.invite.active'] = -not [bool]$inv.Disabled
            $Faits['comptes.invite.renomme'] = -not ($nomsInv -contains ([string]$inv.Name).ToLowerInvariant())
        }
    } catch { Remarque 'comptes locaux illisibles' }
}
$CleWl = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$x = LireReg $CleWl 'AutoAdminLogon'
$Faits['systeme.ouverture_auto'] = ([string]$x -eq '1')
$Faits['systeme.ouverture_auto_mdp_stocke'] = ((NomsReg $CleWl) -contains 'DefaultPassword')    # nom seulement, jamais la valeur
$x = Entier (LireReg 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA')
if ($null -ne $x) { $Faits['uac.actif'] = ($x -eq 1) }

# --------------------------------------------------------------------------------------------------- LAPS
$lapsSource = 'aucun'; $lapsActif = $false
foreach ($r in @(@('HKEY_LOCAL_MACHINE\Software\Microsoft\Policies\LAPS', 'windows_laps_csp'),
                 @('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'windows_laps_gpo'),
                 @('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\LAPS\Config', 'windows_laps_local'))) {
    if ((NomsReg $r[0]).Count -gt 0) {
        $bd = Entier (LireReg $r[0] 'BackupDirectory')
        $lapsSource = $r[1]; $lapsActif = ($bd -eq 1 -or $bd -eq 2)
        break
    }
}
if ($lapsSource -eq 'aucun') {
    $x = Entier (LireReg 'HKEY_LOCAL_MACHINE\Software\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled')
    if ($null -ne $x) { $lapsSource = 'laps_historique'; $lapsActif = ($x -eq 1) }
}
$Faits['laps.source'] = $lapsSource
$Faits['laps.actif'] = $lapsActif

# ---------------------------------------------------------------------------------------- mises à jour
try {
    $hf = @(Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object -Property InstalledOn -Descending)
    if ($hf.Count -gt 0) {
        $d = [datetime]$hf[0].InstalledOn
        $Faits['maj.dernier_correctif'] = Texte $hf[0].HotFixID 40
        $Faits['maj.dernier_correctif_date'] = $d.ToString('yyyy-MM-dd')
        $Faits['maj.jours_depuis_dernier_correctif'] = [int64][math]::Floor(((Get-Date) - $d).TotalDays)
    }
} catch { Remarque 'Get-HotFix illisible' }

# ------------------------------------------------------------------------------------------------ services
$sp = Get-Service -Name Spooler -ErrorAction SilentlyContinue
if ($sp) {
    $Faits['service.spooler.demarrage'] = Texte $sp.StartType
    $Faits['service.spooler.en_marche'] = ([string]$sp.Status -eq 'Running')
} else {
    $Faits['service.spooler.demarrage'] = 'absent'
    $Faits['service.spooler.en_marche'] = $false
}

# --------------------------------------------------------------------------------------------------- WinRM
$ClePolWR = 'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'
$wr = Get-Service -Name WinRM -ErrorAction SilentlyContinue
$Faits['winrm.en_marche'] = [bool]($wr -and [string]$wr.Status -eq 'Running')
$pu = Entier (LireReg $ClePolWR 'AllowUnencryptedTraffic')
$pb = Entier (LireReg $ClePolWR 'AllowBasic')
if ($null -ne $pu) { $Faits['winrm.service.non_chiffre'] = ($pu -eq 1) }
if ($null -ne $pb) { $Faits['winrm.service.basic'] = ($pb -eq 1) }
if ($Admin -and $Faits['winrm.en_marche']) {
    try {
        if ($null -eq $pu) { $Faits['winrm.service.non_chiffre'] = ([string](Get-Item -Path 'WSMan:\localhost\Service\AllowUnencrypted').Value -eq 'true') }
        if ($null -eq $pb) { $Faits['winrm.service.basic'] = ([string](Get-Item -Path 'WSMan:\localhost\Service\Auth\Basic').Value -eq 'true') }
        $ecoutes = @(Get-ChildItem -Path 'WSMan:\localhost\Listener')
        $Faits['winrm.ecoute_http'] = [bool](@($ecoutes | Where-Object { @($_.Keys) -contains 'Transport=HTTP' }).Count)
        $Faits['winrm.ecoute_https'] = [bool](@($ecoutes | Where-Object { @($_.Keys) -contains 'Transport=HTTPS' }).Count)
    } catch { Remarque 'configuration WinRM illisible' }
}

# --------------------------------------------------------------------------------------------- Hyper-V
$vmms = Get-Service -Name vmms -ErrorAction SilentlyContinue
$Faits['hyperv.role_present'] = [bool]$vmms
if ($vmms) {
    if ($Faits['systeme.installation']) { $Hv['hyperv.installation'] = $Faits['systeme.installation'] }
    if (-not (Commande 'Get-VMHost')) {
        Remarque 'module Hyper-V (outils de gestion) absent : hôte Hyper-V non lu'
    } else {
        try {
            $h = Get-VMHost
            $Hv['hyperv.migration.active'] = [bool]$h.VirtualMachineMigrationEnabled
            $Hv['hyperv.migration.authentification'] = Texte $h.VirtualMachineMigrationAuthenticationType
            $Hv['hyperv.migration.tous_reseaux'] = [bool]$h.UseAnyNetworkForMigration
            $Hv['hyperv.migration.performance'] = Texte $h.VirtualMachineMigrationPerformanceOption
            $Hv['hyperv.migration.simultanees'] = Entier $h.MaximumVirtualMachineMigrations
            $Hv['hyperv.numa_spanning'] = [bool]$h.NumaSpanningEnabled
            $Hv['hyperv.session_amelioree'] = [bool]$h.EnableEnhancedSessionMode
            $cv = Texte $h.VirtualHardDiskPath 260; $cm = Texte $h.VirtualMachinePath 260
            $Hv['hyperv.chemin_vhd_defaut'] = $cv
            $Hv['hyperv.chemin_vm_defaut'] = $cm
            $sys = ([string]$env:SystemDrive).ToLowerInvariant()
            $Hv['hyperv.chemins_sur_systeme'] = ([string]$cv).ToLowerInvariant().StartsWith($sys) -or ([string]$cm).ToLowerInvariant().StartsWith($sys)
        } catch { Remarque 'Get-VMHost illisible (droits : administrateurs ou Administrateurs Hyper-V)' }
        try {
            $Hv['hyperv.migration.reseaux'] = @(Get-VMMigrationNetwork | ForEach-Object { Texte $_.Subnet 60 } | Select-Object -First 50)
        } catch { }

        try {
            $toutes = @(Get-VM)
            $Hv['vm.total'] = $toutes.Count
            $lues = @($toutes | Select-Object -First $MaxVM)
            $Hv['vm.lues'] = $lues.Count
            $Hv['vm.lecture_tronquee'] = ($toutes.Count -gt $lues.Count)
            $g1 = [System.Collections.Generic.List[string]]::new()
            $sansSB = [System.Collections.Generic.List[string]]::new()
            $sansTpm = [System.Collections.Generic.List[string]]::new()
            $gsi = [System.Collections.Generic.List[string]]::new()
            $imb = [System.Collections.Generic.List[string]]::new()
            $dda = [System.Collections.Generic.List[string]]::new()
            $blindees = 0; $erreurs = 0
            foreach ($vm in $lues) {
                $n = Texte $vm.Name 200
                try {
                    if ((Entier $vm.Generation) -eq 1) {
                        $g1.Add($n)
                    } else {
                        $fw = Get-VMFirmware -VM $vm
                        if ([string]$fw.SecureBoot -ne 'On') { $sansSB.Add($n) }
                        $sec = Get-VMSecurity -VM $vm
                        if (-not $sec.TpmEnabled) { $sansTpm.Add($n) }
                        if ($sec.Shielded) { $blindees++ }
                    }
                    # Interface de services d'invité : GUID fixe du service d'intégration (nom traduit selon la langue)
                    $is = @(Get-VMIntegrationService -VM $vm | Where-Object {
                        ([string]$_.Id).ToUpperInvariant().EndsWith('6C09BB55-D683-4DA0-8931-C9BF705F6480') -or $_.Name -eq 'Guest Service Interface' })
                    if (@($is | Where-Object { $_.Enabled }).Count -gt 0) { $gsi.Add($n) }
                    $cpu = Get-VMProcessor -VM $vm
                    if ($cpu.ExposeVirtualizationExtensions) { $imb.Add($n) }
                    if (Commande 'Get-VMAssignableDevice') {
                        if (@(Get-VMAssignableDevice -VM $vm).Count -gt 0) { $dda.Add($n) }
                    }
                } catch { $erreurs++ }
            }
            $Hv['vm.generation1'] = $g1.Count;            $Hv['vm.generation1.noms'] = @($g1 | Select-Object -First 50)
            $Hv['vm.sans_demarrage_securise'] = $sansSB.Count; $Hv['vm.sans_demarrage_securise.noms'] = @($sansSB | Select-Object -First 50)
            $Hv['vm.sans_tpm'] = $sansTpm.Count;          $Hv['vm.sans_tpm.noms'] = @($sansTpm | Select-Object -First 50)
            $Hv['vm.service_invite_actif'] = $gsi.Count;  $Hv['vm.service_invite_actif.noms'] = @($gsi | Select-Object -First 50)
            $Hv['vm.imbrication'] = $imb.Count;           $Hv['vm.imbrication.noms'] = @($imb | Select-Object -First 50)
            $Hv['vm.peripheriques_attribues'] = $dda.Count; $Hv['vm.peripheriques_attribues.noms'] = @($dda | Select-Object -First 50)
            $Hv['vm.blindees'] = $blindees
            $Hv['vm.erreurs_lecture'] = $erreurs
            if ($erreurs -gt 0) {
                # Une VM illisible fausserait les comptes : ils sont retirés (konfora affichera « inconnu »)
                foreach ($k in @('vm.generation1', 'vm.sans_demarrage_securise', 'vm.sans_tpm', 'vm.service_invite_actif', 'vm.imbrication', 'vm.peripheriques_attribues')) { $Hv.Remove($k) }
                Remarque ('{0} VM illisible(s) : comptes des VM non fournis' -f $erreurs)
            }
            if ($Hv['vm.lecture_tronquee']) { Remarque ('{0} VM sur {1} lues (-MaxVM)' -f $lues.Count, $toutes.Count) }
        } catch { Remarque 'Get-VM illisible' }
    }

    # Cluster de basculement
    $clus = Get-Service -Name ClusSvc -ErrorAction SilentlyContinue
    if (-not $clus) {
        $Hv['cluster.membre'] = $false
    } elseif (Commande 'Get-Cluster') {
        try {
            $c = Get-Cluster
            $Hv['cluster.membre'] = $true
            $Hv['cluster.nom'] = Texte $c.Name 100
            $sl = Entier $c.SecurityLevel; if ($null -ne $sl) { $Hv['cluster.securite_comm'] = $sl }
        } catch {
            if ([string]$clus.Status -ne 'Running') { $Hv['cluster.membre'] = $false } else { Remarque 'Get-Cluster illisible' }
        }
    }
}

# ------------------------------------------------------------------------------------------- fichier de sortie
function SansNuls($d) {
    # Un fait de valeur nulle n'est pas transmis : konfora le traite comme absent (« inconnu »)
    foreach ($k in @($d.Keys)) { if ($null -eq $d[$k]) { $d.Remove($k) } }
}
SansNuls $Faits
SansNuls $Hv
$objets = [System.Collections.Generic.List[object]]::new()
$Faits['collecte.remarques'] = @($Remarques | Select-Object -First 100 | ForEach-Object { Texte $_ 300 })
$objets.Add([ordered]@{ type = 'windows_hote'; ref = $fqdn; nom = $fqdn; faits = $Faits })
if ($vmms) {
    $Hv['collecte.administrateur'] = $Admin
    $objets.Add([ordered]@{ type = 'hyperv_hote'; ref = $fqdn; nom = $fqdn; faits = $Hv })
}
$doc = [ordered]@{
    konfora = 1
    collecteur = 'windows-hyperv'
    version = $VersionCollecteur
    date = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    objets = $objets.ToArray()
}
$json = ConvertTo-Json -InputObject $doc -Depth 6

if (-not $Sortie) { $Sortie = ('konfora-{0}-{1}.json' -f $nom.ToLowerInvariant(), (Get-Date).ToString('yyyyMMdd-HHmmss')) }
$chemin = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Sortie)
# création atomique (CreateNew) : jamais un lien ou une jonction posé entre le contrôle et l'écriture (revue 0.0.1
# KF-SYS-07) ; -Remplacer supprime d'abord le fichier existant
if ($Remplacer -and [IO.File]::Exists($chemin)) { [IO.File]::Delete($chemin) }
try {
    $flux = [IO.File]::Open($chemin, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
} catch [IO.IOException] {
    Write-Error ('{0} existe déjà (ajouter -Remplacer pour l''écraser)' -f $chemin)
    exit 2
}
try {
    $octets = [Text.UTF8Encoding]::new($false).GetBytes($json)
    $flux.Write($octets, 0, $octets.Length)
} finally {
    $flux.Dispose()
}
Write-Output ('konfora : {0} fait(s) Windows{1} écrits dans {2}' -f $Faits.Count, $(if ($vmms) { ', {0} fait(s) Hyper-V' -f $Hv.Count } else { '' }), $chemin)
