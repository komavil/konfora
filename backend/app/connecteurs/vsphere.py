# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur VMware vSphere : un vCenter ou un hôte ESXi seul, par l'API SOAP du vSphere Web Services SDK (point
d'entrée /sdk), écrite à la main en XML (pas de pyVmomi), et, pour un vCenter, par la vSphere Automation REST API
(/api, interface de l'appliance). Objets : `esxi_hote` (un par HostSystem), `vm_vsphere` (une par VirtualMachine,
nombre borné), `vcenter` (si la cible est un vCenter).

Sources consultées le 2026-12-28 :
- vSphere Web Services API 8.0U1 (Broadcom), https://dp-downloads-pstg.broadcom.com/api-content/apis/API_VSPA_001/8.0U1/html/ :
  vmodl.query.PropertyCollector (RetrievePropertiesEx {specSet, options} → RetrieveResult {token, objects},
  ContinueRetrievePropertiesEx {token}, CancelRetrievePropertiesEx ; jeton valable dans la session seulement) ;
  vim.option.OptionManager (propriété `setting` ; QueryOptions {name} : System.Read sur l'hôte ; UpdateOptions
  {changedValue: OptionValue[]} : Host.Config.AdvancedConfig sur l'hôte, appliqué option par option, non atomique,
  faute InvalidName pour une option inconnue) ; vim.host.ServiceSystem (serviceInfo ; StopService {id},
  UpdateServicePolicy {id, policy} : Host.Config.NetService ; NotFound pour un service inconnu) ;
  vim.host.Service.Policy (on | off | automatic) ; vim.host.ConfigInfo (product, lockdownMode, dateTimeInfo,
  firewall, option, service) ; vim.host.Ruleset (key, enabled, allowedHosts) ; vim.host.Ruleset.IpList (allIp) ;
  vim.host.FirewallInfo.DefaultPolicy (incomingBlocked, outgoingBlocked) ; vim.host.ImageConfigManager
  (HostImageConfigGetAcceptance → texte, System.Read) et AcceptanceLevel (community | partner | vmware_accepted |
  vmware_certified) ; vim.vm.ConfigInfo (version, template, extraConfig, bootOptions, firmware, migrateEncryption,
  ftEncryptionMode, managedBy, hardware) ;
- HostCapability.uefiSecureBoot : listé dans « new data object properties » de l'API 8.0.3
  (https://developer.broadcom.com/xapis/vsphere-web-services-api/8.0.3/new-do-types-landing.html) : demandé
  seulement si le serveur annonce une API 8.0.3 ou plus (une propriété inconnue ferait échouer tout l'appel) ;
- vSphere Automation API (https://developer.broadcom.com/xapis/vsphere-automation-api/latest/api/) : POST
  /api/session (Basic → 201, jeton JSON, en-tête vmware-api-session-id), DELETE /api/session ;
  GET|PUT /api/appliance/access/ssh et /access/dcui ({enabled} ; PUT → 204) ; GET|PUT /api/appliance/access/shell
  ({enabled, timeout ≤ 86400 s}, tous deux requis) ; GET /api/appliance/timesync (DISABLED | NTP | HOST) ;
  GET /api/appliance/ntp (liste de serveurs) ; GET /api/appliance/local-accounts/global-policy (max_days, min_days,
  warn_days…) ; GET /api/appliance/logging/forwarding ([{hostname, port, protocol}]) ;
- vSphere Security Configuration Guide 8 (Broadcom, fichier des contrôles CSV et scripts d'audit PowerCLI,
  https://github.com/vmware/vcf-security-and-compliance-guidelines/tree/main/security-configuration-hardening-guide/vsphere/8.0) :
  liste des options avancées, services (TSM, TSM-SSH, slpd, snmpd, sfcbd-watchdog), clés extraConfig des VM et
  périphériques superflus relevés ici.

Vérifié (doc) : noms des méthodes, paramètres, propriétés et privilèges ci-dessus. NON vérifié sur un vrai serveur :
le fichier /sdk/vimServiceVersions.xml (forme reprise de pyVmomi/govmomi : namespaces/namespace{name, version}) ; le
cookie de session `vmware_soap_session` (repris de pyVmomi) ; le privilège exact des chemins /api/appliance (la doc ne
le donne pas) ; la sémantique exacte de HostCapability.uefiSecureBoot (le SCG 8 la lit comme « démarrage sécurisé
actif »). Les réglages lisibles seulement par esxcli (profil TLS, chiffrement des configurations, sshd) ne sont
pas relevés : faits absents, donc « inconnu ».

Sécurité : analyse XML par xml.etree, tout document qui contient une déclaration DOCTYPE ou ENTITY est refusé avant
analyse (defusedxml n'est pas installé) ; profondeur et nombre d'éléments bornés ; réponses bornées par
_commun.Session ; toute référence d'objet (moref) venue du serveur est contrôlée avant d'être renvoyée ; les
valeurs insérées dans le XML sont échappées.

Droits minimaux : collecte = rôle « Lecture seule » (Read-only) propagé depuis la racine de l'inventaire (System.View,
System.Read) ; sans lui, les objets non visibles ne sont pas relevés. vCenter : un compte SSO (ex.
konfora@vsphere.local) en lecture seule ; les chemins /api/appliance exigent en pratique un compte membre
d'un groupe d'administration de l'appliance (non documenté par chemin), faute de quoi les faits « acces.* »,
« temps.* », « journal.* » restent inconnus. Actions : Host.Config.AdvancedConfig (esxi.option),
Host.Config.NetService (esxi.service), administrateur de l'appliance (vcenter.acces).

Actions (liste blanche, valeur relue avant application) :
- `esxi.option` {cle, valeur} : OptionManager.UpdateOptions de l'hôte, clés et bornes de `OPTIONS_MODIFIABLES`
  seulement ; la valeur est écrite dans le type XML de la valeur actuelle ;
- `esxi.service` {service} : UpdateServicePolicy(off) puis StopService, services de `SERVICES_ARRETABLES` seulement ;
- `vcenter.acces` {acces, actif} : PUT /api/appliance/access/<ssh|shell|dcui> avec enabled = false (konfora ne
  rouvre jamais un accès).

Références d'objets : `esxi_hote` = moref de l'hôte (ex. host-12, ha-host sur un ESXi seul) ; `vm_vsphere` = moref
de la VM ; `vcenter` = « vcenter ». Secret : {utilisateur, mot_de_passe}. Option de cible `vm_max` (0 à 5000, 500
par défaut ; 0 = VM non relevées)."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import ClassVar
from xml.sax.saxutils import escape

from . import Action, Connecteur, ErreurConnecteur, Objet, enregistrer, retour
from ._commun import Session, erreur, nettoyer

T = "vsphere"
NS_SOAP = "http://schemas.xmlsoap.org/soap/envelope/"
NS_XSI = "http://www.w3.org/2001/XMLSchema-instance"
XSI_TYPE = f"{{{NS_XSI}}}type"
VERSION_DEFAUT = "7.0"
PROFONDEUR_MAX = 64
ELEMENTS_MAX = 400_000
HOTES_MAX = 1000
VM_MAX_DEFAUT, VM_MAX_BORNE = 500, 5000
SERVICES_MAX = 200

_MOREF = re.compile(r"^[A-Za-z0-9_.:\[\]-]{1,120}$")
_VERSION = re.compile(r"^\d{1,2}\.\d{1,2}(\.\d{1,2}){0,2}$")
_CLE_SERVICE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_COOKIE = re.compile(r'vmware_soap_session=("[^"\r\n;]{1,500}"|[^;\s"]{1,500})')
_DANGEREUX = re.compile(rb"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)

# Options avancées des hôtes relevées (fait « avance.<clé> ») : celles que vérifie le Security Configuration Guide 8.
AVANCES = (
    "Security.AccountUnlockTime", "Security.AccountLockFailures", "Security.PasswordHistory",
    "Security.PasswordMaxDays", "Security.PasswordQualityControl", "Config.HostAgent.vmacore.soap.sessionTimeout",
    "Config.HostAgent.plugins.solo.enableMob", "Config.HostAgent.log.level", "Config.Etc.issue",
    "Annotations.WelcomeMessage", "UserVars.DcuiTimeOut", "UserVars.SuppressHyperthreadWarning",
    "UserVars.SuppressShellWarning", "UserVars.HostClientSessionTimeout", "UserVars.ESXiShellInteractiveTimeOut",
    "UserVars.ESXiShellTimeOut", "UserVars.ESXiVPsDisabledProtocols", "Net.BMCNetworkEnable", "Net.BlockGuestBPDU",
    "Net.DVFilterBindIpAddress", "DCUI.Access", "Syslog.global.logHost", "Syslog.global.logLevel",
    "Syslog.global.auditRecord.storageEnable", "Syslog.global.auditRecord.storageCapacity",
    "Syslog.global.auditRecord.remoteEnable", "Syslog.global.certificate.checkSSLCerts",
    "Syslog.global.certificate.strictX509Compliance", "Mem.ShareForceSalting", "Mem.MemEagerZero",
    "VMkernel.Boot.execInstalledOnly", "ScratchConfig.CurrentScratchLocation",
)
# Réglages du vCenter (OptionManager du ServiceContent) relevés (fait « avance.<clé> »).
AVANCES_VC = ("VirtualCenter.VimPasswordExpirationInDays", "config.log.level", "vpxd.event.syslog.enabled")

# Liste blanche de `esxi.option` : clé → (type, bornes, expression ou seule valeur admise). Toute autre clé est
# refusée ; les bornes ne vont que dans le sens du durcissement (jamais 0 = « sans délai » ou « sans verrouillage »,
# jamais le MOB ouvert ni le contrôle des certificats syslog coupé : revue 0.0.1 KF-ATK-07).
OPTIONS_MODIFIABLES: dict[str, tuple] = {
    "UserVars.ESXiShellTimeOut": ("entier", 1, 86400),
    "UserVars.ESXiShellInteractiveTimeOut": ("entier", 1, 86400),
    "UserVars.DcuiTimeOut": ("entier", 1, 86400),
    "UserVars.HostClientSessionTimeout": ("entier", 1, 86400),
    "UserVars.SuppressShellWarning": ("entier", 0, 0),
    "UserVars.SuppressHyperthreadWarning": ("entier", 0, 0),
    "Config.HostAgent.vmacore.soap.sessionTimeout": ("entier", 1, 1440),
    "Config.HostAgent.plugins.solo.enableMob": ("booleen", False),
    "Security.AccountLockFailures": ("entier", 1, 100),
    "Security.AccountUnlockTime": ("entier", 60, 86400),
    "Security.PasswordHistory": ("entier", 1, 100),
    "Security.PasswordQualityControl": ("texte", re.compile(r"^[a-z0-9=, ]{1,256}$")),
    "Syslog.global.certificate.checkSSLCerts": ("booleen", True),
    "Syslog.global.certificate.strictX509Compliance": ("booleen", True),
    "Net.BlockGuestBPDU": ("entier", 1, 1),
    "Net.DVFilterBindIpAddress": ("texte", re.compile(r"^$")),          # seulement vider l'adresse
    "Mem.ShareForceSalting": ("entier", 2, 2),
    "Mem.MemEagerZero": ("entier", 1, 1),
}
_TYPES_XSD = {"entier": ("long", "int", "short", "byte"), "booleen": ("boolean",), "texte": ("string",)}
# Liste blanche de `esxi.service` : services que konfora sait arrêter et passer en démarrage manuel (off).
SERVICES_ARRETABLES = ("TSM", "TSM-SSH", "slpd", "snmpd", "sfcbd-watchdog")
ACCES_VC = ("ssh", "shell", "dcui")

# extraConfig des VM relevées (fait « extra.<clé> », None = clé non définie : valeur par défaut du produit).
EXTRA_VM = (
    "isolation.tools.copy.disable", "isolation.tools.paste.disable", "isolation.tools.diskShrink.disable",
    "isolation.tools.diskWiper.disable", "isolation.tools.dnd.disable", "isolation.device.connectable.disable",
    "mks.enable3d", "tools.guestlib.enableHostInfo", "tools.guest.desktop.autolock", "RemoteDisplay.maxConnections",
    "tools.setInfo.sizeLimit", "log.keepOld", "log.rotateSize", "sched.mem.pshare.salt", "bios.bootDeviceClasses",
)
_DVFILTER = re.compile(r"^ethernet\d{1,3}\.filter\d{1,3}\.name$")
# Périphériques que le SCG 8 (vm-8.remove-unnecessary-devices) demande de retirer s'ils ne servent pas.
SUPERFLUS = ("VirtualUSBController", "VirtualUSBXHCIController", "VirtualParallelPort", "VirtualFloppy",
             "VirtualSerialPort", "VirtualHdAudioCard", "VirtualAHCIController", "VirtualEnsoniq1371", "VirtualCdrom")

CHEMINS_HOTE = ("name", "runtime.connectionState", "config.product", "config.lockdownMode", "config.dateTimeInfo",
                "config.firewall", "config.option", "config.service", "configManager.imageConfigManager")
CHEMINS_VM = ("name", "config.version", "config.template", "config.extraConfig", "config.bootOptions",
              "config.firmware", "config.migrateEncryption", "config.ftEncryptionMode", "config.managedBy",
              "config.hardware.device")


# ------------------------------------------------------------------------------------------------------ XML sûr
class Moref(str):
    """Référence d'objet géré (valeur) avec son type."""
    type_moref: str = ""


def analyser_xml(corps: bytes) -> ET.Element:
    """Document XML venu du serveur → arbre ; UTF-8 strict exigé (un document UTF-16 / 32 ferait passer une DTD
    sous le contrôle des octets : revue 0.0.1 KF-ATK-05), puis DOCTYPE / ENTITY refusés avant analyse."""
    try:
        texte = corps.decode("utf-8")
    except UnicodeDecodeError:
        raise erreur(T, "reponse_invalide", "réponse XML refusée : UTF-8 attendu") from None
    entete = re.match(r'\s*<\?xml[^>]*encoding\s*=\s*["\']([^"\']+)', texte)
    if "\x00" in texte or texte.startswith("\ufeff") or (entete and entete.group(1).lower().replace("_", "-")
                                                             not in ("utf-8", "utf8")):
        raise erreur(T, "reponse_invalide", "réponse XML refusée : UTF-8 attendu")
    if _DANGEREUX.search(corps):
        raise erreur(T, "reponse_invalide", "réponse XML refusée : déclaration DOCTYPE ou ENTITY")
    try:
        racine = ET.fromstring(corps)
    except ET.ParseError as e:
        raise erreur(T, "reponse_invalide", f"réponse XML illisible ({nettoyer(e)})") from None
    for n, _ in enumerate(racine.iter(), 1):
        if n > ELEMENTS_MAX:
            raise erreur(T, "reponse_invalide", "réponse XML trop volumineuse (éléments)")
    return racine


def _local(tag) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _type_xsi(el: ET.Element) -> str:
    t = el.get(XSI_TYPE) or ""
    return t.split(":", 1)[-1]


def valeur(el: ET.Element, profondeur: int = 0):
    """Élément vim25 → valeur Python : scalaires selon xsi:type, ArrayOf… → liste, objet → dict (« _type » = xsi:type),
    élément feuille avec attribut type → Moref. Les feuilles sans type restent du texte."""
    if profondeur > PROFONDEUR_MAX:
        raise erreur(T, "reponse_invalide", "réponse XML trop imbriquée")
    t = _type_xsi(el)
    enfants = list(el)
    if not enfants:
        texte = el.text or ""
        if t == "boolean":
            return texte.strip() == "true"
        if t in ("int", "long", "short", "byte"):
            try:
                return int(texte.strip())
            except ValueError:
                raise erreur(T, "reponse_invalide", "entier illisible dans la réponse XML") from None
        if t in ("double", "float"):
            try:
                return float(texte.strip())
            except ValueError:
                raise erreur(T, "reponse_invalide", "nombre illisible dans la réponse XML") from None
        if t == "ManagedObjectReference" or (not t and el.get("type")):
            m = Moref(texte.strip())
            m.type_moref = el.get("type") or ""
            return m
        return texte
    if t.startswith("ArrayOf"):
        return [valeur(c, profondeur + 1) for c in enfants]
    d: dict = {"_type": t} if t else {}
    for c in enfants:
        nom, v = _local(c.tag), valeur(c, profondeur + 1)
        if nom in d:
            if not isinstance(d[nom], _Repete):
                d[nom] = _Repete([d[nom]])
            d[nom].append(v)
        else:
            d[nom] = v
    return {k: (list(v) if isinstance(v, _Repete) else v) for k, v in d.items()}


class _Repete(list):
    pass


def liste(v) -> list:
    """Un élément répété apparaît en liste, un élément seul non : toujours une liste."""
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def booleen(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.strip() in ("true", "false"):
        return v.strip() == "true"
    return None


def _moref(v, quoi: str) -> str:
    if not isinstance(v, str) or not _MOREF.match(v):
        raise erreur(T, "reponse_invalide", f"{quoi} : référence d'objet invalide")
    return str(v)


def _x(v) -> str:
    return escape(str(v), {'"': "&quot;"})


def _mo(balise: str, type_: str, ref: str) -> str:
    return f'<{balise} type="{_x(type_)}">{_x(ref)}</{balise}>'


def _scalaire_fait(v):
    if v is None or isinstance(v, (bool, int, float)):
        return v
    if isinstance(v, str):
        return v[:4096]
    return None


# ------------------------------------------------------------------------------------------------------ connecteur
@enregistrer
class VSphere(Connecteur):
    type = T
    libelle = "VMware vSphere (vCenter ou ESXi)"
    plateformes = ("vmware",)
    port_defaut = 443
    transport = "tls"
    actions: ClassVar[dict[str, Action]] = {
        "esxi.option": Action("esxi.option", {"cle": {"type": "texte", "requis": True},
                                              "valeur": {"type": "valeur", "requis": True}},
                              "Option avancée de l'hôte ESXi (liste fermée)"),
        "esxi.service": Action("esxi.service", {"service": {"type": "texte", "requis": True}},
                               "Arrêter un service de l'hôte ESXi et le passer en démarrage manuel"),
        "vcenter.acces": Action("vcenter.acces", {"acces": {"type": "texte", "requis": True},
                                                  "actif": {"type": "booleen", "requis": True}},
                                "Fermer un accès de l'appliance vCenter (SSH, shell, DCUI)"),
    }

    # --- SOAP ---------------------------------------------------------------------------------------------------
    def _soap(self, s: Session, corps: str, quoi: str) -> ET.Element:
        env = ('<?xml version="1.0" encoding="UTF-8"?>'
               f'<soapenv:Envelope xmlns:soapenv="{NS_SOAP}" xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
               f'xmlns:xsi="{NS_XSI}"><soapenv:Body>{corps}</soapenv:Body></soapenv:Envelope>')
        r = s.requete("POST", "/sdk", contenu=env.encode("utf-8"),
                      entetes={"Content-Type": "text/xml; charset=utf-8",
                               "SOAPAction": f'"urn:vim25/{self._version}"'})
        if r.code in (401, 403):
            raise erreur(T, "auth_refusee", f"{quoi} : session refusée (code HTTP {r.code})")
        if r.code not in (200, 500):
            raise erreur(T, "reponse_invalide", f"{quoi} : code HTTP {r.code}")
        racine = analyser_xml(r.corps)
        corps_rep = racine.find(f"{{{NS_SOAP}}}Body")
        if corps_rep is None or not len(corps_rep):
            raise erreur(T, "reponse_invalide", f"{quoi} : enveloppe SOAP sans corps")
        el = corps_rep[0]
        if _local(el.tag) == "Fault":
            nom, msg = self._faute(el)
            msg = nettoyer(msg, s.secrets)
            if nom in ("InvalidLogin", "NotAuthenticated"):
                raise erreur(T, "auth_refusee", f"{quoi} : identifiants ou session refusés ({msg})")
            if nom == "NoPermission":
                raise erreur(T, "droits_insuffisants", f"{quoi} : droits insuffisants ({msg})")
            raise ErreurConnecteur(f"connecteur.{T}.faute", f"{quoi} : faute {nettoyer(nom)} ({msg})")
        return el

    @staticmethod
    def _faute(el: ET.Element) -> tuple[str, str]:
        msg = ""
        nom = ""
        for c in el:
            if _local(c.tag) == "faultstring":
                msg = c.text or ""
            elif _local(c.tag) == "detail" and len(c):
                d = c[0]
                nom = _type_xsi(d) or _local(d.tag)
        return nom.removesuffix("Fault")[:80], msg

    def _version_api(self, s: Session) -> str:
        """Version d'API annoncée par /sdk/vimServiceVersions.xml (namespace urn:vim25) ; VERSION_DEFAUT sinon."""
        r = s.requete("GET", "/sdk/vimServiceVersions.xml")
        if r.code != 200:
            return VERSION_DEFAUT
        try:
            racine = analyser_xml(r.corps)
        except ErreurConnecteur:
            return VERSION_DEFAUT
        for ns in racine.iter():
            if _local(ns.tag) != "namespace":
                continue
            noms = [c for c in ns if _local(c.tag) == "name"]
            vers = [c for c in ns if _local(c.tag) == "version"]
            if noms and (noms[0].text or "").strip() == "urn:vim25" and vers:
                v = (vers[0].text or "").strip()
                if _VERSION.match(v):
                    return v
        return VERSION_DEFAUT

    def _api_au_moins(self, *mini: int) -> bool:
        try:
            v = tuple(int(x) for x in self._version.split("."))
        except ValueError:
            return False
        return v + (0,) * (4 - len(v)) >= mini + (0,) * (4 - len(mini))

    def _ouvrir(self) -> tuple[Session, dict]:
        u, p = self.secret.get("utilisateur"), self.secret.get("mot_de_passe")
        if not u or not p:
            raise erreur(T, "auth_refusee", "identifiants vSphere manquants (utilisateur et mot de passe)")
        s = Session(self, secrets=(u, p))
        try:
            self._version = VERSION_DEFAUT
            self._version = self._version_api(s)
            el = self._soap(s, '<RetrieveServiceContent xmlns="urn:vim25">'
                               '<_this type="ServiceInstance">ServiceInstance</_this></RetrieveServiceContent>',
                            "contenu du service")
            rv = el.find("{urn:vim25}returnval")
            if rv is None:
                raise erreur(T, "reponse_invalide", "contenu du service : returnval absent")
            sc = valeur(rv)
            if not isinstance(sc, dict) or not isinstance(sc.get("about"), dict):
                raise erreur(T, "reponse_invalide", "contenu du service : about absent")
            for k in ("rootFolder", "propertyCollector", "viewManager", "sessionManager"):
                sc[k] = _moref(sc.get(k), f"contenu du service ({k})")
            r_login = ('<Login xmlns="urn:vim25">' + _mo("_this", "SessionManager", sc["sessionManager"])
                       + f"<userName>{_x(u)}</userName><password>{_x(p)}</password></Login>")
            self._login(s, r_login)
        except Exception:
            s.fermer()
            raise
        return s, sc

    def _login(self, s: Session, corps: str) -> None:
        env = ('<?xml version="1.0" encoding="UTF-8"?>'
               f'<soapenv:Envelope xmlns:soapenv="{NS_SOAP}" xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
               f'xmlns:xsi="{NS_XSI}"><soapenv:Body>{corps}</soapenv:Body></soapenv:Envelope>')
        r = s.requete("POST", "/sdk", contenu=env.encode("utf-8"),
                      entetes={"Content-Type": "text/xml; charset=utf-8",
                               "SOAPAction": f'"urn:vim25/{self._version}"'})
        racine = analyser_xml(r.corps)
        b = racine.find(f"{{{NS_SOAP}}}Body")
        if b is None or not len(b):
            raise erreur(T, "reponse_invalide", "ouverture de session : enveloppe SOAP sans corps")
        if _local(b[0].tag) == "Fault":
            nom, _msg = self._faute(b[0])
            if nom in ("InvalidLogin", "NotAuthenticated", "NoPermission") or r.code in (401, 403):
                raise erreur(T, "auth_refusee", "le serveur vSphere a refusé les identifiants")
            raise erreur(T, "reponse_invalide", f"ouverture de session : faute {nettoyer(nom)}")
        if r.code != 200:
            raise erreur(T, "reponse_invalide", f"ouverture de session : code HTTP {r.code}")
        jeton = None
        for v in r.entetes.get_list("set-cookie"):
            m = _COOKIE.search(v)
            if m:
                jeton = m.group(1)
        if not jeton or any(not c.isprintable() for c in jeton):
            raise erreur(T, "reponse_invalide", "ouverture de session : cookie de session absent")
        s.secrets = (*s.secrets, jeton.strip('"'), jeton)
        s.entetes["Cookie"] = f"vmware_soap_session={jeton}"

    def _fermer(self, s: Session, sc: dict) -> None:
        try:
            if "Cookie" in s.entetes:
                self._soap(s, '<Logout xmlns="urn:vim25">' + _mo("_this", "SessionManager", sc["sessionManager"])
                           + "</Logout>", "fermeture de session")
        except ErreurConnecteur:
            pass
        finally:
            s.fermer()

    # --- PropertyCollector ----------------------------------------------------------------------------------
    def _proprietes(self, s: Session, sc: dict, type_obj: str, chemins, *, vue: str | None = None,
                    objets: list[str] | None = None, par_lot: int = 50, maxi: int = HOTES_MAX) -> list:
        """[(moref, {chemin: valeur})] des objets d'un ContainerView (`vue`) ou d'une liste de morefs (`objets`)."""
        prop = f"<propSet><type>{_x(type_obj)}</type>" + "".join(f"<pathSet>{_x(c)}</pathSet>" for c in chemins) \
            + "</propSet>"
        if vue is not None:
            obj = ("<objectSet>" + _mo("obj", "ContainerView", vue) + "<skip>true</skip>"
                   '<selectSet xsi:type="TraversalSpec"><name>vue</name><type>ContainerView</type><path>view</path>'
                   "<skip>false</skip></selectSet></objectSet>")
        else:
            obj = "".join("<objectSet>" + _mo("obj", type_obj, o) + "<skip>false</skip></objectSet>"
                          for o in (objets or []))
        pc = sc["propertyCollector"]
        el = self._soap(s, '<RetrievePropertiesEx xmlns="urn:vim25">' + _mo("_this", "PropertyCollector", pc)
                        + f"<specSet>{prop}{obj}</specSet><options><maxObjects>{int(par_lot)}</maxObjects></options>"
                        "</RetrievePropertiesEx>", f"lecture des objets {type_obj}")
        sortie: list = []
        while True:
            rv = el.find("{urn:vim25}returnval")
            if rv is None:
                return sortie
            jeton = None
            for c in rv:
                n = _local(c.tag)
                if n == "token":
                    jeton = (c.text or "").strip()
                elif n == "objects" and len(sortie) < maxi:
                    sortie.append(self._contenu(c))
            if not jeton:
                return sortie
            if len(sortie) >= maxi:
                try:
                    self._soap(s, '<CancelRetrievePropertiesEx xmlns="urn:vim25">'
                               + _mo("_this", "PropertyCollector", pc) + f"<token>{_x(jeton)}</token>"
                               "</CancelRetrievePropertiesEx>", "fin de lecture")
                except ErreurConnecteur:
                    pass
                return sortie
            el = self._soap(s, '<ContinueRetrievePropertiesEx xmlns="urn:vim25">'
                            + _mo("_this", "PropertyCollector", pc) + f"<token>{_x(jeton)}</token>"
                            "</ContinueRetrievePropertiesEx>", f"lecture des objets {type_obj} (suite)")

    @staticmethod
    def _contenu(el: ET.Element) -> tuple[str, dict]:
        ref, props = "", {}
        for c in el:
            n = _local(c.tag)
            if n == "obj":
                ref = _moref((c.text or "").strip(), "objet")
            elif n == "propSet":
                nom = c.find("{urn:vim25}name")
                val = c.find("{urn:vim25}val")
                if nom is not None and val is not None and nom.text:
                    props[nom.text] = valeur(val)
        return ref, props

    def _vue(self, s: Session, sc: dict, type_obj: str) -> str:
        el = self._soap(s, '<CreateContainerView xmlns="urn:vim25">' + _mo("_this", "ViewManager", sc["viewManager"])
                        + _mo("container", "Folder", sc["rootFolder"]) + f"<type>{_x(type_obj)}</type>"
                        "<recursive>true</recursive></CreateContainerView>", "vue d'inventaire")
        rv = el.find("{urn:vim25}returnval")
        return _moref(rv.text.strip() if rv is not None and rv.text else None, "vue d'inventaire")

    def _detruire_vue(self, s: Session, vue: str) -> None:
        try:
            self._soap(s, '<DestroyView xmlns="urn:vim25">' + _mo("_this", "ContainerView", vue) + "</DestroyView>",
                       "fin de vue")
        except ErreurConnecteur:
            pass

    def _objets_vue(self, s, sc, type_obj, chemins, par_lot, maxi) -> list:
        vue = self._vue(s, sc, type_obj)
        try:
            return self._proprietes(s, sc, type_obj, chemins, vue=vue, par_lot=par_lot, maxi=maxi)
        finally:
            self._detruire_vue(s, vue)

    # --- collecte --------------------------------------------------------------------------------------------
    def _vm_max(self) -> int:
        v = (self.cible.get("options") or {}).get("vm_max", VM_MAX_DEFAUT)
        if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= VM_MAX_BORNE:
            raise erreur(T, "cible_invalide", f"option vm_max : entier de 0 à {VM_MAX_BORNE} attendu")
        return v

    def collecter(self) -> list[Objet]:
        vm_max = self._vm_max()
        s, sc = self._ouvrir()
        try:
            about = sc["about"]
            objets: list[Objet] = []
            chemins = CHEMINS_HOTE + (("capability.uefiSecureBoot",) if self._api_au_moins(8, 0, 3) else ())
            for ref, p in self._objets_vue(s, sc, "HostSystem", chemins, 10, HOTES_MAX):
                objets.append(Objet("esxi_hote", ref, nettoyer(p.get("name") or ref), self._faits_hote(s, p)))
            if vm_max:
                for ref, p in self._objets_vue(s, sc, "VirtualMachine", CHEMINS_VM, 50, vm_max):
                    objets.append(Objet("vm_vsphere", ref, nettoyer(p.get("name") or ref), self._faits_vm(p)))
            if about.get("apiType") == "VirtualCenter":
                objets.append(Objet("vcenter", "vcenter", nettoyer(about.get("fullName") or "vCenter"),
                                    self._faits_vcenter(s, sc)))
            return objets
        finally:
            self._fermer(s, sc)

    def _faits_hote(self, s: Session, p: dict) -> dict:
        f: dict = {}
        if isinstance(p.get("runtime.connectionState"), str):
            f["etat_connexion"] = p["runtime.connectionState"][:40]
        prod = p.get("config.product")
        if isinstance(prod, dict):
            for k, nom in (("version", "version"), ("build", "build"), ("fullName", "nom_complet")):
                if isinstance(prod.get(k), str):
                    f[nom] = prod[k][:200]
        if isinstance(p.get("config.lockdownMode"), str):
            f["verrouillage.mode"] = p["config.lockdownMode"][:40]
        dti = p.get("config.dateTimeInfo")
        if isinstance(dti, dict):
            ntp = dti.get("ntpConfig")
            serveurs = [nettoyer(x)[:255] for x in liste(ntp.get("server") if isinstance(ntp, dict) else None)
                        if isinstance(x, str) and x][:100]
            f["ntp.serveurs"] = serveurs
            f["ntp.nombre"] = len(serveurs)
        fw = p.get("config.firewall")
        if isinstance(fw, dict):
            dp = fw.get("defaultPolicy") if isinstance(fw.get("defaultPolicy"), dict) else {}
            for k, nom in (("incomingBlocked", "pare_feu.entrant_bloque"), ("outgoingBlocked", "pare_feu.sortant_bloque")):
                b = booleen(dp.get(k))
                if b is not None:
                    f[nom] = b
            actives, a_tous = [], []
            for rs in liste(fw.get("ruleset"))[:500]:
                if not isinstance(rs, dict) or not isinstance(rs.get("key"), str):
                    continue
                if booleen(rs.get("enabled")):
                    cle = nettoyer(rs["key"])[:80]
                    actives.append(cle)
                    ah = rs.get("allowedHosts")
                    if isinstance(ah, dict) and booleen(ah.get("allIp")):
                        a_tous.append(cle)
            f["pare_feu.regles_actives"] = sorted(actives)
            f["pare_feu.regles_ouvertes_a_tous"] = sorted(a_tous)
        opts = p.get("config.option")
        if isinstance(opts, list):
            voulues = set(AVANCES)
            for o in opts:
                if isinstance(o, dict) and o.get("key") in voulues and "value" in o:
                    f[f"avance.{o['key']}"] = _scalaire_fait(o["value"])
        svc = p.get("config.service")
        if isinstance(svc, dict):
            for x in liste(svc.get("service"))[:SERVICES_MAX]:
                if not isinstance(x, dict) or not isinstance(x.get("key"), str) or not _CLE_SERVICE.match(x["key"]):
                    continue
                k = x["key"]
                marche = booleen(x.get("running"))
                pol = x.get("policy") if isinstance(x.get("policy"), str) else None
                if marche is not None:
                    f[f"service.{k}.en_marche"] = marche
                if pol is not None:
                    f[f"service.{k}.politique"] = pol[:20]
                if marche is not None and pol is not None:
                    f[f"service.{k}.desactive"] = (not marche) and pol == "off"
        b = booleen(p.get("capability.uefiSecureBoot"))
        if b is not None:
            f["demarrage_securise.actif"] = b
        icm = p.get("configManager.imageConfigManager")
        if isinstance(icm, str) and _MOREF.match(icm):
            try:
                el = self._soap(s, '<HostImageConfigGetAcceptance xmlns="urn:vim25">'
                                + _mo("_this", "HostImageConfigManager", icm) + "</HostImageConfigGetAcceptance>",
                                "niveau d'acceptation")
                rv = el.find("{urn:vim25}returnval")
                if rv is not None and rv.text:
                    f["logiciel.niveau_acceptation"] = rv.text.strip()[:40]
            except ErreurConnecteur as e:
                if e.cle.endswith(".auth_refusee"):
                    raise
        return f

    @staticmethod
    def _faits_vm(p: dict) -> dict:
        f: dict = {}
        v = p.get("config.version")
        if isinstance(v, str):
            f["materiel.version"] = v[:20]
            m = re.match(r"^vmx-(\d{1,3})$", v)
            if m:
                f["materiel.version_num"] = int(m.group(1))
        if "config.version" in p:                       # configuration lisible : les champs non définis sont connus
            mb = p.get("config.managedBy")
            f["vm.geree_par"] = nettoyer(mb.get("extensionKey"))[:200] if isinstance(mb, dict) and \
                isinstance(mb.get("extensionKey"), str) else None
        if isinstance(p.get("config.template"), bool):
            f["vm.modele"] = p["config.template"]
        if isinstance(p.get("config.firmware"), str):
            f["micrologiciel"] = p["config.firmware"][:20]
        bo = p.get("config.bootOptions")
        if isinstance(bo, dict):
            b = booleen(bo.get("efiSecureBootEnabled"))
            if b is not None:
                f["demarrage_securise.actif"] = b
        for k, nom in (("config.migrateEncryption", "chiffrement.vmotion"), ("config.ftEncryptionMode", "chiffrement.ft")):
            if isinstance(p.get(k), str):
                f[nom] = p[k][:40]
        ec = p.get("config.extraConfig")
        if isinstance(ec, list) or ("config.version" in p and "config.extraConfig" not in p):
            vus: dict = {}
            for o in liste(ec):
                if isinstance(o, dict) and isinstance(o.get("key"), str):
                    vus[o["key"]] = o.get("value")
            for k in EXTRA_VM:
                f[f"extra.{k}"] = _scalaire_fait(vus.get(k)) if k in vus else None
            f["extra.filtres_dvfilter"] = sorted(nettoyer(k)[:80] for k in vus if _DVFILTER.match(k))[:100]
        dev = p.get("config.hardware.device")
        if isinstance(dev, list) or ("config.version" in p and "config.hardware.device" not in p):
            types = {d.get("_type") for d in liste(dev) if isinstance(d, dict)}
            f["peripheriques.superflus"] = sorted(t for t in SUPERFLUS if t in types)
            f["peripheriques.passthrough"] = "VirtualPCIPassthrough" in types
        return f

    def _faits_vcenter(self, s: Session, sc: dict) -> dict:
        about = sc["about"]
        f: dict = {}
        for k, nom in (("version", "version"), ("build", "build"), ("fullName", "nom_complet")):
            if isinstance(about.get(k), str):
                f[nom] = about[k][:200]
        reglages = sc.get("setting")
        if isinstance(reglages, str) and _MOREF.match(reglages):
            try:
                res = self._proprietes(s, sc, "OptionManager", ("setting",), objets=[reglages], maxi=1)
            except ErreurConnecteur as e:
                if e.cle.endswith(".auth_refusee"):
                    raise
                res = []
            for _ref, p in res:
                for o in liste(p.get("setting")):
                    if isinstance(o, dict) and o.get("key") in AVANCES_VC and "value" in o:
                        f[f"avance.{o['key']}"] = _scalaire_fait(o["value"])
        f.update(self._faits_appliance(s))
        return f

    # --- vSphere Automation REST (appliance vCenter) -----------------------------------------------------------
    def _rest_ouvrir(self, s: Session) -> str | None:
        u, p = self.secret.get("utilisateur"), self.secret.get("mot_de_passe")
        r = s.requete("POST", "/api/session", auth=(u, p))
        if r.code in (401, 403):
            return None
        if r.code not in (200, 201):
            return None
        try:
            jeton = r.json("ouverture de session REST")
        except ErreurConnecteur:
            return None
        if not isinstance(jeton, str) or not jeton or len(jeton) > 512 or not jeton.isprintable():
            return None
        s.secrets = (*s.secrets, jeton)
        return jeton

    def _rest_fermer(self, s: Session, jeton: str) -> None:
        try:
            s.requete("DELETE", "/api/session", entetes={"vmware-api-session-id": jeton})
        except ErreurConnecteur:
            pass

    @staticmethod
    def _rest_get(s: Session, jeton: str, chemin: str):
        r = s.requete("GET", chemin, entetes={"vmware-api-session-id": jeton})
        if r.code != 200:
            return None
        try:
            return r.json(chemin)
        except ErreurConnecteur:
            return None

    def _faits_appliance(self, s: Session) -> dict:
        f: dict = {}
        jeton = self._rest_ouvrir(s)
        if jeton is None:
            return f
        try:
            for a in ("ssh", "dcui"):
                v = self._rest_get(s, jeton, f"/api/appliance/access/{a}")
                if isinstance(v, bool):
                    f[f"acces.{a}"] = v
            v = self._rest_get(s, jeton, "/api/appliance/access/shell")
            if isinstance(v, dict) and isinstance(v.get("enabled"), bool):
                f["acces.shell"] = v["enabled"]
                if isinstance(v.get("timeout"), int) and not isinstance(v["timeout"], bool):
                    f["acces.shell.delai"] = v["timeout"]
            v = self._rest_get(s, jeton, "/api/appliance/timesync")
            if isinstance(v, str) and len(v) <= 20:
                f["temps.mode"] = v
            v = self._rest_get(s, jeton, "/api/appliance/ntp")
            if isinstance(v, list):
                serveurs = [nettoyer(x)[:255] for x in v[:100] if isinstance(x, str) and x]
                f["temps.ntp"] = serveurs
                f["temps.ntp.nombre"] = len(serveurs)
            v = self._rest_get(s, jeton, "/api/appliance/local-accounts/global-policy")
            if isinstance(v, dict):
                for k, nom in (("max_days", "comptes_locaux.max_jours"), ("min_days", "comptes_locaux.min_jours"),
                               ("warn_days", "comptes_locaux.avertissement_jours")):
                    if isinstance(v.get(k), int) and not isinstance(v[k], bool):
                        f[nom] = v[k]
            v = self._rest_get(s, jeton, "/api/appliance/logging/forwarding")
            if isinstance(v, list):
                cibles = [x for x in v[:100] if isinstance(x, dict)]
                f["journal.transfert.nombre"] = len(cibles)
                f["journal.transfert.protocoles"] = sorted({nettoyer(x.get("protocol"))[:20] for x in cibles
                                                            if isinstance(x.get("protocol"), str)})
        finally:
            self._rest_fermer(s, jeton)
        return f

    # --- actions ---------------------------------------------------------------------------------------------
    @staticmethod
    def _ref(objet_ref) -> str:
        if not isinstance(objet_ref, str) or not _MOREF.match(objet_ref):
            raise erreur(T, "parametre_invalide", "référence d'objet invalide")
        return objet_ref

    @staticmethod
    def _option(parametres: dict, avec_valeur: bool = True):
        if not isinstance(parametres, dict):
            raise erreur(T, "parametre_invalide", "paramètres : objet attendu")
        cle = parametres.get("cle")
        if not isinstance(cle, str) or cle not in OPTIONS_MODIFIABLES:
            raise erreur(T, "action_refusee",
                         f"option « {nettoyer(cle)} » hors de la liste des options que konfora sait modifier")
        if not avec_valeur:
            return cle, None
        spec, v = OPTIONS_MODIFIABLES[cle], parametres.get("valeur")
        if spec[0] == "entier":
            if isinstance(v, bool) or not isinstance(v, int) or not spec[1] <= v <= spec[2]:
                raise erreur(T, "parametre_invalide", f"{cle} : entier de {spec[1]} à {spec[2]} attendu")
        elif spec[0] == "booleen":
            if not isinstance(v, bool) or v is not spec[1]:
                raise erreur(T, "parametre_invalide", f"{cle} : seule la valeur {str(spec[1]).lower()} est admise")
        elif not isinstance(v, str) or not spec[1].match(v):
            raise erreur(T, "parametre_invalide", f"{cle} : valeur refusée")
        return cle, v

    @staticmethod
    def _service(parametres: dict) -> str:
        sv = parametres.get("service") if isinstance(parametres, dict) else None
        if not isinstance(sv, str) or sv not in SERVICES_ARRETABLES:
            raise erreur(T, "action_refusee",
                         f"service « {nettoyer(sv)} » hors de la liste des services que konfora sait arrêter")
        return sv

    @staticmethod
    def _acces(parametres: dict) -> str:
        a = parametres.get("acces") if isinstance(parametres, dict) else None
        if not isinstance(a, str) or a not in ACCES_VC:
            raise erreur(T, "action_refusee", f"accès « {nettoyer(a)} » inconnu (ssh, shell ou dcui)")
        return a

    def _gestionnaires(self, s, sc, ref: str) -> dict:
        res = self._proprietes(s, sc, "HostSystem", ("configManager.advancedOption", "configManager.serviceSystem",
                                                     "config.service"), objets=[ref], maxi=1)
        if not res:
            raise erreur(T, "objet_absent", "hôte ESXi introuvable sur la cible")
        return res[0][1]

    def _lire_option(self, s, sc, om: str, cle: str):
        el = self._soap(s, '<QueryOptions xmlns="urn:vim25">' + _mo("_this", "OptionManager", om)
                        + f"<name>{_x(cle)}</name></QueryOptions>", f"lecture de {cle}")
        for rv in el.findall("{urn:vim25}returnval"):
            k = rv.find("{urn:vim25}key")
            v = rv.find("{urn:vim25}value")
            if k is not None and k.text == cle and v is not None:
                return valeur(v), _type_xsi(v)
        raise erreur(T, "objet_absent", f"option {cle} absente de l'hôte")

    @staticmethod
    def _etat_service(props: dict, sv: str) -> dict:
        svc = props.get("config.service")
        for x in liste(svc.get("service") if isinstance(svc, dict) else None):
            if isinstance(x, dict) and x.get("key") == sv:
                return {"en_marche": booleen(x.get("running")), "politique": x.get("policy")}
        raise erreur(T, "objet_absent", f"service {sv} absent de l'hôte")

    def lire(self, objet_ref: str, action: str, parametres: dict):
        if action == "vcenter.acces":
            return self._lire_acces(objet_ref, parametres)
        if action not in ("esxi.option", "esxi.service"):
            return super().lire(objet_ref, action, parametres)
        ref = self._ref(objet_ref)
        cle = self._option(parametres, avec_valeur=False)[0] if action == "esxi.option" else None
        sv = self._service(parametres) if action == "esxi.service" else None
        s, sc = self._ouvrir()
        try:
            g = self._gestionnaires(s, sc, ref)
            if action == "esxi.option":
                om = _moref(g.get("configManager.advancedOption"), "gestionnaire d'options")
                return self._lire_option(s, sc, om, cle)[0]
            return self._etat_service(g, sv)
        finally:
            self._fermer(s, sc)

    def appliquer(self, objet_ref: str, action: str, parametres: dict) -> dict:
        if action == "vcenter.acces":
            return self._appliquer_acces(objet_ref, parametres)
        if action not in ("esxi.option", "esxi.service"):
            return super().appliquer(objet_ref, action, parametres)
        ref = self._ref(objet_ref)
        if action == "esxi.option":
            cle, v = self._option(parametres)
        else:
            sv = self._service(parametres)
        s, sc = self._ouvrir()
        try:
            g = self._gestionnaires(s, sc, ref)
            if action == "esxi.option":
                om = _moref(g.get("configManager.advancedOption"), "gestionnaire d'options")
                _actuelle, t = self._lire_option(s, sc, om, cle)
                if t not in _TYPES_XSD.get(OPTIONS_MODIFIABLES[cle][0], ()):
                    raise erreur(T, "action_refusee", f"{cle} : type inattendu sur l'hôte ({nettoyer(t)}), rien modifié")
                texte = ("true" if v else "false") if t == "boolean" else str(v)
                self._soap(s, '<UpdateOptions xmlns="urn:vim25">' + _mo("_this", "OptionManager", om)
                           + f'<changedValue><key>{_x(cle)}</key><value xsi:type="xsd:{t}">{_x(texte)}</value>'
                           "</changedValue></UpdateOptions>", f"modification de {cle}")
                relue = self._lire_option(s, sc, om, cle)[0]
                if relue != v and str(relue) != str(v):
                    raise erreur(T, "verification_echouee", f"{cle} : valeur relue différente après modification")
                return retour(f"{cle} = {v} appliqué sur l'hôte", f"{cle} = {v} applied on the host")
            ss = _moref(g.get("configManager.serviceSystem"), "gestionnaire de services")
            etat = self._etat_service(g, sv)
            if etat["politique"] != "off":
                self._soap(s, '<UpdateServicePolicy xmlns="urn:vim25">' + _mo("_this", "HostServiceSystem", ss)
                           + f"<id>{_x(sv)}</id><policy>off</policy></UpdateServicePolicy>",
                           f"démarrage du service {sv}")
            if etat["en_marche"]:
                self._soap(s, '<StopService xmlns="urn:vim25">' + _mo("_this", "HostServiceSystem", ss)
                           + f"<id>{_x(sv)}</id></StopService>", f"arrêt du service {sv}")
            fin = self._etat_service(self._gestionnaires(s, sc, ref), sv)
            if fin["en_marche"] or fin["politique"] != "off":
                raise erreur(T, "verification_echouee", f"service {sv} : état relu inattendu après l'arrêt")
            return retour(f"service {sv} arrêté, démarrage manuel", f"service {sv} stopped, manual start")
        finally:
            self._fermer(s, sc)

    # --- vcenter.acces (REST) --------------------------------------------------------------------------------
    def _session_rest(self) -> tuple[Session, str]:
        u, p = self.secret.get("utilisateur"), self.secret.get("mot_de_passe")
        if not u or not p:
            raise erreur(T, "auth_refusee", "identifiants vSphere manquants (utilisateur et mot de passe)")
        s = Session(self, secrets=(u, p))
        try:
            jeton = self._rest_ouvrir(s)
            if jeton is None:
                raise erreur(T, "auth_refusee", "vCenter a refusé l'ouverture de session REST (/api/session)")
        except Exception:
            s.fermer()
            raise
        return s, jeton

    def _verifier_acces(self, objet_ref, parametres) -> str:
        if objet_ref != "vcenter":
            raise erreur(T, "parametre_invalide", "vcenter.acces s'applique à l'objet vcenter")
        return self._acces(parametres)

    def _lire_acces(self, objet_ref, parametres):
        a = self._verifier_acces(objet_ref, parametres)
        s, jeton = self._session_rest()
        try:
            r = s.requete("GET", f"/api/appliance/access/{a}", entetes={"vmware-api-session-id": jeton})
            if r.code in (401, 403):
                raise erreur(T, "droits_insuffisants", f"lecture de l'accès {a} refusée (code {r.code})")
            if r.code != 200:
                raise erreur(T, "reponse_invalide", f"lecture de l'accès {a} : code HTTP {r.code}")
            v = r.json(f"accès {a}")
            v = v.get("enabled") if a == "shell" and isinstance(v, dict) else v
            if not isinstance(v, bool):
                raise erreur(T, "reponse_invalide", f"accès {a} : booléen attendu")
            return v
        finally:
            self._rest_fermer(s, jeton)
            s.fermer()

    def _appliquer_acces(self, objet_ref, parametres) -> dict:
        a = self._verifier_acces(objet_ref, parametres)
        if parametres.get("actif") is not False:
            raise erreur(T, "action_refusee", "konfora ferme un accès de l'appliance, il ne l'ouvre jamais")
        s, jeton = self._session_rest()
        try:
            corps = {"enabled": False, "timeout": 0} if a == "shell" else {"enabled": False}
            r = s.requete("PUT", f"/api/appliance/access/{a}", json=corps, entetes={"vmware-api-session-id": jeton})
            if r.code in (401, 403):
                raise erreur(T, "droits_insuffisants", f"fermeture de l'accès {a} refusée (code {r.code})")
            if r.code not in (200, 204):
                raise erreur(T, "action_refusee", f"fermeture de l'accès {a} : code HTTP {r.code}")
            return retour(f"accès {a} de l'appliance vCenter fermé", f"vCenter appliance {a} access closed")
        finally:
            self._rest_fermer(s, jeton)
            s.fermer()
