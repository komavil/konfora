# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur vSphere contre un faux serveur SOAP (/sdk) + REST (/api) local (127.0.0.1, données synthétiques) :
collecte vCenter et ESXi seul, pagination du PropertyCollector, refus (identifiants, empreinte, XML dangereux),
actions en liste blanche et leur relecture."""
import base64
import copy
import json
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

import pytest
from app.connecteurs import ErreurConnecteur, vsphere
from outils import ServeurTLS, feuille
from outils_connecteurs import cible, cible_autre_empreinte, toutes_les_entetes

SOAP = "http://schemas.xmlsoap.org/soap/envelope/"
XSI = "http://www.w3.org/2001/XMLSchema-instance"
VIM = "{urn:vim25}"
UTILISATEUR, MDP = "audit@vsphere.local", "Mdp-tres-secret-42"
COOKIE = "52a1b2c3-0000-4bad-cafe-000000000001"
JETON_REST = "jeton-rest-0123456789"
VUE = "session[52a1b2c3]52f0-vue"

HOTE_DURCI = {
    "name": "esx01.example.org", "etat": "connected", "version": "8.0.3", "build": "24280767",
    "lockdown": "lockdownNormal", "ntp": ["ntp1.example.org", "ntp2.example.org"],
    "options": {
        "UserVars.ESXiShellTimeOut": ("long", 600), "UserVars.ESXiShellInteractiveTimeOut": ("long", 900),
        "UserVars.DcuiTimeOut": ("long", 600), "UserVars.HostClientSessionTimeout": ("long", 900),
        "Config.HostAgent.plugins.solo.enableMob": ("boolean", False),
        "Syslog.global.logHost": ("string", "tls://syslog.example.org:6514"),
        "Security.AccountLockFailures": ("long", 5), "Security.AccountUnlockTime": ("long", 900),
        "Net.DVFilterBindIpAddress": ("string", ""), "VMkernel.Boot.execInstalledOnly": ("boolean", True),
        "Mem.ShareForceSalting": ("long", 2), "Option.NonSurveillee": ("long", 1),
    },
    "services": {"TSM": (False, "off"), "TSM-SSH": (False, "off"), "slpd": (False, "off"), "ntpd": (True, "on")},
    "fw_entrant_bloque": True, "rulesets": [("sshServer", True, False), ("ntpClient", True, False)],
    "secureboot": True, "acceptance": "partner",
}
HOTE_DEFAUT = {
    "name": "esx02.example.org", "etat": "connected", "version": "8.0.2", "build": "22380479",
    "lockdown": "lockdownDisabled", "ntp": [],
    "options": {"UserVars.ESXiShellTimeOut": ("long", 0), "Config.HostAgent.plugins.solo.enableMob": ("boolean", True),
                "Syslog.global.logHost": ("string", ""), "Net.DVFilterBindIpAddress": ("string", "192.0.2.9")},
    "services": {"TSM": (True, "on"), "TSM-SSH": (True, "on"), "slpd": (True, "automatic"), "ntpd": (False, "off")},
    "fw_entrant_bloque": True, "rulesets": [("sshServer", True, True), ("cimSLP", False, True)],
    "secureboot": False, "acceptance": "community",
}
VM_DURCIE = {"name": "web01", "version": "vmx-21", "template": False, "firmware": "efi", "secure": True,
             "vmotion": "required", "ft": "ftEncryptionRequired", "managedBy": None,
             "extra": {"RemoteDisplay.maxConnections": "1", "tools.guest.desktop.autolock": "TRUE"},
             "devices": ["VirtualDisk", "VirtualVmxnet3"]}
VM_DEFAUT = {"name": "vieille01", "version": "vmx-13", "template": False, "firmware": "bios", "secure": False,
             "vmotion": "opportunistic", "ft": "ftEncryptionOpportunistic", "managedBy": None,
             "extra": {"isolation.tools.copy.disable": "FALSE", "ethernet0.filter0.name": "dvfilter-x"},
             "devices": ["VirtualDisk", "VirtualFloppy", "VirtualCdrom", "VirtualPCIPassthrough"]}
VM_VCLS = {"name": "vCLS-0001", "version": "vmx-19", "template": False, "firmware": "efi", "secure": False,
           "vmotion": "opportunistic", "ft": "ftEncryptionOpportunistic", "managedBy": "com.vmware.vim.eam",
           "extra": {}, "devices": []}


def _env(corps: str) -> bytes:
    return (f'<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="{SOAP}" '
            f'xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="{XSI}"><soapenv:Body>{corps}'
            "</soapenv:Body></soapenv:Envelope>").encode()


def _faute(nom: str, msg: str = "faute") -> tuple:
    return 500, _env(f"<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>{escape(msg)}</faultstring>"
                     f'<detail><{nom}Fault xmlns="urn:vim25" xsi:type="{nom}"/></detail></soapenv:Fault>')


def _rep(op: str, interieur: str = "") -> tuple:
    return 200, _env(f'<{op}Response xmlns="urn:vim25">{interieur}</{op}Response>')


def _b(v: bool) -> str:
    return "true" if v else "false"


class FauxVSphere:
    """État synthétique d'un vCenter (ou d'un ESXi seul) et routes SOAP / REST du faux serveur."""

    def __init__(self, vcenter: bool = True, lot: int = 2, doctype: bool = False):
        self.vcenter, self.lot, self.doctype = vcenter, lot, doctype
        if vcenter:
            self.hotes = {"host-10": copy.deepcopy(HOTE_DURCI), "host-11": copy.deepcopy(HOTE_DEFAUT)}
            self.vms = {"vm-20": copy.deepcopy(VM_DURCIE), "vm-21": copy.deepcopy(VM_DEFAUT),
                        "vm-22": copy.deepcopy(VM_VCLS)}
        else:
            self.hotes = {"ha-host": copy.deepcopy(HOTE_DURCI)}
            self.vms = {"2": copy.deepcopy(VM_DURCIE)}
        self.jetons: dict = {}
        self.ops: list[str] = []
        self.acces = {"ssh": True, "shell": {"enabled": True, "timeout": 3600}, "dcui": False}
        self.mises_a_jour: list[str] = []

    # --- routes -------------------------------------------------------------------------------------------------
    def routes(self) -> dict:
        r = {("GET", "/sdk/vimServiceVersions.xml"): self.versions, ("POST", "/sdk"): self.sdk,
             ("POST", "/api/session"): self.rest_session, ("DELETE", "/api/session"): lambda q: (204, b"")}
        for chemin, f in (("/api/appliance/access/ssh", lambda: self.acces["ssh"]),
                          ("/api/appliance/access/dcui", lambda: self.acces["dcui"]),
                          ("/api/appliance/access/shell", lambda: self.acces["shell"]),
                          ("/api/appliance/timesync", lambda: "NTP"),
                          ("/api/appliance/ntp", lambda: ["ntp1.example.org"]),
                          ("/api/appliance/local-accounts/global-policy",
                           lambda: {"max_days": 90, "min_days": 0, "warn_days": 7}),
                          ("/api/appliance/logging/forwarding",
                           lambda: [{"hostname": "syslog.example.org", "port": 6514, "protocol": "TLS"}])):
            r[("GET", chemin)] = self._rest(f)
        for a in ("ssh", "shell", "dcui"):
            r[("PUT", f"/api/appliance/access/{a}")] = self._rest_put(a)
        return r

    def versions(self, q):
        return 200, (b'<?xml version="1.0" encoding="UTF-8" ?><namespaces version="1.0"><namespace>'
                     b"<name>urn:vim25</name><version>8.0.3.0</version><priorVersions><version>8.0.2.0</version>"
                     b"</priorVersions></namespace></namespaces>")

    def _rest(self, f):
        def g(q):
            if q["entetes"].get("vmware-api-session-id") != JETON_REST:
                return 401, {"error_type": "UNAUTHENTICATED"}
            return 200, f()
        return g

    def _rest_put(self, a):
        def g(q):
            if q["entetes"].get("vmware-api-session-id") != JETON_REST:
                return 401, {"error_type": "UNAUTHENTICATED"}
            corps = json.loads(q["corps"])
            self.acces[a] = corps if a == "shell" else corps["enabled"]
            return 204, b""
        return g

    def rest_session(self, q):
        attendu = "Basic " + base64.b64encode(f"{UTILISATEUR}:{MDP}".encode()).decode()
        if not self.vcenter or q["entetes"].get("Authorization") != attendu:
            return 401, {"error_type": "UNAUTHENTICATED"}
        return 201, JETON_REST

    def sdk(self, q):
        corps = ET.fromstring(q["corps"]).find(f"{{{SOAP}}}Body")[0]
        op = corps.tag.split("}")[1]
        self.ops.append(op)
        if op == "RetrieveServiceContent":
            return self.contenu()
        if op == "Login":
            if corps.findtext(f"{VIM}userName") != UTILISATEUR or corps.findtext(f"{VIM}password") != MDP:
                return _faute("InvalidLogin", "Cannot complete login due to an incorrect user name or password.")
            return (*_rep("Login", "<returnval><key>s1</key><userName>audit</userName></returnval>"),
                    {"Set-Cookie": f'vmware_soap_session="{COOKIE}"; Path=/; HttpOnly; Secure;'})
        if f'vmware_soap_session="{COOKIE}"' not in q["entetes"].get("Cookie", ""):
            return _faute("NotAuthenticated", "session non authentifiée")
        return getattr(self, "op_" + op)(corps)

    def contenu(self):
        about = (f"<about><name>VMware</name><fullName>VMware {'vCenter Server' if self.vcenter else 'ESXi'} 8.0.3"
                 f"</fullName><version>8.0.3</version><build>24322831</build>"
                 f"<apiType>{'VirtualCenter' if self.vcenter else 'HostAgent'}</apiType>"
                 f"<instanceUuid>0f0e0d0c-0000-4000-8000-000000000001</instanceUuid></about>")
        reglage = '<setting type="OptionManager">VpxSettings</setting>' if self.vcenter else ""
        x = ('<returnval><rootFolder type="Folder">group-d1</rootFolder>'
             '<propertyCollector type="PropertyCollector">propertyCollector</propertyCollector>'
             '<viewManager type="ViewManager">ViewManager</viewManager>' + about + reglage
             + '<sessionManager type="SessionManager">SessionManager</sessionManager></returnval>')
        code, corps = _rep("RetrieveServiceContent", x)
        if self.doctype:
            corps = corps.replace(b"?>", b'?><!DOCTYPE b [<!ENTITY a "aaaa">]>', 1)
        return code, corps

    def op_Logout(self, c):
        return _rep("Logout")

    def op_CreateContainerView(self, c):
        self.type_vue = c.findtext(f"{VIM}type")
        return _rep("CreateContainerView", f'<returnval type="ContainerView">{VUE}</returnval>')

    def op_DestroyView(self, c):
        return _rep("DestroyView")

    def op_CancelRetrievePropertiesEx(self, c):
        self.jetons.pop(c.findtext(f"{VIM}token"), None)
        return _rep("CancelRetrievePropertiesEx")

    def op_RetrievePropertiesEx(self, c):
        spec = c.find(f"{VIM}specSet")
        ps = spec.find(f"{VIM}propSet")
        type_, chemins = ps.findtext(f"{VIM}type"), [p.text for p in ps.findall(f"{VIM}pathSet")]
        objs = [o.find(f"{VIM}obj") for o in spec.findall(f"{VIM}objectSet")]
        if objs[0].get("type") == "ContainerView":
            refs = list(self.hotes if type_ == "HostSystem" else self.vms)
        else:
            refs = [o.text for o in objs]
        maxi = int(c.findtext(f"{VIM}options/{VIM}maxObjects") or 100)
        rendus = [self._objet(type_, r, chemins) for r in refs]
        return self._lot("RetrievePropertiesEx", rendus, min(maxi, self.lot))

    def op_ContinueRetrievePropertiesEx(self, c):
        rendus, n = self.jetons.pop(c.findtext(f"{VIM}token"))
        return self._lot("ContinueRetrievePropertiesEx", rendus, n)

    def _lot(self, op, rendus, n):
        tete, reste = rendus[:n], rendus[n:]
        jeton = ""
        if reste:
            j = f"jeton-{len(self.jetons) + len(self.ops)}"
            self.jetons[j] = (reste, n)
            jeton = f"<token>{j}</token>"
        return _rep(op, f"<returnval>{jeton}{''.join(tete)}</returnval>" if tete else "")

    def _objet(self, type_, ref, chemins):
        if type_ == "OptionManager":
            vals = [("setting", ('<val xsi:type="ArrayOfOptionValue">'
                     '<OptionValue><key>VirtualCenter.VimPasswordExpirationInDays</key>'
                     '<value xsi:type="xsd:int">30</value></OptionValue>'
                     '<OptionValue><key>config.log.level</key><value xsi:type="xsd:string">info</value></OptionValue>'
                     '</val>'))]
        elif type_ == "HostSystem":
            vals = [(p, self._prop_hote(ref, p)) for p in chemins]
        else:
            vals = [(p, self._prop_vm(ref, p)) for p in chemins]
        props = "".join(f"<propSet><name>{p}</name>{v}</propSet>" for p, v in vals if v is not None)
        return f'<objects><obj type="{type_}">{ref}</obj>{props}</objects>'

    def _prop_hote(self, ref, p):
        h = self.hotes[ref]
        if p == "name":
            return f'<val xsi:type="xsd:string">{h["name"]}</val>'
        if p == "runtime.connectionState":
            return f'<val xsi:type="HostSystemConnectionState">{h["etat"]}</val>'
        if p == "config.product":
            return (f'<val xsi:type="AboutInfo"><name>VMware ESXi</name><fullName>VMware ESXi {h["version"]}</fullName>'
                    f'<version>{h["version"]}</version><build>{h["build"]}</build><apiType>HostAgent</apiType></val>')
        if p == "config.lockdownMode":
            return f'<val xsi:type="HostLockdownMode">{h["lockdown"]}</val>'
        if p == "config.dateTimeInfo":
            srv = "".join(f"<server>{s}</server>" for s in h["ntp"])
            return f'<val xsi:type="HostDateTimeInfo"><timeZone><key>UTC</key></timeZone><ntpConfig>{srv}</ntpConfig></val>'
        if p == "config.firewall":
            rs = "".join(f"<ruleset><key>{k}</key><label>{k}</label><required>false</required>"
                         f"<enabled>{_b(e)}</enabled><allowedHosts><allIp>{_b(a)}</allIp></allowedHosts></ruleset>"
                         for k, e, a in h["rulesets"])
            return (f'<val xsi:type="HostFirewallInfo"><defaultPolicy><incomingBlocked>{_b(h["fw_entrant_bloque"])}'
                    f'</incomingBlocked><outgoingBlocked>true</outgoingBlocked></defaultPolicy>{rs}</val>')
        if p == "config.option":
            o = "".join(f'<OptionValue><key>{k}</key><value xsi:type="xsd:{t}">'
                        f'{_b(v) if t == "boolean" else escape(str(v))}</value></OptionValue>'
                        for k, (t, v) in h["options"].items())
            return f'<val xsi:type="ArrayOfOptionValue">{o}</val>'
        if p == "config.service":
            s = "".join(f"<service><key>{k}</key><label>{k}</label><required>false</required>"
                        f"<uninstallable>false</uninstallable><running>{_b(r)}</running><policy>{pol}</policy></service>"
                        for k, (r, pol) in h["services"].items())
            return f'<val xsi:type="HostServiceInfo">{s}</val>'
        if p == "capability.uefiSecureBoot":
            return f'<val xsi:type="xsd:boolean">{_b(h["secureboot"])}</val>'
        if p == "configManager.imageConfigManager":
            return f'<val xsi:type="ManagedObjectReference" type="HostImageConfigManager">imageConfigManager-{ref}</val>'
        if p == "configManager.advancedOption":
            return f'<val xsi:type="ManagedObjectReference" type="OptionManager">EsxHostAdvSettings-{ref}</val>'
        if p == "configManager.serviceSystem":
            return f'<val xsi:type="ManagedObjectReference" type="HostServiceSystem">serviceSystem-{ref}</val>'
        raise AssertionError(p)

    def _prop_vm(self, ref, p):
        v = self.vms[ref]
        simples = {"name": ("xsd:string", v["name"]), "config.version": ("xsd:string", v["version"]),
                   "config.template": ("xsd:boolean", _b(v["template"])), "config.firmware": ("xsd:string", v["firmware"]),
                   "config.migrateEncryption": ("xsd:string", v["vmotion"]),
                   "config.ftEncryptionMode": ("xsd:string", v["ft"])}
        if p in simples:
            t, x = simples[p]
            return f'<val xsi:type="{t}">{x}</val>'
        if p == "config.bootOptions":
            return (f'<val xsi:type="VirtualMachineBootOptions"><enterBIOSSetup>false</enterBIOSSetup>'
                    f'<efiSecureBootEnabled>{_b(v["secure"])}</efiSecureBootEnabled></val>')
        if p == "config.managedBy":
            if not v["managedBy"]:
                return None
            return f'<val xsi:type="ManagedByInfo"><extensionKey>{v["managedBy"]}</extensionKey><type>x</type></val>'
        if p == "config.extraConfig":
            if not v["extra"]:
                return None
            o = "".join(f'<OptionValue><key>{k}</key><value xsi:type="xsd:string">{x}</value></OptionValue>'
                        for k, x in v["extra"].items())
            return f'<val xsi:type="ArrayOfOptionValue">{o}</val>'
        if p == "config.hardware.device":
            d = "".join(f'<VirtualDevice xsi:type="{t}"><key>{i}</key></VirtualDevice>'
                        for i, t in enumerate(v["devices"]))
            return f'<val xsi:type="ArrayOfVirtualDevice">{d}</val>'
        raise AssertionError(p)

    def op_HostImageConfigGetAcceptance(self, c):
        ref = c.findtext(f"{VIM}_this").removeprefix("imageConfigManager-")
        return _rep("HostImageConfigGetAcceptance", f"<returnval>{self.hotes[ref]['acceptance']}</returnval>")

    def _hote_om(self, c, prefixe):
        return self.hotes[c.findtext(f"{VIM}_this").removeprefix(prefixe)]

    def op_QueryOptions(self, c):
        h, cle = self._hote_om(c, "EsxHostAdvSettings-"), c.findtext(f"{VIM}name")
        if cle not in h["options"]:
            return _faute("InvalidName", "option inconnue")
        t, v = h["options"][cle]
        x = _b(v) if t == "boolean" else escape(str(v))
        return _rep("QueryOptions", f'<returnval><key>{cle}</key><value xsi:type="xsd:{t}">{x}</value></returnval>')

    def op_UpdateOptions(self, c):
        h = self._hote_om(c, "EsxHostAdvSettings-")
        cv = c.find(f"{VIM}changedValue")
        cle, val = cv.findtext(f"{VIM}key"), cv.find(f"{VIM}value")
        t = val.get(f"{{{XSI}}}type").split(":")[1]
        texte = val.text or ""
        self.mises_a_jour.append(f"{cle}={t}:{texte}")
        h["options"][cle] = (t, texte == "true" if t == "boolean" else int(texte) if t == "long" else texte)
        return _rep("UpdateOptions")

    def op_UpdateServicePolicy(self, c):
        h, sv = self._hote_om(c, "serviceSystem-"), c.findtext(f"{VIM}id")
        h["services"][sv] = (h["services"][sv][0], c.findtext(f"{VIM}policy"))
        return _rep("UpdateServicePolicy")

    def op_StopService(self, c):
        h, sv = self._hote_om(c, "serviceSystem-"), c.findtext(f"{VIM}id")
        h["services"][sv] = (False, h["services"][sv][1])
        return _rep("StopService")


@pytest.fixture
def cert():
    return feuille("vc01.example.org", ("localhost", "127.0.0.1"))


def _serveur(cert, faux):
    c, k = cert
    return ServeurTLS([c], k, faux.routes())


def _connecteur(srv, c, **options):
    return vsphere.VSphere(cible(srv, c, **options), {"utilisateur": UTILISATEUR, "mot_de_passe": MDP})


def _par_ref(objets):
    return {o.ref: o for o in objets}


def test_collecte_vcenter(cert):
    faux = FauxVSphere(vcenter=True)
    with _serveur(cert, faux) as srv:
        objets = _par_ref(_connecteur(srv, cert[0]).collecter())
    assert {o.type for o in objets.values()} == {"esxi_hote", "vm_vsphere", "vcenter"}
    h = objets["host-10"].faits
    assert objets["host-10"].nom == "esx01.example.org"
    assert h["version"] == "8.0.3" and h["build"] == "24280767" and h["etat_connexion"] == "connected"
    assert h["avance.UserVars.ESXiShellTimeOut"] == 600
    assert h["avance.Config.HostAgent.plugins.solo.enableMob"] is False
    assert h["avance.Syslog.global.logHost"] == "tls://syslog.example.org:6514"
    assert "avance.Option.NonSurveillee" not in h                     # seules les options suivies sont relevées
    assert h["service.TSM-SSH.desactive"] is True and h["service.ntpd.en_marche"] is True
    assert h["service.ntpd.politique"] == "on"
    assert h["verrouillage.mode"] == "lockdownNormal" and h["ntp.nombre"] == 2
    assert h["pare_feu.entrant_bloque"] is True and h["pare_feu.regles_ouvertes_a_tous"] == []
    assert h["pare_feu.regles_actives"] == ["ntpClient", "sshServer"]
    assert h["demarrage_securise.actif"] is True and h["logiciel.niveau_acceptation"] == "partner"
    d = objets["host-11"].faits
    assert d["service.TSM-SSH.desactive"] is False and d["service.slpd.politique"] == "automatic"
    assert d["pare_feu.regles_ouvertes_a_tous"] == ["sshServer"] and d["ntp.nombre"] == 0
    assert "avance.Security.AccountLockFailures" not in d             # absente sur l'hôte : fait inconnu
    v = objets["vm-21"].faits
    assert v["materiel.version_num"] == 13 and v["micrologiciel"] == "bios" and v["vm.geree_par"] is None
    assert v["extra.isolation.tools.copy.disable"] == "FALSE" and v["extra.isolation.tools.paste.disable"] is None
    assert v["extra.filtres_dvfilter"] == ["ethernet0.filter0.name"]
    assert v["peripheriques.superflus"] == ["VirtualCdrom", "VirtualFloppy"]
    assert v["peripheriques.passthrough"] is True and v["chiffrement.vmotion"] == "opportunistic"
    assert objets["vm-22"].faits["vm.geree_par"] == "com.vmware.vim.eam"
    w = objets["vm-20"].faits
    assert w["extra.RemoteDisplay.maxConnections"] == "1" and w["extra.filtres_dvfilter"] == []
    assert w["peripheriques.superflus"] == [] and w["demarrage_securise.actif"] is True
    vc = objets["vcenter"].faits
    assert vc["acces.ssh"] is True and vc["acces.shell"] is True and vc["acces.shell.delai"] == 3600
    assert vc["acces.dcui"] is False and vc["temps.mode"] == "NTP" and vc["temps.ntp.nombre"] == 1
    assert vc["comptes_locaux.max_jours"] == 90 and vc["journal.transfert.nombre"] == 1
    assert vc["journal.transfert.protocoles"] == ["TLS"]
    assert vc["avance.VirtualCenter.VimPasswordExpirationInDays"] == 30 and vc["avance.config.log.level"] == "info"
    # pagination : lots de 2 objets, suite demandée par ContinueRetrievePropertiesEx ; vue détruite, session fermée
    assert "ContinueRetrievePropertiesEx" in faux.ops and faux.ops.count("DestroyView") == 2
    assert faux.ops[-1] == "Logout"
    assert ("DELETE", "/api/session") in {(r["methode"], r["chemin"]) for r in srv.recues}
    texte_faits = json.dumps([o.faits for o in objets.values()])
    assert MDP not in texte_faits and COOKIE not in texte_faits and JETON_REST not in texte_faits


def test_collecte_esxi_seul_et_borne_vm(cert):
    faux = FauxVSphere(vcenter=False)
    with _serveur(cert, faux) as srv:
        objets = _connecteur(srv, cert[0]).collecter()
        assert not any(r["chemin"].startswith("/api/") for r in srv.recues)
    assert {(o.type, o.ref) for o in objets} == {("esxi_hote", "ha-host"), ("vm_vsphere", "2")}

    faux = FauxVSphere(vcenter=True, lot=1)
    with _serveur(cert, faux) as srv:
        objets = _connecteur(srv, cert[0], vm_max=1).collecter()
    assert sum(o.type == "vm_vsphere" for o in objets) == 1
    assert "CancelRetrievePropertiesEx" in faux.ops                    # reste de la lecture abandonné côté serveur

    faux = FauxVSphere(vcenter=True)
    with _serveur(cert, faux) as srv:
        objets = _connecteur(srv, cert[0], vm_max=0).collecter()
    assert not any(o.type == "vm_vsphere" for o in objets)
    with pytest.raises(ErreurConnecteur) as e:
        vsphere.VSphere({"hote": "127.0.0.1", "options": {"vm_max": 99999}}, {}).collecter()
    assert e.value.cle == "connecteur.vsphere.cible_invalide"


def test_identifiants_refuses(cert):
    faux = FauxVSphere()
    with _serveur(cert, faux) as srv:
        c = vsphere.VSphere(cible(srv, cert[0]), {"utilisateur": UTILISATEUR, "mot_de_passe": "mauvais-mdp"})
        with pytest.raises(ErreurConnecteur) as e:
            c.collecter()
    assert e.value.cle == "connecteur.vsphere.auth_refusee" and "mauvais-mdp" not in e.value.detail
    assert "RetrievePropertiesEx" not in faux.ops
    with pytest.raises(ErreurConnecteur) as e:
        vsphere.VSphere({"hote": "127.0.0.1"}, {}).collecter()
    assert e.value.cle == "connecteur.vsphere.auth_refusee"


def test_empreinte_non_approuvee_rien_envoye(cert):
    faux = FauxVSphere()
    with _serveur(cert, faux) as srv:
        c = vsphere.VSphere(cible_autre_empreinte(srv), {"utilisateur": UTILISATEUR, "mot_de_passe": MDP})
        with pytest.raises(ErreurConnecteur) as e:
            c.collecter()
        assert srv.recues == []
    assert e.value.cle == "connecteur.vsphere.empreinte_differente"
    assert MDP not in e.value.detail


def test_xml_dangereux_refuse(cert):
    faux = FauxVSphere(doctype=True)
    with _serveur(cert, faux) as srv:
        with pytest.raises(ErreurConnecteur) as e:
            _connecteur(srv, cert[0]).collecter()
        assert "Login" not in faux.ops                                  # rien d'authentifié n'est parti
        assert MDP not in toutes_les_entetes(srv)
    assert e.value.cle == "connecteur.vsphere.reponse_invalide" and "DOCTYPE" in e.value.detail
    bombe = b'<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;">]><l>&b;</l>'
    with pytest.raises(ErreurConnecteur):
        vsphere.analyser_xml(bombe)
    with pytest.raises(ErreurConnecteur):
        vsphere.analyser_xml(b"<a><b></a>")
    profond = b"<a>" * 100 + b"x" + b"</a>" * 100
    with pytest.raises(ErreurConnecteur):
        vsphere.valeur(vsphere.analyser_xml(profond))


def test_action_option(cert):
    faux = FauxVSphere()
    with _serveur(cert, faux) as srv:
        c = _connecteur(srv, cert[0])
        params = {"cle": "UserVars.ESXiShellTimeOut", "valeur": 600}
        assert c.lire("host-11", "esxi.option", params) == 0
        msg = c.appliquer("host-11", "esxi.option", params)
        assert msg == {"fr": "UserVars.ESXiShellTimeOut = 600 appliqué sur l'hôte",
                       "en": "UserVars.ESXiShellTimeOut = 600 applied on the host"}
        assert c.lire("host-11", "esxi.option", params) == 600
        assert faux.mises_a_jour == ["UserVars.ESXiShellTimeOut=long:600"]
        c.appliquer("host-11", "esxi.option", {"cle": "Config.HostAgent.plugins.solo.enableMob", "valeur": False})
        assert faux.mises_a_jour[-1] == "Config.HostAgent.plugins.solo.enableMob=boolean:false"
        c.appliquer("host-11", "esxi.option", {"cle": "Net.DVFilterBindIpAddress", "valeur": ""})
        assert faux.hotes["host-11"]["options"]["Net.DVFilterBindIpAddress"] == ("string", "")
        avant = len(srv.recues)
        for p, cas in (({"cle": "VMkernel.Boot.execInstalledOnly", "valeur": True}, "action_refusee"),
                       ({"cle": "Syslog.global.logHost", "valeur": "udp://198.51.100.1"}, "action_refusee"),
                       ({"cle": "UserVars.ESXiShellTimeOut", "valeur": 999999}, "parametre_invalide"),
                       ({"cle": "UserVars.ESXiShellTimeOut", "valeur": "600"}, "parametre_invalide"),
                       ({"cle": "Net.DVFilterBindIpAddress", "valeur": "192.0.2.1"}, "parametre_invalide"),
                       ({"cle": "Security.PasswordQualityControl", "valeur": "a<b>"}, "parametre_invalide")):
            with pytest.raises(ErreurConnecteur) as e:
                c.appliquer("host-11", "esxi.option", p)
            assert e.value.cle == f"connecteur.vsphere.{cas}"
        with pytest.raises(ErreurConnecteur) as e:
            c.appliquer("host-11<x>", "esxi.option", params)
        assert e.value.cle == "connecteur.vsphere.parametre_invalide"
        assert len(srv.recues) == avant                                 # refus avant toute connexion


def test_action_option_type_inattendu(cert):
    faux = FauxVSphere()
    faux.hotes["host-11"]["options"]["UserVars.DcuiTimeOut"] = ("string", "600")
    with _serveur(cert, faux) as srv, pytest.raises(ErreurConnecteur) as e:
        _connecteur(srv, cert[0]).appliquer("host-11", "esxi.option", {"cle": "UserVars.DcuiTimeOut", "valeur": 600})
    assert e.value.cle == "connecteur.vsphere.action_refusee" and faux.mises_a_jour == []


def test_action_service(cert):
    faux = FauxVSphere()
    with _serveur(cert, faux) as srv:
        c = _connecteur(srv, cert[0])
        assert c.lire("host-11", "esxi.service", {"service": "TSM-SSH"}) == {"en_marche": True, "politique": "on"}
        m = c.appliquer("host-11", "esxi.service", {"service": "TSM-SSH"})
        assert "arrêté" in m["fr"] and "stopped" in m["en"]
        assert faux.hotes["host-11"]["services"]["TSM-SSH"] == (False, "off")
        assert c.lire("host-11", "esxi.service", {"service": "TSM-SSH"}) == {"en_marche": False, "politique": "off"}
        n = faux.ops.count("StopService")
        c.appliquer("host-10", "esxi.service", {"service": "TSM"})        # déjà arrêté : rien à envoyer
        assert faux.ops.count("StopService") == n
        for sv in ("ntpd", "hostd", "vpxa", "TSM-SSH; rm"):
            with pytest.raises(ErreurConnecteur) as e:
                c.appliquer("host-11", "esxi.service", {"service": sv})
            assert e.value.cle == "connecteur.vsphere.action_refusee"
        with pytest.raises(ErreurConnecteur) as e:
            c.appliquer("host-11", "esxi.autre", {})
        assert e.value.cle == "connecteur.action_absente"


def test_action_vcenter_acces(cert):
    faux = FauxVSphere()
    with _serveur(cert, faux) as srv:
        c = _connecteur(srv, cert[0])
        assert c.lire("vcenter", "vcenter.acces", {"acces": "ssh", "actif": False}) is True
        m = c.appliquer("vcenter", "vcenter.acces", {"acces": "ssh", "actif": False})
        assert "fermé" in m["fr"] and "closed" in m["en"]
        assert faux.acces["ssh"] is False
        c.appliquer("vcenter", "vcenter.acces", {"acces": "shell", "actif": False})
        assert faux.acces["shell"] == {"enabled": False, "timeout": 0}
        assert c.lire("vcenter", "vcenter.acces", {"acces": "shell", "actif": False}) is False
        avant = len(srv.recues)
        for objet, p in (("vcenter", {"acces": "ssh", "actif": True}), ("vcenter", {"acces": "bash", "actif": False}),
                         ("host-10", {"acces": "ssh", "actif": False})):
            with pytest.raises(ErreurConnecteur) as e:
                c.appliquer(objet, "vcenter.acces", p)
            assert e.value.cle in ("connecteur.vsphere.action_refusee", "connecteur.vsphere.parametre_invalide")
        assert len(srv.recues) == avant
    puts = [r for r in srv.recues if r["methode"] == "PUT"]
    assert [json.loads(r["corps"]) for r in puts] == [{"enabled": False}, {"enabled": False, "timeout": 0}]
    assert all(r["entetes"].get("vmware-api-session-id") == JETON_REST for r in puts)


def test_declaration():
    from app import connecteurs
    types = connecteurs.charger()
    assert types["vsphere"] is vsphere.VSphere and vsphere.VSphere.plateformes == ("vmware",)
    assert set(vsphere.VSphere.actions) == {"esxi.option", "esxi.service", "vcenter.acces"}
