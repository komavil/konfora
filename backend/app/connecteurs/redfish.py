# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur Redfish : audit des contrôleurs de gestion (BMC Dell iDRAC 9/10, HPE iLO 5/6/7, Lenovo XCC/XCC2,
tout BMC conforme DMTF), un objet `bmc` par Manager.

Sources consultées le 2026-12-28 :
- schémas DMTF (https://redfish.dmtf.org/schemas/v1/) : ManagerNetworkProtocol.v1_14_0 (IPMI, SSH, Telnet, HTTP,
  HTTPS, SNMP, SSDP, KVMIP, VirtualMedia, RDP, RFB, FTP, SFTP, mDNS, NTP → `ProtocolEnabled`, `Port` ;
  SNMPProtocol : EnableSNMPv1, EnableSNMPv2c, EnableSNMPv3, HideCommunityStrings, CommunityStrings[] {Name,
  CommunityString (null si masquée), AccessMode Full | Limited}, AuthenticationProtocol, EncryptionProtocol ;
  NTPProtocol.NTPServers) ; AccountService.v1_19_0 (MinPasswordLength, MaxPasswordLength,
  AccountLockoutThreshold (0 = jamais verrouillé), AccountLockoutDuration (s, ≥ AccountLockoutCounterResetAfter,
  0 = pas de verrouillage), AccountLockoutCounterResetAfter (s), LocalAccountAuth Enabled | Disabled | Fallback |
  LocalFirst, HTTPBasicAuth Enabled | Unadvertised | Disabled (absent = Enabled), EnforcePasswordHistoryCount,
  PasswordExpirationDays, LDAP / ActiveDirectory / TACACSplus .ServiceEnabled, MultiFactorAuth.*.Enabled) ;
  ManagerAccount.v1_14_2 (UserName, Enabled, Locked, PasswordChangeRequired ; Password toujours null en réponse) ;
  SessionService.v1_2_0 (SessionTimeout 30 à 86400 s, ServiceEnabled) ; Manager.v1_25_0 (FirmwareVersion,
  Manufacturer, Model, NetworkProtocol, HostInterfaces) ; EventDestination.v1_17_1 (Protocol SyslogUDP | SyslogTCP |
  SyslogTLS | SyslogRELP, SubscriptionType Syslog) ;
- DSP0266 (https://www.dmtf.org/dsp/DSP0266) : session = POST /redfish/v1/SessionService/Sessions {UserName,
  Password} → en-têtes X-Auth-Token et Location, supprimée par DELETE en fin d'usage ; § 6.5 ETag / If-Match (412 si
  l'ETag ne correspond plus, 428 possible si If-Match manque) : le texte du DSP0266 n'a pas pu être téléchargé
  (403) ; le § 6.5 est cité d'après bmcweb (OpenBMC) et les rapports d'anomalie Ironic / Foreman ;
- authentification et erreurs reprises du connecteur Redfish de kertivo (même auteur, même licence).

Vérifié : noms et types des propriétés ci-dessus dans les schémas DMTF. NON vérifié sur un vrai BMC : présence
réelle de chaque propriété selon le firmware (une propriété absente donne un fait absent, donc « inconnu ») ;
attributs OEM Dell (non lus en v0.0.1) ; HPE `SecurityService.SecurityState` (lu seulement s'il est exposé, voir
`_oem_hpe`).

Certificat HTTPS : lu sur la poignée de main TLS elle-même (certificat présenté par le BMC), donc sans dépendre de
CertificateService : auto-signé (émetteur = sujet et signature vérifiée par sa propre clé), jours restants,
algorithme de signature, taille de clé.

Droits minimaux : collecte = compte en lecture seule (rôle Redfish « ReadOnly » ; privilège Login, et
ConfigureUsers pour lire le détail des comptes sur certains BMC : sans lui les faits « comptes.* » restent
inconnus). Actions = rôle « Administrator » (privilège ConfigureManager pour ManagerNetworkProtocol et
SessionService, ConfigureUsers pour AccountService).

Actions (liste blanche, valeur relue avant application) :
- `redfish.protocole` {protocole} : PATCH ManagerNetworkProtocol {<protocole>: {ProtocolEnabled: false}} ; seuls
  les protocoles de `DESACTIVABLES` (jamais HTTPS ni SSH : l'accès d'administration resterait coupé) ;
- `redfish.compte_politique` {propriete, valeur} : PATCH AccountService, propriétés et bornes de `POLITIQUE` ;
- `redfish.session_delai` {valeur} : PATCH SessionService {SessionTimeout} (300 à 3600 s).
If-Match est envoyé si la ressource a un ETag (en-tête ETag ou @odata.etag).

Secret : {utilisateur, mot_de_passe}. Option de cible `auth` = "session" (défaut) | "basic"."""
from __future__ import annotations

import base64
import datetime as dt
import re
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa

from . import Action, Connecteur, ErreurConnecteur, Objet, enregistrer, retour
from ._commun import Session, erreur, liste_bornee, nettoyer

T = "redfish"
RACINE = "/redfish/v1"
_CHEMIN = re.compile(r"^/redfish/v1/[A-Za-z0-9._\-~:@!$&'()*+,;=%/]{1,480}$")
MAX_COMPTES = 64
MAX_ABONNEMENTS = 64
MAX_MANAGERS = 16

# Protocoles relevés (nom Redfish → clé du fait)
PROTOCOLES = ("IPMI", "SSH", "Telnet", "HTTP", "HTTPS", "SNMP", "SSDP", "KVMIP", "VirtualMedia", "RDP", "RFB",
              "FTP", "FTPS", "SFTP", "mDNS", "NTP")
DESACTIVABLES = ("IPMI", "Telnet", "HTTP", "SSDP", "SNMP", "RDP", "RFB", "FTP", "mDNS", "KVMIP", "VirtualMedia")
# propriété AccountService → (min, max) acceptés par konfora (en deçà ou au-delà : refusé côté connecteur)
POLITIQUE = {"MinPasswordLength": (8, 127), "AccountLockoutThreshold": (1, 100),
             "AccountLockoutDuration": (60, 86400), "AccountLockoutCounterResetAfter": (30, 86400)}
SESSION_DELAI = (300, 3600)
COMPTES_DEFAUT = ("root", "admin", "ADMIN", "Administrator", "USERID")

ACTIONS = {
    "redfish.protocole": Action("redfish.protocole", {"protocole": {"type": "texte", "requis": True}},
                                "Désactiver un protocole du BMC (ManagerNetworkProtocol)"),
    "redfish.compte_politique": Action("redfish.compte_politique",
                                       {"propriete": {"type": "texte", "requis": True},
                                        "valeur": {"type": "entier", "requis": True}},
                                       "Régler la politique des comptes locaux (AccountService)"),
    "redfish.session_delai": Action("redfish.session_delai", {"valeur": {"type": "entier", "requis": True}},
                                    "Régler le délai d'inactivité des sessions (SessionService)"),
}


def _chemin(v, quoi: str) -> str:
    if not isinstance(v, str) or not _CHEMIN.match(v) or "/../" in v + "/" or "/./" in v + "/":
        raise erreur(T, "reponse_invalide", f"{quoi} : lien Redfish invalide")
    return v.rstrip("/")


def _lien(d: dict, cle: str):
    x = d.get(cle)
    return _chemin(x["@odata.id"], cle) if isinstance(x, dict) and "@odata.id" in x else None


def _message(r, secrets) -> str:
    try:
        j = r.json()
    except ErreurConnecteur:
        return ""
    e = j.get("error") if isinstance(j, dict) else None
    if not isinstance(e, dict):
        return ""
    morceaux = [e["message"]] if isinstance(e.get("message"), str) else []
    infos = e.get("@Message.ExtendedInfo")
    if isinstance(infos, list):
        morceaux += [i["Message"] for i in infos[:5] if isinstance(i, dict) and isinstance(i.get("Message"), str)]
    m = nettoyer(" ; ".join(morceaux), secrets)
    return f" : {m}" if m else ""


def _bool(d: dict, cle: str):
    v = d.get(cle)
    return v if isinstance(v, bool) else None


def _entier(d: dict, cle: str):
    v = d.get(cle)
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _texte(d: dict, cle: str, maxi: int = 200):
    v = d.get(cle)
    return nettoyer(v)[:maxi] if isinstance(v, str) and v else None


def _poser(faits: dict, cle: str, v) -> None:
    if v is not None:
        faits[cle] = v


def _signe_par_soi(c: x509.Certificate) -> bool:
    if c.issuer != c.subject:
        return False
    k = c.public_key()
    try:
        if isinstance(k, rsa.RSAPublicKey):
            k.verify(c.signature, c.tbs_certificate_bytes, padding.PKCS1v15(), c.signature_hash_algorithm)
        elif isinstance(k, ec.EllipticCurvePublicKey):
            k.verify(c.signature, c.tbs_certificate_bytes, ec.ECDSA(c.signature_hash_algorithm))
        elif isinstance(k, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            k.verify(c.signature, c.tbs_certificate_bytes)
        else:
            return False
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def faits_certificat(der: bytes | None, maintenant: dt.datetime | None = None) -> dict:
    """Faits du certificat HTTPS présenté (jamais le certificat lui-même)."""
    if not der:
        return {}
    try:
        c = x509.load_der_x509_certificate(der)
    except ValueError:
        return {}
    maintenant = maintenant or dt.datetime.now(dt.UTC)
    f = {"https.certificat.auto_signe": _signe_par_soi(c),
         "https.certificat.jours_restants": int((c.not_valid_after_utc - maintenant).total_seconds() // 86400)}
    h = c.signature_hash_algorithm
    if h is not None:
        f["https.certificat.hachage"] = h.name
    k = c.public_key()
    if isinstance(k, rsa.RSAPublicKey):
        f["https.certificat.cle_type"], f["https.certificat.cle_bits"] = "rsa", k.key_size
    elif isinstance(k, ec.EllipticCurvePublicKey):
        f["https.certificat.cle_type"], f["https.certificat.cle_bits"] = "ec", k.key_size
    elif isinstance(k, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        f["https.certificat.cle_type"] = "eddsa"
    return f


def faits_protocoles(np_: dict) -> dict:
    """ManagerNetworkProtocol → faits (aucune communauté SNMP gardée : seulement « définie », « publique », accès)."""
    f: dict = {}
    for p in PROTOCOLES:
        d = np_.get(p)
        if not isinstance(d, dict):
            continue
        n = p.lower()
        _poser(f, f"protocole.{n}.actif", _bool(d, "ProtocolEnabled"))
        _poser(f, f"protocole.{n}.port", _entier(d, "Port"))
    snmp = np_.get("SNMP") if isinstance(np_.get("SNMP"), dict) else {}
    for v, cle in (("v1", "EnableSNMPv1"), ("v2c", "EnableSNMPv2c"), ("v3", "EnableSNMPv3")):
        _poser(f, f"snmp.{v}.actif", _bool(snmp, cle))
    _poser(f, "snmp.communautes.masquees", _bool(snmp, "HideCommunityStrings"))
    _poser(f, "snmp.authentification", _texte(snmp, "AuthenticationProtocol", 40))
    _poser(f, "snmp.chiffrement", _texte(snmp, "EncryptionProtocol", 40))
    if isinstance(snmp.get("CommunityStrings"), list):
        coms = [c for c in snmp["CommunityStrings"][:100] if isinstance(c, dict)]
        definies = [c for c in coms if c.get("CommunityString") not in ("",) and
                    (isinstance(c.get("CommunityString"), str) or c.get("Name") or c.get("AccessMode"))]
        f["snmp.communautes.nombre"] = len(definies)
        f["snmp.communautes.definies"] = bool(definies)
        f["snmp.communautes.ecriture"] = any(c.get("AccessMode") == "Full" for c in definies)
        visibles = [c["CommunityString"] for c in definies if isinstance(c.get("CommunityString"), str)]
        if len(visibles) == len(definies):            # toutes lisibles : on sait si « public »/« private » est là
            f["snmp.communaute_connue"] = any(v.strip().lower() in ("public", "private") for v in visibles)
    ntp = np_.get("NTP") if isinstance(np_.get("NTP"), dict) else {}
    if isinstance(ntp.get("NTPServers"), list):
        f["ntp.serveurs.nombre"] = sum(1 for x in ntp["NTPServers"][:20] if isinstance(x, str) and x.strip())
    return f


def faits_comptes_service(a: dict) -> dict:
    f: dict = {}
    for cle, fait in (("MinPasswordLength", "comptes.mdp.longueur_min"),
                      ("MaxPasswordLength", "comptes.mdp.longueur_max"),
                      ("AccountLockoutThreshold", "comptes.verrouillage.seuil"),
                      ("AccountLockoutDuration", "comptes.verrouillage.duree"),
                      ("AccountLockoutCounterResetAfter", "comptes.verrouillage.reinit"),
                      ("EnforcePasswordHistoryCount", "comptes.mdp.historique"),
                      ("PasswordExpirationDays", "comptes.mdp.expiration_jours")):
        _poser(f, fait, _entier(a, cle))
    _poser(f, "comptes.verrouillage.reinit_actif", _bool(a, "AccountLockoutCounterResetEnabled"))
    _poser(f, "comptes.auth_locale", _texte(a, "LocalAccountAuth", 20))
    if "HTTPBasicAuth" in a:
        _poser(f, "auth.http_basic", _texte(a, "HTTPBasicAuth", 20))
    externes = []
    for cle, nom in (("LDAP", "ldap"), ("ActiveDirectory", "ad"), ("TACACSplus", "tacacs")):
        d = a.get(cle)
        if isinstance(d, dict) and isinstance(d.get("ServiceEnabled"), bool):
            f[f"auth.{nom}.actif"] = d["ServiceEnabled"]
            externes.append(d["ServiceEnabled"])
    if externes:
        f["auth.externe.actif"] = any(externes)
    mfa = a.get("MultiFactorAuth")
    if isinstance(mfa, dict):
        etats = [v.get("Enabled") for v in mfa.values() if isinstance(v, dict) and isinstance(v.get("Enabled"), bool)]
        if etats:
            f["auth.mfa.actif"] = any(etats)
    return f


def faits_comptes(comptes: list[dict]) -> dict:
    """Comptes locaux : nombre actif, comptes d'usine actifs (noms seulement, jamais de mot de passe)."""
    actifs = [c for c in comptes if isinstance(c.get("UserName"), str) and c["UserName"] and c.get("Enabled") is True]
    defaut = sorted({nettoyer(c["UserName"])[:40] for c in actifs if c["UserName"] in COMPTES_DEFAUT})
    return {"comptes.actifs.nombre": len(actifs), "comptes.defaut.actif": bool(defaut), "comptes.defaut.noms": defaut,
            "comptes.mdp_a_changer": any(c.get("PasswordChangeRequired") is True for c in actifs)}


def _editeur(racine: dict, manager: dict) -> str:
    v = " ".join(str(x) for x in (racine.get("Vendor"), manager.get("Manufacturer"), manager.get("Model"))
                 if isinstance(x, str)).lower()
    oem = set(racine.get("Oem") or {}) if isinstance(racine.get("Oem"), dict) else set()
    if "dell" in v or "Dell" in oem:
        return "dell"
    if "hpe" in v or "hewlett" in v or "Hpe" in oem:
        return "hpe"
    if "lenovo" in v or "Lenovo" in oem:
        return "lenovo"
    return "generique"


@enregistrer
class Redfish(Connecteur):
    type = T
    libelle = "BMC Redfish (iDRAC, iLO, XCC…)"
    plateformes = ("bmc",)
    port_defaut = 443
    transport = "tls"
    actions = ACTIONS

    @property
    def _options(self) -> dict:
        o = self.cible.get("options")
        return o if isinstance(o, dict) else {}

    # --- session ----------------------------------------------------------------------------------------------
    def _ouvrir(self) -> Session:
        u, p = self.secret.get("utilisateur"), self.secret.get("mot_de_passe")
        if not u or not p:
            raise erreur(T, "auth_refusee", "identifiants du BMC manquants (utilisateur et mot de passe)")
        mode = self._options.get("auth") or "session"
        if mode not in ("session", "basic"):
            raise erreur(T, "cible_invalide", "option auth : « session » ou « basic »")
        s = Session(self, secrets=(u, p))
        s.session_redfish = None
        if mode == "basic":
            s.entetes["Authorization"] = "Basic " + base64.b64encode(f"{u}:{p}".encode()).decode()
            return s
        try:
            r = s.requete("POST", f"{RACINE}/SessionService/Sessions", json={"UserName": u, "Password": p},
                          presente=True)
            if r.code in (401, 403):
                raise erreur(T, "auth_refusee", "le BMC a refusé les identifiants")
            if r.code not in (200, 201):
                raise erreur(T, "reponse_invalide",
                             f"ouverture de session : code HTTP {r.code} (option auth « basic » possible)")
            jeton = r.entetes.get("X-Auth-Token")
            if not jeton or len(jeton) > 1024 or any(c in jeton for c in "\r\n"):
                raise erreur(T, "reponse_invalide", "ouverture de session : X-Auth-Token absent")
            s.secrets = (u, p, jeton)
            s.entetes["X-Auth-Token"] = jeton
            s.session_redfish = self._chemin_session(r.entetes.get("Location"))
            s.der = r.der_presente
        except Exception:
            s.fermer()
            raise
        return s

    def _chemin_session(self, location: str | None) -> str | None:
        """Chemin de la session à supprimer ; une Location vers un autre hôte est ignorée (rien n'y est envoyé)."""
        if not location:
            return None
        u = urlsplit(location)
        if u.netloc and u.netloc.lower() != urlsplit(self.base).netloc.lower():
            return None
        try:
            return _chemin(u.path, "session")
        except ErreurConnecteur:
            return None

    def _fermer(self, s: Session) -> None:
        try:
            if s.session_redfish:
                s.requete("DELETE", s.session_redfish)
        except ErreurConnecteur:
            pass
        finally:
            s.fermer()

    def _get(self, s: Session, chemin: str, quoi: str, absent_ok: bool = False, presente: bool = False):
        r = s.requete("GET", chemin, presente=presente)
        if r.code in (401, 403):
            if absent_ok and r.code == 403:
                return None, r                       # droit manquant sur une partie : faits inconnus
            raise erreur(T, "auth_refusee", f"{quoi} : authentification ou droits refusés (code {r.code})")
        if absent_ok and r.code in (400, 404, 405, 501):
            return None, r
        if r.code != 200:
            raise erreur(T, "reponse_invalide", f"{quoi} : code HTTP {r.code}")
        j = r.json(quoi)
        if not isinstance(j, dict):
            raise erreur(T, "reponse_invalide", f"{quoi} : objet attendu")
        return j, r

    def _membres(self, s: Session, chemin: str, quoi: str, maxi: int) -> list[str] | None:
        col, _ = self._get(s, chemin, quoi, absent_ok=True)
        if col is None:
            return None
        membres = liste_bornee(T, col.get("Members", []), quoi)
        return [_chemin(m.get("@odata.id") if isinstance(m, dict) else None, quoi) for m in membres[:maxi]]

    def _managers(self, s: Session) -> tuple[dict, list[str]]:
        racine, _ = self._get(s, f"{RACINE}/", "racine Redfish")
        lien = _lien(racine, "Managers") or f"{RACINE}/Managers"
        managers = self._membres(s, lien, "liste des contrôleurs (Managers)", MAX_MANAGERS)
        if not managers:
            raise erreur(T, "reponse_invalide", "aucun contrôleur (Manager) exposé par le BMC")
        return racine, managers

    # --- collecte ---------------------------------------------------------------------------------------------
    def collecter(self) -> list[Objet]:
        s = self._ouvrir()
        try:
            if getattr(s, "der", None) is None:
                _, r = self._get(s, f"{RACINE}/", "racine Redfish", presente=True)
                s.der = r.der_presente
            racine, managers = self._managers(s)
            communs = {"redfish.version": _texte(racine, "RedfishVersion", 20)}
            communs.update(faits_certificat(s.der))
            communs.update(self._faits_service(s, racine))
            objets = []
            for chemin in managers:
                m, _ = self._get(s, chemin, f"contrôleur {chemin}")
                faits = {k: v for k, v in communs.items() if v is not None}
                editeur = _editeur(racine, m)
                faits["bmc.editeur"] = editeur
                for cle, fait in (("Manufacturer", "bmc.fabricant"), ("Model", "bmc.modele"),
                                  ("FirmwareVersion", "bmc.firmware"), ("ManagerType", "bmc.type")):
                    _poser(faits, fait, _texte(m, cle, 120))
                np_lien = _lien(m, "NetworkProtocol")
                if np_lien:
                    np_, _ = self._get(s, np_lien, "protocoles réseau", absent_ok=True)
                    if np_ is not None:
                        faits.update(faits_protocoles(np_))
                hi = _lien(m, "HostInterfaces")
                if hi:
                    etats = []
                    for c in self._membres(s, hi, "interfaces hôte", 8) or []:
                        d, _ = self._get(s, c, "interface hôte", absent_ok=True)
                        if d is not None and isinstance(d.get("InterfaceEnabled"), bool):
                            etats.append(d["InterfaceEnabled"])
                    if etats:
                        faits["interface_hote.actif"] = any(etats)
                if editeur == "hpe":
                    faits.update(self._oem_hpe(s, chemin))
                nom = _texte(m, "Name", 120) or chemin.rsplit("/", 1)[-1]
                hote = nettoyer(self.cible.get("hote", ""))[:80]
                objets.append(Objet("bmc", chemin, f"{hote} — {nom}" if hote else nom, faits))
            return objets
        finally:
            self._fermer(s)

    def _faits_service(self, s: Session, racine: dict) -> dict:
        f: dict = {}
        acc_lien = _lien(racine, "AccountService") or f"{RACINE}/AccountService"
        acc, _ = self._get(s, acc_lien, "service des comptes", absent_ok=True)
        if acc is not None:
            f.update(faits_comptes_service(acc))
            comptes_lien = _lien(acc, "Accounts")
            membres = self._membres(s, comptes_lien, "comptes", MAX_COMPTES) if comptes_lien else None
            if membres is not None:
                comptes, complet = [], True
                for c in membres:
                    d, _ = self._get(s, c, "compte", absent_ok=True)
                    if d is None:
                        complet = False
                        break
                    comptes.append(d)
                if complet:
                    f.update(faits_comptes(comptes))
        ses_lien = _lien(racine, "SessionService") or f"{RACINE}/SessionService"
        ses, _ = self._get(s, ses_lien, "service des sessions", absent_ok=True)
        if ses is not None:
            _poser(f, "session.delai", _entier(ses, "SessionTimeout"))
            _poser(f, "session.delai_absolu_actif", _bool(ses, "AbsoluteSessionTimeoutEnabled"))
        ev_lien = _lien(racine, "EventService")
        if ev_lien:
            ev, _ = self._get(s, ev_lien, "service des événements", absent_ok=True)
            sub = _lien(ev or {}, "Subscriptions")
            membres = self._membres(s, sub, "abonnements", MAX_ABONNEMENTS) if sub else None
            if membres is not None:
                syslog = tls = 0
                for c in membres:
                    d, _ = self._get(s, c, "abonnement", absent_ok=True)
                    if d is None:
                        continue
                    proto = d.get("Protocol") if isinstance(d.get("Protocol"), str) else ""
                    if proto.startswith("Syslog") or d.get("SubscriptionType") == "Syslog":
                        syslog += 1
                        tls += proto == "SyslogTLS"
                f["journal.syslog.nombre"] = syslog
                f["journal.syslog_tls.nombre"] = tls
        return f

    def _oem_hpe(self, s: Session, manager: str) -> dict:
        """HPE iLO : SecurityService.SecurityState (Production, HighSecurity, FIPS, CNSA…), s'il est exposé."""
        d, _ = self._get(s, f"{manager}/SecurityService", "service de sécurité iLO", absent_ok=True)
        v = _texte(d or {}, "SecurityState", 40)
        return {"oem.hpe.etat_securite": v} if v else {}

    # --- actions ----------------------------------------------------------------------------------------------
    def _verifier(self, action: str, p: dict) -> dict:
        if action not in ACTIONS:
            raise erreur(T, "action_refusee", f"action « {nettoyer(action)[:60]} » hors liste blanche")
        if not isinstance(p, dict) or set(p) - set(ACTIONS[action].parametres):
            raise erreur(T, "parametre_invalide", "paramètres inattendus")
        if action == "redfish.protocole":
            if p.get("protocole") not in DESACTIVABLES:
                raise erreur(T, "parametre_invalide",
                             f"protocole parmi {', '.join(DESACTIVABLES)} (HTTPS et SSH ne sont jamais coupés ici)")
            return {"protocole": p["protocole"]}
        v = p.get("valeur")
        if isinstance(v, bool) or not isinstance(v, int):
            raise erreur(T, "parametre_invalide", "valeur entière attendue")
        if action == "redfish.compte_politique":
            prop = p.get("propriete")
            if prop not in POLITIQUE:
                raise erreur(T, "parametre_invalide", f"propriété parmi {', '.join(POLITIQUE)}")
            mini, maxi = POLITIQUE[prop]
            if not mini <= v <= maxi:
                raise erreur(T, "parametre_invalide", f"{prop} : de {mini} à {maxi}")
            return {"propriete": prop, "valeur": v}
        mini, maxi = SESSION_DELAI
        if not mini <= v <= maxi:
            raise erreur(T, "parametre_invalide", f"SessionTimeout : de {mini} à {maxi} secondes")
        return {"valeur": v}

    def _ressource(self, s: Session, objet_ref: str, action: str) -> str:
        """Chemin de la ressource visée, retrouvé à partir d'un Manager réellement listé par le BMC."""
        racine, managers = self._managers(s)
        if objet_ref not in managers:
            raise erreur(T, "objet_inconnu", f"contrôleur absent du BMC : {nettoyer(objet_ref)[:120]}")
        if action == "redfish.protocole":
            m, _ = self._get(s, objet_ref, "contrôleur")
            lien = _lien(m, "NetworkProtocol")
            if not lien:
                raise erreur(T, "non_pris_en_charge", "le contrôleur n'expose pas ManagerNetworkProtocol")
            return lien
        if action == "redfish.compte_politique":
            return _lien(racine, "AccountService") or f"{RACINE}/AccountService"
        return _lien(racine, "SessionService") or f"{RACINE}/SessionService"

    def _valeur(self, d: dict, action: str, p: dict):
        if action == "redfish.protocole":
            x = d.get(p["protocole"])
            if not isinstance(x, dict) or not isinstance(x.get("ProtocolEnabled"), bool):
                raise erreur(T, "non_pris_en_charge", f"le BMC n'expose pas {p['protocole']}.ProtocolEnabled")
            return x["ProtocolEnabled"]
        cle = p["propriete"] if action == "redfish.compte_politique" else "SessionTimeout"
        v = d.get(cle)
        if isinstance(v, bool) or not isinstance(v, int):
            raise erreur(T, "non_pris_en_charge", f"le BMC n'expose pas {cle}")
        return v

    def lire(self, objet_ref: str, action: str, parametres: dict):
        p = self._verifier(action, parametres)
        s = self._ouvrir()
        try:
            chemin = self._ressource(s, objet_ref, action)
            d, _ = self._get(s, chemin, "ressource visée")
            return self._valeur(d, action, p)
        finally:
            self._fermer(s)

    def appliquer(self, objet_ref: str, action: str, parametres: dict) -> dict:
        p = self._verifier(action, parametres)
        s = self._ouvrir()
        try:
            chemin = self._ressource(s, objet_ref, action)
            d, r = self._get(s, chemin, "ressource visée")
            avant = self._valeur(d, action, p)
            if action == "redfish.protocole":
                corps, apres, quoi = {p["protocole"]: {"ProtocolEnabled": False}}, False, p["protocole"]
            elif action == "redfish.compte_politique":
                corps, apres, quoi = {p["propriete"]: p["valeur"]}, p["valeur"], p["propriete"]
                duree = d.get("AccountLockoutDuration")
                reinit = d.get("AccountLockoutCounterResetAfter")
                lmax = d.get("MaxPasswordLength")
                if p["propriete"] == "MinPasswordLength" and isinstance(lmax, int) and lmax and p["valeur"] > lmax:
                    raise erreur(T, "parametre_invalide", f"MinPasswordLength doit rester ≤ MaxPasswordLength ({lmax})")
                if p["propriete"] == "AccountLockoutDuration" and isinstance(reinit, int) and p["valeur"] < reinit:
                    raise erreur(T, "parametre_invalide", "AccountLockoutDuration doit rester ≥ "
                                                          f"AccountLockoutCounterResetAfter ({reinit} s)")
                if p["propriete"] == "AccountLockoutCounterResetAfter" and isinstance(duree, int) and \
                        duree and p["valeur"] > duree:
                    raise erreur(T, "parametre_invalide", "AccountLockoutCounterResetAfter doit rester ≤ "
                                                          f"AccountLockoutDuration ({duree} s)")
            else:
                corps, apres, quoi = {"SessionTimeout": p["valeur"]}, p["valeur"], "SessionTimeout"
            if avant == apres:
                return retour(f"{quoi} déjà à la valeur visée : rien envoyé", f"{quoi} already at the target value: nothing sent")
            etag = r.entetes.get("ETag") or (d.get("@odata.etag") if isinstance(d.get("@odata.etag"), str) else None)
            entetes = {"If-Match": etag} if etag and len(etag) <= 200 and "\n" not in etag else None
            rp = s.requete("PATCH", chemin, json=corps, entetes=entetes)
            if rp.code in (401, 403):
                raise erreur(T, "auth_refusee", "modification refusée : droits d'administration du BMC nécessaires")
            if rp.code == 412:
                raise erreur(T, "valeur_changee", "la ressource a changé depuis la lecture (ETag) : rien appliqué, "
                                                  "relancer l'aperçu")
            if rp.code not in (200, 202, 204):
                raise erreur(T, "modification_refusee",
                             f"le BMC a refusé la modification (code HTTP {rp.code}){_message(rp, s.secrets)}")
            if rp.code == 202:
                return retour(f"{quoi} : {avant} → {apres} (tâche en cours sur le BMC)",
                              f"{quoi}: {avant} → {apres} (task running on the BMC)")
            d2, _ = self._get(s, chemin, "ressource modifiée")          # certains BMC répondent 200 sans appliquer
            relu = self._valeur(d2, action, p)
            if relu != apres:
                raise erreur(T, "non_applique", f"{quoi} : le BMC a répondu sans appliquer (relu : {relu})")
            return retour(f"{quoi} : {avant} → {apres}", f"{quoi}: {avant} → {apres}")
        finally:
            self._fermer(s)
