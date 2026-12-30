# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur XCP-ng / XenServer (type `xapi`, XenAPI en JSON-RPC) : configuration du pool (`xcp_pool`) et de chaque
hôte (`xcp_hote`), en lecture seule ; quatre actions de correction par XenAPI.

Sources consultées le 2026-12-28 :
- protocole : https://github.com/xapi-project/xen-api/blob/master/doc/content/xen-api/wire-protocol.md (JSON-RPC
  2.0, point d'entrée `/jsonrpc`, erreur {message = code XenAPI, data = paramètres}) ; session :
  `session.login_with_password(uname, pwd, version, originator)`, `session.logout` ;
- classe pool : https://xapi-project.github.io/xen-api/classes/pool.html — champs ha_enabled,
  ha_host_failures_to_tolerate, ha_overcommitted, tls_verification_enabled (XAPI 1.290.0),
  client_certificate_auth_enabled (XAPI 1.318.0), wlb_enabled, wlb_verify_cert, master, name_label ;
- classe host : https://xapi-project.github.io/xen-api/classes/host.html — champs name_label, uuid, enabled,
  software_version (table de chaînes), logging (table ; clé `syslog_destination`), https_only (XAPI 22.27.0, vrai =
  port 80 fermé), ssl_legacy (dépréciée en Citrix Hypervisor 8.2), ssh_enabled / ssh_enabled_timeout (XAPI 25.21.0,
  prototypes), ssh_auto_mode (25.27.0), ntp_mode (DHCP|Custom|Factory|Disabled) et ntp_custom_servers (26.0.0),
  external_auth_type, pending_guidances (1.303.0), secure_boot (25.31.0) ; messages host.get_server_certificate,
  host.get_ntp_synchronized (26.0.0, rôle read-only), host.set_https_only (pool-operator), host.set_ssl_legacy
  (pool-operator), host.set_logging (pool-operator) + host.syslog_reconfigure (pool-operator),
  host.set_ssh_enabled_timeout (pool-admin, 0 à 2 jours), host.disable_ssh (pool-admin, XAPI 25.13.0) ;
- doc XCP-ng (dépôt https://github.com/xcp-ng/xcp-ng-org, pages https://docs.xcp-ng.org/) : guides/logs (« Remote
  syslog » : `xe host-param-set uuid=… logging:syslog_destination=…` puis `xe host-syslog-reconfigure`),
  management/hosts-pools (« Restrict port 80 (HTTPS only) » ; « Certificate verification » ; « Time synchronization
  (NTP) »), guides/TLS-certificates-xcpng, management/updates (« Support cycle » : 8.3 = LTS, versions antérieures
  sans mises à jour), releases/release-9-0 (SSH coupé par défaut, HTTPS imposé).

Non vérifié : les clés de `software_version` (« product_brand », « product_version », « platform_version » lues si
présentes, sans liste dans la doc) ; le comportement de host.disable_ssh quand `ssh_auto_mode` est actif (XCP-ng 9 :
SSH se rallume seul si XAPI ne répond plus, ce qui est voulu) ; le redémarrage du service TLS après set_ssl_legacy
(la doc annonce des connexions coupées).

Faits absents des anciennes versions (champ inconnu de XAPI) : laissés inconnus. Le PEM du certificat de l'hôte est
analysé localement (auto-signé, jours restants, clé) et n'est pas recopié.

Connexion à un membre du pool : HOST_IS_SLAVE → `connecteur.xapi.hote_esclave` (viser le maître, aucune redirection).
Droits minimaux : collecte = rôle RBAC read-only (ou compte root, seul compte local sous XCP-ng) ; actions :
pool-operator (port 80, ssl_legacy, journal distant), pool-admin (SSH).
Secret : {utilisateur, mot_de_passe}."""
from __future__ import annotations

import contextlib
import datetime as dt
import itertools
import re
from typing import ClassVar

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from . import Action, Connecteur, ErreurConnecteur, Objet, enregistrer, retour
from ._commun import Session, erreur, liste_bornee, nettoyer

T = "xapi"
_REF = re.compile(r"^OpaqueRef:[A-Za-z0-9\-]{1,64}$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
# destination syslog : nom DNS ou adresse IPv4/IPv6, sans espace ni caractère de contrôle (paramètre d'action)
_DESTINATION = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}"
                          r"[A-Za-z0-9])?)*|[0-9A-Fa-f:.]{2,45})$")
SSH_DELAI_MAX = 2 * 86400


class ErreurXapi(Exception):
    def __init__(self, code: str, params: list):
        super().__init__(code)
        self.code, self.params = code, params


@enregistrer
class XenAPI(Connecteur):
    type = T
    libelle = "XCP-ng / XenServer (XenAPI)"
    plateformes = ("xcpng",)
    port_defaut = 443
    transport = "tls"
    actions: ClassVar[dict[str, Action]] = {
        "xcp.https_only": Action("xcp.https_only", {"valeur": {"type": "booleen", "requis": True}},
                                 "Fermer le port 80 de l'hôte (host.set_https_only)"),
        "xcp.ssl_legacy": Action("xcp.ssl_legacy", {"valeur": {"type": "booleen", "requis": True}},
                                 "Refuser SSLv3 et les anciennes suites (host.set_ssl_legacy false)"),
        "xcp.syslog_distant": Action("xcp.syslog_distant", {"destination": {"type": "texte", "requis": True}},
                                     "Envoyer le journal à un serveur syslog (host.set_logging + syslog_reconfigure)"),
        "xcp.ssh_delai": Action("xcp.ssh_delai", {"valeur": {"type": "entier", "requis": True}},
                                "Délai de coupure automatique de SSH (host.set_ssh_enabled_timeout)"),
        "xcp.ssh_desactiver": Action("xcp.ssh_desactiver", {}, "Couper SSH sur l'hôte (host.disable_ssh)"),
    }

    # --- JSON-RPC ---------------------------------------------------------------------------------------------
    def _appel(self, s: Session, methode: str, *params):
        r = s.requete("POST", "/jsonrpc", json={"jsonrpc": "2.0", "method": methode, "params": list(params),
                                                "id": next(self._ids)})
        if r.code in (401, 403):
            raise erreur(T, "auth_refusee", f"{methode} : accès refusé (code HTTP {r.code})")
        if r.code != 200:
            raise erreur(T, "reponse_invalide", f"{methode} : code HTTP {r.code}")
        j = r.json(methode)
        if not isinstance(j, dict):
            raise erreur(T, "reponse_invalide", f"{methode} : objet JSON-RPC attendu")
        e = j.get("error")
        if e is not None:
            if isinstance(e, dict) and isinstance(e.get("message"), str):
                code, data = e["message"], e.get("data")
            elif isinstance(e, list) and e and isinstance(e[0], str):          # JSON-RPC 1.0
                code, data = e[0], e[1:]
            else:
                raise erreur(T, "reponse_invalide", f"{methode} : erreur JSON-RPC illisible")
            data = [x for x in data if isinstance(x, str)][:10] if isinstance(data, list) else []
            raise ErreurXapi(code[:100], data)
        if "result" not in j:
            raise erreur(T, "reponse_invalide", f"{methode} : résultat absent")
        return j["result"]

    @staticmethod
    def _traduire(e: ErreurXapi, s: Session, quoi: str):
        code = nettoyer(e.code)
        if code == "SESSION_AUTHENTICATION_FAILED":
            return erreur(T, "auth_refusee", "XenAPI a refusé les identifiants")
        if code == "HOST_IS_SLAVE":
            maitre = nettoyer(e.params[0], s.secrets)[:255] if e.params else "?"
            return erreur(T, "hote_esclave", f"cet hôte n'est pas le maître du pool : viser le maître ({maitre})")
        if code in ("RBAC_PERMISSION_DENIED", "PERMISSION_DENIED"):
            return erreur(T, "auth_refusee", f"{quoi} : droits insuffisants (rôle RBAC)")
        return None

    def _ouvrir(self) -> Session:
        u, p = self.secret.get("utilisateur"), self.secret.get("mot_de_passe")
        if not u or not p:
            raise erreur(T, "auth_refusee", "identifiants XenAPI manquants (utilisateur et mot de passe)")
        self._ids = itertools.count(1)
        s = Session(self, secrets=(u, p))
        s.ref = None
        try:
            try:
                ref = self._appel(s, "session.login_with_password", u, p, "1.0", "konfora")
            except ErreurXapi as e:
                raise self._traduire(e, s, "connexion") or erreur(
                    T, "auth_refusee", f"connexion refusée ({nettoyer(e.code)})") from None
            if not isinstance(ref, str) or not _REF.match(ref):
                raise erreur(T, "reponse_invalide", "connexion : référence de session invalide")
            s.ref = ref
            s.secrets = (u, p, ref)
        except Exception:
            s.fermer()
            raise
        return s

    def _fermer(self, s: Session) -> None:
        try:
            # fermeture best-effort : le service TLS peut redémarrer après une action
            with contextlib.suppress(Exception):
                if s.ref:
                    self._appel(s, "session.logout", s.ref)
        finally:
            s.fermer()

    def _lire(self, s: Session, methode: str, *params):
        try:
            return self._appel(s, methode, s.ref, *params)
        except ErreurXapi as e:
            raise self._traduire(e, s, methode) or erreur(
                T, "reponse_invalide", f"{methode} : erreur XenAPI {nettoyer(e.code)}") from None

    def _lire_facultatif(self, s: Session, methode: str, *params):
        """Message absent de cette version (MESSAGE_METHOD_UNKNOWN…) ou refusé → None (fait inconnu)."""
        try:
            return self._appel(s, methode, s.ref, *params)
        except ErreurXapi as e:
            if e.code == "SESSION_INVALID":
                raise erreur(T, "auth_refusee", f"{methode} : session refusée") from None
            return None

    # --- collecte ---------------------------------------------------------------------------------------------
    def collecter(self) -> list[Objet]:
        s = self._ouvrir()
        try:
            hotes = self._hotes(s)
            return [self._pool(s, len(hotes))] + [self._hote(s, ref, rec) for ref, rec in hotes]
        finally:
            self._fermer(s)

    def _hotes(self, s: Session) -> list[tuple[str, dict]]:
        sortie = []
        for ref in liste_bornee(T, self._lire(s, "host.get_all"), "liste des hôtes"):
            if not isinstance(ref, str) or not _REF.match(ref):
                raise erreur(T, "reponse_invalide", "liste des hôtes : référence invalide")
            rec = self._lire(s, "host.get_record", ref)
            if not isinstance(rec, dict) or not isinstance(rec.get("uuid"), str) or not _UUID.match(rec["uuid"]):
                raise erreur(T, "reponse_invalide", "fiche d'hôte : uuid invalide")
            sortie.append((ref, rec))
        return sortie

    def _pool(self, s: Session, nb_hotes: int) -> Objet:
        refs = liste_bornee(T, self._lire(s, "pool.get_all"), "pool")
        if len(refs) != 1 or not isinstance(refs[0], str) or not _REF.match(refs[0]):
            raise erreur(T, "reponse_invalide", "pool : une référence attendue")
        rec = self._lire(s, "pool.get_record", refs[0])
        if not isinstance(rec, dict) or not isinstance(rec.get("uuid"), str) or not _UUID.match(rec["uuid"]):
            raise erreur(T, "reponse_invalide", "fiche du pool : uuid invalide")
        f: dict = {"pool.hotes": nb_hotes}
        for champ, fait in (("ha_enabled", "ha.actif"), ("ha_overcommitted", "ha.surcharge"),
                            ("tls_verification_enabled", "tls.verification"),
                            ("client_certificate_auth_enabled", "auth.certificat_client"),
                            ("wlb_enabled", "wlb.actif"), ("wlb_verify_cert", "wlb.verification_certificat"),
                            ("update_sync_enabled", "maj.synchro_actif")):
            if isinstance(rec.get(champ), bool):
                f[fait] = rec[champ]
        n = _int(rec.get("ha_host_failures_to_tolerate"))
        if n is not None:
            f["ha.pannes_tolerees"] = n
        uuid = rec["uuid"].lower()
        nom = nettoyer(rec.get("name_label") or "")[:120] or f"pool {uuid[:8]}"
        return Objet("xcp_pool", uuid, nom, f)

    def _hote(self, s: Session, ref: str, rec: dict) -> Objet:
        uuid = rec["uuid"].lower()
        nom = nettoyer(rec.get("name_label") or rec.get("hostname") or uuid)[:120]
        f: dict = {}
        sv = rec.get("software_version") if isinstance(rec.get("software_version"), dict) else {}
        for cle, fait in (("product_brand", "version.produit"), ("product_version", "version.produit_version"),
                          ("platform_version", "version.plateforme"), ("xapi", "version.xapi")):
            if isinstance(sv.get(cle), str) and sv[cle]:
                f[fait] = nettoyer(sv[cle])[:60]
        for champ, fait in (("enabled", "hote.actif"), ("https_only", "http.port80_ferme"),
                            ("ssl_legacy", "tls.ssl_legacy"), ("ssh_enabled", "ssh.actif"),
                            ("ssh_auto_mode", "ssh.mode_auto"), ("secure_boot", "demarrage.secureboot"),
                            ("tls_verification_enabled", "tls.verification")):
            if isinstance(rec.get(champ), bool):
                f[fait] = rec[champ]
        n = _int(rec.get("ssh_enabled_timeout"))
        if n is not None:
            f["ssh.delai_coupure"] = n
        n = _int(rec.get("console_idle_timeout"))
        if n is not None:
            f["console.delai_inactivite"] = n
        if isinstance(rec.get("logging"), dict):
            dest = rec["logging"].get("syslog_destination")
            f["journal.syslog_distant"] = nettoyer(dest)[:255] if isinstance(dest, str) else ""
        if rec.get("ntp_mode") in ("DHCP", "Custom", "Factory", "Disabled"):
            f["ntp.mode"] = rec["ntp_mode"]
        if isinstance(rec.get("ntp_custom_servers"), list):
            f["ntp.serveurs_personnalises"] = len(rec["ntp_custom_servers"])
        sync = self._lire_facultatif(s, "host.get_ntp_synchronized", ref)
        if isinstance(sync, bool):
            f["ntp.synchronise"] = sync
        if isinstance(rec.get("external_auth_type"), str):
            f["auth.externe"] = nettoyer(rec["external_auth_type"])[:40]
        if isinstance(rec.get("pending_guidances"), list):
            f["maj.consignes_en_attente"] = [nettoyer(x)[:60] for x in rec["pending_guidances"][:50]
                                             if isinstance(x, str)]
        pem = self._lire_facultatif(s, "host.get_server_certificate", ref)
        if isinstance(pem, str):
            f.update(_faits_certificat(pem))
        return Objet("xcp_hote", uuid, nom, f)

    # --- actions ----------------------------------------------------------------------------------------------
    def _controler(self, objet_ref: str, action: str, parametres: dict):
        if action not in self.actions:
            raise ErreurConnecteur("connecteur.action_absente", f"action inconnue pour XenAPI : {nettoyer(action)}")
        if not isinstance(objet_ref, str) or not _UUID.match(objet_ref):
            raise erreur(T, "parametre_invalide", "uuid d'hôte attendu")
        attendus = set(self.actions[action].parametres)
        if not isinstance(parametres, dict) or set(parametres) != attendus:
            raise erreur(T, "parametre_invalide", f"paramètres attendus : {', '.join(sorted(attendus)) or 'aucun'}")
        v = parametres.get("valeur")
        if action == "xcp.https_only" and v is not True:
            raise erreur(T, "parametre_invalide", "seule la fermeture du port 80 (vrai) est admise")
        if action == "xcp.ssl_legacy" and v is not False:
            raise erreur(T, "parametre_invalide", "seul le refus de l'ancien SSL (faux) est admis")
        if action == "xcp.ssh_delai" and (isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= SSH_DELAI_MAX):
            raise erreur(T, "parametre_invalide", f"délai SSH : entier de 1 à {SSH_DELAI_MAX} secondes")
        if action == "xcp.syslog_distant":
            d = parametres.get("destination")
            if not isinstance(d, str) or not 1 <= len(d) <= 253 or not _DESTINATION.match(d):
                raise erreur(T, "parametre_invalide", "destination syslog : nom DNS ou adresse IP attendu")

    def _ref_hote(self, s: Session, uuid: str) -> str:
        try:
            ref = self._appel(s, "host.get_by_uuid", s.ref, uuid)
        except ErreurXapi as e:
            raise self._traduire(e, s, "host.get_by_uuid") or erreur(
                T, "objet_inconnu", f"hôte {nettoyer(uuid)} introuvable ({nettoyer(e.code)})") from None
        if not isinstance(ref, str) or not _REF.match(ref):
            raise erreur(T, "reponse_invalide", "host.get_by_uuid : référence invalide")
        return ref

    _LECTURE: ClassVar[dict[str, str]] = {"xcp.https_only": "https_only", "xcp.ssl_legacy": "ssl_legacy",
                                          "xcp.ssh_delai": "ssh_enabled_timeout", "xcp.ssh_desactiver": "ssh_enabled"}

    def _valeur(self, s: Session, ref: str, action: str):
        rec = self._lire(s, "host.get_record", ref)
        if not isinstance(rec, dict):
            raise erreur(T, "reponse_invalide", "fiche d'hôte attendue")
        if action == "xcp.syslog_distant":
            lg = rec.get("logging") if isinstance(rec.get("logging"), dict) else {}
            d = lg.get("syslog_destination")
            return d if isinstance(d, str) else ""
        champ = self._LECTURE[action]
        if champ not in rec:
            raise erreur(T, "non_pris_en_charge", f"cette version de XAPI n'expose pas {champ}")
        return rec[champ]

    def lire(self, objet_ref: str, action: str, parametres: dict):
        self._controler(objet_ref, action, parametres)
        s = self._ouvrir()
        try:
            return self._valeur(s, self._ref_hote(s, objet_ref.lower()), action)
        finally:
            self._fermer(s)

    def appliquer(self, objet_ref: str, action: str, parametres: dict) -> dict:
        self._controler(objet_ref, action, parametres)
        s = self._ouvrir()
        try:
            ref = self._ref_hote(s, objet_ref.lower())
            if action == "xcp.syslog_distant":
                rec = self._lire(s, "host.get_record", ref)
                lg = dict(rec.get("logging")) if isinstance(rec, dict) and isinstance(rec.get("logging"), dict) else {}
                lg = {k: v for k, v in lg.items() if isinstance(k, str) and isinstance(v, str)}
                lg["syslog_destination"] = parametres["destination"]
                etapes = [("host.set_logging", ref, lg), ("host.syslog_reconfigure", ref)]
                visee = parametres["destination"]
                message = (f"journal envoyé à {visee}", f"log sent to {visee}")
            elif action == "xcp.https_only":
                etapes, visee, message = [("host.set_https_only", ref, True)], True, ("port 80 fermé (IPv4)",
                                                                                         "port 80 closed (IPv4)")
            elif action == "xcp.ssl_legacy":
                etapes, visee, message = [("host.set_ssl_legacy", ref, False)], False, ("ancien SSL refusé",
                                                                                           "legacy SSL refused")
            elif action == "xcp.ssh_delai":
                v = parametres["valeur"]
                etapes, visee, message = [("host.set_ssh_enabled_timeout", ref, v)], v, (f"SSH coupé après {v} s",
                                                                                            f"SSH stopped after {v} s")
            else:
                etapes, visee, message = [("host.disable_ssh", ref)], False, ("SSH coupé", "SSH stopped")
            for methode, *args in etapes:
                try:
                    self._appel(s, methode, s.ref, *args)
                except ErreurXapi as e:
                    raise self._traduire(e, s, methode) or erreur(
                        T, "action_refusee", f"{methode} : XenAPI a refusé ({nettoyer(e.code)})") from None
            relu = self._valeur(s, ref, action)
            if relu != visee:
                raise erreur(T, "action_refusee", f"valeur relue après modification : {nettoyer(relu)}")
            return retour(f"hôte {objet_ref.lower()} : {message[0]}", f"host {objet_ref.lower()}: {message[1]}")
        finally:
            self._fermer(s)


def _int(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and re.fullmatch(r"-?\d{1,12}", v.strip()):
        return int(v.strip())
    return None


def _faits_certificat(pem: str) -> dict:
    """Certificat TLS de l'hôte (PEM) → faits (sans le PEM) ; illisible → aucun fait."""
    try:
        c = x509.load_pem_x509_certificate(pem.encode("ascii", "strict"))
    except (ValueError, UnicodeEncodeError):
        return {}
    f: dict = {"certificat.autosigne": c.issuer == c.subject}
    fin = c.not_valid_after_utc
    f["certificat.jours_restants"] = (fin - dt.datetime.now(dt.UTC)).days
    cle = c.public_key()
    if isinstance(cle, rsa.RSAPublicKey):
        f["certificat.cle_type"], f["certificat.cle_bits"] = "rsa", cle.key_size
    elif isinstance(cle, ec.EllipticCurvePublicKey):
        f["certificat.cle_type"], f["certificat.cle_bits"] = "ec", cle.key_size
    algo = c.signature_hash_algorithm
    if algo is not None:
        f["certificat.signature_hachage"] = algo.name
    return f
