# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur Redfish contre de faux BMC locaux (127.0.0.1) : standard DMTF, iLO et iDRAC simplifiés."""
import copy
import json

import pytest
from app.connecteurs import ErreurConnecteur
from app.connecteurs.redfish import Redfish, faits_certificat
from outils import ServeurTLS, autorite, feuille
from outils_connecteurs import cible, cible_autre_empreinte, corps_json

SECRET = {"utilisateur": "konfora-audit", "mot_de_passe": "Mdp-bmc-secret"}
JETON = "jeton-session-0123456789"
SESSION = "/redfish/v1/SessionService/Sessions/42"
COMMUNAUTE = "communaute-tres-secrete"


def ressources(manager="1", vendor="Contoso", hpe=False):
    m = f"/redfish/v1/Managers/{manager}"
    r = {
        "/redfish/v1/": {"RedfishVersion": "1.17.0", "Vendor": vendor,
                         "Managers": {"@odata.id": "/redfish/v1/Managers"},
                         "AccountService": {"@odata.id": "/redfish/v1/AccountService"},
                         "SessionService": {"@odata.id": "/redfish/v1/SessionService"},
                         "EventService": {"@odata.id": "/redfish/v1/EventService"}},
        "/redfish/v1/Managers": {"Members": [{"@odata.id": m}]},
        m: {"@odata.id": m, "Name": "Manager", "Manufacturer": vendor, "Model": "BMC 9", "FirmwareVersion": "7.10.30",
            "ManagerType": "BMC", "NetworkProtocol": {"@odata.id": f"{m}/NetworkProtocol"},
            "HostInterfaces": {"@odata.id": f"{m}/HostInterfaces"}},
        f"{m}/NetworkProtocol": {
            "@odata.etag": 'W/"np-1"',
            "IPMI": {"ProtocolEnabled": True, "Port": 623}, "SSH": {"ProtocolEnabled": True, "Port": 22},
            "Telnet": {"ProtocolEnabled": True, "Port": 23}, "HTTP": {"ProtocolEnabled": True, "Port": 80},
            "HTTPS": {"ProtocolEnabled": True, "Port": 443}, "SSDP": {"ProtocolEnabled": True},
            "KVMIP": {"ProtocolEnabled": True}, "VirtualMedia": {"ProtocolEnabled": True},
            "NTP": {"ProtocolEnabled": False, "NTPServers": ["", ""]},
            "SNMP": {"ProtocolEnabled": True, "EnableSNMPv1": True, "EnableSNMPv2c": True, "EnableSNMPv3": False,
                     "HideCommunityStrings": False, "AuthenticationProtocol": "CommunityString",
                     "CommunityStrings": [{"Name": "c1", "CommunityString": "public", "AccessMode": "Limited"},
                                          {"Name": "c2", "CommunityString": COMMUNAUTE, "AccessMode": "Full"}]}},
        f"{m}/HostInterfaces": {"Members": [{"@odata.id": f"{m}/HostInterfaces/1"}]},
        f"{m}/HostInterfaces/1": {"InterfaceEnabled": True},
        "/redfish/v1/AccountService": {"MinPasswordLength": 0, "MaxPasswordLength": 20, "AccountLockoutThreshold": 0,
                                       "AccountLockoutDuration": 0, "AccountLockoutCounterResetAfter": 0,
                                       "LocalAccountAuth": "Enabled", "LDAP": {"ServiceEnabled": False},
                                       "ActiveDirectory": {"ServiceEnabled": False},
                                       "Accounts": {"@odata.id": "/redfish/v1/AccountService/Accounts"}},
        "/redfish/v1/AccountService/Accounts": {"Members": [{"@odata.id": "/redfish/v1/AccountService/Accounts/1"},
                                                            {"@odata.id": "/redfish/v1/AccountService/Accounts/2"},
                                                            {"@odata.id": "/redfish/v1/AccountService/Accounts/3"}]},
        "/redfish/v1/AccountService/Accounts/1": {"UserName": "", "Enabled": False, "Password": None},
        "/redfish/v1/AccountService/Accounts/2": {"UserName": "root", "Enabled": True, "Password": None},
        "/redfish/v1/AccountService/Accounts/3": {"UserName": "konfora-audit", "Enabled": True, "Password": None},
        "/redfish/v1/SessionService": {"SessionTimeout": 1800, "ServiceEnabled": True},
        "/redfish/v1/EventService": {"Subscriptions": {"@odata.id": "/redfish/v1/EventService/Subscriptions"}},
        "/redfish/v1/EventService/Subscriptions": {"Members": []},
    }
    if hpe:
        r[f"{m}/SecurityService"] = {"SecurityState": "Production"}
    return r


def faux_bmc(res, *, patch_code=None, ignorer_patch=False, etag_entete=None):
    """Routes GET des ressources, session, PATCH qui modifie la ressource (comme un vrai BMC)."""
    routes = {}

    def session(r):
        if json.loads(r["corps"]) != {"UserName": SECRET["utilisateur"], "Password": SECRET["mot_de_passe"]}:
            return 401, {"error": {"code": "Base.1.0.NoValidSession", "message": "refus"}}
        return 201, {"@odata.id": SESSION}, {"X-Auth-Token": JETON, "Location": SESSION}

    def auth(f):
        return lambda r: f(r) if r["entetes"].get("X-Auth-Token") == JETON else (401, {"error": {"message": "x"}})

    def get(chemin):
        return auth(lambda r: (200, res[chemin], {"ETag": etag_entete} if etag_entete else {}))

    def patch(chemin):
        def f(r):
            if patch_code:
                return patch_code, {"error": {"message": "Refus", "@Message.ExtendedInfo": [{"Message": "Bad"}]}}
            if not ignorer_patch:
                for k, v in corps_json(r).items():
                    if isinstance(v, dict):
                        res[chemin].setdefault(k, {}).update(v)
                    else:
                        res[chemin][k] = v
            return 204, b""
        return auth(f)

    routes[("POST", "/redfish/v1/SessionService/Sessions")] = session
    routes[("DELETE", SESSION)] = auth(lambda r: (204, b""))
    for chemin in res:
        routes[("GET", chemin)] = get(chemin)
        routes[("PATCH", chemin)] = patch(chemin)
    return routes


def toutes_les_entetes_de(r):
    return f"{r['chemin']} {r['entetes']} {r['corps']!r}"


@pytest.fixture
def cert():
    return feuille("bmc.example.org", sans=("bmc.example.org", "127.0.0.1"))


def test_collecte_standard(cert):
    c, k = cert
    res = ressources()
    with ServeurTLS([c], k, faux_bmc(res)) as s:
        objets = Redfish(cible(s, c), SECRET).collecter()
        assert len(objets) == 1
        o = objets[0]
        assert o.type == "bmc" and o.ref == "/redfish/v1/Managers/1"
        f = o.faits
        assert f["bmc.editeur"] == "generique" and f["bmc.firmware"] == "7.10.30" and f["redfish.version"] == "1.17.0"
        assert f["protocole.ipmi.actif"] is True and f["protocole.telnet.actif"] is True
        assert f["protocole.ipmi.port"] == 623 and f["protocole.ntp.actif"] is False
        assert f["snmp.v1.actif"] is True and f["snmp.v3.actif"] is False
        assert f["snmp.communautes.definies"] is True and f["snmp.communautes.nombre"] == 2
        assert f["snmp.communautes.ecriture"] is True and f["snmp.communaute_connue"] is True
        assert f["ntp.serveurs.nombre"] == 0
        assert f["comptes.mdp.longueur_min"] == 0 and f["comptes.verrouillage.seuil"] == 0
        assert f["comptes.defaut.actif"] is True and f["comptes.defaut.noms"] == ["root"]
        assert f["comptes.actifs.nombre"] == 2 and f["auth.externe.actif"] is False
        assert f["session.delai"] == 1800 and f["journal.syslog.nombre"] == 0
        assert f["interface_hote.actif"] is True
        assert f["https.certificat.auto_signe"] is True and f["https.certificat.cle_type"] == "ec"
        # aucune communauté, aucun mot de passe dans les faits
        texte = json.dumps(f)
        assert COMMUNAUTE not in texte and "public" not in texte and SECRET["mot_de_passe"] not in texte
        # session supprimée en fin de collecte, mot de passe envoyé seulement à l'ouverture de session
        assert any(r["methode"] == "DELETE" and r["chemin"] == SESSION for r in s.recues)
        envois = [r for r in s.recues if SECRET["mot_de_passe"].encode() in r["corps"]]
        assert len(envois) == 1 and envois[0]["chemin"] == "/redfish/v1/SessionService/Sessions"
        assert not any(r["methode"] in ("PATCH", "PUT") for r in s.recues)


def test_collecte_communautes_masquees_et_syslog(cert):
    c, k = cert
    res = ressources()
    snmp = res["/redfish/v1/Managers/1/NetworkProtocol"]["SNMP"]
    snmp["HideCommunityStrings"] = True
    snmp["CommunityStrings"] = [{"Name": "c1", "CommunityString": None, "AccessMode": "Limited"}]
    res["/redfish/v1/EventService/Subscriptions"] = {"Members": [{"@odata.id": "/redfish/v1/EventService/S/1"}]}
    res["/redfish/v1/EventService/S/1"] = {"Protocol": "SyslogTLS", "SubscriptionType": "Syslog"}
    with ServeurTLS([c], k, faux_bmc(res)) as s:
        f = Redfish(cible(s, c), SECRET).collecter()[0].faits
        assert f["snmp.communautes.definies"] is True and "snmp.communaute_connue" not in f
        assert f["journal.syslog.nombre"] == 1 and f["journal.syslog_tls.nombre"] == 1


def test_collecte_ilo(cert):
    c, k = cert
    res = ressources(vendor="HPE", hpe=True)
    with ServeurTLS([c], k, faux_bmc(res)) as s:
        f = Redfish(cible(s, c), SECRET).collecter()[0].faits
        assert f["bmc.editeur"] == "hpe" and f["oem.hpe.etat_securite"] == "Production"


def test_collecte_idrac_comptes_illisibles(cert):
    c, k = cert
    res = ressources(manager="iDRAC.Embedded.1", vendor="Dell")
    with ServeurTLS([c], k, faux_bmc(res)) as s:
        s.routes[("GET", "/redfish/v1/AccountService/Accounts/2")] = lambda r: (403, {"error": {"message": "x"}})
        o = Redfish(cible(s, c), SECRET).collecter()[0]
        assert o.ref == "/redfish/v1/Managers/iDRAC.Embedded.1" and o.faits["bmc.editeur"] == "dell"
        assert "comptes.defaut.actif" not in o.faits            # droit manquant = inconnu, jamais « conforme »
        assert o.faits["comptes.mdp.longueur_min"] == 0


def test_certificat_signe_par_autorite():
    ca, kca = autorite("CA")
    c, _ = feuille("bmc", emetteur=ca, cle_emetteur=kca)
    from cryptography.hazmat.primitives import serialization
    f = faits_certificat(c.public_bytes(serialization.Encoding.DER))
    assert f["https.certificat.auto_signe"] is False and f["https.certificat.hachage"] == "sha256"
    assert 85 <= f["https.certificat.jours_restants"] <= 90


def test_auth_refusee(cert):
    c, k = cert
    with ServeurTLS([c], k, faux_bmc(ressources())) as s:
        with pytest.raises(ErreurConnecteur) as e:
            Redfish(cible(s, c), {"utilisateur": "x", "mot_de_passe": "faux"}).collecter()
        assert e.value.cle == "connecteur.redfish.auth_refusee"


def test_empreinte_non_approuvee_rien_envoye(cert):
    c, k = cert
    with ServeurTLS([c], k, faux_bmc(ressources())) as s:
        with pytest.raises(ErreurConnecteur) as e:
            Redfish(cible_autre_empreinte(s), SECRET).collecter()
        assert e.value.cle == "connecteur.redfish.empreinte_differente"
        assert s.recues == []


def test_action_protocole_avec_if_match(cert):
    c, k = cert
    res = ressources()
    with ServeurTLS([c], k, faux_bmc(res)) as s:
        r = Redfish(cible(s, c), SECRET)
        m = "/redfish/v1/Managers/1"
        assert r.lire(m, "redfish.protocole", {"protocole": "IPMI"}) is True
        msg = r.appliquer(m, "redfish.protocole", {"protocole": "IPMI"})
        assert msg == {"fr": "IPMI : True → False", "en": "IPMI: True → False"}
        p = [x for x in s.recues if x["methode"] == "PATCH"]
        assert len(p) == 1 and p[0]["chemin"] == f"{m}/NetworkProtocol"
        assert corps_json(p[0]) == {"IPMI": {"ProtocolEnabled": False}}
        assert p[0]["entetes"].get("If-Match") == 'W/"np-1"'
        assert r.lire(m, "redfish.protocole", {"protocole": "IPMI"}) is False
        deja = r.appliquer(m, "redfish.protocole", {"protocole": "IPMI"})
        assert "rien envoyé" in deja["fr"] and "nothing sent" in deja["en"]
        assert len([x for x in s.recues if x["methode"] == "PATCH"]) == 1
        fuites = [x for x in s.recues if SECRET["mot_de_passe"] in toutes_les_entetes_de(x)]
        assert fuites and all(x["chemin"] == "/redfish/v1/SessionService/Sessions" for x in fuites)


def test_action_politique_et_session(cert):
    c, k = cert
    res = ressources()
    with ServeurTLS([c], k, faux_bmc(res, etag_entete='"acc-7"')) as s:
        r = Redfish(cible(s, c), SECRET)
        m = "/redfish/v1/Managers/1"
        r.appliquer(m, "redfish.compte_politique", {"propriete": "MinPasswordLength", "valeur": 15})
        assert res["/redfish/v1/AccountService"]["MinPasswordLength"] == 15
        r.appliquer(m, "redfish.session_delai", {"valeur": 600})
        assert res["/redfish/v1/SessionService"]["SessionTimeout"] == 600
        assert all(x["entetes"].get("If-Match") == '"acc-7"' for x in s.recues if x["methode"] == "PATCH")
        # durée de verrouillage inférieure à la fenêtre de remise à zéro : refusée avant tout envoi
        res["/redfish/v1/AccountService"]["AccountLockoutCounterResetAfter"] = 900
        with pytest.raises(ErreurConnecteur) as e:
            r.appliquer(m, "redfish.compte_politique", {"propriete": "AccountLockoutDuration", "valeur": 300})
        assert e.value.cle == "connecteur.redfish.parametre_invalide"
        with pytest.raises(ErreurConnecteur) as e:                 # au-delà de MaxPasswordLength (20)
            r.appliquer(m, "redfish.compte_politique", {"propriete": "MinPasswordLength", "valeur": 25})
        assert e.value.cle == "connecteur.redfish.parametre_invalide" and "MaxPasswordLength" in e.value.detail


@pytest.mark.parametrize("action,params", [
    ("redfish.option", {"cle": "x"}),
    ("redfish.protocole", {"protocole": "HTTPS"}),
    ("redfish.protocole", {"protocole": "SSH"}),
    ("redfish.protocole", {"protocole": "IPMI", "actif": True}),
    ("redfish.compte_politique", {"propriete": "Password", "valeur": 1}),
    ("redfish.compte_politique", {"propriete": "MinPasswordLength", "valeur": 4}),
    ("redfish.compte_politique", {"propriete": "MinPasswordLength", "valeur": "12"}),
    ("redfish.session_delai", {"valeur": 86400}),
    ("redfish.session_delai", {"valeur": True}),
])
def test_actions_hors_liste_blanche(cert, action, params):
    c, k = cert
    with ServeurTLS([c], k, faux_bmc(ressources())) as s:
        with pytest.raises(ErreurConnecteur) as e:
            Redfish(cible(s, c), SECRET).appliquer("/redfish/v1/Managers/1", action, params)
        assert e.value.cle in ("connecteur.redfish.action_refusee", "connecteur.redfish.parametre_invalide")
        assert s.recues == []                                 # refus avant toute connexion


def test_objet_inconnu_et_refus_du_bmc(cert):
    c, k = cert
    res = ressources()
    with ServeurTLS([c], k, faux_bmc(copy.deepcopy(res), patch_code=400)) as s:
        r = Redfish(cible(s, c), SECRET)
        with pytest.raises(ErreurConnecteur) as e:
            r.appliquer("/redfish/v1/Managers/2", "redfish.protocole", {"protocole": "IPMI"})
        assert e.value.cle == "connecteur.redfish.objet_inconnu"
        with pytest.raises(ErreurConnecteur) as e:
            r.appliquer("/redfish/v1/Managers/1", "redfish.protocole", {"protocole": "Telnet"})
        assert e.value.cle == "connecteur.redfish.modification_refusee" and "Bad" in e.value.detail


def test_patch_ignore_detecte(cert):
    c, k = cert
    with ServeurTLS([c], k, faux_bmc(ressources(), ignorer_patch=True)) as s:
        with pytest.raises(ErreurConnecteur) as e:
            Redfish(cible(s, c), SECRET).appliquer("/redfish/v1/Managers/1", "redfish.protocole",
                                                   {"protocole": "SSDP"})
        assert e.value.cle == "connecteur.redfish.non_applique"
