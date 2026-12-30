# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur XenAPI (XCP-ng) contre un faux serveur JSON-RPC local (127.0.0.1, données synthétiques) : faits du pool
et des hôtes, erreurs (identifiants, membre non maître, empreinte), actions en liste blanche."""
import json

import pytest
from app.connecteurs import ErreurConnecteur, charger
from outils import ServeurTLS, feuille, pem
from outils_connecteurs import cible, cible_autre_empreinte, corps_json, toutes_les_entetes

SECRET = {"utilisateur": "root", "mot_de_passe": "mdp-xapi-test"}
SESSION = "OpaqueRef:11111111-2222-3333-4444-555555555555"
H1, H2 = "OpaqueRef:aaaaaaaa-0000-0000-0000-000000000001", "OpaqueRef:aaaaaaaa-0000-0000-0000-000000000002"
U1, U2 = "0b8c1a52-1111-4aaa-8bbb-000000000001", "0b8c1a52-1111-4aaa-8bbb-000000000002"
POOL = "OpaqueRef:bbbbbbbb-0000-0000-0000-000000000001"


class FauxXapi:
    def __init__(self):
        cert, _ = feuille("xcp1.example.org", fin_jours=100)            # auto-signé
        self.pem = pem(cert)
        self.hotes = {
            H1: {"uuid": U1, "name_label": "xcp1", "enabled": True,
                 "software_version": {"product_brand": "XCP-ng", "product_version": "8.2.1", "xapi": "1.249"},
                 "https_only": False, "ssl_legacy": True, "ssh_enabled": True, "ssh_enabled_timeout": 0,
                 "logging": {}, "ntp_mode": "Disabled", "ntp_custom_servers": [], "external_auth_type": "AD",
                 "pending_guidances": []},
            H2: {"uuid": U2, "name_label": "xcp2", "software_version": {"product_brand": "XCP-ng",
                                                                        "product_version": "8.3.0"}},
        }
        self.appels: list[str] = []
        self.refus: dict[str, list] = {}

    def route(self, r):
        d = corps_json(r)
        m, p = d["method"], d["params"]
        self.appels.append(m)
        if m in self.refus:
            return 200, {"jsonrpc": "2.0", "id": d["id"], "error": {"code": 1, "message": self.refus[m][0],
                                                                    "data": self.refus[m][1:]}}
        if m == "session.login_with_password":
            if p[:2] != [SECRET["utilisateur"], SECRET["mot_de_passe"]]:
                return 200, {"jsonrpc": "2.0", "id": d["id"],
                             "error": {"code": 1, "message": "SESSION_AUTHENTICATION_FAILED", "data": ["root"]}}
            res = SESSION
        elif p[:1] != [SESSION]:
            return 200, {"jsonrpc": "2.0", "id": d["id"], "error": {"code": 1, "message": "SESSION_INVALID"}}
        else:
            res = self._repondre(m, p[1:])
            if isinstance(res, tuple):
                return 200, {"jsonrpc": "2.0", "id": d["id"], "error": {"code": 1, "message": res[0]}}
        return 200, {"jsonrpc": "2.0", "id": d["id"], "result": res}

    def _repondre(self, m, a):
        if m == "session.logout":
            return None
        if m == "host.get_all":
            return list(self.hotes)
        if m == "host.get_record":
            return self.hotes[a[0]]
        if m == "host.get_by_uuid":
            return next((r for r, h in self.hotes.items() if h["uuid"] == a[0]), ("UUID_INVALID",))
        if m == "host.get_ntp_synchronized":
            return False if a[0] == H1 else ("MESSAGE_METHOD_UNKNOWN",)
        if m == "host.get_server_certificate":
            return self.pem
        if m == "pool.get_all":
            return [POOL]
        if m == "pool.get_record":
            return {"uuid": "9d2c0f4e-0000-4000-8000-00000000abcd", "name_label": "pool-exemple",
                    "ha_enabled": False, "ha_host_failures_to_tolerate": "0", "tls_verification_enabled": False,
                    "wlb_enabled": False, "wlb_verify_cert": False}
        h = self.hotes.get(a[0])
        if m == "host.set_https_only":
            h["https_only"] = a[1]
        elif m == "host.set_ssl_legacy":
            h["ssl_legacy"] = a[1]
        elif m == "host.set_logging":
            h["logging"] = a[1]
        elif m == "host.syslog_reconfigure":
            pass
        elif m == "host.set_ssh_enabled_timeout":
            h["ssh_enabled_timeout"] = a[1]
        elif m == "host.disable_ssh":
            h["ssh_enabled"] = False
        else:
            return ("MESSAGE_METHOD_UNKNOWN",)
        return None


@pytest.fixture
def xapi():
    c, k = feuille()
    faux = FauxXapi()
    with ServeurTLS([c], k, {("POST", "/jsonrpc"): faux.route}) as s:
        s.faux, s.cert = faux, c
        yield s


def connecteur(s, secret=SECRET):
    return charger()["xapi"](cible(s, s.cert), secret)


def ecritures(s):
    return [m for m in s.faux.appels if m.split(".")[1].startswith(("set_", "disable_", "syslog_"))]


def test_type_enregistre():
    t = charger()["xapi"]
    assert t.plateformes == ("xcpng",) and t.port_defaut == 443
    assert set(t.actions) == {"xcp.https_only", "xcp.ssl_legacy", "xcp.syslog_distant", "xcp.ssh_delai",
                              "xcp.ssh_desactiver"}


def test_collecte(xapi):
    objets = connecteur(xapi).collecter()
    assert [(o.type, o.ref) for o in objets] == [("xcp_pool", "9d2c0f4e-0000-4000-8000-00000000abcd"),
                                                 ("xcp_hote", U1), ("xcp_hote", U2)]
    p, h1, h2 = (o.faits for o in objets)
    assert objets[0].nom == "pool-exemple" and p["pool.hotes"] == 2
    assert p["ha.actif"] is False and p["ha.pannes_tolerees"] == 0 and p["tls.verification"] is False
    assert h1["version.produit"] == "XCP-ng" and h1["version.produit_version"] == "8.2.1"
    assert h1["http.port80_ferme"] is False and h1["tls.ssl_legacy"] is True and h1["ssh.actif"] is True
    assert h1["ssh.delai_coupure"] == 0 and h1["journal.syslog_distant"] == "" and h1["ntp.mode"] == "Disabled"
    assert h1["ntp.synchronise"] is False and h1["auth.externe"] == "AD" and h1["maj.consignes_en_attente"] == []
    assert h1["certificat.autosigne"] is True and 98 <= h1["certificat.jours_restants"] <= 100
    assert h1["certificat.cle_type"] == "ec" and h1["certificat.signature_hachage"] == "sha256"
    assert "ntp.synchronise" not in h2 and "ssh.actif" not in h2          # version qui ne les expose pas : inconnu
    tout = json.dumps([o.faits for o in objets])
    assert "BEGIN CERTIFICATE" not in tout and SECRET["mot_de_passe"] not in tout
    assert ecritures(xapi) == [] and xapi.faux.appels[-1] == "session.logout"


def test_identifiants_refuses(xapi):
    with pytest.raises(ErreurConnecteur) as e:
        connecteur(xapi, {"utilisateur": "root", "mot_de_passe": "faux"}).collecter()
    assert e.value.cle == "connecteur.xapi.auth_refusee"


def test_membre_non_maitre(xapi):
    xapi.faux.refus["session.login_with_password"] = ["HOST_IS_SLAVE", "192.0.2.10"]
    with pytest.raises(ErreurConnecteur) as e:
        connecteur(xapi).collecter()
    assert e.value.cle == "connecteur.xapi.hote_esclave" and "192.0.2.10" in e.value.detail


def test_empreinte_non_approuvee_rien_envoye(xapi):
    with pytest.raises(ErreurConnecteur) as e:
        charger()["xapi"](cible_autre_empreinte(xapi), SECRET).collecter()
    assert e.value.cle == "connecteur.xapi.empreinte_differente"
    assert xapi.recues == [] and SECRET["mot_de_passe"] not in toutes_les_entetes(xapi)


@pytest.mark.parametrize("action,params,champ,avant,apres", [
    ("xcp.https_only", {"valeur": True}, "https_only", False, True),
    ("xcp.ssl_legacy", {"valeur": False}, "ssl_legacy", True, False),
    ("xcp.ssh_delai", {"valeur": 3600}, "ssh_enabled_timeout", 0, 3600),
    ("xcp.ssh_desactiver", {}, "ssh_enabled", True, False),
])
def test_actions(xapi, action, params, champ, avant, apres):
    c = connecteur(xapi)
    assert c.lire(U1, action, params) == avant
    m = c.appliquer(U1, action, params)
    assert m["fr"].startswith(f"hôte {U1} : ") and m["en"].startswith(f"host {U1}: ")
    assert xapi.faux.hotes[H1][champ] == apres


def test_action_syslog(xapi):
    xapi.faux.hotes[H1]["logging"] = {"autre": "x"}
    c = connecteur(xapi)
    assert c.lire(U1, "xcp.syslog_distant", {"destination": "syslog.example.org"}) == ""
    c.appliquer(U1, "xcp.syslog_distant", {"destination": "syslog.example.org"})
    assert xapi.faux.hotes[H1]["logging"] == {"autre": "x", "syslog_destination": "syslog.example.org"}
    assert ecritures(xapi) == ["host.set_logging", "host.syslog_reconfigure"]


@pytest.mark.parametrize("ref,action,params", [
    (U1, "xcp.https_only", {"valeur": False}),                         # rouvrir le port 80 : interdit
    (U1, "xcp.ssl_legacy", {"valeur": True}),                          # réactiver l'ancien SSL : interdit
    (U1, "xcp.ssh_delai", {"valeur": 0}),                              # 0 = jamais : refusé
    (U1, "xcp.ssh_delai", {"valeur": 10 ** 9}),
    (U1, "xcp.syslog_distant", {"destination": "a b; rm -rf /"}),
    (U1, "xcp.syslog_distant", {"destination": ""}),
    (U1, "xcp.ssh_desactiver", {"valeur": True}),                      # paramètre en trop
    ("OpaqueRef:x", "xcp.https_only", {"valeur": True}),               # objet : uuid attendu
    (U1, "xcp.option", {"cle": "x"}),                                  # action inconnue
])
def test_action_refusee_rien_envoye(xapi, ref, action, params):
    with pytest.raises(ErreurConnecteur) as e:
        connecteur(xapi).appliquer(ref, action, params)
    assert e.value.cle in ("connecteur.xapi.parametre_invalide", "connecteur.action_absente")
    assert xapi.recues == []                                           # refus avant toute connexion


def test_action_refusee_par_xapi(xapi):
    xapi.faux.refus["host.set_https_only"] = ["RBAC_PERMISSION_DENIED"]
    with pytest.raises(ErreurConnecteur) as e:
        connecteur(xapi).appliquer(U1, "xcp.https_only", {"valeur": True})
    assert e.value.cle == "connecteur.xapi.auth_refusee" and xapi.faux.hotes[H1]["https_only"] is False
