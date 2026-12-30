# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur Proxmox VE contre un faux serveur local (127.0.0.1, données synthétiques) : faits du datacenter et des
nœuds, authentification par jeton et par ticket, erreurs, actions du pare-feu (liste blanche)."""
import json
import time
from urllib.parse import parse_qs

import pytest
from app.connecteurs import ErreurConnecteur, charger
from outils import ServeurTLS, feuille
from outils_connecteurs import cible, cible_autre_empreinte, toutes_les_entetes

JETON = {"jeton_id": "audit@pve!konfora", "jeton": "0b2f6a1c-1111-4222-8333-944455556666"}
FIN = int(time.time()) + 200 * 86400


def _ok(data):
    return lambda r: (200, {"data": data})


class FauxPVE:
    """État minimal d'un datacenter de deux nœuds (pve1 en ligne, pve2 hors ligne)."""

    def __init__(self):
        self.fw_cluster = {"digest": "a" * 40, "policy_in": "ACCEPT"}
        self.fw_noeud = {"digest": "b" * 40, "tcpflags": 0}
        self.routes = {
            ("GET", "/api2/json/version"): _ok({"release": "9.3", "version": "9.3.1"}),
            ("GET", "/api2/json/nodes"): _ok([{"node": "pve1", "status": "online"},
                                              {"node": "pve2", "status": "offline"}]),
            ("GET", "/api2/json/cluster/status"): _ok([
                {"type": "cluster", "name": "dc-exemple", "quorate": 1, "nodes": 2},
                {"type": "node", "name": "pve1", "online": 1}]),
            ("GET", "/api2/json/cluster/options"): _ok({"migration": {"type": "insecure"},
                                                        "http_proxy": "http://u:secret@proxy.example.org"}),
            ("GET", "/api2/json/cluster/firewall/options"): lambda r: (200, {"data": dict(self.fw_cluster)}),
            ("PUT", "/api2/json/cluster/firewall/options"): self._put(self.fw_cluster),
            ("GET", "/api2/json/cluster/firewall/rules"): _ok([{"enable": 1, "type": "in", "action": "ACCEPT"},
                                                               {"enable": 0, "type": "in", "action": "DROP"}]),
            ("GET", "/api2/json/access/domains"): _ok([{"realm": "pam", "type": "pam"},
                                                       {"realm": "pve", "type": "pve"},
                                                       {"realm": "ad", "type": "ad", "tfa": "oath"}]),
            ("GET", "/api2/json/access/users"): _ok([
                {"userid": "root@pam", "enable": 1, "expire": 0,
                 "tokens": [{"tokenid": "plein", "privsep": 0}]},
                {"userid": "alice@pve", "enable": 1, "tokens": [{"tokenid": "lecture", "privsep": 1,
                                                                 "expire": FIN}]},
                {"userid": "bob@ad", "enable": 1},
                {"userid": "ancien@pve", "enable": 0}]),
            ("GET", "/api2/json/access/tfa"): _ok([{"userid": "alice@pve", "entries": [{"type": "totp", "id": "x"}]},
                                                   {"userid": "root@pam", "entries": [{"type": "recovery"}]}]),
            ("GET", "/api2/json/cluster/backup"): _ok([]),
            ("GET", "/api2/json/cluster/ha/resources"): (lambda r: (403, {"data": None})),
            ("GET", "/api2/json/nodes/pve1/version"): _ok({"release": "9.3", "version": "9.3.1"}),
            ("GET", "/api2/json/nodes/pve1/subscription"): _ok({"status": "notfound", "serverid": "SECRETID"}),
            ("GET", "/api2/json/nodes/pve1/apt/repositories"): _ok({
                "errors": [], "standard-repos": [{"handle": "enterprise", "status": 0},
                                                 {"handle": "no-subscription", "status": 1},
                                                 {"handle": "test", "status": 1}]}),
            ("GET", "/api2/json/nodes/pve1/apt/update"): _ok([{"Package": "pve-manager", "Origin": "Proxmox"},
                                                              {"Package": "openssl", "Origin": "Debian"}]),
            ("GET", "/api2/json/nodes/pve1/firewall/options"): lambda r: (200, {"data": dict(self.fw_noeud)}),
            ("PUT", "/api2/json/nodes/pve1/firewall/options"): self._put(self.fw_noeud),
            ("GET", "/api2/json/nodes/pve1/dns"): _ok({"dns1": "192.0.2.53", "search": "example.org"}),
            ("GET", "/api2/json/nodes/pve1/time"): _ok({"timezone": "Europe/Paris", "time": 1}),
            ("GET", "/api2/json/nodes/pve1/services"): _ok([
                {"service": "pve-firewall", "active-state": "inactive", "unit-state": "enabled"},
                {"service": "chrony", "active-state": "active", "unit-state": "enabled"},
                {"service": "sshd", "active-state": "active", "unit-state": "enabled"}]),
            ("GET", "/api2/json/nodes/pve1/certificates/info"): _ok([
                {"filename": "pve-root-ca.pem", "subject": "/CN=Proxmox Virtual Environment/OU=x/O=PVE Cluster "
                                                           "Manager CA", "notafter": FIN},
                {"filename": "pve-ssl.pem", "issuer": "/CN=Proxmox Virtual Environment/OU=x/O=PVE Cluster "
                                                      "Manager CA", "notafter": FIN,
                 "public-key-type": "rsaEncryption", "public-key-bits": 2048}]),
            ("GET", "/api2/json/nodes/pve1/status"): _ok({"boot-info": {"mode": "efi", "secureboot": 0}}),
        }

    @staticmethod
    def _put(etat):
        def f(r):
            corps = {k: v[0] for k, v in parse_qs(r["corps"].decode()).items()}
            if corps.get("digest") not in (None, etat.get("digest")):
                return 500, {"data": None, "message": "detected modified configuration"}
            for k, v in corps.items():
                if k != "digest":
                    etat[k] = int(v) if v in ("0", "1") else v
            return 200, {"data": None}
        return f


@pytest.fixture
def pve():
    c, k = feuille()
    faux = FauxPVE()
    with ServeurTLS([c], k, faux.routes) as s:
        s.faux, s.cert = faux, c
        yield s


def connecteur(s, secret=JETON):
    return charger()["proxmox"](cible(s, s.cert), secret)


def test_type_enregistre():
    t = charger()["proxmox"]
    assert t.plateformes == ("proxmox",) and t.port_defaut == 8006
    assert set(t.actions) == {"pve.parefeu_cluster", "pve.parefeu_noeud"}


def test_collecte_par_jeton(pve):
    objets = connecteur(pve).collecter()
    assert [(o.type, o.ref) for o in objets] == [("pve_cluster", "datacenter"), ("pve_noeud", "pve1"),
                                                 ("pve_noeud", "pve2")]
    dc, n1, n2 = (o.faits for o in objets)
    assert objets[0].nom == "dc-exemple"
    assert dc["parefeu.actif"] is False                      # enable absent : défaut 0 du schéma
    assert dc["parefeu.politique_entree"] == "ACCEPT" and dc["parefeu.regles_actives"] == 1
    assert dc["migration.type"] == "insecure" and dc["options.texte_consentement"] is False
    assert dc["cluster.quorum"] is True and dc["cluster.noeuds_hors_ligne"] == 1
    assert dc["auth.domaines_tfa"] == ["ad"]
    assert dc["utilisateurs.root_pam.actif"] is True and dc["utilisateurs.root_pam.tfa"] is False  # recovery seul
    assert dc["utilisateurs.actifs_sans_tfa"] == ["root@pam"]   # bob@ad couvert par le domaine, ancien inactif
    assert dc["jetons.privileges_complets"] == ["root@pam!plein"]
    assert dc["jetons.sans_expiration"] == ["root@pam!plein"]
    assert dc["sauvegarde.taches_actives"] == 0
    assert "ha.ressources" not in dc                         # 403 : fait inconnu
    assert "jetons.politique.expiration_requise" not in dc
    assert n1["depots.standard_actifs"] == ["no-subscription", "test"] and n1["depots.officiel_actif"] is True
    assert n1["maj.en_attente"] == 2 and n1["maj.proxmox_en_attente"] == 1
    assert n1["parefeu.actif"] is True and n1["parefeu.tcpflags"] is False
    assert n1["service.pve-firewall.actif"] is False and n1["heure.ntp_actif"] is True
    assert n1["dns.serveurs"] == 1 and n1["abonnement.statut"] == "notfound"
    assert n1["certificat.interface.personnalise"] is False
    assert n1["certificat.interface.emis_par_ca_cluster"] is True
    assert 198 <= n1["certificat.interface.jours_restants"] <= 200 and n1["certificat.interface.cle_bits"] == 2048
    assert n1["demarrage.mode"] == "efi" and n1["demarrage.secureboot"] is False
    assert n2 == {"noeud.en_ligne": False}
    tout = json.dumps([o.faits for o in objets])
    assert "secret" not in tout and "SECRETID" not in tout   # proxy à identifiants et serverid jamais recopiés
    r0 = pve.recues[0]
    assert r0["entetes"]["Authorization"] == "PVEAPIToken=audit@pve!konfora=" + JETON["jeton"]
    assert all(r["methode"] == "GET" for r in pve.recues)    # collecte en lecture seule


def test_collecte_par_ticket_et_csrf(pve):
    pve.routes[("POST", "/api2/json/access/ticket")] = _ok({"ticket": "PVE:audit@pve:TICKET", "CSRFPreventionToken":
                                                            "CSRF123"})
    c = connecteur(pve, {"utilisateur": "audit@pve", "mot_de_passe": "mdp-de-test"})
    c.collecter()
    assert parse_qs(pve.recues[0]["corps"].decode()) == {"username": ["audit@pve"], "password": ["mdp-de-test"]}
    assert all(r["entetes"].get("Cookie") == "PVEAuthCookie=PVE:audit@pve:TICKET" for r in pve.recues[1:])
    assert c.appliquer("datacenter", "pve.parefeu_cluster", {"cle": "enable", "valeur": True})
    put = next(r for r in pve.recues if r["methode"] == "PUT")
    assert put["entetes"]["CSRFPreventionToken"] == "CSRF123"


def test_auth_refusee(pve):
    pve.routes[("GET", "/api2/json/version")] = lambda r: (401, {"data": None})
    with pytest.raises(ErreurConnecteur) as e:
        connecteur(pve).collecter()
    assert e.value.cle == "connecteur.proxmox.auth_refusee"


def test_jeton_mal_forme_rien_envoye(pve):
    with pytest.raises(ErreurConnecteur) as e:
        connecteur(pve, {"jeton": "pas-un-jeton"}).collecter()
    assert e.value.cle == "connecteur.proxmox.auth_refusee" and pve.recues == []


def test_empreinte_non_approuvee_rien_envoye(pve):
    c = charger()["proxmox"](cible_autre_empreinte(pve), JETON)
    with pytest.raises(ErreurConnecteur) as e:
        c.collecter()
    assert e.value.cle == "connecteur.proxmox.empreinte_differente"
    assert pve.recues == [] and JETON["jeton"] not in toutes_les_entetes(pve)


def test_action_parefeu_cluster(pve):
    c = connecteur(pve)
    assert c.lire("datacenter", "pve.parefeu_cluster", {"cle": "enable", "valeur": True}) is False
    assert c.lire("datacenter", "pve.parefeu_cluster", {"cle": "policy_in", "valeur": "DROP"}) == "ACCEPT"
    m = c.appliquer("datacenter", "pve.parefeu_cluster", {"cle": "policy_in", "valeur": "DROP"})
    assert m == {"fr": "pare-feu du datacenter : policy_in = DROP", "en": "datacenter firewall: policy_in = DROP"}
    assert pve.faux.fw_cluster["policy_in"] == "DROP"
    put = next(r for r in pve.recues if r["methode"] == "PUT")
    assert parse_qs(put["corps"].decode()) == {"policy_in": ["DROP"], "digest": ["a" * 40]}
    c.appliquer("datacenter", "pve.parefeu_cluster", {"cle": "enable", "valeur": True})
    assert pve.faux.fw_cluster["enable"] == 1


def test_action_parefeu_noeud(pve):
    c = connecteur(pve)
    assert c.lire("pve1", "pve.parefeu_noeud", {"cle": "tcpflags", "valeur": True}) is False
    c.appliquer("pve1", "pve.parefeu_noeud", {"cle": "tcpflags", "valeur": True})
    assert pve.faux.fw_noeud["tcpflags"] == 1


@pytest.mark.parametrize("ref,action,params", [
    ("datacenter", "pve.parefeu_cluster", {"cle": "policy_out", "valeur": "DROP"}),     # hors liste blanche
    ("datacenter", "pve.parefeu_cluster", {"cle": "policy_in", "valeur": "ALLOW"}),     # valeur hors enum
    ("datacenter", "pve.parefeu_cluster", {"cle": "enable", "valeur": "1; rm"}),        # type
    ("datacenter", "pve.parefeu_cluster", {"cle": "enable", "valeur": True, "x": 1}),   # paramètre en trop
    ("pve1", "pve.parefeu_cluster", {"cle": "enable", "valeur": True}),                 # mauvais objet
    ("pve1/../x", "pve.parefeu_noeud", {"cle": "enable", "valeur": True}),              # nom de nœud
    ("pve1", "pve.parefeu_noeud", {"cle": "nf_conntrack_max", "valeur": True}),
    ("pve1", "pve.option", {"cle": "enable", "valeur": True}),                          # action inconnue
])
def test_action_refusee_rien_ecrit(pve, ref, action, params):
    with pytest.raises(ErreurConnecteur) as e:
        connecteur(pve).appliquer(ref, action, params)
    assert e.value.cle in ("connecteur.proxmox.parametre_invalide", "connecteur.action_absente")
    assert not any(r["methode"] == "PUT" for r in pve.recues)


def test_modification_concurrente_refusee(pve):
    def changer(r):
        pve.faux.fw_cluster["digest"] = "c" * 40        # quelqu'un modifie le fichier entre la lecture et l'écriture
        return 200, {"data": dict(pve.faux.fw_cluster, digest="a" * 40)}
    pve.routes[("GET", "/api2/json/cluster/firewall/options")] = changer
    with pytest.raises(ErreurConnecteur) as e:
        connecteur(pve).appliquer("datacenter", "pve.parefeu_cluster", {"cle": "enable", "valeur": True})
    assert e.value.cle == "connecteur.proxmox.action_refusee" and "enable" not in pve.faux.fw_cluster
