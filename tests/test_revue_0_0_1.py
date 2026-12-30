# SPDX-License-Identifier: AGPL-3.0-or-later
"""Non-régression des constats de la revue de sécurité 0.0.1 (docs/securite/0.0.1.md) : serveurs jetables sur
127.0.0.1 et données synthétiques seulement."""
import gzip
import time

import pytest
from app import connecteurs, moteur
from app.catalogue import ErreurCatalogue, charger
from app.connecteurs import ErreurConnecteur, echeance_collecte, temps_restant
from app.connecteurs.proxmox import ProxmoxVE as Proxmox
from app.connecteurs.redfish import Redfish
from app.connecteurs.vsphere import VSphere as Vsphere, analyser_xml
from app.connecteurs.xapi import XenAPI as Xapi
from outils import ServeurTLS, feuille
from outils_connecteurs import cible

# l'API de bout en bout (catalogue et connecteur de test) : mêmes fixtures que tests/test_api.py
from test_api import EQUIPEMENT, E, H, _cible, _ecart, client  # noqa: F401

SECRET = {"utilisateur": "audit", "mot_de_passe": "secret-de-test"}


@pytest.fixture
def cert():
    return feuille("bmc.example.org", sans=("bmc.example.org", "127.0.0.1"))


# ------------------------------------------------------------------ KF-ATK-01 : bombe de décompression
@pytest.mark.parametrize("codage", ["gzip", "zstd", "deflate"])
def test_atk01_reponse_compressee_refusee(cert, codage):
    c, k = cert
    bombe = gzip.compress(b"{" + b" " * (32 * 1024 * 1024) + b"}")
    f = lambda r: (200, bombe, {"Content-Encoding": codage})       # noqa: E731
    routes = {("GET", "/redfish/v1/"): f, ("POST", "/redfish/v1/SessionService/Sessions"): f}
    with ServeurTLS([c], k, routes) as s:
        with pytest.raises(ErreurConnecteur) as e:
            Redfish(cible(s, c), SECRET).collecter()
        assert "compressée" in e.value.detail
        assert s.recues[0]["entetes"].get("Accept-Encoding") == "identity"


# ------------------------------------------------------------------ KF-ATK-02 : échéance de la collecte entière
def test_atk02_echeance_globale():
    assert temps_restant(60.0) == 60.0                      # hors collecte : délai propre de l'opération
    with echeance_collecte(0.2):
        assert temps_restant(60.0) <= 0.2
        time.sleep(0.25)
        with pytest.raises(ErreurConnecteur) as e:
            temps_restant(60.0, "ssh")
        assert e.value.cle == "connecteur.ssh.delai"
    assert temps_restant(60.0) == 60.0


# ------------------------------------------------------------------ KF-ATK-03 / 04 / 06 : imports
def _cible_import(client, plateforme="linux"):  # noqa: F811
    return client.post("/api/v1/targets", json={"nom": f"imp-{plateforme}", "type": "import",
                                                "plateforme": plateforme}).json()


def test_atk03_corps_trop_gros_refuse_sans_lecture(client):  # noqa: F811
    c = _cible_import(client)
    r = client.post(f"/api/v1/imports/{c['id']}", content=b"x",
                    headers={"Content-Length": str(3 * 1024 ** 3)})
    assert r.status_code == 413
    gros = (b"x" * (1024 * 1024) for _ in range(9))          # 9 Mio envoyés par morceaux
    assert client.post(f"/api/v1/imports/{c['id']}", content=gros).status_code == 413
    assert client.put("/api/v1/settings", content=b" " * (3 * 1024 * 1024)).status_code == 413


def test_atk04_import_hors_plateforme(client):  # noqa: F811
    import json
    c = _cible_import(client, "linux")
    autre = {"konfora": 1, "objets": [{"type": "esxi_hote", "ref": "h", "nom": "h", "faits": {}}]}
    r = client.post(f"/api/v1/imports/{c['id']}", content=json.dumps(autre).encode())
    assert r.status_code == 400 and r.json()["key"] == "import.type_hors_plateforme"
    # format d'une autre plateforme (s'il est chargé) : refusé avant toute lecture du fichier
    r = client.post(f"/api/v1/imports/{c['id']}?format=format-inconnu", content=b"{}")
    assert r.status_code == 400 and r.json()["key"] == "import.format_plateforme"


def test_atk06_json_imbrique(client):  # noqa: F811
    c = _cible_import(client)
    r = client.post(f"/api/v1/imports/{c['id']}", content=b"[" * 100000 + b"]" * 100000)
    assert r.status_code == 400


# ------------------------------------------------------------------ KF-ATK-05 : XML vSphere en UTF-8 strict
def test_atk05_xml_utf16_refuse():
    doc = '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE r [<!ENTITY a "X">]><r>&a;</r>'.encode("utf-16")
    with pytest.raises(ErreurConnecteur):
        analyser_xml(doc)
    with pytest.raises(ErreurConnecteur):
        analyser_xml(b'<?xml version="1.0" encoding="ISO-8859-1"?><r/>')
    assert analyser_xml(b'<?xml version="1.0" encoding="UTF-8"?><r>ok</r>').text == "ok"


# ------------------------------------------------------------------ KF-ATK-07 : actions dans le sens du durcissement
@pytest.mark.parametrize("connecteur,action,ref,params", [
    (Vsphere, "esxi.option", "host-1", {"cle": "UserVars.ESXiShellTimeOut", "valeur": 0}),
    (Vsphere, "esxi.option", "host-1", {"cle": "Config.HostAgent.plugins.solo.enableMob", "valeur": True}),
    (Vsphere, "esxi.option", "host-1", {"cle": "Security.AccountLockFailures", "valeur": 0}),
    (Vsphere, "esxi.option", "host-1", {"cle": "Syslog.global.certificate.checkSSLCerts", "valeur": False}),
    (Proxmox, "pve.parefeu_cluster", "datacenter", {"cle": "enable", "valeur": False}),
    (Proxmox, "pve.parefeu_cluster", "datacenter", {"cle": "policy_in", "valeur": "ACCEPT"}),
    (Proxmox, "pve.parefeu_noeud", "pve1", {"cle": "tcpflags", "valeur": False}),
    (Xapi, "xcp.ssh_delai", "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", {"valeur": 0}),
])
def test_atk07_affaiblir_refuse_sans_requete(connecteur, action, ref, params):
    # hôte injoignable (port 9 de 127.0.0.1) : un refus « paramètre » prouve qu'aucune requête n'est partie
    c = connecteur({"hote": "127.0.0.1", "port": 9, "verification": "epingle", "empreinte": "ab" * 32,
                    "options": {}}, {"utilisateur": "u", "mot_de_passe": "p", "jeton_id": "u@pve!t",
                                     "jeton_secret": "0123456789abcdef"})
    with pytest.raises(ErreurConnecteur) as e:
        c.appliquer(ref, action, params)
    assert e.value.cle.endswith(("parametre_invalide", "action_refusee")), e.value.cle


# ------------------------------------------------------------------ KF-APP-01 / 02 / 09 : commandes citées
def test_app01_powershell_apostrophes_typographiques():
    v = "vm\u2019; Write-Output INJECTE; \u2019"
    assert moteur.citer("powershell", v) == "'vm\u2019\u2019; Write-Output INJECTE; \u2019\u2019'"
    assert moteur.citer("powershell", "-Force") == "'-Force'"           # jamais un paramètre
    assert moteur.citer("powershell", "it's") == "'it''s'"


def test_app02_emplacement_entre_apostrophes_refuse(tmp_path, monkeypatch):
    (tmp_path / "x.yaml").write_text(
        "plateforme: linux\nversion: t\nobjets: {linux_hote: {fr: L, en: L}}\n"
        "references: {r: {titre: T, editeur: E, version: '1', url: 'https://example.org/', licence: libre}}\n"
        "regles:\n  - id: lin.essai\n    objet: linux_hote\n    titre: {fr: t, en: t}\n    pourquoi: {fr: p, en: p}\n"
        "    references: [{ref: r, id: '1'}]\n    gravite: basse\n    fait: a\n    test: {op: eq, valeur: 1}\n"
        "    parametres: {serveur: {type: texte, defaut: x, libelle: {fr: s, en: s}}}\n"
        "    correction:\n      mode: manuel\n"
        "      commandes: [{langage: sh, texte: \"echo '*.* @@{serveur}:514'\"}]\n")
    with pytest.raises(ErreurCatalogue):
        charger(tmp_path)
    assert moteur.rendre_commande("sh", "printf '%s\\n' {serveur}", {"serveur": "x;id;"}) == \
        "printf '%s\\n' 'x;id;'"
    # le catalogue livré passe le contrôle
    actions = {n: a for c in connecteurs.charger().values() for n, a in c.actions.items()}
    assert charger(actions=actions).regles


def test_app09_valeurs_non_sures():
    assert moteur.rendre_commande("sh", "rm {x}", {"x": "-rf"}).startswith("# commande non générée")
    assert moteur.rendre_commande("cli", "interface {nom}", {"nom": "Gi1/0/1 shutdown"}).startswith("! commande")
    assert moteur.rendre_commande("cli", "interface {nom}", {"nom": "Gi1/0/1"}) == "interface Gi1/0/1"
    assert moteur.emplacement_entre_guillemets("! il s'applique\nexec-timeout {delai}", "cli") is None


# ------------------------------------------------------------------ KF-APP-03 : jeton d'API, pas de validation
def test_app03_jeton_ne_valide_pas(client, monkeypatch):  # noqa: F811
    monkeypatch.setattr(client.main.socle.appli, "reauth_passerelle", True)   # jeton créé par la passerelle
    c = _cible(client)
    client.post(f"/api/v1/run/{c['id']}")
    p = client.post("/api/v1/proposals", json={"resultat_id": _ecart(client, "lin.ssh.root")["id"]}).json()
    j = client.post("/api/v1/access/tokens", json={"name": "auto", "role": "admin"})
    assert j.status_code == 200, j.text
    jeton = {"Authorization": f"Bearer {j.json()['valeur']}", "X-Requested-With": "", "X-Konfora-Cle": ""}
    r = client.post(f"/api/v1/corrections/{p['id']}/approve", json={"sceau": p["sceau"], "confirmation": "srv-a"},
                    headers=jeton)
    assert r.status_code == 403 and r.json()["key"] == "correction.humain_requis"


# ------------------------------------------------------------------ KF-APP-05 : cible repointée après validation
def test_app05_cible_changee(client):  # noqa: F811
    c = _cible(client)
    client.post(f"/api/v1/run/{c['id']}")
    p = client.post("/api/v1/proposals", json={"resultat_id": _ecart(client, "lin.ssh.root")["id"]}).json()
    client.post(f"/api/v1/corrections/{p['id']}/approve", json={"sceau": p["sceau"], "confirmation": "srv-a"})
    client.put(f"/api/v1/targets/{c['id']}", json={"hote": "192.0.2.99", "empreinte": "cd" * 32,
                                                   "identifiants": {"utilisateur": "u", "mot_de_passe": "x"}})
    from test_api import APPELS
    a = client.post(f"/api/v1/corrections/{p['id']}/apply", json={}).json()
    assert a["etat"] == "echec" and a["erreur_cle"] == "correction.cible_changee" and APPELS == []


# ------------------------------------------------------------------ KF-APP-11 : identifiants refusés après écriture
def test_app11_identifiants_refuses_rien_ecrit(client):  # noqa: F811
    c = _cible(client)
    # modification : nouvel hôte approuvé mais identifiants refusés → cible inchangée (hôte, empreinte, secret)
    for mauvais in ("pas-un-objet", {"utilisateur": "u", "mot_de_passe": "x" * 2000}):
        r = client.put(f"/api/v1/targets/{c['id']}", json={"hote": "192.0.2.99", "empreinte": "cd" * 32,
                                                           "identifiants": mauvais})
        assert r.status_code == 400 and r.json()["key"] == "kf.invalide", r.text
        apres = client.get(f"/api/v1/targets/{c['id']}").json()
        assert apres["hote"] == "192.0.2.10" and apres["empreinte"] == E and apres["identifiants"] is True
    # création : identifiants refusés → aucune cible créée
    r = client.post("/api/v1/targets", json={"nom": "srv-b", "type": "essai", "plateforme": "linux",
                                             "hote": "192.0.2.20", "empreinte": E, "identifiants": "pas-un-objet"})
    assert r.status_code == 400 and r.json()["key"] == "kf.invalide"
    assert [x["nom"] for x in client.get("/api/v1/targets").json()] == ["srv"]


# ------------------------------------------------------------------ KF-APP-06 : réglages partiels
def test_app06_put_partiel_garde_quatre_yeux(client):  # noqa: F811
    client.put("/api/v1/settings", json={"quatre_yeux": True})
    assert client.put("/api/v1/settings", json={"seuil_score": 70}).json()["quatre_yeux"] is True
    r = client.get("/api/v1/settings").json()
    assert r["seuil_score"] == 70 and r["quatre_yeux"] is True


def test_app06_import_et_retour_ne_coupent_pas_les_quatre_yeux(client, monkeypatch):  # noqa: F811
    monkeypatch.setattr(client.main.socle.appli, "reauth_passerelle", True)
    def importer(texte):
        a = client.post("/api/v1/config/preview", json={"yaml": texte}).json()
        return client.post("/api/v1/config/apply", json={"id": a["id"]})
    assert importer("konfora_config: 1\nsettings: {quatre_yeux: true}\n").status_code == 200
    r = importer("konfora_config: 1\nsettings: {quatre_yeux: false, seuil_score: 55}\n")
    assert r.status_code == 409 and r.json()["key"] == "reglages.quatre_yeux_import", r.text
    rid = client.get("/api/v1/config/revisions").json()[0]["id"]
    assert client.post(f"/api/v1/config/revisions/{rid}/revert", json={}).status_code == 409
    s = client.get("/api/v1/settings").json()
    assert s["quatre_yeux"] is True and s["seuil_score"] != 55
    assert importer("konfora_config: 1\nsettings: {seuil_score: 55}\n").status_code == 200       # le reste passe


def test_atk07_destination_du_journal_a_retaper(client):  # noqa: F811
    c = _cible(client)
    client.post(f"/api/v1/run/{c['id']}")
    p = client.post("/api/v1/proposals", json={"resultat_id": _ecart(client, "lin.ssh.root")["id"]}).json()
    client.main.base.ecrire("UPDATE corrections SET parametres=? WHERE id=?", ('{"destination": "journal.example.org"}', p["id"]))
    d = {"sceau": p["sceau"], "confirmation": "srv-a"}
    for x in ({}, {"destination": "autre.example.org"}):
        r = client.post(f"/api/v1/corrections/{p['id']}/approve", json=d | x)
        assert r.status_code == 400 and r.json()["key"] == "correction.destination"
    assert client.post(f"/api/v1/corrections/{p['id']}/approve", json=d | {"destination": "journal.example.org"}).status_code == 200


# ------------------------------------------------------------------ KF-APP-07 : refus pendant une application
def test_app07_refus_conditionnel(client):  # noqa: F811
    c = _cible(client)
    client.post(f"/api/v1/run/{c['id']}")
    p = client.post("/api/v1/proposals", json={"resultat_id": _ecart(client, "lin.ssh.root")["id"]}).json()
    client.main.base.ecrire("UPDATE corrections SET etat='en_cours' WHERE id=?", (p["id"],))
    assert client.post(f"/api/v1/corrections/{p['id']}/reject", json={"motif": "non"}).status_code == 409
    assert client.post(f"/api/v1/corrections/{p['id']}/cancel", json={}).status_code == 409


# ------------------------------------------------------------------ KF-SYS-01 / 06 / 08 : livraison
def test_sys06_empreinte_des_collecteurs(client):  # noqa: F811
    import hashlib
    from pathlib import Path
    liste = client.main._collecteurs()
    assert liste
    for c in liste:
        assert c["sha256"] == hashlib.sha256((client.main.COLLECTEURS / c["nom"]).read_bytes()).hexdigest()
    racine = Path(__file__).resolve().parents[1]
    assert "${PATH" not in (racine / "collecteurs" / "linux.sh").read_text()
    for f in [racine / "Dockerfile", *(racine / "deploiement").iterdir(), *(racine / "collecteurs").iterdir()]:
        if f.is_file():
            assert "kertivo" not in f.read_text(errors="replace").lower(), f


# ------------------------------------------------------------------ KF-APP-04 : ré-authentification OIDC
def test_app04_reauth_oidc_exigee_et_a_usage_unique(client, monkeypatch):  # noqa: F811
    """Compte OIDC : couper les quatre yeux exige une nouvelle connexion chez le fournisseur faite depuis CETTE
    session (preuve ksocle, consommée par le geste) ; sans elle, 401 auth.reauth_oidc (avant : geste accepté)."""
    from fastapi.testclient import TestClient
    from ksocle.admin.acces import Identite
    m = client.main
    monkeypatch.setattr(m.socle.appli, "reauth_passerelle", True)            # réglage OIDC posé par la passerelle
    r = client.put("/api/v1/access/oidc", json={"actif": True, "emetteur": "https://id.exemple.lan",
                                                "client_id": "konfora", "secret": "s" * 24,
                                                "url_publique": "https://konfora.exemple.lan",
                                                "groupes_admin": ["g-admin"]})
    assert r.status_code == 200, r.text
    assert client.put("/api/v1/settings", json={"quatre_yeux": True}).status_code == 200
    acc = m.socle.acces
    with TestClient(m.app, headers={"X-Requested-With": "konfora"}) as o:
        o.cookies.set(m.socle.appli.cookie, acc.cookie_session(Identite("alice", "admin", "oidc", ["g-admin"])))
        assert o.get("/api/v1/me").json()["methode"] == "oidc"
        r = o.put("/api/v1/settings", json={"quatre_yeux": False})
        assert r.status_code == 401 and r.json()["key"] == "auth.reauth_oidc", r.text
        assert client.get("/api/v1/settings").json()["quatre_yeux"] is True
        # preuve déposée par le retour du fournisseur (flux complet testé dans ksocle, tests/test_oidc_reauth.py)
        acc._noter_reauth(acc.session_cle(o.cookies), {"ok": True, "utilisateur": "alice"})
        assert o.get("/api/v1/auth/reauth/oidc").json()["confirme"] is True
        assert o.put("/api/v1/settings", json={"quatre_yeux": False}).status_code == 200
        assert client.get("/api/v1/settings").json()["quatre_yeux"] is False
        # usage unique : le geste suivant redemande
        assert client.put("/api/v1/settings", json={"quatre_yeux": True}).status_code == 200
        r = o.put("/api/v1/settings", json={"quatre_yeux": False})
        assert r.status_code == 401 and r.json()["key"] == "auth.reauth_oidc"
        # preuve d'un autre compte : refusée
        acc._noter_reauth(acc.session_cle(o.cookies), {"ok": True, "utilisateur": "bob"})
        assert o.put("/api/v1/settings", json={"quatre_yeux": False}).status_code == 401
