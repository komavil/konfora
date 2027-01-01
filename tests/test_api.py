# SPDX-License-Identifier: AGPL-3.0-or-later
"""API de bout en bout (TestClient) avec un catalogue et un connecteur de test (aucun équipement) : cibles et identité
exigée, audit, score, constats, profils, exceptions, import de fichier, corrections (proposée → validée → appliquée,
sceau, confirmation, quatre yeux, valeur changée entre-temps), rapport CSV, contrôle d'accès."""
import json
import os
import textwrap

import pytest
from app.connecteurs import Action, Connecteur, ErreurConnecteur, Objet, enregistrer, retour
from fastapi.testclient import TestClient

H = {"X-Konfora-Cle": "cle-de-test-passerelle", "X-Requested-With": "konfora"}

EQUIPEMENT = {}            # état du faux équipement : {ref: {fait: valeur}}
APPELS = []


@enregistrer
class Essai(Connecteur):
    type = "essai"
    libelle = "Connecteur de test"
    plateformes = ("linux",)
    transport = "tls"
    actions = {"essai.option": Action("essai.option", {"cle": {"type": "texte", "requis": True},
                                                       "valeur": {"type": "valeur", "requis": True}})}

    def collecter(self):
        if self.cible["options"].get("panne"):
            raise ErreurConnecteur("connecteur.essai.injoignable", "délai dépassé")
        return [Objet("linux_hote", ref, f"srv-{ref}", dict(f)) for ref, f in EQUIPEMENT.items()]

    def lire(self, ref, action, p):
        return EQUIPEMENT[ref].get(p["cle"])

    def appliquer(self, ref, action, p):
        if p["cle"] not in ("sshd.permitrootlogin",):
            raise ErreurConnecteur("connecteur.essai.refus", "clé hors liste blanche")
        APPELS.append((ref, p))
        EQUIPEMENT[ref][p["cle"]] = p["valeur"]
        return retour(f"{p['cle']} = {p['valeur']} appliqué", f"{p['cle']} = {p['valeur']} applied")


CATALOGUE = """
plateforme: linux
version: "test"
objets:
  linux_hote: {fr: Système Linux, en: Linux system}
references:
  ref-test: {titre: Référence de test, editeur: Test, version: "1", url: "https://example.org/", licence: libre}
regles:
  - id: lin.ssh.root
    objet: linux_hote
    titre: {fr: Connexion root SSH interdite, en: SSH root login disabled}
    pourquoi: {fr: Raison maison., en: Own rationale.}
    references: [{ref: ref-test, id: "1.1"}]
    gravite: critique
    fait: sshd.permitrootlogin
    test: {op: eq, valeur: "no"}
    correction:
      mode: api
      action: essai.option
      params: {cle: sshd.permitrootlogin, valeur: $valeur}
      commandes: [{langage: sh, texte: "echo PermitRootLogin no # {objet}"}]
  - id: lin.ssh.tentatives
    objet: linux_hote
    titre: {fr: Tentatives limitées, en: Limited attempts}
    pourquoi: {fr: Raison., en: Rationale.}
    references: [{ref: ref-test, id: "1.2"}]
    gravite: moyenne
    fait: sshd.maxauthtries
    test: {op: le, valeur: $maxi}
    parametres:
      maxi: {type: entier, defaut: 4, min: 1, max: 10, libelle: {fr: Maximum, en: Maximum}}
    correction:
      mode: manuel
      commandes: [{langage: sh, texte: "echo MaxAuthTries {maxi} sur {nom}"}]
  - id: lin.ntp
    objet: linux_hote
    titre: {fr: Heure synchronisée, en: Time synchronised}
    pourquoi: {fr: Raison., en: Rationale.}
    references: [{ref: ref-test, id: "1.3"}]
    gravite: basse
    fait: ntp.actif
    test: {op: eq, valeur: true}
"""


@pytest.fixture()
def client(tmp_path, monkeypatch):
    cat = tmp_path / "catalogue"
    cat.mkdir()
    (cat / "linux.yaml").write_text(textwrap.dedent(CATALOGUE))
    monkeypatch.setenv("KONFORA_DONNEES", str(tmp_path / "donnees"))
    monkeypatch.setenv("KONFORA_CATALOGUE", str(cat))
    monkeypatch.setenv("KONFORA_CLE_PASSERELLE", "cle-de-test-passerelle")
    monkeypatch.setenv("KONFORA_DEPOT_MAJ", "")      # aucun appel GitHub pendant les tests
    EQUIPEMENT.clear()
    EQUIPEMENT.update({"a": {"sshd.permitrootlogin": "yes", "sshd.maxauthtries": 6, "ntp.actif": True},
                       "b": {"sshd.permitrootlogin": "no", "sshd.maxauthtries": 3}})
    APPELS.clear()
    import importlib

    from app import main
    importlib.reload(main)
    with TestClient(main.app, headers=H) as c:
        c.main = main
        yield c


E = "ab" * 32


def _cible(client, **k):
    r = client.post("/api/v1/targets", json={"nom": "srv", "type": "essai", "plateforme": "linux",
                                             "hote": "192.0.2.10", "empreinte": E,
                                             "identifiants": {"utilisateur": "u", "mot_de_passe": "secret-xyz"}} | k)
    assert r.status_code == 200, r.text
    return r.json()


def test_acces(client):
    assert client.get("/api/v1/health").json()["version"] == client.main.VERSION
    nu = TestClient(client.main.app)
    assert nu.get("/api/v1/targets").status_code == 401
    assert client.post("/api/v1/targets", json={}, headers={"X-Requested-With": ""}).status_code == 403


def test_identite_exigee(client):
    r = client.post("/api/v1/targets", json={"nom": "x", "type": "essai", "plateforme": "linux",
                                             "hote": "192.0.2.10"})
    assert r.status_code == 400 and r.json()["key"] == "kf.identite_requise"
    c = _cible(client)
    assert c["identifiants"] is True and "secret" not in c and c["empreinte"] == E
    # changer d'hôte sans nouvelle empreinte : refusé ; avec : identifiants effacés
    assert client.put(f"/api/v1/targets/{c['id']}", json={"hote": "192.0.2.11"}).status_code == 400
    r = client.put(f"/api/v1/targets/{c['id']}", json={"hote": "192.0.2.11", "empreinte": "cd" * 32}).json()
    assert r["identifiants"] is False


def test_audit_score_constats(client):
    c = _cible(client)
    r = client.post(f"/api/v1/run/{c['id']}").json()
    assert r["etat"] == "ok"
    t = r["totaux"]
    # a : root (critique) écart, tentatives (moyenne) écart, ntp (basse) conforme ; b : 2 conformes + ntp inconnu
    assert (t["conforme"], t["ecart"], t["inconnu"]) == (3, 2, 1)
    assert r["score"] == round(100 * (1 + 10 + 3) / (1 + 10 + 3 + 10 + 3), 1)
    f = client.get("/api/v1/findings", params={"statut": "ecart"}).json()
    assert f["total"] == 2 and f["elements"][0]["regle_id"] == "lin.ssh.root"     # critique en tête
    d = client.get("/api/v1/dashboard").json()
    assert d["score"] == r["score"] and d["principaux_ecarts"][0]["regle_id"] == "lin.ssh.root"
    fiche = client.get(f"/api/v1/findings/{f['elements'][0]['id']}").json()
    assert fiche["regle"]["references"][0]["source"]["titre"] == "Référence de test"
    csv = client.get("/api/v1/report", params={"format": "csv"}).text
    assert "lin.ssh.root" in csv and "Référence de test 1.1" in csv


def test_panne_jamais_conforme(client):
    c = _cible(client, options={"panne": True})
    r = client.post(f"/api/v1/run/{c['id']}").json()
    assert r["etat"] == "erreur" and r["cle"] == "connecteur.essai.injoignable"
    assert client.get("/api/v1/dashboard").json()["score"] is None
    assert client.get(f"/api/v1/targets/{c['id']}").json()["etat"] == "erreur"


def test_profil_parametres(client):
    c = _cible(client)
    p = client.post("/api/v1/profiles", json={"nom": "souple", "choix": {
        "lin.ssh.tentatives": {"parametres": {"maxi": 8}}, "lin.ntp": {"actif": False}}}).json()
    assert client.post("/api/v1/profiles", json={"nom": "x", "choix": {
        "lin.ssh.tentatives": {"parametres": {"maxi": 99}}}}).status_code == 400
    client.put(f"/api/v1/targets/{c['id']}", json={"profil_id": p["id"]})
    t = client.post(f"/api/v1/run/{c['id']}").json()["totaux"]
    assert (t["conforme"], t["ecart"], t["inconnu"]) == (3, 1, 0)
    regles = client.get("/api/v1/rules", params={"profil": p["id"]}).json()["regles"]
    assert {r["id"]: r["actif"] for r in regles}["lin.ntp"] is False
    defaut = client.get("/api/v1/profiles").json()[0]
    assert client.get("/api/v1/profiles", headers={"Accept-Language": "fr", "X-Langue": "fr"}).json()[0]["nom"] == "Référence"
    en = client.get("/api/v1/profiles", headers={"Accept-Language": "en", "X-Langue": "en"}).json()
    assert (en[0]["nom"], en[0]["description"]) == ("Reference", "Catalog rules with their default values")   # profil livré
    assert any(x["nom"] == "souple" for x in en)                                                               # nom saisi : intact
    assert defaut["defaut"] and client.delete(f"/api/v1/profiles/{defaut['id']}").status_code == 400


def test_exception(client):
    c = _cible(client)
    assert client.post("/api/v1/exceptions", json={"regle_id": "lin.ssh.root", "cible_id": c["id"],
                                                   "objet_ref": "a", "justification": "trop court"}).status_code == 400
    e = client.post("/api/v1/exceptions", json={"regle_id": "lin.ssh.root", "cible_id": c["id"], "objet_ref": "a",
                                                "justification": "accès de secours documenté au PCA",
                                                "expire": "2099-01-01"})
    assert e.status_code == 200, e.text
    t = client.post(f"/api/v1/run/{c['id']}").json()["totaux"]
    assert t["exception"] == 1 and t["ecart"] == 1
    client.delete(f"/api/v1/exceptions/{e.json()['id']}")
    assert client.post(f"/api/v1/run/{c['id']}").json()["totaux"]["ecart"] == 2


def _ecart(client, regle):
    return next(x for x in client.get("/api/v1/findings", params={"statut": "ecart"}).json()["elements"]
                if x["regle_id"] == regle)


def test_correction_api(client):
    c = _cible(client)
    client.post(f"/api/v1/run/{c['id']}")
    r = _ecart(client, "lin.ssh.root")
    p = client.post("/api/v1/proposals", json={"resultat_id": r["id"]}).json()
    assert p["etat"] == "proposee" and p["apercu"]["avant"] == "yes" and p["apercu"]["apres"] == "no"
    assert p["apercu"]["lu_en_direct"] is True and p["apercu"]["commandes"][0]["texte"] == \
        "echo PermitRootLogin no # srv-a"
    assert client.post("/api/v1/proposals", json={"resultat_id": r["id"]}).status_code == 409   # déjà proposée
    # appliquer sans validation : refusé
    assert client.post(f"/api/v1/corrections/{p['id']}/apply", json={}).status_code == 409
    assert APPELS == []
    # validation : sceau et confirmation exigés
    assert client.post(f"/api/v1/corrections/{p['id']}/approve",
                       json={"sceau": "0" * 64, "confirmation": "srv-a"}).status_code == 400
    assert client.post(f"/api/v1/corrections/{p['id']}/approve",
                       json={"sceau": p["sceau"], "confirmation": "srv-b"}).json()["key"] == "correction.confirmation"
    v = client.post(f"/api/v1/corrections/{p['id']}/approve", json={"sceau": p["sceau"], "confirmation": "srv-a"})
    assert v.json()["etat"] == "validee" and v.json()["valideur"]
    a = client.post(f"/api/v1/corrections/{p['id']}/apply", json={}).json()
    assert a["etat"] == "appliquee" and a["verification"] == "conforme"
    assert APPELS == [("a", {"cle": "sshd.permitrootlogin", "valeur": "no"})]
    # réponse de l'équipement dans les deux langues (l'interface montre la sienne), relue telle quelle
    assert a["message"] == {"fr": "sshd.permitrootlogin = no appliqué", "en": "sshd.permitrootlogin = no applied"}
    assert client.get(f"/api/v1/corrections/{p['id']}").json()["message"] == a["message"]
    assert client.post(f"/api/v1/corrections/{p['id']}/apply", json={}).status_code == 409   # une seule fois


def test_correction_valeur_changee(client):
    c = _cible(client)
    client.post(f"/api/v1/run/{c['id']}")
    r = _ecart(client, "lin.ssh.root")
    p = client.post("/api/v1/proposals", json={"resultat_id": r["id"]}).json()
    client.post(f"/api/v1/corrections/{p['id']}/approve", json={"sceau": p["sceau"], "confirmation": "srv-a"})
    EQUIPEMENT["a"]["sshd.permitrootlogin"] = "prohibit-password"        # quelqu'un a changé l'équipement
    a = client.post(f"/api/v1/corrections/{p['id']}/apply", json={}).json()
    assert a["etat"] == "echec" and a["erreur_cle"] == "correction.etat_change" and APPELS == []


def test_correction_et_audit_coupes_par_un_arret(client):
    """Service arrêté au milieu : au démarrage suivant, l'état le dit et le constat peut être repris."""
    from app import main
    c = _cible(client)
    client.post(f"/api/v1/run/{c['id']}")
    r = _ecart(client, "lin.ssh.root")
    p = client.post("/api/v1/proposals", json={"resultat_id": r["id"]}).json()
    main.base.ecrire("UPDATE corrections SET etat='en_cours' WHERE id=?", (p["id"],))
    main.base.ecrire("INSERT INTO audits (cible_id, profil_id, debut, etat, declencheur, auteur, catalogue) "
                     "SELECT cible_id, profil_id, debut, 'en_cours', 'auto', '', catalogue FROM audits LIMIT 1")
    with TestClient(main.app, headers=H) as c2:                    # démarrage du service
        a = c2.get(f"/api/v1/corrections/{p['id']}").json()
        assert a["etat"] == "echec" and a["erreur_cle"] == "correction.interrompue"
        assert main.base.un("SELECT count(*) AS n FROM audits WHERE etat='en_cours'")["n"] == 0
        assert main.base.un("SELECT erreur_cle FROM audits WHERE etat='erreur'")["erreur_cle"] == "audit.interrompu"
        assert c2.post("/api/v1/proposals", json={"resultat_id": r["id"]}).status_code == 200


def test_quatre_yeux(client):
    c = _cible(client)
    client.put("/api/v1/settings", json={"quatre_yeux": True})
    client.post(f"/api/v1/run/{c['id']}")
    r = _ecart(client, "lin.ssh.root")
    p = client.post("/api/v1/proposals", json={"resultat_id": r["id"]}).json()
    v = client.post(f"/api/v1/corrections/{p['id']}/approve", json={"sceau": p["sceau"], "confirmation": "srv-a"})
    assert v.status_code == 403 and v.json()["key"] == "correction.quatre_yeux"


def test_correction_manuelle(client):
    c = _cible(client)
    client.post(f"/api/v1/run/{c['id']}")
    r = _ecart(client, "lin.ssh.tentatives")
    p = client.post("/api/v1/proposals", json={"resultat_id": r["id"]}).json()
    assert p["mode"] == "manuel" and p["apercu"]["commandes"][0]["texte"] == "echo MaxAuthTries 4 sur srv-a"
    client.post(f"/api/v1/corrections/{p['id']}/approve", json={"sceau": p["sceau"], "confirmation": "srv-a"})
    assert client.post(f"/api/v1/corrections/{p['id']}/apply", json={}).json()["key"] == "correction.manuelle"
    assert client.post(f"/api/v1/corrections/{p['id']}/verify", json={}).json()["etat"] == "validee"
    EQUIPEMENT["a"]["sshd.maxauthtries"] = 3                              # l'exploitant a passé la commande
    v = client.post(f"/api/v1/corrections/{p['id']}/verify", json={}).json()
    assert v["etat"] == "appliquee" and v["verification"] == "conforme"


def test_import(client):
    c = client.post("/api/v1/targets", json={"nom": "win", "type": "import", "plateforme": "linux"}).json()
    contenu = {"konfora": 1, "collecteur": "linux", "objets": [
        {"type": "linux_hote", "ref": "srv9", "nom": "srv9", "faits": {"sshd.permitrootlogin": "no",
                                                                       "sshd.maxauthtries": 3, "ntp.actif": False}}]}
    r = client.post(f"/api/v1/imports/{c['id']}", content=json.dumps(contenu).encode()).json()
    assert r["import"]["objets"] == 1 and r["audit"]["totaux"]["ecart"] == 1
    mauvais = {"konfora": 1, "objets": [{"type": "linux_hote", "ref": "x", "nom": "x", "faits": {"a": {"b": 1}}}]}
    assert client.post(f"/api/v1/imports/{c['id']}", content=json.dumps(mauvais).encode()).status_code == 400
    assert client.post(f"/api/v1/imports/{c['id']}", content=b"x" * (9 * 1024 * 1024)).status_code == 413


def test_csv_sans_formule(client):
    assert client.main._cellule("=cmd|' /C calc'!A0") == "'=cmd|' /C calc'!A0"
    assert client.main._cellule(["a"]) == '["a"]'


def test_jeton_d_api_refuse_sur_le_systeme_immuable(client, monkeypatch):
    """L'administration du système de l'appliance est réservée à une personne : un jeton d'API, même
    administrateur, est refusé avant tout appel au moteur root."""
    monkeypatch.setattr(client.main.socle.appli, "reauth_passerelle", True)   # jeton créé par la passerelle
    r = client.post("/api/v1/access/tokens", json={"name": "jeton-essai", "role": "admin", "days": 1})
    assert r.status_code == 200, r.text
    r = client.post("/api/v1/immuable/nettoyage", json={}, headers={"Authorization": "Bearer " + r.json()["valeur"],
                                                                 "X-Konfora-Cle": ""})
    assert r.status_code == 403, r.text


def test_import_de_plus_d_un_mio(client):
    """Script de collecte de plus de 2 Mio, limite des requêtes ordinaires : accepté, avec ou sans taille annoncée."""
    c = client.post("/api/v1/targets", json={"nom": "gros", "type": "import", "plateforme": "linux"}).json()
    brut = json.dumps({"konfora": 1, "collecteur": "linux", "objets": [
        {"type": "linux_hote", "ref": "srv9", "nom": "srv9", "faits": {"sshd.permitrootlogin": "no"}}]}).encode() + b" " * (3 << 20)
    for corps in (brut, iter([brut[:1 << 20], brut[1 << 20:]])):
        r = client.post(f"/api/v1/imports/{c['id']}", content=corps)
        assert r.status_code == 200 and r.json()["import"]["objets"] == 1, r.text


def test_sauvegarde_de_plus_d_un_mio_envoyee(client, tmp_path):
    phrase, nas = "phrase-de-passe-konfora-test", tmp_path / "nas"
    nas.mkdir()
    client.main.socle.appli.reauth_passerelle = True
    client.main.socle.stock.poser("essai_volume", os.urandom(2 << 20).hex())
    r = client.put("/api/v1/appbackup", json={"phrase": phrase, "phrase_confirmation": phrase,
                                              "destination": {"type": "local", "chemin": str(nas)}})
    assert r.status_code == 200, r.text
    r = client.post("/api/v1/appbackup/run", json={}).json()
    contenu = (nas / r["nom"]).read_bytes()
    assert len(contenu) > 2 << 20
    f = client.post("/api/v1/appbackup/restore/upload", content=contenu)
    assert f.status_code == 200, f.text
    a = client.post("/api/v1/appbackup/restore/preview", json={"id": f.json()["id"], "passphrase": phrase})
    assert a.status_code == 200 and a.json()["resume"], a.text


def test_requete_ordinaire_trop_grande_refusee(client):
    assert client.post("/api/v1/auth/login", content=b" " * ((2 << 20) + 1)).status_code == 413
    assert client.post("/api/v1/auth/login", content=b" " * (2 << 20)).status_code != 413


def test_essais_de_reauthentification_comptes_avant_le_calcul(client, monkeypatch):
    """Demandes lancées ensemble : cinq vérifications au plus ; un succès ne compte pas."""
    import time
    from concurrent.futures import ThreadPoolExecutor
    from types import SimpleNamespace

    from ksocle.admin.acces import Identite
    m, mdp = client.main, "Essai-2026-solide!"
    m.socle.acces.creer_local("patron", mdp, "admin", False)
    req = SimpleNamespace(state=SimpleNamespace(identite=Identite("patron", "admin", "local")), cookies={},
                          client=SimpleNamespace(host="192.0.2.1"))
    for _ in range(7):
        m._reauth(req, mdp)
    faits = []

    def lent(*a):
        faits.append(1)
        time.sleep(0.2)
        return False
    monkeypatch.setattr(m, "verifier_mdp", lent)

    def essai(_):
        try:
            m._reauth(req, "faux")
        except m.Refus as e:
            return e.code
    with ThreadPoolExecutor(12) as ex:
        assert sorted(ex.map(essai, range(12))) == [401] * 5 + [429] * 7
    assert len(faits) == 5
