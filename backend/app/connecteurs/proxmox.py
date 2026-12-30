# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur Proxmox VE (type `proxmox`) : configuration du datacenter (`pve_cluster`) et de chaque nœud
(`pve_noeud`) lue par l'API REST /api2/json, en lecture seule ; deux actions de correction (pare-feu).

Sources consultées le 2026-12-28 :
- schéma officiel de l'API : https://pve.proxmox.com/pve-docs/api-viewer/ (données
  https://pve.proxmox.com/pve-docs/api-viewer/apidoc.js, PVE 9.3). Chemins et champs utilisés, tous relus dans ce
  schéma : GET /version {release, version} ; GET /cluster/status [{type cluster|node, name, quorate, nodes, online}] ;
  GET /cluster/options {migration (type secure|insecure, défaut secure), migration_unsecure, consent-text,
  token-policy} ; GET|PUT /cluster/firewall/options {enable (entier, défaut 0), policy_in, policy_out
  (ACCEPT|REJECT|DROP), digest} (PUT : Sys.Modify sur /) ; GET /cluster/firewall/rules [{enable, type, action}] ;
  GET /access/domains [{realm, type, tfa (yubico|oath)}] ; GET /access/users?full=1 [{userid, enable, expire,
  realm-type, keys, tokens [{tokenid, privsep (défaut 1), expire}]}] ; GET /access/tfa [{userid, entries [{type
  (totp|u2f|webauthn|recovery|yubico), enable (défaut 1)}]}] ; GET /cluster/backup [{id, enabled, schedule}] ;
  GET /cluster/ha/resources [{sid}] ; GET /nodes [{node, status}] ; GET /nodes/{n}/version {release, version} ;
  GET /nodes/{n}/subscription {status (new|notfound|active|invalid|expired|suspended)} ;
  GET /nodes/{n}/apt/repositories {errors [], standard-repos [{handle, name, status}]} ;
  GET /nodes/{n}/apt/update [{Package, Origin, Version, OldVersion}] (Sys.Audit ou Sys.Modify sur /nodes/{n}) ;
  GET|PUT /nodes/{n}/firewall/options {enable (booléen, défaut 1), tcpflags, nosmurfs, nftables, digest}
  (PUT : Sys.Modify sur /nodes/{n}) ; GET /nodes/{n}/dns {dns1, dns2, dns3} ; GET /nodes/{n}/time {timezone} ;
  GET /nodes/{n}/services [{service, active-state, unit-state}] ; GET /nodes/{n}/certificates/info [{filename,
  issuer, subject, notafter, public-key-type, public-key-bits}] ; GET /nodes/{n}/status {boot-info {mode,
  secureboot}} ;
- authentification : https://pve.proxmox.com/wiki/Proxmox_VE_API et guide d'administration § 14.3 « API Tokens »
  (en-tête `Authorization: PVEAPIToken=USER@REALM!TOKENID=UUID` ; ticket : cookie `PVEAuthCookie`, en-tête
  `CSRFPreventionToken` pour toute écriture) ;
- guide d'administration PVE 9.3.1 : https://pve.proxmox.com/pve-docs/pve-admin-guide.html (§ 13.2.1 « Cluster Wide
  Setup » : pare-feu désactivé par défaut ; § 13.8.1 : trafic toujours admis depuis les hôtes de gestion quand la
  politique d'entrée est DROP/REJECT ; § 13.2.2 : pare-feu du nœud actif par défaut).

Non vérifié (absent du schéma) : les valeurs de `handle` des dépôts standard (« enterprise », « no-subscription »,
« test » attendues, comme dans le code de proxmox-apt) ; les noms de service exacts de /nodes/{n}/services
(« chrony », « pve-firewall »… relevés tels que renvoyés, sans liste figée) ; la complétude de /access/tfa pour un
compte d'audit (la doc dit « tous ou seulement l'utilisateur connecté, selon les droits » sans nommer le droit) ;
la présence de `digest` dans la réponse GET des options du pare-feu (envoyé au PUT seulement s'il est renvoyé).

Faits : un défaut n'est posé que lorsqu'il est écrit dans le schéma (pare-feu du datacenter `enable` = 0, du nœud
`enable` = 1, migration `secure`) ; sinon une option absente reste un fait inconnu. Les clés, identifiants de
serveur, textes de consentement, proxys et clés TFA ne sont jamais recopiés (seulement « défini : oui/non »).

Droits minimaux : collecte = rôle intégré PVEAuditor sur « / » avec propagation (Sys.Audit, couvre /access et
/nodes) ; pour un jeton à privilèges séparés, la même ACL sur le jeton. Actions : Sys.Modify sur « / » (pare-feu du
datacenter) et sur /nodes/{nœud} (pare-feu du nœud).

Secret : {jeton_id: "USER@REALM!TOKENID", jeton: "SECRET"} (recommandé), {jeton: "USER@REALM!TOKENID=SECRET"},
ou {utilisateur: "USER@REALM", mot_de_passe} (ticket)."""
from __future__ import annotations

import re
import time
from typing import ClassVar
from urllib.parse import quote

from . import Action, Connecteur, ErreurConnecteur, Objet, enregistrer, retour
from ._commun import Session, erreur, liste_bornee, nettoyer

T = "proxmox"
REF_CLUSTER = "datacenter"
_NOEUD = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$")
_JETON_ID = re.compile(r"^[^\s:!=@]{1,64}@[A-Za-z0-9][A-Za-z0-9._\-]{0,31}![A-Za-z][A-Za-z0-9._\-]{0,63}$")
_JETON_SECRET = re.compile(r"^[A-Za-z0-9\-]{8,128}$")
_USERID = re.compile(r"^[^\s:!=@/]{1,64}@[A-Za-z0-9][A-Za-z0-9._\-]{0,31}$")
_SERVICE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._\-]{0,63}$")
_DIGEST = re.compile(r"^[0-9a-f]{16,128}$")
_HANDLE = re.compile(r"^[a-z0-9][a-z0-9._\-]{0,63}$")
FACTEURS = ("totp", "u2f", "webauthn", "yubico")       # « recovery » seul ne compte pas comme second facteur
SERVICES_NTP = ("chrony", "chronyd", "systemd-timesyncd", "ntp", "ntpsec")
POLITIQUES = ("ACCEPT", "REJECT", "DROP")

# liste blanche des options modifiables par les actions : {clé: (type, valeurs admises)}
# sens du durcissement seulement (revue 0.0.1 KF-ATK-07) : activer, jamais couper ; politique d'entrée DROP / REJECT
CLES_PAREFEU_CLUSTER = {"enable": ("booleen", (True,)), "policy_in": ("valeur", ("REJECT", "DROP"))}
CLES_PAREFEU_NOEUD = {"enable": ("booleen", (True,)), "tcpflags": ("booleen", (True,))}


def _bool(v):
    """0/1, « 0 »/« 1 », booléen → booléen ; autre chose → None (fait inconnu)."""
    if isinstance(v, bool):
        return v
    if isinstance(v, int) and v in (0, 1):
        return bool(v)
    if isinstance(v, str) and v.strip() in ("0", "1"):
        return v.strip() == "1"
    return None


def _norm_dn(x: str) -> str:
    return re.sub(r"\s+", "", x).lower()


def _entier(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.strip().isdigit():
        return int(v.strip())
    return None


def _propriete(v, cle: str):
    """Chaîne de propriétés PVE (« type=secure,network=… ») ou objet déjà décodé → valeur de `cle`."""
    if isinstance(v, dict):
        return v.get(cle)
    if isinstance(v, str):
        for morceau in v.split(","):
            k, _, val = morceau.partition("=")
            if _ and k.strip() == cle:
                return val.strip()
        if "=" not in v and cle == "type":            # clé par défaut (default_key) écrite seule
            return v.strip()
    return None


@enregistrer
class ProxmoxVE(Connecteur):
    type = T
    libelle = "Proxmox VE"
    plateformes = ("proxmox",)
    port_defaut = 8006
    transport = "tls"
    actions: ClassVar[dict[str, Action]] = {
        "pve.parefeu_cluster": Action("pve.parefeu_cluster", {"cle": {"type": "texte", "requis": True},
                                                              "valeur": {"type": "valeur", "requis": True}},
                                      "Option du pare-feu du datacenter (enable, policy_in)"),
        "pve.parefeu_noeud": Action("pve.parefeu_noeud", {"cle": {"type": "texte", "requis": True},
                                                          "valeur": {"type": "booleen", "requis": True}},
                                    "Option du pare-feu d'un nœud (enable, tcpflags)"),
    }

    # --- authentification -------------------------------------------------------------------------------------
    def _jeton(self) -> tuple[str, str] | None:
        jid, sec = self.secret.get("jeton_id"), self.secret.get("jeton")
        if not sec:
            return None
        if not jid:
            if "=" not in sec:
                raise erreur(T, "auth_refusee", "jeton Proxmox VE mal formé (USER@REALM!ID et secret)")
            jid, sec = sec.rsplit("=", 1)
        if not _JETON_ID.match(jid) or not _JETON_SECRET.match(sec):
            raise erreur(T, "auth_refusee", "jeton Proxmox VE mal formé (USER@REALM!ID et secret)")
        return jid, sec

    def _ouvrir(self) -> Session:
        j = self._jeton()
        if j:
            s = Session(self, secrets=j)
            s.entetes["Authorization"] = f"PVEAPIToken={j[0]}={j[1]}"
            s.par_jeton, s.csrf, s.compte = True, "", j[0].split("!", 1)[0]
            return s
        u, p = self.secret.get("utilisateur"), self.secret.get("mot_de_passe")
        if not u or not p:
            raise erreur(T, "auth_refusee", "identifiants Proxmox VE manquants (jeton d'API conseillé)")
        s = Session(self, secrets=(u, p))
        s.par_jeton, s.compte = False, u
        try:
            r = s.requete("POST", "/api2/json/access/ticket", data={"username": u, "password": p})
            if r.code in (401, 403):
                raise erreur(T, "auth_refusee", "Proxmox VE a refusé les identifiants")
            if r.code != 200:
                raise erreur(T, "reponse_invalide", f"ouverture de session : code HTTP {r.code}")
            d = self._donnees(r, "ouverture de session")
            ticket = d.get("ticket") if isinstance(d, dict) else None
            csrf = d.get("CSRFPreventionToken") if isinstance(d, dict) else None
            if not isinstance(ticket, str) or not isinstance(csrf, str) or not ticket or not csrf \
                    or len(ticket) > 4096 or len(csrf) > 512 or any(c in ticket + csrf for c in "\r\n;"):
                raise erreur(T, "reponse_invalide", "ouverture de session : ticket absent ou invalide")
            s.secrets = (u, p, ticket, csrf)
            s.entetes["Cookie"] = f"PVEAuthCookie={ticket}"
            s.csrf = csrf
        except Exception:
            s.fermer()
            raise
        return s

    @staticmethod
    def _donnees(r, quoi: str):
        j = r.json(quoi)
        if not isinstance(j, dict) or "data" not in j:
            raise erreur(T, "reponse_invalide", f"{quoi} : enveloppe {{data}} attendue")
        return j["data"]

    def _get(self, s: Session, chemin: str, quoi: str, facultatif: bool = False, attendu=dict):
        """GET → données ; `facultatif` : droits insuffisants (403) ou chemin absent de cette version (404/501) →
        None (les faits correspondants restent inconnus)."""
        r = s.requete("GET", "/api2/json" + chemin)
        if r.code == 401:
            raise erreur(T, "auth_refusee", f"{quoi} : authentification refusée")
        if facultatif and r.code in (403, 404, 501):
            return None
        if r.code == 403:
            raise erreur(T, "auth_refusee", f"{quoi} : droits insuffisants (rôle PVEAuditor sur / nécessaire)")
        if r.code != 200:
            raise erreur(T, "reponse_invalide", f"{quoi} : code HTTP {r.code}")
        d = self._donnees(r, quoi)
        if attendu is list:
            return liste_bornee(T, d if d is not None else [], quoi)
        if d is None:
            return {}
        if not isinstance(d, attendu):
            raise erreur(T, "reponse_invalide", f"{quoi} : {'objet' if attendu is dict else 'liste'} attendu")
        return d

    def _ecrire(self, s: Session, chemin: str, corps: dict, quoi: str) -> None:
        entetes = {} if s.par_jeton else {"CSRFPreventionToken": s.csrf}
        r = s.requete("PUT", "/api2/json" + chemin, data=corps, entetes=entetes)
        if r.code == 401:
            raise erreur(T, "auth_refusee", f"{quoi} : authentification refusée")
        if r.code == 403:
            raise erreur(T, "auth_refusee", f"{quoi} : droit Sys.Modify nécessaire")
        if r.code != 200:
            raise erreur(T, "action_refusee", f"{quoi} : Proxmox VE a refusé la modification (code HTTP {r.code})"
                                              f"{self._motif(r, s.secrets)}")

    @staticmethod
    def _motif(r, secrets) -> str:
        try:
            j = r.json()
        except ErreurConnecteur:
            return ""
        if not isinstance(j, dict):
            return ""
        morceaux = []
        if isinstance(j.get("message"), str):
            morceaux.append(j["message"])
        if isinstance(j.get("errors"), dict):
            morceaux += [f"{k} : {v}" for k, v in list(j["errors"].items())[:5] if isinstance(v, str)]
        m = nettoyer(" ; ".join(morceaux), secrets)
        return f" : {m}" if m else ""

    # --- collecte ---------------------------------------------------------------------------------------------
    def collecter(self) -> list[Objet]:
        with self._ouvrir() as s:
            version = self._get(s, "/version", "version")
            noeuds = self._noeuds(s)
            objets = [self._cluster(s, version, noeuds)]
            for nom, statut in noeuds:
                objets.append(self._noeud(s, nom, statut))
            return objets

    def _noeuds(self, s: Session) -> list[tuple[str, str]]:
        sortie = []
        for n in self._get(s, "/nodes", "liste des nœuds", attendu=list):
            nom = n.get("node") if isinstance(n, dict) else None
            if not isinstance(nom, str) or not _NOEUD.match(nom):
                raise erreur(T, "reponse_invalide", "liste des nœuds : nom de nœud invalide")
            sortie.append((nom, n.get("status") if isinstance(n.get("status"), str) else "unknown"))
        return sortie

    def _cluster(self, s: Session, version: dict, noeuds: list) -> Objet:
        f: dict = {}
        nom = "Datacenter"
        if isinstance(version.get("release"), str):
            f["version.release"] = nettoyer(version["release"])[:40]
        if isinstance(version.get("version"), str):
            f["version.pve"] = nettoyer(version["version"])[:80]
        f["cluster.noeuds"] = len(noeuds)
        f["cluster.noeuds_hors_ligne"] = sum(1 for _, st in noeuds if st != "online")

        statut = self._get(s, "/cluster/status", "état du cluster", facultatif=True, attendu=list)
        if statut is not None:
            c = next((x for x in statut if isinstance(x, dict) and x.get("type") == "cluster"), None)
            f["cluster.membre"] = c is not None
            if c is not None:
                if isinstance(c.get("name"), str):
                    nom = nettoyer(c["name"])[:120] or nom
                q = _bool(c.get("quorate"))
                if q is not None:
                    f["cluster.quorum"] = q

        opts = self._get(s, "/cluster/options", "options du datacenter", facultatif=True)
        if opts is not None:
            mig = _propriete(opts.get("migration"), "type") if "migration" in opts else None
            if mig is None and _bool(opts.get("migration_unsecure")) is True:
                mig = "insecure"
            f["migration.type"] = mig if mig in ("secure", "insecure") else "secure"   # défaut du schéma
            f["options.texte_consentement"] = bool(opts.get("consent-text"))
            if "token-policy" in opts:
                tp = opts["token-policy"]
                exige = _bool(_propriete(tp, "require-expiry")) or _entier(_propriete(tp, "max-lifetime")) is not None
                f["jetons.politique.expiration_requise"] = bool(exige)

        fw = self._get(s, "/cluster/firewall/options", "options du pare-feu du datacenter", facultatif=True)
        if fw is not None:
            en = _bool(fw.get("enable")) if "enable" in fw else False                    # défaut 0 (schéma)
            if en is None and _entier(fw.get("enable")) is not None:
                en = _entier(fw.get("enable")) > 0                                        # entier 0 - N
            if en is not None:
                f["parefeu.actif"] = en
            for cle, fait in (("policy_in", "parefeu.politique_entree"), ("policy_out", "parefeu.politique_sortie")):
                if fw.get(cle) in POLITIQUES:
                    f[fait] = fw[cle]
            regles = self._get(s, "/cluster/firewall/rules", "règles du pare-feu du datacenter", facultatif=True,
                               attendu=list)
            if regles is not None:
                f["parefeu.regles_actives"] = sum(1 for r in regles if isinstance(r, dict)
                                                  and _entier(r.get("enable")) not in (None, 0))

        self._acces(s, f)

        sauv = self._get(s, "/cluster/backup", "tâches de sauvegarde", facultatif=True, attendu=list)
        if sauv is not None:
            f["sauvegarde.taches"] = len(sauv)
            f["sauvegarde.taches_actives"] = sum(1 for t in sauv if isinstance(t, dict)
                                                 and _bool(t.get("enabled", 1)) is not False)
        ha = self._get(s, "/cluster/ha/resources", "ressources HA", facultatif=True, attendu=list)
        if ha is not None:
            f["ha.ressources"] = len(ha)
        return Objet("pve_cluster", REF_CLUSTER, nom, f)

    def _acces(self, s: Session, f: dict) -> None:
        domaines = self._get(s, "/access/domains", "domaines d'authentification", facultatif=True, attendu=list)
        tfa_domaine: set[str] = set()
        if domaines is not None:
            noms = []
            for d in domaines:
                if not isinstance(d, dict) or not isinstance(d.get("realm"), str):
                    continue
                r = nettoyer(d["realm"])[:32]
                noms.append(r)
                if d.get("tfa") in ("yubico", "oath"):
                    tfa_domaine.add(r)
            f["auth.domaines"] = sorted(noms)
            f["auth.domaines_tfa"] = sorted(tfa_domaine)

        users = self._get(s, "/access/users?full=1", "utilisateurs", facultatif=True, attendu=list)
        tfa = self._get(s, "/access/tfa", "seconds facteurs", facultatif=True, attendu=list)
        if users is None:
            return
        avec_facteur: set[str] = set()
        if tfa is not None:
            for t in tfa:
                if not isinstance(t, dict) or not isinstance(t.get("userid"), str):
                    continue
                entrees = t.get("entries") if isinstance(t.get("entries"), list) else []
                if any(isinstance(e, dict) and e.get("type") in FACTEURS and _bool(e.get("enable", 1)) is not False
                       for e in entrees):
                    avec_facteur.add(t["userid"])
        maintenant = int(time.time())
        actifs, sans_tfa, complets, sans_exp, nb_jetons = 0, [], [], [], 0
        for u in users:
            uid = u.get("userid") if isinstance(u, dict) else None
            if not isinstance(uid, str) or not _USERID.match(uid):
                continue
            expire = _entier(u.get("expire")) or 0
            actif = _bool(u.get("enable", 1)) is not False and (expire == 0 or expire > maintenant)
            domaine = uid.rsplit("@", 1)[1]
            a_tfa = uid in avec_facteur or domaine in tfa_domaine or bool(u.get("keys"))
            if uid == "root@pam":
                f["utilisateurs.root_pam.actif"] = actif
                if tfa is not None:
                    f["utilisateurs.root_pam.tfa"] = a_tfa
            if actif:
                actifs += 1
                if not a_tfa:
                    sans_tfa.append(uid)
            for j in (u.get("tokens") if isinstance(u.get("tokens"), list) else [])[:200]:
                tid = j.get("tokenid") if isinstance(j, dict) else None
                if not isinstance(tid, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9._\-]{0,63}", tid):
                    continue
                nb_jetons += 1
                nom_j = f"{uid}!{tid}"
                if _bool(j.get("privsep", 1)) is False:
                    complets.append(nom_j)
                exp_j = _entier(j.get("expire")) if "expire" in j else expire     # défaut : celle du compte
                if not exp_j:
                    sans_exp.append(nom_j)
        f["utilisateurs.nombre"] = len(users)
        f["utilisateurs.actifs"] = actifs
        if tfa is not None:
            f["utilisateurs.actifs_sans_tfa"] = sorted(sans_tfa)[:1000]
        f["jetons.nombre"] = nb_jetons
        f["jetons.privileges_complets"] = sorted(complets)[:1000]
        f["jetons.sans_expiration"] = sorted(sans_exp)[:1000]

    def _noeud(self, s: Session, nom: str, statut: str) -> Objet:
        f: dict = {"noeud.en_ligne": statut == "online"}
        if statut != "online":
            return Objet("pve_noeud", nom, nom, f)
        b = f"/nodes/{quote(nom, safe='')}"
        v = self._get(s, b + "/version", f"version du nœud {nom}", facultatif=True)
        if v:
            if isinstance(v.get("release"), str):
                f["version.release"] = nettoyer(v["release"])[:40]
            if isinstance(v.get("version"), str):
                f["version.pve"] = nettoyer(v["version"])[:80]
        ab = self._get(s, b + "/subscription", f"abonnement du nœud {nom}", facultatif=True)
        if ab and isinstance(ab.get("status"), str):
            f["abonnement.statut"] = nettoyer(ab["status"])[:20].lower()

        dep = self._get(s, b + "/apt/repositories", f"dépôts du nœud {nom}", facultatif=True)
        if dep is not None:
            std = dep.get("standard-repos") if isinstance(dep.get("standard-repos"), list) else []
            actifs = sorted({r["handle"] for r in std[:100] if isinstance(r, dict) and isinstance(r.get("handle"), str)
                             and _HANDLE.match(r["handle"]) and _bool(r.get("status")) is True})
            f["depots.standard_actifs"] = actifs
            f["depots.officiel_actif"] = any(h in ("enterprise", "no-subscription") for h in actifs)
            f["depots.erreurs"] = len(dep["errors"]) if isinstance(dep.get("errors"), list) else 0
        maj = self._get(s, b + "/apt/update", f"mises à jour du nœud {nom}", facultatif=True, attendu=list)
        if maj is not None:
            f["maj.en_attente"] = len(maj)
            f["maj.proxmox_en_attente"] = sum(1 for p in maj if isinstance(p, dict) and p.get("Origin") == "Proxmox")

        fw = self._get(s, b + "/firewall/options", f"pare-feu du nœud {nom}", facultatif=True)
        if fw is not None:
            en = _bool(fw.get("enable")) if "enable" in fw else True                     # défaut 1 (schéma)
            if en is not None:
                f["parefeu.actif"] = en
            for cle in ("tcpflags", "nosmurfs", "nftables"):
                if cle in fw and _bool(fw[cle]) is not None:
                    f[f"parefeu.{cle}"] = _bool(fw[cle])
        dns = self._get(s, b + "/dns", f"DNS du nœud {nom}", facultatif=True)
        if dns is not None:
            f["dns.serveurs"] = sum(1 for k in ("dns1", "dns2", "dns3") if isinstance(dns.get(k), str) and dns[k])
        h = self._get(s, b + "/time", f"heure du nœud {nom}", facultatif=True)
        if h and isinstance(h.get("timezone"), str):
            f["heure.fuseau"] = nettoyer(h["timezone"])[:64]
        self._services(s, b, nom, f)
        self._certificat(s, b, nom, f)
        st = self._get(s, b + "/status", f"état du nœud {nom}", facultatif=True)
        if st and isinstance(st.get("boot-info"), dict):
            bi = st["boot-info"]
            if bi.get("mode") in ("efi", "legacy-bios"):
                f["demarrage.mode"] = bi["mode"]
                sb = _bool(bi.get("secureboot"))
                f["demarrage.secureboot"] = bool(sb) if bi["mode"] == "efi" else False
        return Objet("pve_noeud", nom, nom, f)

    def _services(self, s: Session, b: str, nom: str, f: dict) -> None:
        sv = self._get(s, b + "/services", f"services du nœud {nom}", facultatif=True, attendu=list)
        if sv is None:
            return
        vus = {}
        for x in sv[:200]:
            n = (x.get("service") or x.get("name")) if isinstance(x, dict) else None
            if not isinstance(n, str) or not _SERVICE.match(n):
                continue
            n = n.removesuffix(".service")
            actif = x.get("active-state") == "active" or x.get("state") == "running"
            vus[n] = actif
            f[f"service.{n}.actif"] = actif
            if isinstance(x.get("unit-state"), str):
                f[f"service.{n}.au_demarrage"] = x["unit-state"] in ("enabled", "enabled-runtime", "static")
        ntp = [n for n in SERVICES_NTP if n in vus]
        if ntp:
            f["heure.ntp_actif"] = any(vus[n] for n in ntp)

    def _certificat(self, s: Session, b: str, nom: str, f: dict) -> None:
        infos = self._get(s, b + "/certificates/info", f"certificats du nœud {nom}", facultatif=True, attendu=list)
        if infos is None:
            return
        par_fichier = {i["filename"]: i for i in infos if isinstance(i, dict) and isinstance(i.get("filename"), str)}
        servi = next((par_fichier[x] for x in ("pveproxy-ssl.pem", "pve-ssl.pem") if x in par_fichier), None)
        if servi is None:
            return
        f["certificat.interface.fichier"] = servi["filename"]
        f["certificat.interface.personnalise"] = servi["filename"] == "pveproxy-ssl.pem"
        fin = _entier(servi.get("notafter"))
        if fin is not None:
            f["certificat.interface.jours_restants"] = (fin - int(time.time())) // 86400
        if isinstance(servi.get("public-key-type"), str):
            f["certificat.interface.cle_type"] = nettoyer(servi["public-key-type"])[:40]
        bits = _entier(servi.get("public-key-bits"))
        if bits is not None:
            f["certificat.interface.cle_bits"] = bits
        ca = par_fichier.get("pve-root-ca.pem")
        if ca is not None and isinstance(ca.get("subject"), str) and isinstance(servi.get("issuer"), str):
            f["certificat.interface.emis_par_ca_cluster"] = _norm_dn(servi["issuer"]) == _norm_dn(ca["subject"])

    # --- actions ----------------------------------------------------------------------------------------------
    def _cible_action(self, objet_ref: str, action: str, parametres: dict) -> tuple[str, str, tuple, object]:
        """Contrôle l'action et ses paramètres (liste blanche) → (chemin, clé, (type, admis), valeur)."""
        if action not in self.actions:
            raise ErreurConnecteur("connecteur.action_absente", f"action inconnue pour Proxmox VE : {nettoyer(action)}")
        if not isinstance(parametres, dict) or set(parametres) - {"cle", "valeur"} or "cle" not in parametres:
            raise erreur(T, "parametre_invalide", "paramètres attendus : cle et valeur")
        cle = parametres["cle"]
        if action == "pve.parefeu_cluster":
            if objet_ref != REF_CLUSTER:
                raise erreur(T, "parametre_invalide", "le pare-feu du datacenter se règle sur l'objet datacenter")
            blanche, chemin = CLES_PAREFEU_CLUSTER, "/cluster/firewall/options"
        else:
            if not isinstance(objet_ref, str) or not _NOEUD.match(objet_ref):
                raise erreur(T, "parametre_invalide", "nom de nœud invalide")
            blanche, chemin = CLES_PAREFEU_NOEUD, f"/nodes/{quote(objet_ref, safe='')}/firewall/options"
        if not isinstance(cle, str) or cle not in blanche:
            raise erreur(T, "parametre_invalide",
                         f"option non modifiable par konfora : {nettoyer(cle)} (admises : {', '.join(blanche)})")
        return chemin, cle, blanche[cle], parametres.get("valeur")

    @staticmethod
    def _valeur_lue(fw: dict, cle: str, chemin: str):
        if cle == "enable":
            if "enable" not in fw:
                return chemin.startswith("/nodes/")            # défauts du schéma : datacenter 0, nœud 1
            b = _bool(fw["enable"])
            return b if b is not None else (_entier(fw["enable"]) or 0) > 0
        if cle == "policy_in":
            return fw.get("policy_in") if fw.get("policy_in") in POLITIQUES else None
        return _bool(fw.get(cle)) if cle in fw else None

    def lire(self, objet_ref: str, action: str, parametres: dict):
        chemin, cle, _, _ = self._cible_action(objet_ref, action, parametres)
        with self._ouvrir() as s:
            return self._valeur_lue(self._get(s, chemin, "options du pare-feu"), cle, chemin)

    def appliquer(self, objet_ref: str, action: str, parametres: dict) -> dict:
        chemin, cle, (genre, admis), valeur = self._cible_action(objet_ref, action, parametres)
        if genre == "booleen":
            if not isinstance(valeur, bool) or (admis is not None and valeur not in admis):
                raise erreur(T, "parametre_invalide", f"{cle} : seule l'activation (vrai) est admise")
            envoye = "1" if valeur else "0"
        else:
            if valeur not in admis:
                raise erreur(T, "parametre_invalide", f"{cle} : valeur parmi {', '.join(admis)}")
            envoye = valeur
        with self._ouvrir() as s:
            fw = self._get(s, chemin, "options du pare-feu")
            corps = {cle: envoye}
            if isinstance(fw.get("digest"), str) and _DIGEST.match(fw["digest"]):
                corps["digest"] = fw["digest"]                 # refus si le fichier a changé entre-temps
            quoi = "pare-feu du datacenter" if chemin.startswith("/cluster") else f"pare-feu du nœud {objet_ref}"
            self._ecrire(s, chemin, corps, quoi)
            relu = self._valeur_lue(self._get(s, chemin, "options du pare-feu"), cle, chemin)
            if relu != valeur:
                raise erreur(T, "action_refusee", f"{quoi} : {cle} relu = {relu!r} après modification")
            quoi_en = "datacenter firewall" if chemin.startswith("/cluster") else f"firewall of node {objet_ref}"
            return retour(f"{quoi} : {cle} = {envoye}", f"{quoi_en}: {cle} = {envoye}")
