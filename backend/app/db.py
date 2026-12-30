# SPDX-License-Identifier: AGPL-3.0-or-later
"""Base SQLite de konfora (<données>/konfora.sqlite, mode WAL) : cibles, objets relevés et leurs faits, profils de
règles, exceptions acceptées, audits et résultats, corrections proposées / validées / appliquées.

Le catalogue des règles n'est pas en base : il est livré avec l'appli (app/catalogue/*.yaml, versionné avec le code) ;
la base ne garde que les choix de l'exploitant (règles actives et paramètres de chaque profil, exceptions).
Les tables du socle d'administration (comptes, jetons, audit, réglages) sont dans <données>/socle.sqlite (ksocle).
Toutes les requêtes sont paramétrées."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (cle TEXT PRIMARY KEY, valeur TEXT);
CREATE TABLE IF NOT EXISTS profils (
  id INTEGER PRIMARY KEY,
  nom TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  choix TEXT NOT NULL DEFAULT '{}',   -- {id de règle: {"actif": bool, "parametres": {...}}} ; absente = défaut du catalogue
  defaut INTEGER NOT NULL DEFAULT 0,
  cree REAL NOT NULL,
  modifie REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS cibles (
  id INTEGER PRIMARY KEY,
  nom TEXT NOT NULL UNIQUE,
  type TEXT NOT NULL,                 -- type de connecteur (vsphere, proxmox, xapi, redfish, ssh_linux, ssh_switch,
                                      -- import)
  plateforme TEXT NOT NULL,           -- vmware | proxmox | hyperv | xcpng | kvm | linux | windows | bmc | reseau | autre
  hote TEXT,                          -- vide pour une cible « import » (faits envoyés en fichier)
  port INTEGER,
  verification TEXT NOT NULL DEFAULT 'epingle',  -- TLS : epingle | autorite
  empreinte TEXT,                     -- TLS : certificat approuvé (mode epingle)
  autorites_pem TEXT,
  cle_hote TEXT,                      -- SSH : empreinte SHA-256 de la clé d'hôte approuvée (« SHA256:… »)
  secret BLOB,                        -- identifiants chiffrés (coffre)
  options TEXT NOT NULL DEFAULT '{}',
  profil_id INTEGER REFERENCES profils(id) ON DELETE SET NULL,
  actif INTEGER NOT NULL DEFAULT 1,
  cree REAL NOT NULL,
  modifie REAL NOT NULL,
  derniere_collecte REAL,
  derniere_tentative REAL,            -- posée avant chaque collecte (une cible qui plante ne repasse pas en boucle)
  etat TEXT NOT NULL DEFAULT 'jamais', -- jamais | ok | erreur
  erreur_cle TEXT,
  erreur TEXT
);
CREATE TABLE IF NOT EXISTS objets (
  id INTEGER PRIMARY KEY,
  cible_id INTEGER NOT NULL REFERENCES cibles(id) ON DELETE CASCADE,
  type TEXT NOT NULL,                 -- type d'objet du catalogue (esxi_hote, pve_noeud, bmc, linux_hote…)
  ref TEXT NOT NULL,                  -- identifiant stable sur la cible
  nom TEXT NOT NULL,
  faits TEXT NOT NULL DEFAULT '{}',   -- {clé de fait: valeur scalaire ou liste de scalaires}
  present INTEGER NOT NULL DEFAULT 1,
  premier_vu REAL NOT NULL,
  dernier_vu REAL NOT NULL,
  UNIQUE (cible_id, type, ref)
);
CREATE TABLE IF NOT EXISTS exceptions (
  id INTEGER PRIMARY KEY,
  regle_id TEXT NOT NULL,
  cible_id INTEGER REFERENCES cibles(id) ON DELETE CASCADE,   -- NULL = toutes les cibles
  objet_ref TEXT,                                             -- NULL = tous les objets de la cible
  justification TEXT NOT NULL,
  auteur TEXT NOT NULL,
  cree REAL NOT NULL,
  expire REAL,                                                -- NULL = sans échéance
  actif INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS audits (
  id INTEGER PRIMARY KEY,
  cible_id INTEGER REFERENCES cibles(id) ON DELETE CASCADE,
  profil_id INTEGER,
  debut REAL NOT NULL,
  fin REAL,
  etat TEXT NOT NULL,                 -- en_cours | ok | erreur
  declencheur TEXT NOT NULL,          -- auto | manuel | correction
  auteur TEXT NOT NULL DEFAULT '',
  score REAL,
  totaux TEXT NOT NULL DEFAULT '{}',  -- {conforme, ecart, inconnu, na, exception, par_gravite…}
  catalogue TEXT NOT NULL DEFAULT '', -- version du catalogue utilisée
  erreur_cle TEXT,
  erreur TEXT
);
CREATE INDEX IF NOT EXISTS audits_cible ON audits(cible_id, id);
CREATE TABLE IF NOT EXISTS resultats (
  id INTEGER PRIMARY KEY,
  audit_id INTEGER NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
  objet_id INTEGER REFERENCES objets(id) ON DELETE SET NULL,
  objet_ref TEXT NOT NULL,
  objet_nom TEXT NOT NULL,
  regle_id TEXT NOT NULL,
  statut TEXT NOT NULL,               -- conforme | ecart | inconnu | na | exception
  vu TEXT,                            -- valeur relevée (JSON)
  attendu TEXT,                       -- attendu lisible (JSON : opérateur et valeur)
  exception_id INTEGER
);
CREATE INDEX IF NOT EXISTS resultats_audit ON resultats(audit_id, statut);
CREATE TABLE IF NOT EXISTS corrections (
  id INTEGER PRIMARY KEY,
  cible_id INTEGER NOT NULL REFERENCES cibles(id) ON DELETE CASCADE,
  objet_id INTEGER REFERENCES objets(id) ON DELETE SET NULL,
  objet_ref TEXT NOT NULL,
  objet_nom TEXT NOT NULL,
  regle_id TEXT NOT NULL,
  mode TEXT NOT NULL,                 -- api (appliquée par konfora) | manuel (commandes à passer par l'exploitant)
  action TEXT,                        -- action du connecteur (mode api)
  parametres TEXT NOT NULL DEFAULT '{}',
  apercu TEXT NOT NULL,               -- aperçu montré : avant, après, commandes équivalentes, impact
  sceau TEXT NOT NULL,                -- SHA-256 de l'aperçu : la validation porte sur cet aperçu exact
  etat TEXT NOT NULL,                 -- proposee | validee | en_cours | appliquee | echec | refusee | annulee
  demandeur TEXT NOT NULL,
  cree REAL NOT NULL,
  valideur TEXT,
  valide_le REAL,
  applique_par TEXT,
  applique_le REAL,
  message TEXT,
  erreur_cle TEXT,
  erreur TEXT,
  verification TEXT                   -- statut de la règle relu après application (conforme | ecart | inconnu)
);
CREATE INDEX IF NOT EXISTS corrections_etat ON corrections(etat, id);
"""

_verrou = threading.RLock()


def chemin(donnees: Path) -> Path:
    return donnees / "konfora.sqlite"


class Base:
    def __init__(self, fichier: Path):
        self.fichier = Path(fichier)
        self.fichier.parent.mkdir(parents=True, exist_ok=True)
        with self.connexion() as c:
            c.executescript(SCHEMA)
            c.execute("INSERT OR IGNORE INTO meta (cle, valeur) VALUES ('schema', ?)", (str(SCHEMA_VERSION),))
        try:
            os.chmod(self.fichier, 0o600)
        except OSError:
            pass

    @contextmanager
    def connexion(self):
        c = sqlite3.connect(self.fichier, timeout=30, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA busy_timeout=30000")
        try:
            yield c
        finally:
            c.close()

    @contextmanager
    def transaction(self):
        with _verrou, self.connexion() as c:
            c.execute("BEGIN IMMEDIATE")
            try:
                yield c
                c.execute("COMMIT")
            except BaseException:
                c.execute("ROLLBACK")
                raise

    def lire(self, sql: str, p=()) -> list[dict]:
        with self.connexion() as c:
            return [dict(r) for r in c.execute(sql, p).fetchall()]

    def un(self, sql: str, p=()) -> dict | None:
        r = self.lire(sql, p)
        return r[0] if r else None

    def ecrire(self, sql: str, p=()) -> int:
        with self.transaction() as c:
            cur = c.execute(sql, p)
            return cur.lastrowid if sql.lstrip().upper().startswith("INSERT") else cur.rowcount


def maintenant() -> float:
    return time.time()


def j(v) -> str:
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"))


def dj(v, defaut=None):
    if v is None or v == "":
        return defaut
    try:
        return json.loads(v)
    except ValueError:
        return defaut
