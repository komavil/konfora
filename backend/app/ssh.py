# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connexions SSH sortantes vers les systèmes audités (Linux, nœuds Proxmox / KVM, switchs), avec la clé d'hôte
**approuvée** contrôlée avant toute authentification.

Même principe que l'épinglage TLS (`transport.py`) : à l'ajout de la cible, konfora relève l'empreinte SHA-256 de la clé
d'hôte présentée (`relever`, aucune authentification tentée) ; l'administrateur la compare à celle de l'équipement
(`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) et l'approuve. Ensuite, chaque connexion compare la clé présentée
à l'empreinte approuvée juste après l'échange de clés, AVANT l'envoi du nom d'utilisateur, du mot de passe ou de la
signature de clé : un intercepteur ne reçoit jamais les identifiants.

Commandes : `executer` ne lance que des commandes fixées par le code du connecteur (jamais un texte venu d'un
utilisateur ou de l'équipement), une par canal, sans pseudo-terminal ; la sortie est bornée en taille et en durée.
Source : paramiko 5 (https://docs.paramiko.org/en/latest/api/transport.html : Transport.start_client,
get_remote_server_key, auth_password, auth_publickey, open_session ; Channel.exec_command, recv_exit_status)."""
from __future__ import annotations

import base64
import hashlib
import io
import re
import socket
import time

import paramiko

from .connecteurs import ErreurConnecteur, temps_restant

DELAI = 15.0
DUREE_MAX_COMMANDE = 60.0
LIMITE_SORTIE = 4 * 1024 * 1024
_EMPREINTE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")


class CleHoteDifferente(Exception):
    def __init__(self, attendue: str, vue: str):
        super().__init__(f"clé d'hôte présentée {vue} ≠ clé approuvée {attendue}")
        self.attendue, self.vue = attendue, vue


def normaliser_empreinte(e: str) -> str:
    """« SHA256:… » (format d'OpenSSH, base64 sans remplissage) ; ValueError sinon."""
    v = (e or "").strip()
    if not v.startswith("SHA256:"):
        v = "SHA256:" + v
    v = v.rstrip("=")
    if not _EMPREINTE.match(v):
        raise ValueError("empreinte SSH attendue au format SHA256:… (ssh-keygen -lf)")
    return v


def empreinte_cle(cle: paramiko.PKey) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(cle.asbytes()).digest()).decode().rstrip("=")


def _erreur(cas: str, detail: str) -> ErreurConnecteur:
    return ErreurConnecteur(f"connecteur.ssh.{cas}", detail)


def _hote(cible: dict) -> tuple[str, int]:
    return cible["hote"].strip("[]"), int(cible.get("port") or 22)


def _ouvrir_transport(cible: dict, delai: float) -> paramiko.Transport:
    h, p = _hote(cible)
    try:
        sock = socket.create_connection((h, p), timeout=delai)
    except OSError as e:
        raise _erreur("injoignable", f"connexion impossible ({type(e).__name__})") from None
    t = paramiko.Transport(sock)
    t.banner_timeout = delai
    t.handshake_timeout = delai
    t.auth_timeout = delai
    try:
        t.start_client(timeout=delai)
    except (paramiko.SSHException, OSError, EOFError) as e:
        t.close()
        raise _erreur("injoignable", f"échange SSH impossible ({type(e).__name__})") from None
    return t


def relever(cible: dict, delai: float = DELAI) -> dict:
    """Clé d'hôte présentée (type et empreinte), sans aucune tentative d'authentification."""
    t = _ouvrir_transport(cible, delai)
    try:
        k = t.get_remote_server_key()
        return {"type": k.get_name(), "empreinte": empreinte_cle(k), "bits": k.get_bits()}
    finally:
        t.close()


def charger_cle_privee(pem: str, phrase: str | None = None) -> paramiko.PKey:
    """Clé privée OpenSSH / PEM (Ed25519, ECDSA, RSA) ; ValueError lisible sinon (la clé n'est jamais citée)."""
    if not isinstance(pem, str) or len(pem) > 16384:
        raise ValueError("clé privée SSH illisible")
    for classe in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return classe.from_private_key(io.StringIO(pem), password=phrase or None)
        except paramiko.PasswordRequiredException:
            raise ValueError("clé privée SSH chiffrée : phrase de passe requise") from None
        except (paramiko.SSHException, ValueError, TypeError, IndexError):
            continue
    raise ValueError("clé privée SSH illisible (Ed25519, ECDSA ou RSA au format OpenSSH ou PEM)")


class Connexion:
    """Session SSH authentifiée vers une cible dont la clé d'hôte est approuvée (`cible["cle_hote"]`)."""

    def __init__(self, cible: dict, secret: dict, delai: float = DELAI):
        self.cible, self.delai = cible, delai
        attendue = cible.get("cle_hote")
        if not attendue:
            raise _erreur("cle_hote_requise", "cible sans clé d'hôte approuvée : relever puis approuver la clé d'abord")
        attendue = normaliser_empreinte(attendue)
        u = secret.get("utilisateur")
        if not u:
            raise _erreur("auth_refusee", "utilisateur SSH manquant")
        self.secrets = tuple(v for v in (secret.get("mot_de_passe"), secret.get("phrase")) if v)
        self.t = _ouvrir_transport(cible, delai)
        try:
            vue = empreinte_cle(self.t.get_remote_server_key())
            if vue != attendue:                           # avant tout envoi d'identifiant
                raise _erreur("cle_hote_differente",
                              f"la clé d'hôte présentée ({vue}) n'est pas celle qui a été approuvée : aucune donnée "
                              "envoyée")
            self._authentifier(u, secret)
        except BaseException:
            self.t.close()
            raise

    def _authentifier(self, u: str, secret: dict) -> None:
        try:
            if secret.get("cle_privee"):
                try:
                    k = charger_cle_privee(secret["cle_privee"], secret.get("phrase"))
                except ValueError as e:
                    raise _erreur("auth_refusee", str(e)) from None
                self.t.auth_publickey(u, k)
            elif secret.get("mot_de_passe"):
                self.t.auth_password(u, secret["mot_de_passe"])
            else:
                raise _erreur("auth_refusee", "mot de passe ou clé privée SSH manquant")
        except paramiko.AuthenticationException:
            raise _erreur("auth_refusee", "le système a refusé les identifiants SSH") from None
        except (paramiko.SSHException, OSError, EOFError) as e:
            raise _erreur("injoignable", f"authentification SSH interrompue ({type(e).__name__})") from None
        if not self.t.is_authenticated():
            raise _erreur("auth_refusee", "le système a refusé les identifiants SSH")

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.fermer()

    def fermer(self) -> None:
        try:
            self.t.close()
        except Exception:  # noqa: BLE001 - fermeture best-effort
            pass

    def executer(self, commande: str, limite: int = LIMITE_SORTIE, duree: float = DUREE_MAX_COMMANDE,
                 entree: bytes | None = None) -> tuple[int, str, str]:
        """Lance UNE commande fixée par le code (jamais un texte reçu) ; renvoie (code de sortie, stdout, stderr)."""
        try:
            ch = self.t.open_session(timeout=self.delai)
        except (paramiko.SSHException, OSError, EOFError) as e:
            raise _erreur("injoignable", f"canal SSH impossible ({type(e).__name__})") from None
        try:
            ch.settimeout(1.0)
            ch.exec_command(commande)
            if entree:
                ch.sendall(entree)
            ch.shutdown_write()
            out, err, total = [], [], 0
            duree = temps_restant(duree, "ssh")                       # échéance de la collecte entière
            echeance = time.monotonic() + duree
            while True:
                if time.monotonic() > echeance:
                    raise _erreur("delai", f"commande trop longue (plus de {duree:g} s)")
                lu = False
                for recv, dest in ((ch.recv, out), (ch.recv_stderr, err)):
                    try:
                        m = recv(65536)
                    except TimeoutError:
                        continue
                    if m:
                        lu = True
                        total += len(m)
                        if total > limite:
                            raise _erreur("sortie_trop_grosse",
                                          f"sortie trop volumineuse (plus de {limite // 1024} Kio)")
                        dest.append(m)
                if not lu and ch.exit_status_ready() and not ch.recv_ready() and not ch.recv_stderr_ready():
                    break
                if not lu:
                    time.sleep(0.01)
            code = ch.recv_exit_status()
        except ErreurConnecteur:
            raise
        except (paramiko.SSHException, OSError, EOFError) as e:
            raise _erreur("injoignable", f"commande interrompue ({type(e).__name__})") from None
        finally:
            ch.close()
        return code, b"".join(out).decode("utf-8", "replace"), b"".join(err).decode("utf-8", "replace")
