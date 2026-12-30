# SPDX-License-Identifier: AGPL-3.0-or-later
"""Serveur SSH jetable pour les tests (paramiko, 127.0.0.1, port libre) : répond à des commandes fixées d'avance.
Aucun système réel n'est contacté par les tests."""
from __future__ import annotations

import socket
import threading

import paramiko


class ServeurSSH:
    """`commandes` = {commande exacte: (code, stdout, stderr)} ou fonction(commande) -> (code, stdout, stderr).
    Identifiants acceptés : (utilisateur, mot_de_passe) et/ou clé publique `cle_autorisee` (paramiko.PKey).
    `recues` : commandes reçues ; `auths` : tentatives d'authentification (utilisateur, méthode)."""

    def __init__(self, commandes, utilisateur: str = "audit", mot_de_passe: str | None = "secret-de-test",
                 cle_autorisee: paramiko.PKey | None = None, cle_hote: paramiko.PKey | None = None):
        self.commandes = commandes
        self.utilisateur, self.mot_de_passe, self.cle_autorisee = utilisateur, mot_de_passe, cle_autorisee
        self.cle_hote = cle_hote or paramiko.Ed25519Key.from_private_key(_nouvelle_cle_ed25519())
        self.recues: list[str] = []
        self.auths: list[tuple[str, str]] = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.fin = threading.Event()
        self.fil = threading.Thread(target=self._boucle, daemon=True)

    def _boucle(self):
        self.sock.settimeout(0.2)
        while not self.fin.is_set():
            try:
                c, _ = self.sock.accept()
            except (TimeoutError, OSError):
                continue
            threading.Thread(target=self._un, args=(c,), daemon=True).start()

    def _un(self, c):
        parent = self
        t = paramiko.Transport(c)
        t.add_server_key(self.cle_hote)

        class Interface(paramiko.ServerInterface):
            def get_allowed_auths(self, username):
                return "password,publickey"

            def check_auth_password(self, username, password):
                parent.auths.append((username, "password"))
                if parent.mot_de_passe and username == parent.utilisateur and password == parent.mot_de_passe:
                    return paramiko.AUTH_SUCCESSFUL
                return paramiko.AUTH_FAILED

            def check_auth_publickey(self, username, key):
                parent.auths.append((username, "publickey"))
                if parent.cle_autorisee is not None and username == parent.utilisateur and \
                        key.asbytes() == parent.cle_autorisee.asbytes():
                    return paramiko.AUTH_SUCCESSFUL
                return paramiko.AUTH_FAILED

            def check_channel_request(self, kind, chanid):
                return paramiko.OPEN_SUCCEEDED if kind == "session" else \
                    paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

            def check_channel_exec_request(self, channel, command):
                cmd = command.decode() if isinstance(command, bytes) else command
                parent.recues.append(cmd)
                threading.Thread(target=parent._repondre, args=(channel, cmd), daemon=True).start()
                return True

        try:
            t.start_server(server=Interface())
            while t.is_active() and not self.fin.is_set():
                t.join(0.2)
        except (paramiko.SSHException, EOFError, OSError):
            pass
        finally:
            t.close()

    def _repondre(self, ch, cmd: str):
        import time
        time.sleep(0.05)              # laisser partir l'accord de la requête « exec » avant de répondre et fermer
        try:
            if callable(self.commandes):
                code, out, err = self.commandes(cmd)
            else:
                code, out, err = self.commandes.get(cmd, (127, "", f"commande inconnue : {cmd}\n"))
            if out:
                ch.sendall(out.encode() if isinstance(out, str) else out)
            if err:
                ch.sendall_stderr(err.encode() if isinstance(err, str) else err)
            ch.send_exit_status(code)
        finally:
            ch.close()

    def empreinte(self) -> str:
        from app.ssh import empreinte_cle
        return empreinte_cle(self.cle_hote)

    def cible(self, **k) -> dict:
        return {"hote": "127.0.0.1", "port": self.port, "cle_hote": self.empreinte(), "options": {}} | k

    def __enter__(self):
        self.fil.start()
        return self

    def __exit__(self, *a):
        self.fin.set()
        self.sock.close()


def _nouvelle_cle_ed25519():
    import io

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    k = ed25519.Ed25519PrivateKey.generate()
    return io.StringIO(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                       serialization.NoEncryption()).decode())
