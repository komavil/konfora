# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur `ssh_switch` : lit la configuration d'un switch par SSH (commande FIXE par système) et la passe à
l'analyseur du même système (imports/<os>.py) ; la configuration brute n'est jamais gardée, seuls les faits sans
secret le sont.

Systèmes (option de cible `os`, liste fermée) et commande lancée :
- `cisco_ios` (IOS / IOS-XE) : `show running-config` — exécution d'une commande par le canal « exec » de SSH,
  sans pseudo-terminal (donc sans pagination) ;
- `dell_os10` (SmartFabric OS10) : `show running-configuration | no-more` — le guide OS10 10.4.1 (« SSH
  commands ») indique que l'exécution distante par SSH est prise en charge « only for show commands ».

Limite de la v0.0.1 : pas de shell interactif. Un switch qui refuse le canal « exec » (certains équipements
n'acceptent qu'un shell avec invite) donne l'erreur `connecteur.ssh_switch.exec_refuse` : importer alors le
fichier de configuration sauvegardé (analyseurs `cisco_ios` / `dell_os10`). Sur IOS, `show running-config` exige
le niveau de privilège 15 (ou une vue / `privilege exec level` dédiée) : sans lui, la sortie est vide ou partielle,
refusée ici (`connecteur.ssh_switch.sortie_invalide`).

Droits minimaux : IOS = compte de niveau 15 ou commande `show running-config` autorisée par TACACS+ (aucune
commande de configuration) ; OS10 = rôle `netoperator` (lecture) si la version autorise `show
running-configuration` à ce rôle, sinon `sysadmin` (non vérifié : à confirmer sur la version de l'équipement).
Aucune action api : les corrections des switchs sont manuelles (commandes montrées)."""
from __future__ import annotations

from .. import ssh
from ..imports import cisco_ios, dell_os10
from . import Connecteur, ErreurConnecteur, Objet, enregistrer

T = "ssh_switch"
SYSTEMES = {
    "cisco_ios": ("show running-config", cisco_ios.faits_cisco, ("hostname ", "interface ", "line ")),
    "dell_os10": ("show running-configuration | no-more", dell_os10.faits_os10, ("hostname ", "interface ",
                                                                                "username ")),
}


def _erreur(cas: str, detail: str) -> ErreurConnecteur:
    return ErreurConnecteur(f"connecteur.{T}.{cas}", detail)


@enregistrer
class SshSwitch(Connecteur):
    type = T
    libelle = "Switch par SSH (Cisco IOS / IOS-XE, Dell OS10)"
    plateformes = ("reseau",)
    port_defaut = 22
    transport = "ssh"
    actions: dict = {}  # noqa: RUF012 - aucune action api (corrections manuelles)

    def _os(self) -> str:
        o = self.cible.get("options")
        v = o.get("os") if isinstance(o, dict) else None
        if v not in SYSTEMES:
            raise _erreur("cible_invalide", f"option os parmi {', '.join(SYSTEMES)}")
        return v

    def collecter(self) -> list[Objet]:
        os_ = self._os()
        commande, analyser, reperes = SYSTEMES[os_]
        with ssh.Connexion(self.cible, self.secret) as c:
            try:
                code, sortie, _err = c.executer(commande)
            except ErreurConnecteur as e:
                if e.cle == "connecteur.ssh.injoignable":
                    raise _erreur("exec_refuse", "canal « exec » refusé ou coupé par le switch (pas de shell "
                                                 "interactif en v0.0.1) : importer le fichier de configuration") \
                        from None
                raise
        if code != 0 and not sortie.strip():
            raise _erreur("sortie_invalide", f"la commande de lecture a échoué (code {code}) : droits insuffisants "
                                             "ou commande refusée")
        if not any(r in sortie for r in reperes):
            raise _erreur("sortie_invalide", "la sortie ne ressemble pas à une configuration complète (droits "
                                             "insuffisants ?)")
        faits = analyser(sortie)
        del sortie
        hote = str(self.cible.get("hote", "")).strip("[]")[:200] or "switch"
        nom = faits.get("systeme.nom") or hote
        return [Objet("switch", hote, nom, faits)]
