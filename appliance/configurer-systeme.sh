#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Réglages de l'image de l'appli konfora, exécutés dans la racine de construction (chroot, socle dessous) par
# build-appli.sh. Usage : configurer-systeme.sh <version>
# Tout ce qui est écrit ici part dans l'image de l'appli : seulement des fichiers à elle. Les fichiers du socle qu'elle
# remplace sont ceux de socle/repris ; nom, fuseau, réseau et /etc/hosts viennent de la configuration signée, appliquée
# à chaque démarrage (konfora-socle-config). Comptes : sysusers.d/konfora.conf (service konfora, uid/gid 973, sans shell ni
# mot de passe).
set -e
V="$1"
chown -R root:root /usr/lib/konfora /usr/lib/konfora-socle /etc/nftables.conf
chmod -R u=rwX,go=rX /usr/lib/konfora /usr/lib/konfora-socle
chmod 644 /etc/nftables.conf
systemd-sysusers /usr/lib/sysusers.d/konfora.conf
# état de l'appli (persistant : disque de données, SOCLE_PERSISTE) ; droits remis à chaque démarrage par konfora-premier
mkdir -p /etc/konfora /var/lib/konfora /var/lib/konfora-coupure
chmod 700 /etc/konfora /var/lib/konfora-coupure
chmod 755 /var/lib/konfora
# unités communes (service, moteur root, configuration, coupure sur faille) fabriquées par ksocle : la commande rend celles à activer
UNITES="$(konfora-ctl unites /etc/systemd/system)"
systemctl enable $UNITES nftables.service
chown root:root /etc/systemd/system/konfora*
chmod 644 /etc/systemd/system/konfora*.service /etc/systemd/system/konfora*.path /etc/systemd/system/konfora*.timer
# bannière : /etc/issue minimal, le détail (adresse, empreinte, compte, code de premier accès, secours) est écrit par
# konfora-premier dans /etc/issue.d/konfora.issue
# sans numéro de version : /etc n'est pas remplacé par la voie « services », un fichier changé ici l'écarterait à chaque version
printf '\nkonfora \\l\n' > /etc/issue
mkdir -p /etc/issue.d
printf '\nInterface : https://\\4/\n\n' > /etc/issue.d/konfora.issue
echo "$V" > /usr/lib/konfora/VERSION
