# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur `ssh_linux` : système GNU/Linux (Debian, Ubuntu LTS, RHEL / Rocky / Alma 9, nœuds Proxmox VE) et hôte
KVM / libvirt, relevés **en lecture seule** par SSH.

Principe (le même pour le connecteur et pour le script `collecteurs/linux.sh`) :
- `COMMANDES` est une liste **fixe** de commandes sh, écrites ici (aucune ne vient de l'utilisateur ni de
  l'équipement) ; aucune n'écrit sur le système, aucune n'utilise sudo ; une commande qui échoue faute de droits donne
  des faits absents (« inconnu »), jamais une valeur supposée ;
- aucune commande ne fait sortir de secret : /etc/shadow est réduit par awk au nom du compte et à l'état de son mot de
  passe (vide, verrouillé, identifiant d'algorithme : « 6 », « y »…) ; qemu.conf et libvirtd.conf sont filtrés sur une
  liste de clés sans mot de passe ; l'attribut passwd des domaines libvirt est retiré (et n'est de toute façon pas
  exporté sans --security-info, refusé sur une connexion en lecture seule) ;
- le connecteur lance chaque commande par SSH (`ssh.Connexion.executer`, sortie bornée à 512 Kio) ; le script la
  lance localement et recopie la sortie dans son fichier JSON ; dans les deux cas, `analyser()` (ce module) transforme
  les sorties brutes en faits : les clés de faits sont donc les mêmes par construction (test_connecteur_ssh_linux).

Objets produits : `linux_hote` (toujours) et `kvm_hote` (quand virsh, libvirtd ou virtqemud est présent).

Droits minimaux : un compte sans privilège suffit pour l'essentiel (os-release, sysctl, comptes de /etc/passwd,
montages, ports en écoute sans les processus, services systemd, AppArmor / SELinux en mode, mises à jour apt
simulées, NTP, journald, configuration sshd sans Match, libvirt en lecture seule `virsh -r -c qemu:///system`).
Ce que root (ou sudo, non utilisé en v0.0.1) apporterait : `sshd -T` (configuration effective, Match compris),
`nft list ruleset` / `iptables -S` (pare-feu effectif), `auditctl -s` / `-l` (règles d'audit), /etc/shadow (mots de
passe vides, algorithmes), /etc/libvirt/qemu.conf (souvent 0600), profils AppArmor chargés, cache dnf du système
(`dnf -C updateinfo` en non-root lit le cache de l'utilisateur, souvent vide), grub.cfg / user.cfg sous RHEL.
Pour un compte non-root sous Debian, le PATH ne contient pas /usr/sbin : chaque commande est lancée avec
`PATH="$PATH:/usr/sbin:/sbin"` et `LC_ALL=C` (sorties en anglais, stables).

Sources consultées le 2026-12-28 :
- sshd_config(5) d'OpenSSH : https://man.openbsd.org/sshd_config (mots-clés insensibles à la casse, « the first
  obtained value will be used », Include : glob développé en ordre lexical, chemins relatifs dans /etc/ssh, Include
  possible dans un Match ; défauts : PermitRootLogin prohibit-password, PermitEmptyPasswords no, MaxAuthTries 6,
  LoginGraceTime 120, X11Forwarding no, AllowTcpForwarding yes, AllowAgentForwarding yes, PermitUserEnvironment no,
  HostbasedAuthentication no, IgnoreRhosts yes, StrictModes yes, PasswordAuthentication yes, ClientAliveInterval 0,
  ClientAliveCountMax 3, MaxSessions 10, LogLevel INFO) ;
- ANSSI-BP-028 v2.0 « Recommandations de configuration d'un système GNU/Linux » (valeurs sysctl de R9, R11, R12, R14,
  options de montage de R28) et DAT-NT-007 « Recommandations pour un usage sécurisé d'(Open)SSH » v1.3 ;
- libvirt : https://libvirt.org/auth.html (socket en lecture seule ouverte à tous, auth_unix_rw = polkit par défaut),
  https://libvirt.org/remote.html (16509 TCP non chiffré « Not recommended for production use », 16514 TLS,
  listen_tcp 0 et listen_tls 1 par défaut, tls_no_verify_certificate 0), libvirtd.conf.in et qemu.conf.in (dépôt
  libvirt : vnc_listen et spice_listen 127.0.0.1 par défaut, auth_tcp "sasl", dynamic_ownership 1,
  security_default_confined 1, security_require_confined 0), https://libvirt.org/drvqemu.html (sVirt SELinux /
  AppArmor, security_driver = "none" le désactive, QEMU en root déconseillé), https://libvirt.org/formatdomain.html
  (graphics listen, seclabel type none / dynamic), https://libvirt.org/manpages/virsh.html (-r, dumpxml
  --security-info).

Vérifié : forme des sorties de `ss -tuln`, `systemctl show -p`, `sysctl`, `timedatectl show`, `apt-get -s` (lignes
« Inst »), `/proc/mounts`, `stat -c`, `virsh capabilities` (bloc <secmodel>) d'après la documentation des outils.
NON vérifié sur une machine réelle dans cette version : `dnf -C updateinfo list --security` lancé sans root (cache),
`firewall-cmd --state` sans root (polkit), le format exact de `virsh version` selon les versions, la présence de
`ss -H` sur les très anciennes iproute2 (repli sur `ss -tuln` puis netstat). Les tests utilisent des sorties
synthétiques (Debian 13, Rocky 9)."""
from __future__ import annotations

import fnmatch
import re
import shlex
from typing import ClassVar

from .. import ssh
from . import Connecteur, ErreurConnecteur, Objet, enregistrer, verifier_faits

LIMITE_COMMANDE = 512 * 1024          # octets de sortie au plus par commande (au-delà : faits absents)
DUREE_COMMANDE = 60.0
MARQUE_FICHIER = "@@konfora-fichier@@"
MARQUE_ILLISIBLE = "@@konfora-illisible@@"
MARQUE_DOMAINE = "@@konfora-domaine@@"
MARQUE_REPERTOIRE = "@@konfora-repertoire@@"
MARQUE_REGLES = "@@konfora-regles@@"

CLES_SYSCTL = (
    "kernel.randomize_va_space", "kernel.dmesg_restrict", "kernel.kptr_restrict", "kernel.yama.ptrace_scope",
    "kernel.sysrq", "kernel.unprivileged_bpf_disabled", "kernel.perf_event_paranoid", "kernel.kexec_load_disabled",
    "kernel.unprivileged_userns_clone", "user.max_user_namespaces", "dev.tty.ldisc_autoload",
    "fs.suid_dumpable", "fs.protected_symlinks", "fs.protected_hardlinks", "fs.protected_fifos",
    "fs.protected_regular", "net.core.bpf_jit_harden", "net.ipv4.ip_forward", "net.ipv4.conf.all.rp_filter",
    "net.ipv4.conf.default.rp_filter", "net.ipv4.conf.all.accept_redirects", "net.ipv4.conf.default.accept_redirects",
    "net.ipv4.conf.all.secure_redirects", "net.ipv4.conf.default.secure_redirects",
    "net.ipv4.conf.all.send_redirects", "net.ipv4.conf.default.send_redirects",
    "net.ipv4.conf.all.accept_source_route", "net.ipv4.conf.default.accept_source_route",
    "net.ipv4.conf.all.log_martians", "net.ipv4.icmp_echo_ignore_broadcasts",
    "net.ipv4.icmp_ignore_bogus_error_responses", "net.ipv4.tcp_syncookies", "net.ipv6.conf.all.forwarding",
    "net.ipv6.conf.all.accept_redirects", "net.ipv6.conf.default.accept_redirects",
    "net.ipv6.conf.all.accept_source_route", "net.ipv6.conf.all.accept_ra", "net.ipv6.conf.all.disable_ipv6",
)

UNITES = (
    "sshd.service", "ssh.service", "auditd.service", "rsyslog.service", "syslog-ng.service",
    "systemd-journald.service", "systemd-journal-upload.service", "chronyd.service", "chrony.service",
    "systemd-timesyncd.service", "ntp.service", "ntpsec.service", "nftables.service", "firewalld.service",
    "ufw.service", "iptables.service", "netfilter-persistent.service", "pve-firewall.service", "apparmor.service",
    "libvirtd.service", "virtqemud.service", "virtproxyd.service", "libvirtd-tcp.socket", "libvirtd-tls.socket",
    "virtproxyd-tcp.socket", "virtproxyd-tls.socket", "avahi-daemon.service", "cups.service", "rpcbind.service",
    "rpcbind.socket", "telnet.socket", "vsftpd.service", "tftp.socket", "xinetd.service", "snmpd.service",
    "nfs-server.service", "smbd.service", "smb.service", "dnf-automatic.timer", "dnf-automatic-install.timer",
    "unattended-upgrades.service", "apt-daily-upgrade.timer", "debug-shell.service", "kdump.service",
    "ctrl-alt-del.target", "pveproxy.service", "pve-cluster.service",
)

_MONTAGES = r"^\/(tmp|var|var\/tmp|var\/log|var\/log\/audit|home|dev\/shm|boot|proc)?$"
_FICHIERS_PERM = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/ssh/sshd_config",
                  "/etc/crontab", "/etc/sudoers", "/boot/grub/grub.cfg", "/boot/grub2/grub.cfg",
                  "/boot/grub2/user.cfg", "/etc/libvirt/qemu.conf")
_CLES_QEMU = ("security_driver", "security_default_confined", "security_require_confined", "vnc_listen", "vnc_tls",
              "vnc_sasl", "vnc_auto_unix_socket", "spice_listen", "spice_tls", "spice_sasl", "user", "group",
              "dynamic_ownership", "remember_owner", "seccomp_sandbox")
_CLES_LIBVIRTD = ("listen_tls", "listen_tcp", "auth_tcp", "auth_tls", "auth_unix_ro", "auth_unix_rw",
                  "unix_sock_group", "unix_sock_ro_perms", "unix_sock_rw_perms", "tls_no_verify_certificate",
                  "tls_no_sanity_certificate", "tls_allowed_dn_list")
_VIRSH = "virsh -r -c qemu:///system"

# Liste fixe : nom → commande sh (une ligne, sans saut de ligne). Recopiée à l'identique dans collecteurs/linux.sh
# (contrôlé par les tests). Aucune commande ne reçoit de texte venu de l'utilisateur ou de l'équipement.
COMMANDES: dict[str, str] = {
    "nom": "hostname 2>/dev/null || cat /etc/hostname",
    "uid": "id -u",
    "os_release": "cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release",
    "noyau": "uname -r; uname -m",
    "cmdline": "tr ' ' '\\n' < /proc/cmdline | grep -E '^(audit|audit_backlog_limit|apparmor|security|selinux|"
               "enforcing|lsm|init_on_alloc|init_on_free|slab_nomerge|pti|iommu|intel_iommu|amd_iommu|mitigations|"
               "page_alloc\\.shuffle|randomize_kstack_offset|lockdown|module\\.sig_enforce|vsyscall|debugfs|"
               "ipv6\\.disable)(=|$)'",
    "ssh_version": "ssh -V 2>&1",
    "sshd_t": "sshd -T 2>/dev/null",
    "sshd_fichiers": "for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf "
                     "/etc/crypto-policies/back-ends/opensshserver.config; do if [ -r \"$f\" ]; then echo \""
                     + MARQUE_FICHIER + " $f\"; cat \"$f\"; elif [ -e \"$f\" ]; then echo \"" + MARQUE_ILLISIBLE
                     + " $f\"; fi; done",
    "sysctl": "sysctl " + " ".join(CLES_SYSCTL) + " 2>/dev/null",
    "passwd": "awk -F: '{ e = \"x\"; if ($2 == \"\") e = \"vide\"; else if ($2 != \"x\" && $2 != \"*\") "
              "e = \"autre\"; print $1 \":\" $3 \":\" $7 \":\" e }' /etc/passwd",
    "shadow": "test -r /etc/shadow && awk -F: '{ e = \"des\"; if ($2 == \"\") e = \"vide\"; "
              "else if ($2 ~ /^[!*]/) e = \"verrouille\"; else if (match($2, /^\\$[0-9a-z]+\\$/)) "
              "e = substr($2, 2, RLENGTH - 2); print $1 \":\" e }' /etc/shadow",
    "login_defs": "grep -E '^[[:space:]]*(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_WARN_AGE|UMASK|ENCRYPT_METHOD|"
                  "SHA_CRYPT_MIN_ROUNDS|YESCRYPT_COST_FACTOR)[[:space:]]' /etc/login.defs",
    "pwquality": "for f in /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf "
                 "/etc/security/faillock.conf; do if [ -r \"$f\" ]; then echo \"" + MARQUE_FICHIER
                 + " $f\"; grep -E '^[[:space:]]*[a-z_]+[[:space:]]*(=|$)' \"$f\"; fi; done",
    "pam_verrouillage": "grep -hsE '^[^#]*pam_(faillock|tally2)\\.so' /etc/pam.d/common-auth /etc/pam.d/system-auth "
                        "/etc/pam.d/password-auth; test -r /etc/pam.d/common-auth || test -r /etc/pam.d/system-auth",
    "apt_simule": "command -v apt-get >/dev/null || exit 127; s=$(apt-get -s -o Debug::NoLocking=1 dist-upgrade "
                  "2>/dev/null) || exit 3; printf '%s\\n' \"$s\" | grep '^Inst ' || true",
    "apt_listes": "command -v apt-get >/dev/null || exit 127; date +%s; for f in /var/lib/apt/lists/*_InRelease "
                  "/var/lib/apt/lists/*_Release; do [ -e \"$f\" ] && stat -c %Y \"$f\"; done | sort -n | tail -n 1",
    "apt_auto": "command -v apt-config >/dev/null || exit 127; apt-config dump | grep -E "
                "'^APT::Periodic::(Unattended-Upgrade|Update-Package-Lists) ' || true",
    "dnf_securite": "command -v dnf >/dev/null || exit 127; dnf -q -C updateinfo list --security 2>/dev/null",
    "dnf_maj": "command -v dnf >/dev/null || exit 127; dnf -q -C check-update 2>/dev/null",
    "timedatectl": "timedatectl show 2>/dev/null",
    "services": "systemctl show -p Id -p LoadState -p ActiveState -p UnitFileState " + " ".join(UNITES)
                + " 2>/dev/null",
    "ecoute": "ss -H -tuln 2>/dev/null || ss -tuln 2>/dev/null || netstat -tuln 2>/dev/null",
    "ufw_conf": "grep -E '^ENABLED=' /etc/ufw/ufw.conf",
    "pve_pare_feu": "grep -iE '^[[:space:]]*enable:' /etc/pve/firewall/cluster.fw",
    "nft_ruleset": "nft list ruleset 2>/dev/null",
    "nft_conf": "cat /etc/nftables.conf 2>/dev/null || cat /etc/sysconfig/nftables.conf",
    "iptables_entree": "iptables -S INPUT 2>/dev/null",
    "journald": "for f in /etc/systemd/journald.conf /usr/lib/systemd/journald.conf.d/*.conf "
                "/etc/systemd/journald.conf.d/*.conf; do if [ -r \"$f\" ]; then echo \"" + MARQUE_FICHIER
                + " $f\"; grep -E '^[[:space:]]*[A-Za-z]+=' \"$f\"; fi; done; if [ -d /var/log/journal ]; then echo \""
                + MARQUE_REPERTOIRE + " /var/log/journal\"; fi",
    "syslog_distant": "printf 'rsyslog_envoi=%s\\n' \"$(grep -hsE '^[^#]*([[:space:]]@@?[^[:space:]]|omfwd|omrelp)' "
                      "/etc/rsyslog.conf /etc/rsyslog.d/*.conf | wc -l)\"; printf 'rsyslog_reception=%s\\n' "
                      "\"$(grep -hsE '^[^#]*(imudp|imtcp|imrelp|UDPServerRun|InputTCPServerRun)' /etc/rsyslog.conf "
                      "/etc/rsyslog.d/*.conf | wc -l)\"; printf 'syslogng_envoi=%s\\n' \"$(grep -hsE "
                      "'^[^#]*destination.*(network|syslog|tcp|udp)\\(' /etc/syslog-ng/syslog-ng.conf "
                      "/etc/syslog-ng/conf.d/*.conf | wc -l)\"",
    "audit": "auditctl -s 2>/dev/null || exit 3; echo \"" + MARQUE_REGLES + "\"; auditctl -l 2>/dev/null | "
             "grep -vc '^No rules'",
    "apparmor": "cat /sys/module/apparmor/parameters/enabled",
    "apparmor_profils": "p=$(cat /sys/kernel/security/apparmor/profiles 2>/dev/null) || exit 3; "
                        "printf '%s\\n' \"$p\" | awk 'NF { print $NF }' | sort | uniq -c",
    "selinux": "if command -v getenforce >/dev/null 2>&1; then getenforce; elif [ -d /sys/fs/selinux ]; then "
               "echo inconnu; else echo Disabled; fi; grep -E '^SELINUX(TYPE)?=' /etc/selinux/config 2>/dev/null",
    "montages": "awk '$2 ~ /" + _MONTAGES + "/ { print $2, $3, $4 }' /proc/mounts",
    "permissions": "stat -c '%n %a %U %G' " + " ".join(_FICHIERS_PERM) + " /etc/ssh/ssh_host_*_key 2>/dev/null",
    "grub_mdp": "for f in /boot/grub/grub.cfg /boot/grub2/grub.cfg /boot/grub2/user.cfg /etc/grub.d/40_custom "
                "/etc/grub.d/01_users; do if [ -r \"$f\" ]; then printf '%s lisible %s\\n' \"$f\" \"$(grep -cE "
                "'^[[:space:]]*(set[[:space:]]+superusers|password_pbkdf2|GRUB2_PASSWORD=)' \"$f\")\"; elif "
                "[ -e \"$f\" ]; then printf '%s illisible\\n' \"$f\"; fi; done",
    "proxmox": "pveversion 2>/dev/null",
    "libvirt_presence": "command -v virsh; command -v libvirtd; command -v virtqemud; "
                        "if [ -d /etc/libvirt ]; then echo /etc/libvirt; fi",
    "virsh_version": _VIRSH + " version 2>/dev/null",
    "virsh_client": "virsh --version 2>/dev/null",
    "qemu_version": "for b in qemu-system-x86_64 /usr/libexec/qemu-kvm qemu-system-aarch64; do if command -v \"$b\" "
                    ">/dev/null 2>&1; then \"$b\" --version 2>/dev/null | head -n 1; break; fi; done",
    "virsh_secmodel": _VIRSH + " capabilities 2>/dev/null | awk '/<secmodel>/ { s = 1 } s && /<model>/ { print } "
                      "/<\\/secmodel>/ { s = 0 }'",
    "virsh_domaines": "l=$(" + _VIRSH + " list --all --uuid 2>/dev/null) || exit 3; for d in $l; do echo \""
                      + MARQUE_DOMAINE + " $d\"; " + _VIRSH + " dumpxml \"$d\" 2>/dev/null | grep -E "
                      "'<name>|<graphics|<listen |</graphics>|<seclabel' | sed -E \"s/ passwd='[^']*'//g\"; done",
    "qemu_conf": "grep -E '^[[:space:]]*(" + "|".join(_CLES_QEMU) + ")[[:space:]]*=' /etc/libvirt/qemu.conf",
    "libvirtd_conf": "for f in /etc/libvirt/libvirtd.conf /etc/libvirt/virtproxyd.conf; do if [ -r \"$f\" ]; then "
                     "echo \"" + MARQUE_FICHIER + " $f\"; grep -E '^[[:space:]]*(" + "|".join(_CLES_LIBVIRTD)
                     + ")[[:space:]]*=' \"$f\"; elif [ -e \"$f\" ]; then echo \"" + MARQUE_ILLISIBLE
                     + " $f\"; fi; done",
    "qemu_processus": "ps -eo user=,comm= 2>/dev/null | awk '$2 ~ /^(qemu-system|qemu-kvm|kvm)/ { print $1 }' | "
                      "sort | uniq -c",
}

_ENV = 'LC_ALL=C PATH="$PATH:/usr/sbin:/sbin:/usr/bin:/bin" '


def commande_distante(nom: str) -> str:
    """Ligne envoyée par SSH pour la commande fixée `nom` (citée pour sh, jamais composée avec un texte reçu)."""
    return _ENV + "sh -c " + shlex.quote(COMMANDES[nom])


# ------------------------------------------------------------------------------------------------- outils d'analyse
_CONTROLE = re.compile(r"[\x00-\x08\x0b-\x1f]")


def _normaliser(s) -> str:
    """Même traitement pour les deux voies (SSH et script) : tabulations en espaces, caractères de contrôle retirés."""
    if not isinstance(s, str):
        return ""
    return _CONTROLE.sub("", s.replace("\t", " "))


def _entier(v):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def _valeur(v: str):
    v = v.strip()
    n = _entier(v) if re.fullmatch(r"-?\d{1,18}", v) else None
    return n if n is not None else v[:256]


def _blocs(texte: str, marque: str) -> list[tuple[str, list[str]]]:
    """Sortie « marque chemin » + contenu → [(chemin, lignes)] ; le texte avant la première marque est ignoré."""
    blocs: list[tuple[str, list[str]]] = []
    for ligne in texte.splitlines():
        if ligne.startswith(marque + " "):
            blocs.append((ligne[len(marque) + 1:].strip(), []))
        elif blocs:
            blocs[-1][1].append(ligne)
    return blocs


def _duree_secondes(v: str):
    v = v.strip().lower()
    if re.fullmatch(r"\d+", v):
        return int(v)
    parties = re.findall(r"(\d+)([smhdw])", v)
    if not parties or "".join(a + b for a, b in parties) != v:
        return None
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    return sum(int(a) * mult[b] for a, b in parties)


# -------------------------------------------------------------------------------------------------------- sshd
SSHD_BOOLEENS = ("permitrootlogin", "passwordauthentication", "permitemptypasswords", "pubkeyauthentication",
                 "x11forwarding", "allowtcpforwarding", "allowagentforwarding", "permituserenvironment",
                 "hostbasedauthentication", "ignorerhosts", "strictmodes", "gssapiauthentication",
                 "kbdinteractiveauthentication", "usepam", "permittunnel", "gatewayports", "disableforwarding")
SSHD_ENTIERS = ("maxauthtries", "clientaliveinterval", "clientalivecountmax", "maxsessions", "logingracetime")
SSHD_TEXTES = ("loglevel", "maxstartups", "banner")
SSHD_LISTES = ("ciphers", "macs", "kexalgorithms")
SSHD_RESTRICTIONS = ("allowusers", "allowgroups", "denyusers", "denygroups")
# Défauts documentés par sshd_config(5) (OpenSSH ≥ 7.4) ; appliqués seulement en lecture des fichiers, quand la
# version d'OpenSSH est connue et récente, et quand tous les fichiers inclus ont été lus.
SSHD_DEFAUTS = {"permitrootlogin": "prohibit-password", "passwordauthentication": "yes",
                "permitemptypasswords": "no", "pubkeyauthentication": "yes", "x11forwarding": "no",
                "allowtcpforwarding": "yes", "allowagentforwarding": "yes", "permituserenvironment": "no",
                "hostbasedauthentication": "no", "ignorerhosts": "yes", "strictmodes": "yes", "maxauthtries": "6",
                "clientaliveinterval": "0", "clientalivecountmax": "3", "maxsessions": "10", "logingracetime": "120",
                "loglevel": "INFO", "disableforwarding": "no", "gssapiauthentication": "no"}
_ALIAS_SSHD = {"challengeresponseauthentication": "kbdinteractiveauthentication"}
_LUS = ("/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf",
        "/etc/crypto-policies/back-ends/opensshserver.config")    # chemins lus par la commande « sshd_fichiers »


def _sshd_depuis_fichiers(texte: str) -> tuple[dict, bool]:
    """Configuration de la section globale (avant le premier Match), Include suivis ; (valeurs, complet)."""
    fichiers: dict[str, list[str]] = {}
    illisibles = set()
    for chemin, lignes in _blocs(texte, MARQUE_FICHIER):
        fichiers[chemin] = lignes
    for ligne in texte.splitlines():
        if ligne.startswith(MARQUE_ILLISIBLE + " "):
            illisibles.add(ligne[len(MARQUE_ILLISIBLE) + 1:].strip())
    valeurs: dict[str, str] = {}
    etat = {"complet": "/etc/ssh/sshd_config" in fichiers and not illisibles, "fin": False}

    def lire(chemin: str, profondeur: int):
        if profondeur > 8:
            etat["complet"] = False
            return
        for brut in fichiers.get(chemin, []):
            if etat["fin"]:
                return
            ligne = brut.strip()
            if not ligne or ligne.startswith("#"):
                continue
            m = re.match(r"^([A-Za-z][A-Za-z0-9]*)\s*(?:=\s*|\s+)(.*)$", ligne)
            if not m:
                continue
            cle, arg = m.group(1).lower(), m.group(2).strip()
            cle = _ALIAS_SSHD.get(cle, cle)
            if cle == "match":
                etat["fin"] = True
                return
            if cle == "include":
                for motif in arg.split():
                    absolu = motif if motif.startswith("/") else "/etc/ssh/" + motif
                    couvert = absolu in _LUS or (not any(c in absolu for c in "*?[")
                                                 and fnmatch.fnmatchcase(absolu, "/etc/ssh/sshd_config.d/*.conf"))
                    if not couvert or any(fnmatch.fnmatchcase(p, absolu) for p in illisibles):
                        etat["complet"] = False
                    for p in sorted(p for p in fichiers if fnmatch.fnmatchcase(p, absolu)):
                        lire(p, profondeur + 1)
                        if etat["fin"]:
                            return
                continue
            valeurs.setdefault(cle, arg)              # « the first obtained value will be used »

    lire("/etc/ssh/sshd_config", 0)
    return valeurs, etat["complet"]


def _sshd_depuis_t(texte: str) -> dict:
    valeurs: dict[str, str] = {}
    for ligne in texte.splitlines():
        p = ligne.strip().split(None, 1)
        if len(p) == 2:
            valeurs.setdefault(_ALIAS_SSHD.get(p[0].lower(), p[0].lower()), p[1].strip())
    return valeurs


def _version_openssh(texte: str):
    m = re.search(r"OpenSSH_(\d+)\.(\d+)(p\d+)?", texte or "")
    return (int(m.group(1)), int(m.group(2)), m.group(0)[8:]) if m else None


def _faits_sshd(sorties: dict) -> dict:
    f: dict = {}
    v = _version_openssh(_sortie(sorties, "ssh_version", codes=None) or "")
    if v:
        f["sshd.version"] = v[2]
    t = _sortie(sorties, "sshd_t")
    if t and "permitrootlogin" in t.lower():
        valeurs, source = _sshd_depuis_t(t), "sshd -T"
    else:
        brut = _sortie(sorties, "sshd_fichiers", codes=None)
        if not brut or MARQUE_FICHIER + " /etc/ssh/sshd_config" not in brut:
            if brut is not None:
                f["sshd.present"] = MARQUE_ILLISIBLE + " /etc/ssh/sshd_config" in brut
            return f
        valeurs, complet = _sshd_depuis_fichiers(brut)
        if not complet:
            f["sshd.present"] = True
            f["sshd.source"] = "fichiers_incomplets"
            return f
        source = "fichiers"
        if v and (v[0], v[1]) >= (7, 4):
            for k, d in SSHD_DEFAUTS.items():
                valeurs.setdefault(k, d)
        for k in SSHD_RESTRICTIONS:
            valeurs.setdefault(k, "")
    f["sshd.present"] = True
    f["sshd.source"] = source
    for k in SSHD_BOOLEENS + SSHD_TEXTES:
        if k in valeurs:
            x = valeurs[k].strip()
            x = x.lower() if k != "banner" else x
            if k == "permitrootlogin" and x == "without-password":
                x = "prohibit-password"
            f[f"sshd.{k}"] = x[:256]
    for k in SSHD_ENTIERS:
        if k in valeurs:
            n = _duree_secondes(valeurs[k]) if k in ("logingracetime", "clientaliveinterval") \
                else _entier(valeurs[k])
            if n is not None:
                f[f"sshd.{k}"] = n
    for k in SSHD_LISTES:
        if k in valeurs and valeurs[k] and valeurs[k][0] not in "+-^":
            f[f"sshd.{k}"] = sorted({x.strip().lower() for x in valeurs[k].split(",") if x.strip()})[:200]
    if source == "sshd -T" or all(k in valeurs for k in SSHD_RESTRICTIONS):
        f["sshd.restriction_comptes"] = any(valeurs.get(k, "").strip() for k in SSHD_RESTRICTIONS)
    return f


# ----------------------------------------------------------------------------------------------- autres domaines
def _sortie(sorties: dict, nom: str, codes=(0,)):
    """Sortie normalisée d'une commande, ou None si elle n'a pas abouti (code hors `codes`, absente, bornée)."""
    r = sorties.get(nom)
    if not r:
        return None
    code, texte = r
    if code is None or (codes is not None and code not in codes):
        return None
    return _normaliser(texte)


def _os(sorties: dict) -> dict:
    f: dict = {}
    t = _sortie(sorties, "os_release")
    if t:
        d = {}
        for ligne in t.splitlines():
            m = re.match(r"^([A-Z_]+)=(.*)$", ligne.strip())
            if m:
                d[m.group(1)] = m.group(2).strip().strip("\"'")
        ident = d.get("ID", "").lower()
        if ident:
            f["os.id"] = ident[:64]
        if d.get("VERSION_ID"):
            f["os.version_id"] = d["VERSION_ID"][:32]
        if d.get("PRETTY_NAME"):
            f["os.nom"] = d["PRETTY_NAME"][:200]
        like = (ident + " " + d.get("ID_LIKE", "")).lower().split()
        famille = "debian" if {"debian", "ubuntu"} & set(like) else \
            "rhel" if {"rhel", "fedora", "centos"} & set(like) else "autre"
        f["os.famille"] = famille
        if ident and d.get("VERSION_ID"):
            ver = d["VERSION_ID"] if ident == "ubuntu" else d["VERSION_ID"].split(".")[0]
            f["os.cle"] = f"{ident}-{ver}"[:64]
    t = _sortie(sorties, "noyau")
    if t:
        lignes = t.split()
        if lignes:
            f["noyau.version"] = lignes[0][:128]
        if len(lignes) > 1:
            f["noyau.arch"] = lignes[1][:32]
    t = _sortie(sorties, "uid")
    if t and _entier(t) is not None:
        f["collecte.root"] = _entier(t) == 0
    t = _sortie(sorties, "cmdline", codes=(0, 1))
    if t is not None:
        params = sorted({x.strip() for x in t.split() if x.strip()})[:100]
        f["noyau.cmdline"] = params
        noms = {p.split("=", 1)[0]: (p.split("=", 1)[1] if "=" in p else "") for p in params}
        f["noyau.cmdline.audit"] = noms.get("audit", "")
    return f


def _sysctl(sorties: dict) -> dict:
    t = _sortie(sorties, "sysctl", codes=None)
    f: dict = {}
    if not t:
        return f
    for ligne in t.splitlines():
        m = re.match(r"^([a-z0-9_.\-]+)\s*=\s*(.*)$", ligne.strip())
        if m and m.group(1) in CLES_SYSCTL:
            f[f"sysctl.{m.group(1)}"] = _valeur(" ".join(m.group(2).split()))
    return f


_HACHAGES_FAIBLES = {"1", "des", "3", "md5", "nt"}


def _comptes(sorties: dict) -> dict:
    f: dict = {}
    t = _sortie(sorties, "passwd")
    vides = set()
    if t:
        uid0, par_uid, humains = [], {}, 0
        for ligne in t.splitlines():
            p = ligne.split(":")
            if len(p) < 4 or _entier(p[1]) is None:
                continue
            nom, uid = p[0][:64], _entier(p[1])
            if uid == 0:
                uid0.append(nom)
            par_uid.setdefault(uid, []).append(nom)
            if uid >= 1000 and uid != 65534:
                humains += 1
            if p[3] == "vide":
                vides.add(nom)
        f["comptes.uid0"] = sorted(uid0)[:200]
        f["comptes.uid_doublons"] = sorted(str(u) for u, n in par_uid.items() if len(n) > 1)[:200]
        f["comptes.nombre_humains"] = humains
    t = _sortie(sorties, "shadow")
    if t is not None:
        faibles = []
        for ligne in t.splitlines():
            p = ligne.rsplit(":", 1)
            if len(p) != 2:
                continue
            if p[1] == "vide":
                vides.add(p[0][:64])
            elif p[1].lower() in _HACHAGES_FAIBLES:
                faibles.append(p[0][:64])
        f["comptes.sans_mot_de_passe"] = sorted(vides)[:200]
        f["comptes.hachage_faible"] = sorted(faibles)[:200]
    elif vides:
        f["comptes.sans_mot_de_passe"] = sorted(vides)[:200]
    t = _sortie(sorties, "login_defs", codes=(0, 1))
    if t is not None:
        for ligne in t.splitlines():
            p = ligne.split()
            if len(p) >= 2:
                cle = p[0].lower()
                if cle == "umask":
                    m = re.fullmatch(r"0?([0-7]{3})", p[1])
                    if m:
                        f["logindefs.umask"] = m.group(1)
                elif cle == "encrypt_method":
                    f["logindefs.encrypt_method"] = p[1].upper()[:32]
                elif _entier(p[1]) is not None:
                    f[f"logindefs.{cle}"] = _entier(p[1])
    t = _sortie(sorties, "pwquality", codes=None)
    if t:
        for chemin, lignes in _blocs(t, MARQUE_FICHIER):
            prefixe = "faillock" if chemin.endswith("faillock.conf") else "pwquality"
            for ligne in lignes:
                m = re.match(r"^\s*([a-z_]+)\s*(?:=\s*(.*))?$", ligne)
                if m:
                    val = m.group(2)
                    f[f"{prefixe}.{m.group(1)}"] = True if val is None else _valeur(val)
    r = sorties.get("pam_verrouillage")
    if r and r[0] is not None:
        t = _normaliser(r[1])
        if t.strip():
            f["comptes.verrouillage_pam"] = True
        elif r[0] == 0:
            f["comptes.verrouillage_pam"] = False
    return f


def _maj(sorties: dict) -> dict:
    f: dict = {}
    t = _sortie(sorties, "apt_simule")
    if t is not None:
        lignes = [x for x in t.splitlines() if x.startswith("Inst ")]
        f["maj.outil"] = "apt"
        f["maj.en_attente"] = len(lignes)
        f["maj.securite_en_attente"] = sum(1 for x in lignes if re.search(r"-security[ /\]]|Debian-Security", x))
        f["maj.securite_paquets"] = sorted({x.split()[1] for x in lignes
                                           if re.search(r"-security[ /\]]|Debian-Security", x)})[:200]
    t = _sortie(sorties, "apt_listes")
    if t:
        n = [_entier(x) for x in t.split()]
        if len(n) == 2 and None not in n:
            f["maj.listes_age_jours"] = max(0, (n[0] - n[1]) // 86400)
    t = _sortie(sorties, "apt_auto")
    if t is not None and sorties.get("apt_simule", (127, ""))[0] != 127:
        vals = dict(re.findall(r'^APT::Periodic::([A-Za-z-]+) "([^"]*)";', t, re.MULTILINE))
        f["maj.automatiques"] = vals.get("Unattended-Upgrade", "0") not in ("0", "") and \
            vals.get("Update-Package-Lists", "0") not in ("0", "")
    t = _sortie(sorties, "dnf_securite")
    if t is not None:
        avis = [x for x in t.splitlines() if re.match(r"^\S+\s+\S*[Ss]ec\S*\s+\S+", x)]
        f["maj.outil"] = "dnf"
        f["maj.securite_en_attente"] = len({x.split()[-1] for x in avis})
        f["maj.securite_paquets"] = sorted({x.split()[-1] for x in avis})[:200]
    t = _sortie(sorties, "dnf_maj", codes=(0, 100))
    if t is not None:
        n = 0
        for x in t.splitlines():
            if x.lower().startswith("obsoleting"):
                break
            if len(x.split()) == 3 and not x.startswith(" "):
                n += 1
        f["maj.outil"] = "dnf"
        f["maj.en_attente"] = n
    return f


def _services(sorties: dict) -> dict:
    f: dict = {}
    t = _sortie(sorties, "services", codes=None)
    if not t:
        return f
    blocs, bloc = [], {}
    for ligne in t.splitlines() + [""]:
        if not ligne.strip():
            if bloc:
                blocs.append(bloc)
            bloc = {}
        elif "=" in ligne:
            k, v = ligne.split("=", 1)
            bloc[k.strip()] = v.strip()
    # systemctl show répond dans l'ordre des unités demandées ; un alias (ctrl-alt-del.target → reboot.target)
    # change l'Id : l'ordre fait foi quand le nombre de blocs correspond, l'Id sinon.
    paires = list(zip(UNITES, blocs)) if len(blocs) == len(UNITES) else \
        [(b.get("Id"), b) for b in blocs if b.get("Id") in UNITES]
    for unite, b in paires:
        nom = unite.removesuffix(".service")
        f[f"service.{nom}.present"] = b.get("LoadState", "") not in ("not-found", "")
        f[f"service.{nom}.actif"] = b.get("ActiveState") in ("active", "reloading")
        f[f"service.{nom}.chargement"] = b.get("LoadState", "")[:32]
        if b.get("UnitFileState"):
            f[f"service.{nom}.etat"] = b["UnitFileState"][:32]
    return f


def _actif(f: dict, *noms) -> bool:
    return any(f.get(f"service.{n}.actif") is True for n in noms)


def _connus(f: dict, *noms) -> bool:
    return all(f"service.{n}.actif" in f for n in noms)


def _ecoute(sorties: dict) -> dict:
    t = _sortie(sorties, "ecoute")
    if t is None:
        return {}
    ecoutes, externes = set(), set()
    for ligne in t.splitlines():
        p = ligne.split()
        if len(p) < 4:
            continue
        if p[0] in ("tcp", "udp") and p[1] in ("LISTEN", "UNCONN"):
            proto, local = p[0], p[4] if len(p) > 4 else ""
        elif p[0] in ("tcp", "tcp6", "udp", "udp6") and p[1].isdigit():
            proto, local = p[0].rstrip("6"), p[3]
            if proto == "tcp" and "LISTEN" not in p:
                continue
        else:
            continue
        if ":" not in local:
            continue
        adresse, port = local.rsplit(":", 1)
        if not port.isdigit():
            continue
        adresse = adresse.strip("[]").split("%", 1)[0]
        ecoutes.add(f"{proto}/{adresse or '*'}:{port}")
        boucle = adresse.startswith(("127.", "::ffff:127.")) or adresse in ("::1", "localhost")
        if not boucle:
            externes.add(f"{proto}/{port}")
    return {"reseau.ecoute": sorted(ecoutes)[:1000],
            "reseau.ports_externes": sorted(externes, key=lambda x: (x.split("/")[0], int(x.split("/")[1])))[:1000]}


def _nft_entree(texte: str) -> list[dict]:
    """Chaînes « hook input » d'un jeu de règles nft : [{politique, filtre (règle drop/reject présente)}]."""
    chaines, i = [], 0
    for m in re.finditer(r"\bchain\s+\S+\s*\{", texte):
        if m.start() < i:
            continue
        prof, j = 1, m.end()
        while j < len(texte) and prof:
            prof += {"{": 1, "}": -1}.get(texte[j], 0)
            j += 1
        corps, i = texte[m.end():j - 1], j
        if re.search(r"\bhook\s+input\b", corps):
            pol = re.search(r"\bpolicy\s+(accept|drop)\b", corps)
            politique = pol.group(1) if pol else "accept"
            regles = [x for x in corps.splitlines() if re.search(r"\b(drop|reject)\b", x)
                      and not re.search(r"\b(policy|type)\b", x)]
            chaines.append({"politique": politique, "filtre": politique == "drop" or bool(regles)})
    return chaines


def _pare_feu(sorties: dict, f: dict) -> dict:
    p: dict = {}
    outils = []
    ufw = _sortie(sorties, "ufw_conf", codes=(0, 1))
    if ufw is not None:
        p["parefeu.ufw_active"] = bool(re.search(r"^ENABLED=\"?yes\"?\s*$", ufw, re.MULTILINE | re.IGNORECASE))
    pve = _sortie(sorties, "pve_pare_feu", codes=(0, 1))
    if pve is not None:
        p["parefeu.proxmox_cluster"] = bool(re.search(r"enable:\s*1", pve, re.IGNORECASE))
    if _actif(f, "firewalld"):
        outils.append("firewalld")
    if _actif(f, "ufw") and p.get("parefeu.ufw_active"):
        outils.append("ufw")
    if _actif(f, "pve-firewall") and p.get("parefeu.proxmox_cluster"):
        outils.append("pve-firewall")
    conf = _sortie(sorties, "nft_conf")
    if _actif(f, "nftables") and conf and any(c["filtre"] for c in _nft_entree(conf)):
        outils.append("nftables")
    if _actif(f, "iptables", "netfilter-persistent"):
        outils.append("iptables")
    if _connus(f, "firewalld", "ufw", "nftables", "iptables", "netfilter-persistent", "pve-firewall"):
        p["parefeu.outils"] = sorted(set(outils))
    regles = _sortie(sorties, "nft_ruleset")
    ipt = _sortie(sorties, "iptables_entree")
    if regles is not None and (regles.strip() or f.get("collecte.root")):
        chaines = _nft_entree(regles)
        ipt_filtre = bool(ipt and re.search(r"^-P INPUT DROP|^-A INPUT .*-j (DROP|REJECT)", ipt, re.MULTILINE))
        p["parefeu.actif"] = any(c["filtre"] for c in chaines) or ipt_filtre
        p["parefeu.source"] = "regles"
        p["parefeu.entree_politiques"] = sorted({c["politique"] for c in chaines})
    elif outils:
        p["parefeu.actif"] = True
        p["parefeu.source"] = "services"
    elif _connus(f, "firewalld", "ufw", "nftables", "iptables", "netfilter-persistent", "pve-firewall") and \
            not _actif(f, "firewalld", "ufw", "nftables", "iptables", "netfilter-persistent", "pve-firewall"):
        p["parefeu.actif"] = False
        p["parefeu.source"] = "services"
    return p


def _journal(sorties: dict, f: dict) -> dict:
    j: dict = {}
    t = _sortie(sorties, "journald", codes=None)
    if t is not None:
        stockage, transfert = None, None
        blocs = _blocs(t, MARQUE_FICHIER)
        principal = [b for b in blocs if b[0] == "/etc/systemd/journald.conf"]
        depots = {}
        for chemin, lignes in blocs:
            if chemin != "/etc/systemd/journald.conf":
                depots[chemin.rsplit("/", 1)[-1]] = (chemin, lignes)   # /etc écrase /usr/lib (même nom)
        ordre = principal + [depots[k] for k in sorted(depots)]
        for _, lignes in ordre:
            for ligne in lignes:
                m = re.match(r"^\s*(Storage|ForwardToSyslog)=(\S*)", ligne)
                if m and m.group(1) == "Storage":
                    stockage = m.group(2).lower()
                elif m:
                    transfert = m.group(2).lower()
        repertoire = MARQUE_REPERTOIRE + " /var/log/journal" in t
        j["journal.stockage"] = stockage or "auto"
        j["journal.persistant"] = stockage == "persistent" or (stockage in (None, "auto") and repertoire)
        if transfert is not None:
            j["journal.transfert_syslog"] = transfert in ("yes", "true", "1", "on")
    t = _sortie(sorties, "syslog_distant", codes=None)
    if t:
        n = {k: _entier(v) or 0 for k, v in re.findall(r"^(\w+)=\s*(\d+)\s*$", t, re.MULTILINE)}
        if "rsyslog_envoi" in n:
            envoi = (n["rsyslog_envoi"] > 0 and _actif(f, "rsyslog")) or \
                (n.get("syslogng_envoi", 0) > 0 and _actif(f, "syslog-ng")) or _actif(f, "systemd-journal-upload")
            j["journal.distant"] = bool(envoi)
            j["journal.rsyslog_reception"] = n.get("rsyslog_reception", 0) > 0 and _actif(f, "rsyslog")
    return j


def _audit_mac(sorties: dict, f: dict) -> dict:
    a: dict = {}
    if "service.auditd.actif" in f:
        a["audit.actif"] = f["service.auditd.actif"]
    t = _sortie(sorties, "audit", codes=None)
    if t and MARQUE_REGLES in t:
        etat, regles = t.split(MARQUE_REGLES, 1)
        m = re.search(r"^enabled\s+(\d)", etat, re.MULTILINE)
        if m:
            a["audit.noyau_active"] = m.group(1) in ("1", "2")
            a["audit.immuable"] = m.group(1) == "2"
        n = _entier(regles.strip().splitlines()[0]) if regles.strip() else None
        if n is not None:
            a["audit.regles_nombre"] = n
    r = sorties.get("apparmor")
    if r and r[0] is not None:
        if r[0] == 0:
            a["mac.apparmor"] = _normaliser(r[1]).strip().upper().startswith("Y")
        elif r[0] == 1:                                      # module absent : AppArmor non chargé
            a["mac.apparmor"] = False
    t = _sortie(sorties, "apparmor_profils")
    if t is not None:
        modes = {m: _entier(n) or 0 for n, m in re.findall(r"^\s*(\d+)\s+\((\w+)\)", t, re.MULTILINE)}
        a["mac.apparmor_enforce"] = modes.get("enforce", 0)
        a["mac.apparmor_complain"] = modes.get("complain", 0)
    t = _sortie(sorties, "selinux", codes=None)
    if t:
        lignes = t.splitlines()
        if lignes and lignes[0].strip().lower() in ("enforcing", "permissive", "disabled"):
            a["mac.selinux_mode"] = lignes[0].strip().lower()
        for k, v in re.findall(r"^SELINUX(TYPE)?=(\S+)", t, re.MULTILINE):
            a["mac.selinux_type" if k else "mac.selinux_config"] = v.strip().lower()[:32]
    app = a.get("mac.apparmor") is True and a.get("mac.apparmor_enforce", 1) > 0
    se = a.get("mac.selinux_mode") == "enforcing"
    if app or se:
        a["mac.actif"] = True
    elif "mac.apparmor" in a and "mac.selinux_mode" in a:
        a["mac.actif"] = False
    return a


_POINTS = {"/tmp": "tmp", "/var": "var", "/var/tmp": "var_tmp", "/var/log": "var_log",
           "/var/log/audit": "var_log_audit", "/home": "home", "/dev/shm": "dev_shm", "/boot": "boot"}
_OPTIONS_ATTENDUES = {"tmp": ("nodev", "nosuid", "noexec"), "var_tmp": ("nodev", "nosuid", "noexec"),
                      "dev_shm": ("nodev", "nosuid", "noexec"), "home": ("nodev", "nosuid"),
                      "var": ("nodev", "nosuid"), "var_log": ("nodev", "nosuid", "noexec"),
                      "var_log_audit": ("nodev", "nosuid", "noexec"), "boot": ("nodev", "nosuid")}


def _montages(sorties: dict) -> dict:
    t = _sortie(sorties, "montages")
    if t is None:
        return {}
    options: dict[str, list[str]] = {}
    for ligne in t.splitlines():
        p = ligne.split()
        if len(p) >= 3:
            options[p[0]] = p[2].split(",")          # le dernier montage d'un point est celui qui est visible
    m: dict = {}
    for point, nom in _POINTS.items():
        m[f"montage.{nom}.separe"] = point in options
        parent = max((x for x in options if point == x or point.startswith(x.rstrip("/") + "/") or x == "/"),
                     key=len, default=None)
        opts = options.get(parent, []) if parent else []
        if parent:
            m[f"montage.{nom}.options"] = sorted(set(opts))[:50]
            m[f"montage.{nom}.options_manquantes"] = [o for o in _OPTIONS_ATTENDUES[nom] if o not in opts]
    if "/proc" in options:
        hp = [o.split("=", 1)[1] for o in options["/proc"] if o.startswith("hidepid=")]
        m["montage.proc.hidepid"] = hp[-1] if hp else "0"
    return m


def _permissions(sorties: dict) -> dict:
    t = _sortie(sorties, "permissions", codes=None)
    if not t:
        return {}
    p: dict = {}
    cles_hote = []
    for ligne in t.splitlines():
        x = ligne.split()
        if len(x) != 4 or not re.fullmatch(r"[0-7]{1,4}", x[1]):
            continue
        chemin, mode = x[0], x[1].rjust(4, "0")
        if re.fullmatch(r"/etc/ssh/ssh_host_\w+_key", chemin):
            cles_hote.append(mode)
            continue
        if chemin not in _FICHIERS_PERM:
            continue
        nom = "grub_cfg" if chemin in ("/boot/grub/grub.cfg", "/boot/grub2/grub.cfg") else \
            chemin.strip("/").replace("/", "_").replace(".", "_").replace("-", "_")
        p[f"perm.{nom}.mode"] = mode
        p[f"perm.{nom}.proprietaire"] = x[2][:64]
        p[f"perm.{nom}.groupe"] = x[3][:64]
    if cles_hote:
        p["perm.ssh_cles_hote.lisibles_par_tous"] = any(int(m[-1]) & 4 for m in cles_hote)
    return p


def _boot(sorties: dict) -> dict:
    t = _sortie(sorties, "grub_mdp", codes=None)
    if t is None:
        return {}
    lisibles, illisible, positif = 0, False, False
    for ligne in t.splitlines():
        x = ligne.split()
        if len(x) >= 2 and x[1] == "illisible":
            illisible = True
        elif len(x) >= 3 and x[1] == "lisible":
            lisibles += 1
            positif = positif or (_entier(x[2]) or 0) > 0
    if positif:
        return {"boot.grub_mot_de_passe": True}
    if lisibles and not illisible:
        return {"boot.grub_mot_de_passe": False}
    return {}


def _temps(sorties: dict, f: dict) -> dict:
    t = _sortie(sorties, "timedatectl")
    r: dict = {}
    if t:
        d = dict(re.findall(r"^(\w+)=(.*)$", t, re.MULTILINE))
        if "NTP" in d:
            r["temps.ntp_actif"] = d["NTP"].strip() == "yes"
        if "NTPSynchronized" in d:
            r["temps.synchronise"] = d["NTPSynchronized"].strip() == "yes"
    noms = ("chronyd", "chrony", "systemd-timesyncd", "ntp", "ntpsec")
    if _connus(f, *noms):
        r["temps.services"] = sorted(n for n in noms if _actif(f, n))
    return r


def _virt(sorties: dict, f: dict) -> dict:
    v: dict = {}
    r = sorties.get("proxmox")
    if r and r[0] is not None:
        t = _normaliser(r[1]) if r[0] == 0 else ""
        v["virt.proxmox"] = "pve-manager" in t
        m = re.search(r"pve-manager/(\d+[\d.]*)", t)
        if m:
            v["proxmox.version"] = m.group(1)
    r = sorties.get("libvirt_presence")
    if r and r[0] is not None:
        presents = {x.strip() for x in _normaliser(r[1]).splitlines() if x.strip()}
        v["virt.libvirt"] = any(re.search(r"(virsh|libvirtd|virtqemud)$", x) for x in presents)
    if v.get("virt.proxmox") or v.get("virt.libvirt") or _actif(f, "libvirtd", "virtqemud", "pve-cluster"):
        v["virt.hyperviseur"] = True
    elif "virt.proxmox" in v and "virt.libvirt" in v:
        v["virt.hyperviseur"] = False
    return v


# ---------------------------------------------------------------------------------------------------------- KVM
_LOCAL = ("127.0.0.1", "::1", "localhost", "")


def _cles_conf(lignes, cles) -> dict:
    """Lignes « clé = valeur » de qemu.conf / libvirtd.conf (valeur entre guillemets ou nue, commentaire retiré)."""
    d = {}
    for ligne in lignes:
        m = re.match(r'^\s*([a-z_]+)\s*=\s*(?:"([^"]*)"|(\[[^\]]*\]?)|([^#\s]*))', ligne)
        if m and m.group(1) in cles:
            val = next((g for g in m.groups()[1:] if g is not None), "")
            d[m.group(1)] = val.strip()[:256]
    return d


def _attributs(balise: str) -> dict:
    return {k: (a if a is not None and a != "" else b) for k, a, b in
            re.findall(r"""\b([A-Za-z_]+)=(?:'([^']*)'|"([^"]*)")""", balise)}


def analyser_kvm(sorties: dict, f: dict) -> dict:
    k: dict = {}
    t = _sortie(sorties, "virsh_version")
    if t:
        m = re.search(r"Using library: libvirt (\S+)", t)
        if m:
            k["kvm.libvirt.version"] = m.group(1)[:32]
        m = re.search(r"Running hypervisor: QEMU (\S+)", t)
        if m:
            k["kvm.qemu.version"] = m.group(1)[:32]
        k["kvm.connexion_lecture"] = True
    elif sorties.get("virsh_version"):
        k["kvm.connexion_lecture"] = False
    if "kvm.libvirt.version" not in k:
        t = _sortie(sorties, "virsh_client")
        if t and re.fullmatch(r"\d[\w.\-]*", t.strip()):
            k["kvm.libvirt.version"] = t.strip()[:32]
    if "kvm.qemu.version" not in k:
        t = _sortie(sorties, "qemu_version")
        m = re.search(r"version (\d[\w.\-]*)", t or "")
        if m:
            k["kvm.qemu.version"] = m.group(1)[:32]

    qemu: dict | None = None
    t = _sortie(sorties, "qemu_conf", codes=(0, 1))
    if t is not None:
        qemu = _cles_conf(t.splitlines(), _CLES_QEMU)
        defauts = {"vnc_listen": "127.0.0.1", "spice_listen": "127.0.0.1", "vnc_tls": "0", "spice_tls": "0",
                   "vnc_sasl": "0", "dynamic_ownership": "1", "security_default_confined": "1",
                   "security_require_confined": "0"}
        for c, d in defauts.items():
            qemu.setdefault(c, d)
        for c in ("vnc_listen", "spice_listen", "security_driver", "user", "group"):
            if c in qemu:
                k[f"kvm.qemu.{c}"] = qemu[c]
        for c in ("vnc_tls", "spice_tls", "vnc_sasl", "dynamic_ownership", "security_default_confined",
                  "security_require_confined"):
            if _entier(qemu.get(c)) is not None:
                k[f"kvm.qemu.{c}"] = _entier(qemu[c])

    t = _sortie(sorties, "virsh_secmodel")
    if t is not None and t.strip():
        modeles = sorted({m for m in re.findall(r"<model>([^<]+)</model>", t)})
        k["kvm.secmodel"] = modeles[:20]
        k["kvm.svirt_actif"] = any(m in ("selinux", "apparmor") for m in modeles)
    elif qemu is not None and qemu.get("security_driver", "").strip().lower() == "none":
        k["kvm.svirt_actif"] = False

    t = _sortie(sorties, "virsh_domaines", codes=None)
    if t is not None and sorties.get("virsh_domaines", (3, ""))[0] == 0:
        exposes, sans_svirt, noms, incertain = [], [], [], False
        for _uuid, lignes in _blocs(t, MARQUE_DOMAINE):
            nom, graph = None, []
            courant = None
            for ligne in lignes:
                s = ligne.strip()
                if nom is None:
                    m = re.match(r"^<name>([^<]{1,200})</name>", s)
                    if m:
                        nom = m.group(1)
                        continue
                if s.startswith("<graphics"):
                    courant = _attributs(s) | {"_ecoutes": []}
                    graph.append(courant)
                    if s.endswith("/>"):
                        courant = None
                elif s.startswith("<listen ") and courant is not None:
                    courant["_ecoutes"].append(_attributs(s))
                elif s.startswith("</graphics>"):
                    courant = None
                elif s.startswith("<seclabel") and _attributs(s).get("type") == "none":
                    sans_svirt.append(nom or _uuid)
            nom = nom or _uuid
            noms.append(nom)
            for g in graph:
                gtype = g.get("type", "")
                if gtype not in ("vnc", "spice"):
                    continue
                adresses = []
                for e in g["_ecoutes"]:
                    if e.get("type") in ("socket", "none"):
                        adresses.append("127.0.0.1")
                    elif e.get("address"):
                        adresses.append(e["address"])
                if not adresses and g.get("listen"):
                    adresses.append(g["listen"])
                if not adresses and not g["_ecoutes"] and g.get("socket"):
                    adresses.append("127.0.0.1")
                if not adresses:
                    defaut = (qemu or {}).get(f"{gtype}_listen")
                    if defaut is None:                       # qemu.conf illisible : adresse inconnue
                        incertain = True
                        continue
                    adresses.append(defaut)
                if any(a.strip("[]") not in _LOCAL and not a.startswith("127.") for a in adresses):
                    exposes.append(f"{nom}:{gtype}")
        k["kvm.domaines_nombre"] = len(noms)
        if exposes or not incertain:                 # liste vide affirmée seulement si tout a été établi
            k["kvm.graphiques_exposes"] = sorted(set(exposes))[:500]
        k["kvm.domaines_sans_svirt"] = sorted(set(sans_svirt))[:500]

    t = _sortie(sorties, "libvirtd_conf", codes=None)
    if t is not None:
        modulaire = _actif(f, "virtproxyd", "virtproxyd-tcp.socket", "virtproxyd-tls.socket")
        demon = "virtproxyd" if modulaire else "libvirtd"
        k["kvm.demon"] = demon
        blocs = dict(_blocs(t, MARQUE_FICHIER))
        chemin = f"/etc/libvirt/{demon}.conf"
        if chemin in blocs:
            conf = _cles_conf(blocs[chemin], _CLES_LIBVIRTD)
            for c, d in {"listen_tcp": "0", "listen_tls": "1", "auth_tcp": "sasl", "auth_tls": "none",
                         "tls_no_verify_certificate": "0", "tls_no_sanity_certificate": "0"}.items():
                conf.setdefault(c, d)
            for c in ("auth_tcp", "auth_tls", "auth_unix_ro", "auth_unix_rw", "unix_sock_group",
                      "unix_sock_ro_perms", "unix_sock_rw_perms"):
                if c in conf:
                    k[f"kvm.libvirtd.{c}"] = conf[c]
            for c in ("listen_tcp", "listen_tls", "tls_no_verify_certificate", "tls_no_sanity_certificate"):
                if _entier(conf.get(c)) is not None:
                    k[f"kvm.libvirtd.{c}"] = _entier(conf[c])
            k["kvm.libvirtd.tls_dn_restreints"] = "tls_allowed_dn_list" in conf

    if "reseau.ecoute" in f or _connus(f, "libvirtd-tcp.socket"):
        ports = {x.rsplit(":", 1)[-1] for x in f.get("reseau.ecoute", []) if x.startswith("tcp/")}
        k["kvm.ecoute_tcp"] = "16509" in ports or _actif(f, "libvirtd-tcp.socket", "virtproxyd-tcp.socket")
        k["kvm.ecoute_tls"] = "16514" in ports or _actif(f, "libvirtd-tls.socket", "virtproxyd-tls.socket")

    t = _sortie(sorties, "qemu_processus", codes=(0, 1))
    if t is not None:
        utilisateurs = sorted({m for _, m in re.findall(r"^\s*(\d+)\s+(\S+)", t, re.MULTILINE)})
        k["kvm.qemu.processus_utilisateurs"] = utilisateurs[:50]
    return k


# ------------------------------------------------------------------------------------------------------ analyse
def analyser(sorties: dict, nom_defaut: str = "") -> list[Objet]:
    """Sorties brutes {nom de commande: (code de sortie ou None, texte)} → objets linux_hote (+ kvm_hote).
    Seuls les noms de `COMMANDES` sont lus ; une commande absente, en échec ou bornée = faits absents."""
    sorties = {n: v for n, v in sorties.items() if n in COMMANDES}
    nom = (_sortie(sorties, "nom") or "").strip().splitlines()
    nom = nom[0].strip()[:200] if nom and nom[0].strip() else (nom_defaut or "linux")[:200]
    f: dict = {}
    f.update(_os(sorties))
    f.update(_faits_sshd(sorties))
    f.update(_sysctl(sorties))
    f.update(_comptes(sorties))
    f.update(_maj(sorties))
    f.update(_services(sorties))
    f.update(_ecoute(sorties))
    f.update(_montages(sorties))
    f.update(_permissions(sorties))
    f.update(_boot(sorties))
    f.update(_temps(sorties, f))
    f.update(_pare_feu(sorties, f))
    f.update(_journal(sorties, f))
    f.update(_audit_mac(sorties, f))
    f.update(_virt(sorties, f))
    if "sshd.present" not in f and ("service.ssh.present" in f or "service.sshd.present" in f):
        f["sshd.present"] = bool(f.get("service.ssh.present") or f.get("service.sshd.present"))
    objets = [Objet("linux_hote", nom, nom, verifier_faits(f))]
    if f.get("virt.libvirt"):
        k = analyser_kvm(sorties, f)
        for c in ("os.cle", "os.famille", "collecte.root", "mac.actif", "mac.selinux_mode", "mac.apparmor"):
            if c in f:
                k[c] = f[c]
        objets.append(Objet("kvm_hote", nom, nom, verifier_faits(k)))
    return objets


@enregistrer
class SshLinux(Connecteur):
    type = "ssh_linux"
    libelle = "Linux / KVM par SSH (lecture seule)"
    plateformes = ("linux", "kvm", "proxmox")
    port_defaut = 22
    transport = "ssh"
    actions: ClassVar[dict] = {}        # v0.0.1 : corrections en mode manuel uniquement (commandes montrées)

    def _connexion(self) -> ssh.Connexion:
        try:
            return ssh.Connexion(self.cible, self.secret)
        except ErreurConnecteur as e:
            raise _rebaptiser(e) from None
        except (ValueError, KeyError) as e:
            raise ErreurConnecteur(f"connecteur.{self.type}.cible_invalide",
                                   f"cible mal définie ({type(e).__name__})") from None

    def relever_sorties(self) -> dict:
        sorties: dict = {}
        with self._connexion() as c:
            for nom in COMMANDES:
                try:
                    code, out, _err = c.executer(commande_distante(nom), limite=LIMITE_COMMANDE,
                                                 duree=DUREE_COMMANDE)
                except ErreurConnecteur as e:
                    if e.cle in ("connecteur.ssh.delai", "connecteur.ssh.sortie_trop_grosse"):
                        sorties[nom] = (None, "")            # fait inconnu, la collecte continue
                        continue
                    raise _rebaptiser(e) from None
                sorties[nom] = (code, out)
        return sorties

    def collecter(self) -> list[Objet]:
        return analyser(self.relever_sorties(), self.cible.get("hote", ""))


def _rebaptiser(e: ErreurConnecteur) -> ErreurConnecteur:
    cle = e.cle.replace("connecteur.ssh.", f"connecteur.{SshLinux.type}.", 1)
    return ErreurConnecteur(cle, e.detail)
