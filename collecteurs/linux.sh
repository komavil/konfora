#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# konfora — collecteur Linux / KVM, version 0.0.1
#
# Relève, EN LECTURE SEULE, la configuration de sécurité de ce système (Debian, Ubuntu LTS, RHEL / Rocky / Alma,
# nœud Proxmox VE, hôte KVM / libvirt) et écrit sur la sortie standard un fichier JSON à importer dans konfora
# (Audits → Importer un fichier → « Collecteur Linux konfora »).
#
#   sha256sum linux.sh                                             # comparer à l'empreinte affichée par konfora
#   (umask 077; sh linux.sh > konfora-$(hostname).json)            # compte ordinaire : l'essentiel
#   (umask 077; sudo sh linux.sh > konfora-$(hostname).json)       # root : en plus sshd -T, pare-feu, audit,
#                                                                  # /etc/shadow réduit
# (umask 077 : le fichier produit, qui liste comptes et ports, n'est lisible que par vous)
#
# Ce que fait ce script, et rien d'autre :
# - il lance la liste FIXE de commandes ci-dessous (la même que le connecteur SSH de konfora), une par une, avec
#   LC_ALL=C, l'entrée standard fermée et 60 s au plus chacune (si `timeout` existe) ;
# - il n'écrit AUCUN fichier, ne modifie rien, n'installe rien, n'envoie rien sur le réseau : le JSON part sur la
#   sortie standard, c'est vous qui le redirigez ;
# - aucune commande ne fait sortir de secret : /etc/shadow est réduit au nom du compte et à l'état de son mot de passe
#   (vide, verrouillé, identifiant d'algorithme), qemu.conf / libvirtd.conf sont filtrés sur des clés sans mot de
#   passe ; relisez le fichier produit avant de le transmettre si vous le souhaitez ;
# - une sortie de plus de 512 Kio est remplacée par « inconnu » (code null).
#
# Format produit : {"konfora": 1, "collecteur": "linux", "version": "0.0.1", "date": "…",
#                   "sorties": {"<nom>": {"code": <code de sortie ou null>, "sortie": "<texte>"}}}
# konfora en tire les faits avec le même analyseur que pour une collecte SSH.

set -u
LC_ALL=C
export LC_ALL
# PATH fixe : jamais celui de l'appelant (un « su » sans « - » ferait lancer par root ses propres outils ; revue
# 0.0.1 KF-SYS-08)
PATH="/usr/sbin:/usr/bin:/sbin:/bin"
export PATH
VERSION="0.0.1"
LIMITE=524288
NL='
'

case "${1:-}" in
  -h|--help|--aide)
    sed -n '2,25p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//'
    exit 0 ;;
  "") ;;
  *) echo "linux.sh : option inconnue (voir --aide)" >&2; exit 2 ;;
esac

# Liste fixe des commandes : « nom|commande ». Identique à COMMANDES dans backend/app/connecteurs/ssh_linux.py
# (contrôlé par tests/test_connecteur_ssh_linux.py). Ne rien modifier ici sans modifier le connecteur.
commandes() {
  cat <<'FIN_KONFORA'
nom|hostname 2>/dev/null || cat /etc/hostname
uid|id -u
os_release|cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release
noyau|uname -r; uname -m
cmdline|tr ' ' '\n' < /proc/cmdline | grep -E '^(audit|audit_backlog_limit|apparmor|security|selinux|enforcing|lsm|init_on_alloc|init_on_free|slab_nomerge|pti|iommu|intel_iommu|amd_iommu|mitigations|page_alloc\.shuffle|randomize_kstack_offset|lockdown|module\.sig_enforce|vsyscall|debugfs|ipv6\.disable)(=|$)'
ssh_version|ssh -V 2>&1
sshd_t|sshd -T 2>/dev/null
sshd_fichiers|for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf /etc/crypto-policies/back-ends/opensshserver.config; do if [ -r "$f" ]; then echo "@@konfora-fichier@@ $f"; cat "$f"; elif [ -e "$f" ]; then echo "@@konfora-illisible@@ $f"; fi; done
sysctl|sysctl kernel.randomize_va_space kernel.dmesg_restrict kernel.kptr_restrict kernel.yama.ptrace_scope kernel.sysrq kernel.unprivileged_bpf_disabled kernel.perf_event_paranoid kernel.kexec_load_disabled kernel.unprivileged_userns_clone user.max_user_namespaces dev.tty.ldisc_autoload fs.suid_dumpable fs.protected_symlinks fs.protected_hardlinks fs.protected_fifos fs.protected_regular net.core.bpf_jit_harden net.ipv4.ip_forward net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects net.ipv4.conf.all.secure_redirects net.ipv4.conf.default.secure_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.default.send_redirects net.ipv4.conf.all.accept_source_route net.ipv4.conf.default.accept_source_route net.ipv4.conf.all.log_martians net.ipv4.icmp_echo_ignore_broadcasts net.ipv4.icmp_ignore_bogus_error_responses net.ipv4.tcp_syncookies net.ipv6.conf.all.forwarding net.ipv6.conf.all.accept_redirects net.ipv6.conf.default.accept_redirects net.ipv6.conf.all.accept_source_route net.ipv6.conf.all.accept_ra net.ipv6.conf.all.disable_ipv6 2>/dev/null
passwd|awk -F: '{ e = "x"; if ($2 == "") e = "vide"; else if ($2 != "x" && $2 != "*") e = "autre"; print $1 ":" $3 ":" $7 ":" e }' /etc/passwd
shadow|test -r /etc/shadow && awk -F: '{ e = "des"; if ($2 == "") e = "vide"; else if ($2 ~ /^[!*]/) e = "verrouille"; else if (match($2, /^\$[0-9a-z]+\$/)) e = substr($2, 2, RLENGTH - 2); print $1 ":" e }' /etc/shadow
login_defs|grep -E '^[[:space:]]*(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_WARN_AGE|UMASK|ENCRYPT_METHOD|SHA_CRYPT_MIN_ROUNDS|YESCRYPT_COST_FACTOR)[[:space:]]' /etc/login.defs
pwquality|for f in /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf /etc/security/faillock.conf; do if [ -r "$f" ]; then echo "@@konfora-fichier@@ $f"; grep -E '^[[:space:]]*[a-z_]+[[:space:]]*(=|$)' "$f"; fi; done
pam_verrouillage|grep -hsE '^[^#]*pam_(faillock|tally2)\.so' /etc/pam.d/common-auth /etc/pam.d/system-auth /etc/pam.d/password-auth; test -r /etc/pam.d/common-auth || test -r /etc/pam.d/system-auth
apt_simule|command -v apt-get >/dev/null || exit 127; s=$(apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null) || exit 3; printf '%s\n' "$s" | grep '^Inst ' || true
apt_listes|command -v apt-get >/dev/null || exit 127; date +%s; for f in /var/lib/apt/lists/*_InRelease /var/lib/apt/lists/*_Release; do [ -e "$f" ] && stat -c %Y "$f"; done | sort -n | tail -n 1
apt_auto|command -v apt-config >/dev/null || exit 127; apt-config dump | grep -E '^APT::Periodic::(Unattended-Upgrade|Update-Package-Lists) ' || true
dnf_securite|command -v dnf >/dev/null || exit 127; dnf -q -C updateinfo list --security 2>/dev/null
dnf_maj|command -v dnf >/dev/null || exit 127; dnf -q -C check-update 2>/dev/null
timedatectl|timedatectl show 2>/dev/null
services|systemctl show -p Id -p LoadState -p ActiveState -p UnitFileState sshd.service ssh.service auditd.service rsyslog.service syslog-ng.service systemd-journald.service systemd-journal-upload.service chronyd.service chrony.service systemd-timesyncd.service ntp.service ntpsec.service nftables.service firewalld.service ufw.service iptables.service netfilter-persistent.service pve-firewall.service apparmor.service libvirtd.service virtqemud.service virtproxyd.service libvirtd-tcp.socket libvirtd-tls.socket virtproxyd-tcp.socket virtproxyd-tls.socket avahi-daemon.service cups.service rpcbind.service rpcbind.socket telnet.socket vsftpd.service tftp.socket xinetd.service snmpd.service nfs-server.service smbd.service smb.service dnf-automatic.timer dnf-automatic-install.timer unattended-upgrades.service apt-daily-upgrade.timer debug-shell.service kdump.service ctrl-alt-del.target pveproxy.service pve-cluster.service 2>/dev/null
ecoute|ss -H -tuln 2>/dev/null || ss -tuln 2>/dev/null || netstat -tuln 2>/dev/null
ufw_conf|grep -E '^ENABLED=' /etc/ufw/ufw.conf
pve_pare_feu|grep -iE '^[[:space:]]*enable:' /etc/pve/firewall/cluster.fw
nft_ruleset|nft list ruleset 2>/dev/null
nft_conf|cat /etc/nftables.conf 2>/dev/null || cat /etc/sysconfig/nftables.conf
iptables_entree|iptables -S INPUT 2>/dev/null
journald|for f in /etc/systemd/journald.conf /usr/lib/systemd/journald.conf.d/*.conf /etc/systemd/journald.conf.d/*.conf; do if [ -r "$f" ]; then echo "@@konfora-fichier@@ $f"; grep -E '^[[:space:]]*[A-Za-z]+=' "$f"; fi; done; if [ -d /var/log/journal ]; then echo "@@konfora-repertoire@@ /var/log/journal"; fi
syslog_distant|printf 'rsyslog_envoi=%s\n' "$(grep -hsE '^[^#]*([[:space:]]@@?[^[:space:]]|omfwd|omrelp)' /etc/rsyslog.conf /etc/rsyslog.d/*.conf | wc -l)"; printf 'rsyslog_reception=%s\n' "$(grep -hsE '^[^#]*(imudp|imtcp|imrelp|UDPServerRun|InputTCPServerRun)' /etc/rsyslog.conf /etc/rsyslog.d/*.conf | wc -l)"; printf 'syslogng_envoi=%s\n' "$(grep -hsE '^[^#]*destination.*(network|syslog|tcp|udp)\(' /etc/syslog-ng/syslog-ng.conf /etc/syslog-ng/conf.d/*.conf | wc -l)"
audit|auditctl -s 2>/dev/null || exit 3; echo "@@konfora-regles@@"; auditctl -l 2>/dev/null | grep -vc '^No rules'
apparmor|cat /sys/module/apparmor/parameters/enabled
apparmor_profils|p=$(cat /sys/kernel/security/apparmor/profiles 2>/dev/null) || exit 3; printf '%s\n' "$p" | awk 'NF { print $NF }' | sort | uniq -c
selinux|if command -v getenforce >/dev/null 2>&1; then getenforce; elif [ -d /sys/fs/selinux ]; then echo inconnu; else echo Disabled; fi; grep -E '^SELINUX(TYPE)?=' /etc/selinux/config 2>/dev/null
montages|awk '$2 ~ /^\/(tmp|var|var\/tmp|var\/log|var\/log\/audit|home|dev\/shm|boot|proc)?$/ { print $2, $3, $4 }' /proc/mounts
permissions|stat -c '%n %a %U %G' /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/ssh/sshd_config /etc/crontab /etc/sudoers /boot/grub/grub.cfg /boot/grub2/grub.cfg /boot/grub2/user.cfg /etc/libvirt/qemu.conf /etc/ssh/ssh_host_*_key 2>/dev/null
grub_mdp|for f in /boot/grub/grub.cfg /boot/grub2/grub.cfg /boot/grub2/user.cfg /etc/grub.d/40_custom /etc/grub.d/01_users; do if [ -r "$f" ]; then printf '%s lisible %s\n' "$f" "$(grep -cE '^[[:space:]]*(set[[:space:]]+superusers|password_pbkdf2|GRUB2_PASSWORD=)' "$f")"; elif [ -e "$f" ]; then printf '%s illisible\n' "$f"; fi; done
proxmox|pveversion 2>/dev/null
libvirt_presence|command -v virsh; command -v libvirtd; command -v virtqemud; if [ -d /etc/libvirt ]; then echo /etc/libvirt; fi
virsh_version|virsh -r -c qemu:///system version 2>/dev/null
virsh_client|virsh --version 2>/dev/null
qemu_version|for b in qemu-system-x86_64 /usr/libexec/qemu-kvm qemu-system-aarch64; do if command -v "$b" >/dev/null 2>&1; then "$b" --version 2>/dev/null | head -n 1; break; fi; done
virsh_secmodel|virsh -r -c qemu:///system capabilities 2>/dev/null | awk '/<secmodel>/ { s = 1 } s && /<model>/ { print } /<\/secmodel>/ { s = 0 }'
virsh_domaines|l=$(virsh -r -c qemu:///system list --all --uuid 2>/dev/null) || exit 3; for d in $l; do echo "@@konfora-domaine@@ $d"; virsh -r -c qemu:///system dumpxml "$d" 2>/dev/null | grep -E '<name>|<graphics|<listen |</graphics>|<seclabel' | sed -E "s/ passwd='[^']*'//g"; done
qemu_conf|grep -E '^[[:space:]]*(security_driver|security_default_confined|security_require_confined|vnc_listen|vnc_tls|vnc_sasl|vnc_auto_unix_socket|spice_listen|spice_tls|spice_sasl|user|group|dynamic_ownership|remember_owner|seccomp_sandbox)[[:space:]]*=' /etc/libvirt/qemu.conf
libvirtd_conf|for f in /etc/libvirt/libvirtd.conf /etc/libvirt/virtproxyd.conf; do if [ -r "$f" ]; then echo "@@konfora-fichier@@ $f"; grep -E '^[[:space:]]*(listen_tls|listen_tcp|auth_tcp|auth_tls|auth_unix_ro|auth_unix_rw|unix_sock_group|unix_sock_ro_perms|unix_sock_rw_perms|tls_no_verify_certificate|tls_no_sanity_certificate|tls_allowed_dn_list)[[:space:]]*=' "$f"; elif [ -e "$f" ]; then echo "@@konfora-illisible@@ $f"; fi; done
qemu_processus|ps -eo user=,comm= 2>/dev/null | awk '$2 ~ /^(qemu-system|qemu-kvm|kvm)/ { print $1 }' | sort | uniq -c
FIN_KONFORA
}

# Texte → chaîne JSON (sans les guillemets) : tabulations en espaces, caractères de contrôle retirés, \ et " échappés,
# sauts de ligne en \n. Les octets non ASCII passent tels quels (konfora remplace les séquences UTF-8 invalides).
echapper() {
  tr '\011' ' ' | tr -d '\000-\010\013-\037' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' |
    awk 'BEGIN { ORS = "" } NR > 1 { print "\\n" } { print }'
}

if command -v timeout >/dev/null 2>&1; then DELAI="timeout 60"; else DELAI=""; fi

printf '{"konfora": 1, "collecteur": "linux", "version": "%s", "date": "%s", "sorties": {' \
  "$VERSION" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
commandes | {
  premier=1
  while IFS= read -r ligne; do
    case "$ligne" in ''|'#'*) continue ;; esac
    nom=${ligne%%|*}
    cmd=${ligne#*|}
    sortie=$($DELAI sh -c "$cmd" 2>/dev/null </dev/null; printf '\n%s' "$?")
    code=${sortie##*"$NL"}
    sortie=${sortie%"$NL"*}
    if [ -n "$DELAI" ] && [ "$code" = 124 ]; then code=null; fi
    taille=$(printf '%s' "$sortie" | wc -c | tr -d ' ')
    if [ "$premier" = 1 ]; then premier=0; else printf ', '; fi
    if [ "$taille" -gt "$LIMITE" ] || [ "$code" = null ]; then
      printf '"%s": {"code": null, "sortie": ""}' "$nom"
    else
      printf '"%s": {"code": %s, "sortie": "' "$nom" "$code"
      printf '%s' "$sortie" | echapper
      printf '"}'
    fi
  done
}
printf '}}\n'
