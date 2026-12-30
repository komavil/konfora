# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sorties synthétiques des commandes du connecteur ssh_linux (aucun système réel) :
- `debian13()` : Debian 13 relevé par un compte ordinaire, réglages d'installation (écarts attendus) ;
- `rocky9_kvm()` : Rocky Linux 9 durci, relevé en root, hôte KVM / libvirt durci.
Format : {nom de commande: (code de sortie, sortie standard)}."""
from __future__ import annotations

from app.connecteurs.ssh_linux import CLES_SYSCTL, UNITES


def _services(actifs: dict[str, str], absents=()) -> str:
    """systemctl show : un bloc par unité, dans l'ordre demandé ; actifs = {unité: UnitFileState}."""
    blocs = []
    for u in UNITES:
        if u in actifs:
            blocs.append(f"Id={u}\nLoadState=loaded\nActiveState=active\nUnitFileState={actifs[u]}\n")
        elif u in absents or u.endswith((".socket", ".timer")) and u not in actifs:
            blocs.append(f"Id={u}\nLoadState=not-found\nActiveState=inactive\nUnitFileState=\n")
        else:
            blocs.append(f"Id={u}\nLoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n")
    return "\n".join(blocs)


def _sysctl(valeurs: dict) -> str:
    return "".join(f"{k} = {valeurs[k]}\n" for k in CLES_SYSCTL if k in valeurs)


SYSCTL_DEBIAN = {
    "kernel.randomize_va_space": 2, "kernel.dmesg_restrict": 1, "kernel.kptr_restrict": 0,
    "kernel.yama.ptrace_scope": 0, "kernel.sysrq": 438, "kernel.unprivileged_bpf_disabled": 2,
    "kernel.perf_event_paranoid": 3, "kernel.kexec_load_disabled": 0, "kernel.unprivileged_userns_clone": 1,
    "user.max_user_namespaces": 63068, "dev.tty.ldisc_autoload": 1, "fs.suid_dumpable": 0,
    "fs.protected_symlinks": 1, "fs.protected_hardlinks": 1, "fs.protected_fifos": 1, "fs.protected_regular": 2,
    "net.ipv4.ip_forward": 0, "net.ipv4.conf.all.rp_filter": 0, "net.ipv4.conf.default.rp_filter": 2,
    "net.ipv4.conf.all.accept_redirects": 1, "net.ipv4.conf.default.accept_redirects": 1,
    "net.ipv4.conf.all.secure_redirects": 1, "net.ipv4.conf.default.secure_redirects": 1,
    "net.ipv4.conf.all.send_redirects": 1, "net.ipv4.conf.default.send_redirects": 1,
    "net.ipv4.conf.all.accept_source_route": 0, "net.ipv4.conf.default.accept_source_route": 0,
    "net.ipv4.conf.all.log_martians": 0, "net.ipv4.icmp_echo_ignore_broadcasts": 1,
    "net.ipv4.icmp_ignore_bogus_error_responses": 1, "net.ipv4.tcp_syncookies": 1,
    "net.ipv6.conf.all.forwarding": 0, "net.ipv6.conf.all.accept_redirects": 1,
    "net.ipv6.conf.default.accept_redirects": 1, "net.ipv6.conf.all.accept_source_route": 0,
    "net.ipv6.conf.all.accept_ra": 1, "net.ipv6.conf.all.disable_ipv6": 0,
}
SYSCTL_DURCI = SYSCTL_DEBIAN | {
    "kernel.kptr_restrict": 2, "kernel.yama.ptrace_scope": 1, "kernel.sysrq": 0,
    "kernel.unprivileged_bpf_disabled": 1, "net.core.bpf_jit_harden": 2, "net.ipv4.ip_forward": 1,
    "net.ipv4.conf.all.rp_filter": 1, "net.ipv4.conf.default.rp_filter": 1,
    "net.ipv4.conf.all.accept_redirects": 0, "net.ipv4.conf.default.accept_redirects": 0,
    "net.ipv4.conf.all.secure_redirects": 0, "net.ipv4.conf.default.secure_redirects": 0,
    "net.ipv4.conf.all.send_redirects": 0, "net.ipv4.conf.default.send_redirects": 0,
    "net.ipv6.conf.all.accept_redirects": 0, "net.ipv6.conf.default.accept_redirects": 0,
}

SSHD_DEBIAN = """@@konfora-fichier@@ /etc/ssh/sshd_config

# This is the sshd server system-wide configuration file.
Include /etc/ssh/sshd_config.d/*.conf

#PermitRootLogin prohibit-password
KbdInteractiveAuthentication no
UsePAM yes
X11Forwarding yes
PrintMotd no
AcceptEnv LANG LC_*
Subsystem\tsftp\t/usr/lib/openssh/sftp-server
Match User invite
\tX11Forwarding no
\tPermitRootLogin no
@@konfora-fichier@@ /etc/ssh/sshd_config.d/50-local.conf
PermitRootLogin=yes
MaxAuthTries 6
"""

SSHD_T_ROCKY = """port 22
addressfamily any
listenaddress [::]:22
listenaddress 0.0.0.0:22
usepam yes
logingracetime 60
x11displayoffset 10
maxauthtries 3
maxsessions 10
clientaliveinterval 600
clientalivecountmax 1
permitrootlogin no
ignorerhosts yes
hostbasedauthentication no
passwordauthentication no
kbdinteractiveauthentication no
pubkeyauthentication yes
permitemptypasswords no
gssapiauthentication no
x11forwarding no
allowtcpforwarding no
allowagentforwarding no
permituserenvironment no
strictmodes yes
disableforwarding no
permittunnel no
gatewayports no
loglevel VERBOSE
maxstartups 10:30:100
banner /etc/issue.net
allowgroups ssh-admins
ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-ctr,aes128-gcm@openssh.com,aes128-ctr
macs hmac-sha2-256-etm@openssh.com,hmac-sha1-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512
kexalgorithms curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384
"""

PASSWD_DEBIAN = """root:0:/bin/bash:x
daemon:1:/usr/sbin/nologin:x
bin:2:/usr/sbin/nologin:x
sys:3:/usr/sbin/nologin:x
nobody:65534:/usr/sbin/nologin:x
toor:0:/bin/sh:x
admin:1000:/bin/bash:x
invite:1001:/bin/bash:vide
"""
PASSWD_ROCKY = """root:0:/bin/bash:x
bin:1:/sbin/nologin:x
daemon:2:/sbin/nologin:x
nobody:65534:/sbin/nologin:x
qemu:107:/sbin/nologin:x
adm-exemple:1000:/bin/bash:x
"""

APT_SIMULE = """Inst libssl3t64 [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])
Inst openssl [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])
Inst tzdata [2025b-4] (2025b-4+deb13u1 Debian:13.3/stable [all])
"""

SS_DEBIAN = """tcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*
tcp   LISTEN 0      4096         0.0.0.0:111        0.0.0.0:*
tcp   LISTEN 0      32           0.0.0.0:21         0.0.0.0:*
tcp   LISTEN 0      4096   127.0.0.53%lo:53         0.0.0.0:*
tcp   LISTEN 0      128             [::]:22            [::]:*
udp   UNCONN 0      0            0.0.0.0:111        0.0.0.0:*
udp   UNCONN 0      0          127.0.0.1:323        0.0.0.0:*
"""
SS_ROCKY = """tcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*
tcp   LISTEN 0      128             [::]:22            [::]:*
tcp   LISTEN 0      1          127.0.0.1:5900       0.0.0.0:*
tcp   LISTEN 0      50           0.0.0.0:16514      0.0.0.0:*
udp   UNCONN 0      0          127.0.0.1:323        0.0.0.0:*
udp   UNCONN 0      0              [::1]:323           [::]:*
"""

NFT_ROCKY = """table inet firewalld {
\tchain filter_INPUT {
\t\ttype filter hook input priority filter + 10; policy accept;
\t\tct state { established, related } accept
\t\tiifname "lo" accept
\t\tjump filter_INPUT_ZONES
\t\treject with icmpx admin-prohibited
\t}
\tchain filter_FORWARD {
\t\ttype filter hook forward priority filter + 10; policy accept;
\t}
}
"""
NFT_CONF_DEBIAN = """#!/usr/sbin/nft -f

flush ruleset

table inet filter {
\tchain input {
\t\ttype filter hook input priority filter;
\t}
\tchain forward {
\t\ttype filter hook forward priority filter;
\t}
\tchain output {
\t\ttype filter hook output priority filter;
\t}
}
"""

MONTAGES_DEBIAN = """/ ext4 rw,relatime,errors=remount-ro
/proc proc rw,nosuid,nodev,noexec,relatime
/dev/shm tmpfs rw,nosuid,nodev,inode64
/tmp tmpfs rw,nosuid,nodev,size=2009852k,nr_inodes=1048576,inode64
/boot ext4 rw,relatime
"""
MONTAGES_ROCKY = """/ xfs rw,relatime,seclabel,attr2,inode64
/proc proc rw,nosuid,nodev,noexec,relatime,hidepid=invisible
/dev/shm tmpfs rw,nosuid,nodev,noexec,seclabel
/tmp tmpfs rw,nosuid,nodev,noexec,seclabel
/var xfs rw,nodev,nosuid,relatime
/var/tmp xfs rw,nosuid,nodev,noexec,relatime
/var/log xfs rw,nosuid,nodev,noexec,relatime
/var/log/audit xfs rw,nosuid,nodev,noexec,relatime
/home xfs rw,nosuid,nodev,relatime
/boot xfs rw,nosuid,nodev,relatime
"""

PERM_DEBIAN = """/etc/passwd 644 root root
/etc/shadow 640 root shadow
/etc/group 644 root root
/etc/gshadow 640 root shadow
/etc/ssh/sshd_config 644 root root
/etc/crontab 644 root root
/boot/grub/grub.cfg 444 root root
/etc/ssh/ssh_host_ecdsa_key 600 root root
/etc/ssh/ssh_host_ed25519_key 600 root root
"""
PERM_ROCKY = """/etc/passwd 644 root root
/etc/shadow 0 root root
/etc/group 644 root root
/etc/gshadow 0 root root
/etc/ssh/sshd_config 600 root root
/etc/crontab 600 root root
/etc/sudoers 440 root root
/boot/grub2/grub.cfg 600 root root
/boot/grub2/user.cfg 600 root root
/etc/libvirt/qemu.conf 600 root root
/etc/ssh/ssh_host_ecdsa_key 640 root ssh_keys
/etc/ssh/ssh_host_ed25519_key 640 root ssh_keys
"""

COMMUN_ABSENT = {"proxmox": (127, ""), "pve_pare_feu": (2, "")}


def debian13() -> dict:
    return COMMUN_ABSENT | {
        "nom": (0, "srv-deb13\n"),
        "uid": (0, "1000\n"),
        "os_release": (0, ('PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nNAME="Debian GNU/Linux"\nVERSION_ID="13"\n'
                          'VERSION="13 (trixie)"\nVERSION_CODENAME=trixie\nID=debian\n')),
        "noyau": (0, "6.12.48+deb13-amd64\nx86_64\n"),
        "cmdline": (1, ""),
        "ssh_version": (0, "OpenSSH_10.0p2 Debian-7, OpenSSL 3.5.1 1 Jul 2025\n"),
        "sshd_t": (1, ""),
        "sshd_fichiers": (0, SSHD_DEBIAN),
        "sysctl": (255, _sysctl(SYSCTL_DEBIAN)),
        "passwd": (0, PASSWD_DEBIAN),
        "shadow": (1, ""),
        "login_defs": (0, ("PASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nPASS_WARN_AGE\t7\nUMASK\t\t022\n"
                          "ENCRYPT_METHOD YESCRYPT\n")),
        "pwquality": (1, ""),
        "pam_verrouillage": (0, ""),
        "apt_simule": (0, APT_SIMULE),
        "apt_listes": (0, "1767000000\n1766395200\n"),
        "apt_auto": (0, ""),
        "dnf_securite": (127, ""),
        "dnf_maj": (127, ""),
        "timedatectl": (0, "Timezone=Europe/Paris\nLocalRTC=no\nCanNTP=yes\nNTP=yes\nNTPSynchronized=no\n"),
        "services": (0, _services({"ssh.service": "enabled", "systemd-journald.service": "static",
                                   "systemd-timesyncd.service": "enabled", "rpcbind.service": "enabled",
                                   "vsftpd.service": "enabled", "apparmor.service": "enabled",
                                   "cups.service": "enabled"})),
        "ecoute": (0, SS_DEBIAN),
        "ufw_conf": (2, ""),
        "nft_ruleset": (1, ""),
        "nft_conf": (0, NFT_CONF_DEBIAN),
        "iptables_entree": (127, ""),
        "journald": (0, "@@konfora-fichier@@ /etc/systemd/journald.conf\n@@konfora-repertoire@@ /var/log/journal\n"),
        "syslog_distant": (0, "rsyslog_envoi=0\nrsyslog_reception=0\nsyslogng_envoi=0\n"),
        "audit": (3, ""),
        "apparmor": (0, "Y\n"),
        "apparmor_profils": (3, ""),
        "selinux": (2, "Disabled\n"),
        "montages": (0, MONTAGES_DEBIAN),
        "permissions": (1, PERM_DEBIAN),
        "grub_mdp": (0, "/boot/grub/grub.cfg lisible 0\n/etc/grub.d/40_custom lisible 0\n"),
        "libvirt_presence": (1, ""),
        "virsh_version": (127, ""),
        "virsh_client": (127, ""),
        "qemu_version": (0, ""),
        "virsh_secmodel": (0, ""),
        "virsh_domaines": (3, ""),
        "qemu_conf": (2, ""),
        "libvirtd_conf": (0, ""),
        "qemu_processus": (0, ""),
    }


DOMAINES_ROCKY = """@@konfora-domaine@@ 6c1e2b8a-0000-4000-8000-000000000001
  <name>web01</name>
    <graphics type='vnc' port='5900' autoport='yes' listen='127.0.0.1'>
      <listen type='address' address='127.0.0.1'/>
    </graphics>
  <seclabel type='dynamic' model='selinux' relabel='yes'>
@@konfora-domaine@@ 6c1e2b8a-0000-4000-8000-000000000002
  <name>db01</name>
    <graphics type='spice' autoport='yes'>
      <listen type='address'/>
    </graphics>
  <seclabel type='dynamic' model='selinux' relabel='yes'>
"""


def rocky9_kvm() -> dict:
    return COMMUN_ABSENT | {
        "nom": (0, "kvm01.example.org\n"),
        "uid": (0, "0\n"),
        "os_release": (0, ('NAME="Rocky Linux"\nVERSION="9.6 (Blue Onyx)"\nID="rocky"\nID_LIKE="rhel centos fedora"\n'
                          'VERSION_ID="9.6"\nPRETTY_NAME="Rocky Linux 9.6 (Blue Onyx)"\n')),
        "noyau": (0, "5.14.0-570.12.1.el9_6.x86_64\nx86_64\n"),
        "cmdline": (0, "audit=1\naudit_backlog_limit=8192\n"),
        "ssh_version": (0, "OpenSSH_8.7p1, OpenSSL 3.2.2 4 Jun 2024\n"),
        "sshd_t": (0, SSHD_T_ROCKY),
        "sshd_fichiers": (0, "@@konfora-fichier@@ /etc/ssh/sshd_config\nInclude /etc/ssh/sshd_config.d/*.conf\n"),
        "sysctl": (0, _sysctl(SYSCTL_DURCI)),
        "passwd": (0, PASSWD_ROCKY),
        "shadow": (0, ("root:6\nbin:verrouille\ndaemon:verrouille\nnobody:verrouille\nqemu:verrouille\n"
                      "adm-exemple:y\n")),
        "login_defs": (0, "PASS_MAX_DAYS 60\nPASS_MIN_DAYS 1\nUMASK 077\nENCRYPT_METHOD SHA512\n"),
        "pwquality": (0, ("@@konfora-fichier@@ /etc/security/pwquality.conf\nminlen = 15\nminclass = 4\n"
                         "@@konfora-fichier@@ /etc/security/faillock.conf\ndeny = 3\nunlock_time = 0\n"
                         "even_deny_root\n")),
        "pam_verrouillage": (0, "auth        required      pam_faillock.so preauth silent\n"),
        "apt_simule": (127, ""),
        "apt_listes": (127, ""),
        "apt_auto": (127, ""),
        "dnf_securite": (0, ""),
        "dnf_maj": (0, ""),
        "timedatectl": (0, "Timezone=UTC\nNTP=yes\nNTPSynchronized=yes\n"),
        "services": (0, _services({"sshd.service": "enabled", "auditd.service": "enabled",
                                   "rsyslog.service": "enabled", "systemd-journald.service": "static",
                                   "chronyd.service": "enabled", "firewalld.service": "enabled",
                                   "libvirtd.service": "enabled", "libvirtd-tls.socket": "enabled",
                                   "dnf-automatic-install.timer": "enabled"},
                                  absents=("ssh.service", "apparmor.service", "ufw.service"))),
        "ecoute": (0, SS_ROCKY),
        "ufw_conf": (2, ""),
        "nft_ruleset": (0, NFT_ROCKY),
        "nft_conf": (0, "# vide\n"),
        "iptables_entree": (0, "-P INPUT ACCEPT\n"),
        "journald": (0, ("@@konfora-fichier@@ /etc/systemd/journald.conf\nStorage=persistent\n"
                        "ForwardToSyslog=yes\n")),
        "syslog_distant": (0, "rsyslog_envoi=1\nrsyslog_reception=0\nsyslogng_envoi=0\n"),
        "audit": (0, "enabled 2\nfailure 1\npid 812\nrate_limit 0\nbacklog_limit 8192\n@@konfora-regles@@\n57\n"),
        "apparmor": (1, ""),
        "apparmor_profils": (3, ""),
        "selinux": (0, "Enforcing\nSELINUX=enforcing\nSELINUXTYPE=targeted\n"),
        "montages": (0, MONTAGES_ROCKY),
        "permissions": (0, PERM_ROCKY),
        "grub_mdp": (0, "/boot/grub2/grub.cfg lisible 1\n/boot/grub2/user.cfg lisible 1\n"),
        "libvirt_presence": (0, "/usr/bin/virsh\n/usr/sbin/libvirtd\n/etc/libvirt\n"),
        "virsh_version": (0, ("Compiled against library: libvirt 10.10.0\nUsing library: libvirt 10.10.0\n"
                             "Using API: QEMU 10.10.0\nRunning hypervisor: QEMU 9.1.0\n")),
        "virsh_client": (0, "10.10.0\n"),
        "qemu_version": (0, "QEMU emulator version 9.1.0 (qemu-kvm-9.1.0-15.el9)\n"),
        "virsh_secmodel": (0, "    <model>selinux</model>\n    <model>dac</model>\n"),
        "virsh_domaines": (0, DOMAINES_ROCKY),
        "qemu_conf": (0, 'security_driver = "selinux"\nvnc_tls = 1\nsecurity_require_confined = 1\n'),
        "libvirtd_conf": (0, ('@@konfora-fichier@@ /etc/libvirt/libvirtd.conf\nauth_unix_rw = "polkit"\n'
                             'listen_tls = 1\n')),
        "qemu_processus": (0, "      2 qemu\n"),
    }
