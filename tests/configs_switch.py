# SPDX-License-Identifier: AGPL-3.0-or-later
"""Configurations de switch synthétiques (par défaut / durcie) pour les tests ; secrets factices repérables
(`SECRETS`) : aucun ne doit apparaître dans les faits."""

SECRETS = ("Communaute-RW-9z", "Communaute-RO-8y", "Tacacs-Cle-7x", "Ntp-Cle-6w", "MdpClair-5v",
           "$9$abcdEFGHijkl$MNOPqrstUVWXyz0123456789abcdefghijklmnopqr", "$1$salt$md5condensatfactice",
           "$6$q9QBeYjZ$condensatSha512FactiCe0123456789", "070C285F4D06", "$1$xyz$enablemd5")

CISCO_DEFAUT = """!
version 15.2
service timestamps debug uptime
hostname sw-defaut
!
enable password MdpClair-5v
!
username admin password 7 070C285F4D06
!
ip http server
ip http secure-server
!
snmp-server community public RO
snmp-server community Communaute-RW-9z RW
!
banner motd ^C
Bienvenue ! interface factice dans la banniere
line vty 0 4
^C
!
interface GigabitEthernet1/0/1
 switchport mode access
!
interface GigabitEthernet1/0/2
 switchport mode access
!
interface GigabitEthernet1/0/3
!
interface Vlan1
 ip address 192.0.2.10 255.255.255.0
!
line con 0
line vty 0 4
 password MdpClair-5v
 login
 transport input telnet ssh
line vty 5 15
 login
!
end
"""

CISCO_DURCI = """!
version 17.9
service timestamps log datetime msec localtime show-timezone
service password-encryption
service tcp-keepalives-in
hostname sw-durci
!
aaa new-model
aaa authentication login default group tacacs+ local
aaa accounting exec default start-stop group tacacs+
aaa local authentication attempts max-fail 5
!
enable secret 9 $9$abcdEFGHijkl$MNOPqrstUVWXyz0123456789abcdefghijklmnopqr
username secours privilege 15 secret 9 $9$abcdEFGHijkl$MNOPqrstUVWXyz0123456789abcdefghijklmnopqr
security passwords min-length 14
!
no ip source-route
no ip http server
no ip http secure-server
ip ssh version 2
no vstack
no cdp run
lldp run
ip dhcp snooping
ip dhcp snooping vlan 10
spanning-tree portfast edge bpduguard default
!
tacacs server tac1
 address ipv4 192.0.2.50
 key 7 Tacacs-Cle-7x
!
snmp-server group admins v3 priv
snmp-server user supervision admins v3 auth sha Communaute-RO-8y priv aes 128 Communaute-RO-8y
!
logging host 192.0.2.60
logging host 192.0.2.61
ntp authentication-key 1 hmac-sha2-256 Ntp-Cle-6w
ntp authenticate
ntp trusted-key 1
ntp server 192.0.2.70 key 1
ntp server 192.0.2.71 key 1
!
banner login ^CAcces reserve aux personnes autorisees.^C
!
interface GigabitEthernet1/0/1
 switchport mode access
 spanning-tree portfast edge
!
interface GigabitEthernet1/0/2
 switchport mode access
 spanning-tree bpduguard enable
!
interface GigabitEthernet1/0/3
 shutdown
!
interface GigabitEthernet1/0/48
 switchport mode trunk
!
line con 0
 exec-timeout 5 0
line vty 0 4
 access-class 10 in
 exec-timeout 5 0
 transport input ssh
line vty 5 15
 access-class 10 in
 exec-timeout 5 0
 transport input ssh
!
end
"""

OS10_DEFAUT = """! Version 10.5.4.0
! Last configuration change at Dec  28 10:00:00 2026
!
hostname os10-defaut
ip telnet server enable
username admin password $1$salt$md5condensatfactice role sysadmin priv-lvl 15
snmp-server community public ro
snmp-server community Communaute-RW-9z rw
!
interface ethernet1/1/1
 no shutdown
 switchport access vlan 1
!
interface ethernet1/1/2
 no shutdown
 switchport access vlan 1
!
interface mgmt1/1/1
 no shutdown
 ip address 192.0.2.20/24
"""

OS10_DURCI = """! Version 10.5.6.2
!
hostname os10-durci
username admin password $6$q9QBeYjZ$condensatSha512FactiCe0123456789 role sysadmin priv-lvl 15
password-attributes min-length 14 character-restriction upper 1 numeric 1 max-retry 5 lockout-period 15
exec-timeout 300
login-statistics enable
aaa authentication login default group tacacs+ local
aaa accounting commands all console start-stop logging group tacacs+
tacacs-server host 192.0.2.50 key 9 Tacacs-Cle-7x
snmp-server group admins 3 priv
snmp-server user supervision admins 3 auth sha Communaute-RO-8y priv aes Communaute-RO-8y
logging server 192.0.2.60 severity log-notice
logging server 192.0.2.61 severity log-notice
ntp authenticate
ntp authentication-key 1 sha1 0 Ntp-Cle-6w
ntp trusted-key 1
ntp server 192.0.2.70 key 1
ntp server 192.0.2.71 key 1
ip dhcp snooping
banner login %
Acces reserve aux personnes autorisees.
interface ethernet1/1/9 factice dans la banniere
%
!
interface ethernet1/1/1
 no shutdown
 switchport access vlan 10
 spanning-tree bpduguard enable
!
interface ethernet1/1/2
 shutdown
!
interface ethernet1/1/54
 no shutdown
 switchport mode trunk
"""
